# SplitTun Web API（M3）

`splitun-web` 仅监听 `127.0.0.1:<port>`，页面与 API 共用该 origin。
启动时会把访问地址打印到 stderr：

```
SplitTun Web UI: http://127.0.0.1:8787/
```

首次打开页面时设置 SplitTun 密码（`POST /api/v1/login` 且 `create=true`）；之后每次进入
都需要在登录框输入 SplitTun 密码换取随机会话，并设置 HttpOnly、SameSite=Strict 的
`splitun_session` cookie。除 `POST /api/v1/login`、`GET /api/v1/auth/status` 和静态页面外，
所有 API 都需要该会话 cookie；会话有效性与解锁密钥绑定，密钥过期后返回 401。写操作与
WebSocket 升级还会校验 `Origin` 与 `Host`（仅接受 `127.0.0.1:<port>` /
`localhost:<port>`）。启动 token / Bearer 认证已移除。

会话 cookie 只保存在 `splitun-web` 进程内存中，Web 重启后需重新登录。

错误统一返回 `{"error":"..."}`：

- 401：未认证、SplitTun 密码错误、会话或解锁密钥已过期
- 400：请求或 daemon 校验失败
- 404：资源不存在
- 409：SplitTun 密码尚未设置或状态冲突
- 429：登录失败次数过多（限速）
- 502/503：daemon 不可用

所有 4xx/5xx 响应（包括 JSON 解析失败、405 等框架产生的错误）都使用上述错误
包络。API 响应带 `Cache-Control: no-store`；静态资源带 `X-Content-Type-Options:
nosniff` 与 CSP（禁止内联脚本、外网资源）。

## 认证 / 会话

- `GET /api/v1/auth/status`（不需要会话）→ `{"initialized":bool,"has_secrets":bool}`。
  `initialized` 表示密码库 verifier 已存在；`has_secrets` 表示已有密文（旧版 vault 可能
  有密文但没有 verifier）。任一为 true 时登录页显示“输入 SplitTun 密码”。
- `POST /api/v1/login`，body `{"password":"...","create":false}` →
  `{"ok":true,"expires_in_seconds":300}`，并设置 cookie。
  - 尚未设置任何密码（`initialized=false` 且 `has_secrets=false`）时必须 `create=true`
    且密码至少 8 个字符，否则返回 409/400；`create=true` 只在完全未初始化时设置密码。
  - 已有密码（`initialized=true`）时校验密码；旧版 vault 只有密文、没有 verifier 时也按
    已有密码校验，成功后补写 verifier，不需要 `create=true` 或 8 位长度限制。
  - 密码错误返回 401；密码不落盘、不写日志。
  - 解锁开始时记录当前缓存 generation；验证期间若缓存被其他登录/过期改变，返回 409
    且不写入密钥。
- `POST /api/v1/logout`（需认证/会话）→ `{"ok":true}`，清除当前会话 cookie 并立即清零缓存密钥。
- `POST /api/v1/session/touch`（需认证/会话）→ `{"ok":true,"expires_in_seconds":300}`，
  刷新会话与解锁密钥的 5 分钟空闲计时；不访问 daemon。前端在用户操作时节流调用。

每个会话在 5 分钟无操作后失效，与缓存解锁密钥同时失效，并绑定到签发时的解锁密钥
generation；页面操作会节流调用 `POST /api/v1/session/touch` 刷新会话与密钥的空闲计时，
普通 API 请求不延长空闲计时；密钥被锁定、过期或重新登录后，旧会话不会重新生效。
Web 最多保留 64 个会话
（满了淘汰最旧会话）；进程重启后全部失效。登录失败在 60 秒窗口内累计 10 次后，
`POST /api/v1/login` 返回 429，窗口过后自动恢复；并发登录按顺序验证，不会绕过计数。

登录成功后 Web 会立即用解锁密钥同步一次服务器列表（若有待保存的自动获取结果）。

- `GET /api/v1/system`（需要认证）→
  ```json
  {
    "state": "idle|connecting|connected|disconnecting|reconnecting",
    "kill_switch": true,
    "cleanup_pending": false,
    "cleanup_errors": [],
    "protocol_version": 1,
    "web_version": "0.1.0",
    "vault_locked": false,
    "vault_expires_in_seconds": 300,
    "daemon_socket": "/run/splitun/control.sock"
  }
  ```

## SplitTun 密码 / 加密数据

派生密钥（Argon2id，参数取自 daemon 返回的 vault 元数据）只保存在
`splitun-web` 内存中，5 分钟无操作后清零；页面操作会通过 `touch` 接口刷新空闲计时，
退出登录立即清零。
daemon 不缓存密钥，Web 仅在需要时通过 UDS 单次传递。SplitTun 密码同时用于登录与解密
profile 的 `server_url`、`username`、已保存的 VPN 密码以及自动获取的服务器列表；
`config.toml` 只保存 profile 的 `id`、`name`、`remember_password` 与规则。
旧格式配置中的明文 `server_url`/`username` 在首次成功验证 SplitTun 密码时迁入密码库并从
`config.toml` 清除；迁移前 Web 界面与 API 不提供读取这些数据的路径。

- `GET /api/v1/vault` → `{"locked":bool,"expires_in_seconds":number|null,"initialized":bool,"has_secrets":bool,"saved_profile_ids":["p1"]}`
  （需要已登录会话；不再提供独立的解锁/锁定接口，登录即解锁、登出即锁定）

## 服务器列表

- `GET /api/v1/servers`（需要已登录会话）→
  `{"servers":[{"host_name":"Office","host_address":"vpn.example.com"}]}`
  读取时若 daemon 内存中有连接成功时自动解析、尚未保存的 `ServerList`，会先用当前
  解锁密钥应用并加密保存，再返回保存后的列表。没有可用列表时返回空数组。

## Profiles（VPN 配置）

profile 字段：`id`（ASCII 字母/数字/`-`/`_`，最大 128）、`name`、`server_url`
（`http(s)://`）、`username`、`remember_password`。

- `GET /api/v1/profiles` →
  `{"profiles":[{"id":"p1","name":"work","server_url":"https://vpn.example.com","username":"alice","remember_password":true,"has_saved_password":false}]}`
- `POST /api/v1/profiles`，body `{"name":"...","server_url":"...","username":"...","remember_password":true}`
  （`id` 可省略，由 Web 生成）→ 创建后的 profile 对象（含 `has_saved_password`）。
- `PUT /api/v1/profiles/{id}`，body 同上 → 更新后的 profile 对象。
- `DELETE /api/v1/profiles/{id}` → `{"ok":true}`；若该 profile 存有已保存密码且
  加密数据读取失败则返回错误；正常登录会话中总是已解锁。
- `POST /api/v1/profiles/{id}/password`，body `{"password":"..."}` → `{"ok":true}`。
  密码由 daemon 用解锁密钥加密后保存。
- `DELETE /api/v1/profiles/{id}/password` → `{"ok":true}`。

关闭 `remember_password` 时，如果该 profile 存有已保存密码，Web 会同步清理已保存密码。
所有 profile 请求都由 Web 附带当前解锁密钥，daemon 只在
单次请求内解密 `server_url`/`username`。

## 连接

- `GET /api/v1/connection` →
  `{"state":"idle","profile_id":null,"server_url":null,"username":null}`
- `POST /api/v1/connection`，body `{"profile_id":"p1","password":"可选"}`：
  - 提供 `password` 时直接本次使用，不落盘；
  - 未提供时要求 profile 的 `remember_password=true` 且存在已保存密码，否则返回 409
    （不是 400），由 daemon 解密；`server_url`/`username` 始终由 daemon 用当前解锁密钥解密。
  - 请求会等待 daemon 返回连接结果（认证可能耗时），成功后返回
    `{"ok":true}`；失败返回 400 及错误信息。
- `DELETE /api/v1/connection` → `{"ok":true}` 或 400（清理失败错误信息）。

## 分流规则

Rule JSON 与 daemon 协议一致：
`{"match":{"type":"domain","pattern":"^.+\\.example\\.com$"},"action":"vpn","priority":10,"enabled":true}`，
`match.type` 可为 `domain`、`app` 或 `flatpak`；`action` 为 `vpn` 或 `direct`。
`priority` 在全部规则中必须唯一。

- `domain` 的 `pattern` 是 Rust 正则表达式，对规范化域名（小写、无末尾点）做整串匹配，
  忽略大小写；无效正则在规则校验阶段返回错误。旧版精确域名/前导点后缀模式会在 daemon
  加载配置时自动转换为等价正则并持久化（schema 1 配置在首次成功解锁时写回）。
- `app` 仍按可执行文件名（不带 `/`）或绝对路径（以 `/` 开头）匹配。
- `flatpak` 的 `pattern` 是 Flatpak 应用 ID（反向域名格式，例如 `org.mozilla.firefox`）；
  需通过 `splitun-launch flatpak run <app-id>` 启动才会命中。

- `GET /api/v1/rules` → `{"rules":[...]}`（按 priority 升序）
- `PUT /api/v1/rules`，body `{"rules":[...]}` → 整表替换，返回 `{"rules":[...]}`
- `POST /api/v1/rules`，body 单条 Rule → 追加后的 `{"rules":[...]}`
- `PUT /api/v1/rules/{priority}`，body 单条 Rule → 替换该 priority 的规则，返回
  `{"rules":[...]}`；原 priority 不存在返回 404。
- `DELETE /api/v1/rules/{priority}` → 删除后的 `{"rules":[...]}`；不存在返回 404。

规则 CRUD 在 Web 内通过“读取全表 → 修改 → PUT 全表”实现；界面支持按
priority 排序显示，并提供上移/下移（交换相邻 priority）。

## 应用选择 / DNS / 日志

- `GET /api/v1/apps` → `{"apps":[{"name":"curl","exe_path":"/usr/bin/curl"}]}`
  （daemon 扫描 `/proc` 得到的当前运行可执行文件，按路径去重）。
  Flatpak 应用会额外带 `flatpak_id`，例如
  `{"name":"firefox","exe_path":"/path/to/firefox","flatpak_id":"org.mozilla.firefox"}`；
  Flatpak 应用由 `/proc/<pid>/root/.flatpak-info` 识别并按应用 ID 去重，处于
  `app-flatpak-*.scope` 的辅助进程不单独列出；
  `exe_path` 是该进程的 `/proc/<pid>/exe`（可能为沙箱内路径），匹配 Flatpak 应用请使用 `flatpak_id`。
  Flatpak 应用需经 `splitun-launch flatpak run <app-id>` 启动；launcher 会用 `bwrap`
  隐藏 systemd 用户会话，阻止 Flatpak 创建 `app-flatpak-*.scope` 把应用移出 SplitTun cgroup。
- `GET /api/v1/dns` →
  ```json
  {
    "taken_over": true,
    "listen_addr": "127.0.0.53:53",
    "direct_dns": ["192.0.2.1"],
    "vpn_dns": ["10.0.0.1"],
    "entries": [
      {"domain":"www.example.com","action":"vpn","addresses":["192.0.2.7"],"expires_in_seconds":60}
    ]
  }
  ```
- `GET /api/v1/logs?limit=200`（非 WebSocket 请求）→ `{"entries":[LogEntry...]}`
  历史日志，最旧在前。
- `GET /api/v1/logs`（WebSocket Upgrade）→ 每个文本帧是一条
  `LogEntry` 的 JSON：
  ```json
  {"seq":1,"timestamp_ms":1760000000000,"level":"INFO","target":"splitun_daemon","message":"..."}
  ```
  页面空闲（无 VPN 会话）时 daemon 可能退出，WebSocket 随之关闭；前端不得
  空闲轮询 daemon，只能由用户操作触发刷新。

## 状态事件（WebSocket）

- `GET /api/v1/events`（WebSocket Upgrade，需要认证；与日志流一样受 Origin/Host
  校验保护）→ 每个文本帧是一条 `DaemonState` JSON：
  ```json
  {
    "connection": {
      "state": "idle|connecting|connected|reconnecting|disconnecting",
      "profile_id": null,
      "server_url": null,
      "username": null
    },
    "kill_switch": false,
    "cleanup_pending": false,
    "cleanup_errors": []
  }
  ```
  非 WebSocket 请求返回 400 及 `{"error":"websocket upgrade required"}`。
- Web 进程内只有一个状态泵订阅 daemon 的 `SubscribeState`：`connect`、`get_system`
  和 `get_connection` 在 daemon 非 idle（或 connect 进行中）时启动/保持该订阅，
  并把每次状态变化（同值不重复）广播给所有打开的 WebSocket。连接打开时先发送
  缓存的最新快照（若存在），随后转发后续事件。
- 空闲时打开或保持 `/api/v1/events` 不会唤醒 daemon；没有状态泵时 WebSocket
  保持打开并等待后续事件。daemon 回到 idle 且没有 `cleanup_pending` 后，Web 关闭
  对 daemon 的订阅，让空闲 daemon 可以正常退出（订阅不会改变空闲退出语义）。

## 前端页面要求

`web/` 使用 Svelte 5 + Vite + TypeScript，`bun run build` 产物输出到
`web/dist`，由 `splitun-web` 通过 rust-embed 内嵌；不得引用任何外网资源
（字体、CDN、图标库）。需要以下页面（侧边导航切换，响应式，支持
`prefers-color-scheme` 深浅色）：

1. 概览：启动连接/断开连接（选择 profile 并输入可选密码）、连接状态、当前 profile、规则数量、DNS 接管/缓存摘要、最近日志。
2. VPN 配置：profile 列表与新建/编辑/删除；`remember_password` 开关与
   密码输入（密码只提交给 API，不写入 localStorage）；5 分钟无操作倒计时；
   自动获取的服务器列表与一键新建 profile；连接/断开按钮。
3. 分流规则：规则表格（priority、类型、匹配模式、动作、启用），新增/编辑/
   删除、上移/下移（交换相邻 priority）、启用开关；类型支持 domain、app、flatpak。
4. 应用选择：展示 `/api/v1/apps` 的运行应用及一键创建 `app` / `flatpak` 规则；
   展示并管理已有的应用规则。
5. 日志：历史日志（REST） + WebSocket 实时追加、级别过滤、暂停/继续、
   清空本地显示；WS 断开时给出可手动刷新的提示，不自动空闲轮询。
6. 设置：SplitTun 密码状态、系统信息（版本、状态、kill switch、清理错误、
   daemon socket），说明 SplitTun 密码、自动锁定与加密数据的行为。

认证流程：加载后先调用 `GET /api/v1/auth/status` 与 `GET /api/v1/system`，401 时显示
SplitTun 密码登录页并调用 `POST /api/v1/login`（首次设置密码时 `create=true`）；成功后
加载各页面数据，无操作五分钟后或任意 401 时回到登录页。页面操作会节流调用
`POST /api/v1/session/touch` 刷新空闲计时。所有 `fetch` 使用
`credentials: "same-origin"`。
