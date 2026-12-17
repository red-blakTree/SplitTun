# SplitTun Web API（M3）

`splitun-web` 仅监听 `127.0.0.1:<port>`，页面与 API 共用该 origin。
每次启动时会生成启动 token 并打印到 stderr：

```
SplitTun Web UI: http://127.0.0.1:8787/?token=<token>
```

浏览器打开该 URL 会用启动 token 换取随机会话并设置 HttpOnly、SameSite=Strict
的 `splitun_session` cookie，然后跳转到 `/`。也可以在页面登录框输入 token（调用
`POST /api/v1/login`，同样换取独立随机会话）。除 `POST /api/v1/login` 和静态页面外，所有 API
都需要该会话 cookie，或 `Authorization: Bearer <启动 token>`。写操作还会校验
`Origin` 与 `Host`（仅接受 `127.0.0.1:<port>` / `localhost:<port>`）。

会话 cookie 只保存在 `splitun-web` 进程内存中，Web 重启后需重新登录。

错误统一返回 `{"error":"..."}`：

- 401：未认证
- 400：请求或 daemon 校验失败
- 404：资源不存在
- 409：Vault 未解锁或状态冲突
- 429：登录失败次数过多（限速）
- 502/503：daemon 不可用

所有 4xx/5xx 响应（包括 JSON 解析失败、405 等框架产生的错误）都使用上述错误
包络。API 响应带 `Cache-Control: no-store`；静态资源带 `X-Content-Type-Options:
nosniff` 与 CSP（禁止内联脚本、外网资源）。

## 认证 / 会话

- `POST /api/v1/login`，body `{"token":"..."}` → `{"ok":true}`，并设置 cookie。
- `POST /api/v1/logout`（需认证/会话）→ `{"ok":true}`，清除当前会话 cookie。

每个会话自登录起绝对有效 12 小时，Web 最多保留 64 个会话（满了淘汰最旧会话）；
进程重启后全部失效。启动时的固定 token（`--token` / `SPLITUN_WEB_TOKEN`）至少
32 个字符且至少包含 16 种不同字符，否则 `splitun-web` 拒绝启动；不指定时随机
生成 32 字节 token。登录失败在 60 秒窗口内累计 10 次后，`POST /api/v1/login`
返回 429，窗口过后自动恢复。

- `GET /api/v1/system`（需要认证）→
  ```json
  {
    "state": "idle|connecting|connected|disconnecting|reconnecting",
    "kill_switch": true,
    "cleanup_pending": false,
    "cleanup_errors": [],
    "protocol_version": 1,
    "web_version": "0.1.0",
    "vault_locked": true,
    "vault_expires_in_seconds": null,
    "daemon_socket": "/run/splitun/control.sock"
  }
  ```

## Vault（主密码 / 记住密码）

派生密钥（Argon2id，参数取自 daemon 返回的 vault 元数据）只保存在
`splitun-web` 内存中，自解锁成功起绝对 300 秒后清零；显式锁定立即清零。
daemon 不缓存密钥，Web 仅在需要时通过 UDS 单次传递。首次使用必须先初始化主密码
（`create=true`），初始化前任意密钥都不能解锁。

- `GET /api/v1/vault` → `{"locked":bool,"expires_in_seconds":number|null,"initialized":bool,"has_secrets":bool,"saved_profile_ids":["p1"]}`
- `POST /api/v1/vault/unlock`，body `{"password":"主密码","create":false}` →
  `{"locked":false,"expires_in_seconds":300}`；密钥错误返回 400；尚未初始化且
  `create` 不为 true 时返回 409。`create=true` 只在未初始化时设置主密码并解锁。
  `password` 不落盘、不写日志。
  解锁开始时记录当前 Vault generation；若验证期间用户显式锁定（或缓存被其他
  解锁/过期改变），本次解锁返回 409 且不把密钥写入缓存。
- `POST /api/v1/vault/lock` → `{"locked":true}`

## Profiles（VPN 配置）

profile 字段：`id`（ASCII 字母/数字/`-`/`_`，最大 128）、`name`、`server_url`
（`http(s)://`）、`username`、`remember_password`。

- `GET /api/v1/profiles` →
  `{"profiles":[{"id":"p1","name":"work","server_url":"https://vpn.example.com","username":"alice","remember_password":true,"has_saved_password":false}]}`
- `POST /api/v1/profiles`，body `{"name":"...","server_url":"...","username":"...","remember_password":true}`
  （`id` 可省略，由 Web 生成）→ 创建后的 profile 对象（含 `has_saved_password`）。
- `PUT /api/v1/profiles/{id}`，body 同上 → 更新后的 profile 对象。
- `DELETE /api/v1/profiles/{id}` → `{"ok":true}`；若该 profile 存有已保存密码且
  Vault 未解锁，返回 409（先解锁再删除）。
- `POST /api/v1/profiles/{id}/password`，body `{"password":"..."}` → `{"ok":true}`。
  要求 Vault 已解锁，否则 409；密码由 daemon 用解锁密钥加密后保存。
- `DELETE /api/v1/profiles/{id}/password` → `{"ok":true}`；要求 Vault 已解锁。

关闭 `remember_password` 时，如果该 profile 存有已保存密码，Vault 必须已解锁，
Web 会同步清理已保存密码；Vault 锁定时返回 409。

## 连接

- `GET /api/v1/connection` →
  `{"state":"idle","profile_id":null,"server_url":null,"username":null}`
- `POST /api/v1/connection`，body `{"profile_id":"p1","password":"可选"}`：
  - 提供 `password` 时直接本次使用，不落盘；
  - 未提供时要求 profile 的 `remember_password=true`、存在已保存密码且 Vault
    已解锁，任一条件不满足都返回 409（不是 400），由 daemon 解密。
  - 请求会等待 daemon 返回连接结果（认证可能耗时），成功后返回
    `{"ok":true}`；失败返回 400 及错误信息。
- `DELETE /api/v1/connection` → `{"ok":true}` 或 400（清理失败错误信息）。

## 分流规则

Rule JSON 与 daemon 协议一致：
`{"match":{"type":"domain","pattern":".example.com"},"action":"vpn","priority":10,"enabled":true}`，
`match.type` 可为 `domain` 或 `app`；`action` 为 `vpn` 或 `direct`。
`priority` 在全部规则中必须唯一。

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

`web/` 使用 Svelte 5 + Vite + TypeScript，`pnpm build` 产物输出到
`web/dist`，由 `splitun-web` 通过 rust-embed 内嵌；不得引用任何外网资源
（字体、CDN、图标库）。需要以下页面（侧边导航切换，响应式，支持
`prefers-color-scheme` 深浅色）：

1. 概览：连接状态、当前 profile、规则数量、DNS 接管/缓存摘要、最近日志。
2. VPN 配置：profile 列表与新建/编辑/删除；`remember_password` 开关与
   密码输入（密码只提交给 API，不写入 localStorage）；Vault 解锁/锁定
   及绝对 300 秒倒计时；连接/断开按钮。
3. 分流规则：规则表格（priority、类型、匹配模式、动作、启用），新增/编辑/
   删除、上移/下移（交换相邻 priority）、启用开关。
4. 应用选择：展示 `/api/v1/apps` 的运行应用及一键创建 `app` 规则；展示并
   管理已有的 app 规则。
5. 日志：历史日志（REST） + WebSocket 实时追加、级别过滤、暂停/继续、
   清空本地显示；WS 断开时给出可手动刷新的提示，不自动空闲轮询。
6. 设置：Vault 解锁/锁定、系统信息（版本、状态、kill switch、清理错误、
   daemon socket），说明主密码与记住密码的行为。

认证流程：加载后先调用 `GET /api/v1/system`，401 时显示 token 输入页并
调用 `POST /api/v1/login`；成功后加载各页面数据。所有 `fetch` 使用
`credentials: "same-origin"`。
