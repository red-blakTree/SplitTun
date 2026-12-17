# SplitTun

Rust 版 OpenConnect 客户端，当前实现到 M5（Web 管理、稳健性与限制收敛）。设计大纲见 [docs/outline.md](docs/outline.md)，Web API 契约见 [docs/web-api.md](docs/web-api.md)。

## 当前范围

### M0

- `crates/splitun-protocol`：版本化 NDJSON 控制消息（`protocol_version = 1`）
- `crates/splitun-openconnect`：libopenconnect 的安全 FFI 封装（bindgen + C 变参日志 shim + 认证表单回调）
- `crates/splitun-daemon`：root daemon
  - 账号密码认证（凭据只来自控制请求，内存中 `zeroize`）
  - daemon 创建 TUN（`splitun0`），在 `setup_tun`/`reconnected` 回调中交给 libopenconnect
  - 断开、连接失败、SIGTERM/SIGINT 时清理资源后退出
  - 按需启动：解析 `LISTEN_PID` / `LISTEN_FDS` 并清理这些环境变量；无 systemd 时手动绑定 socket，用 flock 防多实例
  - 控制 socket 使用 `SO_PEERCRED` + `SO_PEERGROUPS` 校验 UID / 主组 / 补充组
- `systemd/`：socket / service 单元、tmpfiles 与 sysusers 配置

### M1 域名分流

- 控制协议 `set_rules` / `get_rules`；规则支持 `domain` 匹配（M2 增加 `app`）、`vpn`/`direct`、整数 `priority`、`enabled`。
- 白名单默认直连；按 `priority` 升序匹配，首个命中生效；支持显式 `direct` 排除。重复 `priority`、非法模式显式报错。
- 域名模式：不带前导点匹配精确域名，带前导点匹配其子域名；ASCII、大小写不敏感，IDN 使用 punycode。
- 数据面：nftables 表 `ip splitun` / `ip6 splitun`、按域名规则维护地址集合（IPv4 标记 `0x53` 经策略路由表 `200` 走 `splitun0`；IPv6 没有隧道路径，匹配 VPN 规则的 IPv6 流量被丢弃），未命中流量保持直连。启动幂等清理，断开/失败/信号时完整清理。
- 本地 DNS：动态选择 `127.0.0.53` 起第一个空闲 loopback 地址（systemd-resolved 通常占用 `127.0.0.53`/`127.0.0.54`，此时顺延到 `127.0.0.55` 等），UDP/TCP 自行转发。
- 接管 `/etc/resolv.conf`：原内容备份到 `/var/lib/splitun/resolv.conf.backup`，元数据在 `/var/lib/splitun/resolv.conf.meta`（目录 0700、文件 0600，启动时校验目录属主与权限；旧 `/run/splitun` 遗留状态在启动时迁移或清理）；支持普通文件与 systemd-resolved stub 符号链接；恢复时先复核当前内容并在写入后复核，尽量不覆盖外部改写的新配置，检测到冲突时显式报错（rename 前仍存在不可完全消除的极小竞态窗口）。解析器识别 NetworkManager / dnsmasq / systemd-resolved / 普通文件；连接期间每 2 秒复核，外部改写会被新的原始配置吸收后重新接管；重连时复核。
- VPN 规则域名的 A 通过 VPN DNS（经隧道）解析并写入集合；AAAA 查询返回空答案（同时经 VPN DNS 学习 AAAA 地址加入 IPv6 drop 集合，避免缓存绕过）；精确 VPN 域名每 60 秒预解析。
- 规则变化或 DNS 记录变化时按当前规则重算集合与整条链（`nft -f -` 原子加载）；CNAME/HTTPS/SVCB 地址提示继承原规则动作；地址按 TTL + 60 秒宽限期保留，空答案和临时失败不清空已有映射。

### M2 应用分流

- 协议支持 `app` 规则：不带斜杠匹配 `/proc/<pid>/exe` 文件名，`/` 开头匹配绝对路径；与域名规则共用优先级。
- nftables output 链按优先级匹配：域名规则匹配 IPv4/IPv6 集合，应用规则使用 `socket cgroupv2 level 2 "splitun/<leaf>"`；VPN 应用规则的 IPv6 同样丢弃。
- daemon 为每条启用的 app 规则创建带代次的叶子 cgroup；断开时删除空 cgroup，仍被占用的保留但不再被引用；`join_app` 校验对端 PID 的 UID 与启动时间，拒绝 PID 复用。
- `splitun-launch`：非特权 launcher，规范化解可执行文件路径并分类实际执行目标（ELF 二进制为自身；绝对 shebang 按解释器；相对解释器按当前工作目录解析；无 shebang 且非 ELF 的可执行文件按 execvp 语义经 `/bin/sh` 运行；无法分类或 shebang 解释器在 256 字节缓冲处被截断时显式报错），发送 `join_app`，daemon 按 app 规则移动 launcher 进程后原地 `exec`。默认 socket 缺失/连接被拒绝/无连接/无匹配规则时直接 `exec`；权限不足等其它 socket 错误、显式 `--socket` 不可用、session 处于 `connecting`/`reconnecting`/`disconnecting` 或 daemon 明确拒绝时报错退出。

### M3 Web 管理

- `crates/splitun-web`（非特权）：axum REST + WebSocket，仅监听 `127.0.0.1`；Origin/Host 校验；启动 token 换取独立会话 cookie（HttpOnly、SameSite=Strict；会话自登录起绝对有效 12 小时，最多保留 64 个）；固定启动 token 需至少 32 个字符且包含至少 16 种不同字符；静态资源通过 rust-embed 内嵌 `web/dist`。
- 前端 `web/`（Svelte 5 + Vite + TypeScript）：概览、VPN 配置、分流规则、应用选择、日志、设置六个页面，支持深浅色、响应式，无外网资源。
- REST API：`/api/v1/profiles`、`/connection`、`/rules`（支持单条 CRUD）、`/apps`、`/dns`、`/logs`（REST + WS）、`/events`（WS 状态事件流）、`/system`、`/vault`；契约见 [docs/web-api.md](docs/web-api.md)。
- 持久化：`/var/lib/splitun/config.toml`（profiles 与规则，`schema_version = 1`）与 `vault.json`（Argon2id + AES-256-GCM，权限 600，含主密码校验器）。daemon 是唯一写者；临时文件 + fsync + rename 原子替换。
- 记住密码：主密码只由 Web 派生 Argon2id 密钥并在内存缓存，绝对 300 秒失效，显式锁定立即清零；daemon 不缓存密钥，Web 按需经 UDS 单次传递。首次使用时通过 Web 设置主密码；Vault 初始化前任意密钥都不能解锁。关闭 profile 的“记住密码”需要解锁 Vault 并清理其已保存密码。
- 日志：daemon `LogHub` 内存环形缓冲（2000 条）+ 持久化 JSONL 文件 `/var/lib/splitun/daemon.jsonl`（重启后加载最近记录），日志字段脱敏；Web 经 UDS 订阅推送 `/api/v1/logs`。连接/清理期间 Web 还订阅 daemon 状态事件并转发 `/api/v1/events`；空闲时不轮询 daemon（浏览器状态 WebSocket 保持打开但不会唤醒空闲 daemon）。

### M4 稳健性

- **Kill switch**：会话在认证前 `arm()`：接管 DNS、准备 cgroup 并安装 nftables 规则。`connecting` / `reconnecting` / 断线退避期间，命中 VPN 规则的已知 IPv4 集合与 app cgroup 流量被丢弃（`meta mark != 0x54 drop`，保留直连 DNS 的 bypass mark），VPN 域名的 DNS 查询因 VPN DNS 清空返回 SERVFAIL，不回退直连；显式断开或关闭 VPN 后清理并解除。
  - 首次连接且当前 daemon 尚无任何已知 IP 集合时，域名规则的 IPv4 集合为空，此时只能做到 DNS fail-closed（查询失败）与 app cgroup 为空；在同一会话断线重连期间集合与 cgroup 保留，kill switch 才能拦截 IP 流量。这是当前已知边界，需配合 launcher 与本地 DNS 使用。
- **断线重连**：已建立的会话异常结束时 worker 进入指数退避（1s–60s，上限）重试，等待期间保持 kill switch；TUN 接口通过保留 fd 跨越重连尝试，避免断线瞬间标记流量回落 main 表；`set_degraded` 先原子安装 drop 规则再撤旧路由/策略规则，安装失败会重试并记录；显式 `disconnect`/SIGTERM 立即取消退避并清理。
- **回滚与清理**：`arm`/`tunnel_up`/`tunnel_reconnected`/`set_rules` 失败时回滚已安装资源；daemon 把清理从 worker 移出，清理失败时向调用方返回错误并保留状态在后台指数退避重试直到收敛，退出条件等待清理完成；DNS 子任务与监听在清理成功前全部 abort + await，释放端口供立即重连。
- **IPv6**：所有 VPN 匹配 IPv6（域名集合、app cgroup）均被丢弃；服务器/代理传输端点 IPv4/IPv6 走 bypass accept。
- **日志**：见 M3，持久化补强。
- **打包**：`systemd/splitun.socket`、`splitun.service`、`splitun-web.service`、`splitun-tmpfiles.conf`、`splitun-sysusers.conf`；Web 服务使用 `DynamicUser` + `SupplementaryGroups=splitun` 访问控制 socket。

### M5 限制收敛

- **解析器适配**：见 M1；支持 NetworkManager/dnsmasq/systemd-resolved 识别与 symlink 接管；外部改写不覆盖；会话期间复核；监听地址冲突自动回退 loopback 地址。
- **CNAME / TTL**：CNAME 与 SVCB/HTTPS AliasMode 目标继承原规则动作与优先级；HTTPS/SVCB 的 IPv4/IPv6 hint 进入对应集合；地址按 TTL 过期并保留 60 秒宽限期；规则变化立即裁剪不匹配的关联与地址；空答案/SERVFAIL 不清空。
- **传输保护**：`transport_host`（VPN 服务器主机名）在认证前通过原直连上游解析，其 IPv4/IPv6 端点加入 nftables bypass 且不加入 IP 规则集合，CNAME 别名按直连路径继承；libopenconnect 通过 `openconnect_set_protect_socket_handler` 对传输 socket 设置 `SO_MARK=0x54`（libopenconnect 在 connect 前调用该回调，因此对端地址以认证前解析结果与 `openconnect_get_hostname` 返回的 IP 为准，不依赖回调内 `getpeername`）；VPN DNS 目标与传输端点重合时显式使用直连 bypass mark。代理场景仅由 socket mark 保护，未单独解析代理主机名。`SO_MARK` 设置失败会以会话错误终止当前连接（fail-closed）。
- **异步生命周期**：规则变更经 daemon 侧串行队列交给 worker 应用，主事件循环不等待 nftables；规则清理残留（cgroup 删除失败）保留待重试状态并通过该次响应显式报错。DNS 查询并发受限（信号量），关闭时任务与监听一并释放。
- **测试补强**：覆盖解析器接管/外部改写/符号链接、CNAME/HTTPS/SVCB/TTL/宽限期、kill switch 计划与 IPv6 drop、清理失败重试、重连状态取消、规则异步应用、日志持久化、监听端口释放等；特权网络（nftables/路由/TUN/cgroup）集成仍需在具备 `CAP_NET_ADMIN` 的环境验证。

## 构建依赖

openSUSE Tumbleweed：

```bash
sudo zypper install --no-recommends openconnect-devel clang-devel iproute2 nftables nodejs npm pnpm
```

需要 Rust stable（edition 2024）。前端构建产物 `web/dist` 已随仓库提供，`splitun-web` 构建时由 `rust-embed` 内嵌；修改前端后执行：

```bash
cd web && pnpm install && pnpm check && pnpm build
```

运行时需要 root 或具备 `CAP_NET_ADMIN`、`CAP_NET_BIND_SERVICE`，并需要能写入 `/etc/resolv.conf` 与 `/run/splitun`、`/var/lib/splitun`，以及 `/dev/net/tun`、`nft`（支持 `destroy` 命令，nftables >= 1.0.7）和 `iproute2` 内核能力。使用 app 规则时还需要 cgroup 2 挂载在 `/sys/fs/cgroup`、可写 `/sys/fs/cgroup/splitun`，以及内核 nftables 的 `socket cgroupv2` 支持。

## 构建与检查

```bash
cargo build --release
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cd web && pnpm check && pnpm build
```

CI（`.github/workflows/ci.yml`）在 push/PR 时执行上述 Rust 与前端检查（前端包含 `pnpm build`）。

二进制位于 `target/release/splitun-daemon`、`target/release/splitun-launch` 与 `target/release/splitun-web`。

## 手动运行（无 systemd）

需要同时使用 Web 时，手动启动的 daemon 加 `--stay-alive`（否则按设计在无会话且控制连接关闭后退出，无法支撑 Web 的多个请求）：

```bash
sudo ./target/release/splitun-daemon --socket /run/splitun/control.sock --stay-alive
./target/release/splitun-web --listen 127.0.0.1:8787 --socket /run/splitun/control.sock
```

也可以使用 `systemd-socket-activate -l /run/splitun/control.sock ./target/release/splitun-daemon` 模拟按需启动。

`splitun-web` 启动时会生成启动 token 并打印到 stderr：

```
SplitTun Web UI: http://127.0.0.1:8787/?token=<token>
```

打开该 URL 会自动换取会话 cookie 并跳转；也可在页面登录框输入 token。会话自登录起绝对有效 12 小时，Web 最多保留 64 个会话；重启 Web 后需要重新用启动 token 登录。`--token` 或环境变量 `SPLITUN_WEB_TOKEN` 可指定固定 token（仅测试/开发使用），必须至少 32 个字符且包含至少 16 种不同字符，否则 `splitun-web` 拒绝启动。Web 必须能连接控制 socket（root、同 UID 或 `splitun` 组）。

手动模式不会删除已存在的 socket 文件；若上次异常退出留下旧 socket，显式加 `--remove-stale-socket`。正常退出时会删除自己创建的 socket 文件。单实例锁文件为 `<socket>.lock`；daemon 还持有全局锁 `/run/splitun/state.lock`，即使使用不同 `--socket` 路径也拒绝第二个实例。持久化默认目录为 `/var/lib/splitun`，可用 `--state-dir` 指定；但解析器备份/元数据固定使用 `/var/lib/splitun`，不受 `--state-dir` 影响。

另一个终端发送 NDJSON 请求（协议新增了 profiles/vault/rules/logs/system 等请求，示例见 [docs/web-api.md](docs/web-api.md) 与 `crates/splitun-protocol`）：

```bash
printf '%s\n' '{"type":"status","protocol_version":1}' | socat - UNIX-CONNECT:/run/splitun/control.sock
```

## systemd 安装

```bash
sudo install -Dm644 systemd/splitun-sysusers.conf /usr/lib/sysusers.d/splitun.conf
sudo systemd-sysusers /usr/lib/sysusers.d/splitun.conf   # 创建 splitun 组；无 systemd 时可用 groupadd --system splitun
sudo install -Dm755 target/release/splitun-daemon /usr/libexec/splitun/splitun-daemon
sudo install -Dm755 target/release/splitun-launch /usr/bin/splitun-launch
sudo install -Dm755 target/release/splitun-web /usr/bin/splitun-web
sudo install -Dm644 systemd/splitun.service /usr/lib/systemd/system/splitun.service
sudo install -Dm644 systemd/splitun-web.service /usr/lib/systemd/system/splitun-web.service
sudo install -Dm644 systemd/splitun-tmpfiles.conf /usr/lib/tmpfiles.d/splitun.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/splitun.conf
sudo systemctl daemon-reload
sudo systemctl enable --now splitun.socket splitun-web.service
```

- `splitun.socket` 常驻，首个控制连接触发 daemon；service 不设置开机启动、不自动重启；无会话且控制连接关闭后 daemon 退出。
- `splitun-web.service` 以 `DynamicUser` 运行并通过 `splitun` 组访问控制 socket；启动 token 输出到 journal：
  `journalctl -u splitun-web -n 20` 查看 URL，页面地址为 `http://127.0.0.1:8787/`。修改监听端口可在 unit 中调整 `ExecStart` 的 `--listen`。
- `/var/lib/splitun`（0700 root）保存 `config.toml`、`vault.json`、`daemon.jsonl`、`resolv.conf.backup`、`resolv.conf.meta`；Vault/日志/解析器文件权限 600。
- `/run/splitun` 保存控制 socket 与全局/单实例锁文件；解析器接管状态位于 `/var/lib/splitun`，启动时会迁移或清理旧 `/run/splitun` 遗留文件。

## 已知限制（M5）

- 规则与 profile 由 daemon 持久化；当前连接状态、DNS 缓存、kill switch 状态不跨 daemon 退出。因此新 daemon 首次连接在隧道建立前只有 DNS fail-closed 与空 cgroup，没有上次会话的 IP 集合可用于 premature IP drop（同一会话内断线重连会保留集合与 cgroup）。
- 按域名分流无法覆盖 DoH/DoT/ECH、直接用 IP 连接、其他解析器/缓存得到的旧 IP；只有经本地 DNS 观察到的记录及其 HTTPS/SVCB hint 会进入集合。已缓存 AAAA/hosts 中的 IPv6 地址若从未被本地 DNS 观察到则无法加入 IPv6 drop 集合。
- VPN 规则域名 AAAA 查询由本地 DNS 返回空答案；HTTPS/SVCB/ANY 响应中的 IPv6 地址会被记录到 drop 集合，但定向 IP 的 IPv6 流量不承诺。
- 解析器适配覆盖普通文件、NetworkManager 写入的文件、dnsmasq 与 systemd-resolved stub 符号链接；不管理 systemd-resolved/NetworkManager 自身配置接口；要求 `/etc/resolv.conf` 至少有一个可用上游，外部配置被改写后若没有可用上游会显式报错且无法接管。接管期间每 2 秒复核一次，外部改写被检测到之前最多存在 2 秒的 DNS 泄漏窗口；使用 systemd-resolved 的 NSS 路径（nss-resolve）而不读 `/etc/resolv.conf` 的应用不受本接管控制。systemd-resolved 通常同时占用 `127.0.0.53`/`127.0.0.54`，监听地址会从 `127.0.0.53` 起依次尝试。若宿主 dnsmasq 以 `/etc/resolv.conf` 自身为上游，接管后可能形成转发环，需配置 `no-resolv` 或改用 NM 注入服务器，SplitTun 只检测并告警。接管/恢复在写入前后复核当前内容，但不具备内核级 CAS，仍存在极小的外部写入竞态窗口；解析器备份/元数据固定位于 `/var/lib/splitun`。
- VPN 传输连接通过服务器主机名直连解析、socket mark 与观察到的端点 bypass 保护；依赖库使用代理时传输端点按观察到的 socket 对端记录，主机名直连规则只覆盖服务器 URL 主机名。
- 服务器证书只使用系统信任校验，不接受未知证书。
- 认证只支持账号 + 密码表单；认证组下拉使用服务器默认选中项；多阶段/二次认证表单会显式报错。
- 控制请求与认证上下文中的密码会清零；libopenconnect 库内部持有的副本无法清零（详见大纲风险节）。
- 主密码没有自动重置流程（Web 设置页提供说明）：遗忘后只能删除 `/var/lib/splitun/vault.json`（已保存的 VPN 密码随之丢失）。
- app 规则只对通过 `splitun-launch` 启动并进入 cgroup 的进程生效；`#!/usr/bin/env` 包装脚本不会追踪后续解释器；`socket cgroupv2` 无法关联 ICMP 等无 socket 流量。VPN 规则只对 fwmark 为 0 的出站包打标，进程自行设置其他非零 `SO_MARK` 的流量不会命中 VPN 规则（`0x54` 为 SplitTun bypass mark）。
- 清理失败会后台重试直到成功；若 nft/路由/DNS 永久失败，daemon 会停留在 `disconnecting` 等待收敛，`/system` 报告 `cleanup_pending` 与最后错误，SIGTERM 也需等待清理完成。
- 容器内无 systemd、无 `CAP_NET_ADMIN`：nftables、策略路由、TUN、cgroup、`/etc/resolv.conf` 接管与 socket activation 端到端无法在容器内做真实网络验证；单元测试覆盖规则/计划生成、解析器适配、DNS 报文与缓存、状态机、清理重试、规则异步应用、监听端口释放等，特权网络集成测试需在特权环境验证。
- `splitun-web` 是本地单管理员界面；会话 cookie 保存在 Web 进程内存中（自登录起绝对 12 小时 TTL、最多保留 64 个），重启 Web 后需要重新用启动 token 登录；登录失败 60 秒内累计 10 次后登录接口返回 429。Vault 解锁密钥绝对 300 秒后清零，过期后连接已保存密码需重新解锁。
