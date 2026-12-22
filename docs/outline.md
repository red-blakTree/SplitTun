# SplitTun — Rust 版 OpenConnect 客户端大纲

## 1. 目标
- 建立并维持 OpenConnect（AnyConnect 兼容）隧道。
- 分流：按域名、应用或 Flatpak 应用决定流量走 VPN 还是直连。
- 默认采用**白名单模式**：默认直连，仅命中规则的流量走 VPN。
- 以 Web 方式管理配置、规则、连接状态与日志。

## 2. 已确认决策
- 首版仅 Linux。
- 复用 libopenconnect（通过 FFI 动态链接）；不自研协议。
- Web 仅本机使用：仅监听 `127.0.0.1`，单管理员。
- 认证先做账号 + 密码；SSO 暂不做。
- 首版支持记住密码：SplitTun 密码加密文件保存；也可选择不记住，仅本次输入。
- 每次进入 Web 都需要输入 SplitTun 密码；该密码同时用于登录与解密 profile 的服务器地址、用户名、已保存密码与自动获取的服务器列表。Web 进程内存缓存解锁密钥（Argon2id 派生结果），5 分钟无操作后失效，到期后会话失效并要求重新输入。
- 每次连接成功后自动解析 VPN 服务器下发的 AnyConnect XML `ServerList`，加密保存并在 Web 展示。
- 单 VPN 实例，多 profile 切换。
- 未启用 VPN 时 daemon 不运行；连接请求由 systemd socket activation 按需拉起，VPN 关闭后退出。

## 3. 总体架构
```
浏览器 ──HTTP/WS──> splitun-web（非特权）
                         │ Unix socket + JSON-RPC
                         ▼
                   splitun-daemon（root，单实例）
                    ├── VPN 引擎（libopenconnect）
                    ├── 路由/规则引擎（rtnetlink + nftables）
                    ├── DNS 分流（127.0.0.53）
                    └── 配置 / 日志 / 状态
```
- 特权面只在 daemon；Web 崩溃不影响隧道。
- daemon 是唯一真相；Web 只提交意图。

## 4. 模块
- `vpn`：会话状态机、认证、重连、断开清理。
- `net`：TUN、fwmark、策略路由表、nftables set、ip rule、失败回滚。
- `dns`：本地 DNS 拦截、解析器接管与恢复、UDP/TCP 转发，命中规则的域名解析结果写入 nft set。
- `session`：协调隧道生命周期、规则变更、DNS 记录与 nftables 集合的声明式收敛；消费 daemon 传入的应用 cgroup 快照并维护 per-app DNS 监听器。
- `placement`：daemon 级的应用 cgroup 归位；按 matcher 稳定命名，独立于 VPN 会话生命周期，按当前规则收敛并清理空闲旧目录。
- `policy`：规则匹配、优先级、编译为网络规则。
- `store`：profile 与规则持久化。
- `api`：daemon 与 Web 之间 RPC。
- `splitun-web`：axum REST/WS + 前端静态文件。

## 5. 分流设计
### 5.1 数据面
- VPN 建立后不接管全局路由。
- 默认直连；命中规则的流量打 fwmark，经独立策略路由表走 VPN。
- 每条规则编译为对应路径。

### 5.2 按网站（域名）
- 规则：域名使用 Rust 正则表达式，对规范化域名整串匹配并忽略大小写（如 `^example\.com$`、`^.+\.example\.com$`）；应用规则按文件名、绝对路径或 Flatpak 应用 ID 匹配。
- 主方案：本地 DNS 拦截，命中域名由 VPN 侧 DNS 解析，真实 IP 写入 nftables set。
- 应用规则 DNS：nftables nat output 链按 `socket cgroupv2` 把发往本地 DNS 监听的查询重定向到 per-app 监听地址（127.0.0.100 起，最多 64 个）；查询按 `priority` 与域名规则合并判定，应用规则胜出时使用其动作对应的上游且不写入全局 IP 集合与缓存。
- 补充：按规则域名周期预解析。
- 解析器接管：后续需适配宿主解析器管理方式（NetworkManager、dnsmasq、systemd-resolved）；接管要可恢复且能检测外部改写，恢复时不得覆盖外部新配置。M1 仅支持可控的普通 `resolv.conf`，适配作为 M5 收敛项。
- IP 集合：按域名维护地址集合与 TTL，CNAME 目标继承原规则动作；空答案和临时失败不得清空已有映射；在用地址通过引用计数或宽限期保留，过期后回收。
- 预解析：M1 仅对精确 VPN 域名周期预解析；后续后缀规则的地址发现、CNAME 解析与 TTL 维护复用同一缓存。
- 限制：DoH/DoT/ECH/直连 IP 无法按域名分流，文档声明。

### 5.3 按应用
- 匹配 `/proc/<pid>/exe` 的文件名或绝对路径。
- 支持 Flatpak：按 Flatpak 应用 ID 匹配；`splitun-launch flatpak run <app-id>` 会把应用 ID 与 `flatpak` 可执行文件一起交给 daemon，`/proc/<pid>/root/.flatpak-info` 用于扫描运行中的 Flatpak 应用。launcher 通过 `bwrap` 隐藏 systemd 用户会话，阻止 Flatpak 创建 `app-flatpak-*.scope` 把应用移出 SplitTun cgroup。
- 实现：cgroup v2 + nftables `socket cgroupv2` 匹配，daemon 提供 launcher。
- 生命周期解耦：daemon 级 AppPlacement 按规则 matcher 稳定命名（FNV-1a，重复 matcher 追加 priority）创建与清理 cgroup；连接前即可经 launcher 入组，断开连接与 daemon 退出不删除 cgroup，启动时按当前规则期望名清理未知空目录。
- 限制：未通过 launcher 启动且不可迁移的进程无法匹配；子进程继承。

### 5.4 规则模型
- `Rule { match: domain|app|flatpak, action: vpn|direct, priority, enabled }`。
- 按优先级顺序匹配，先命中先生效；Web 支持排序。
- 默认直连（白名单）；支持显式 direct 排除。
- Kill switch：断线时阻断规则内流量（阶段 M4）。

### 5.5 防泄漏
- DNS 按规则路径解析；IPv6 同步处理或禁用；断线清理路由和规则。
- CNAME 链与 HTTPS/SVCB 记录中的地址提示按原查询规则的路径处理，不得因子域名/目标域名重新匹配而直连。
- VPN 传输连接（含 VPN DNS 目标）始终保护在隧道外或显式绕过，不依赖能解析出的服务器 IP 单一来源。

## 6. 凭据与安全
- 账号密码默认只存内存，`zeroize` 清零；日志与 API 脱敏。
- 密码不通过命令行参数传递，由 libopenconnect 认证表单回调从内存传入。
- Web 与 daemon 仅 Unix socket 通信；daemon 用 `SO_PEERCRED` 校验调用方 UID/组。Web 仅监听 `127.0.0.1`，用 Origin/CSRF 校验与 SplitTun 密码登录保护页面（旧启动 token 机制已移除）。
- profile 的服务器地址、用户名、记住的密码与自动获取的服务器列表用 SplitTun 密码加密文件：Argon2id 派生密钥 + AES-256-GCM，文件权限 600；SplitTun 密码不落盘。Web 登录后仅在内存缓存派生密钥，5 分钟无操作后清零，登出立即清零；daemon 按需启动时由 Web 经 UDS 传递解锁密钥。旧格式配置的明文凭据在首次成功验证 SplitTun 密码时迁移并清除，迁移前界面/API 不提供读取路径。

## 7. Web 管理面
- 页面：概览、VPN 配置、分流规则、应用选择、日志、设置。
- API：`/api/v1/profiles`、`/connection`、`/rules`、`/apps`、`/dns`、`/logs`（WS）、`/system`。
- 前端产物嵌入二进制或由 web 进程托管静态目录。

## 8. 生命周期与恢复
- 连接：下发路由/规则 → VPN 启动认证 → 就绪；失败全量回滚。
- 启动恢复：按专有前缀清理残留 tun/nft/ip rule，幂等。
- 全局状态锁：nftables、策略路由、TUN 与 `/etc/resolv.conf` 是进程全局状态，除 socket 锁外必须持有与 socket 路径无关的全局锁，再做启动清理。
- 关闭 VPN：清理网络/DNS 后 daemon 退出；socket 单元常驻，下次请求自动拉起。
- 断线重连：会话启用期间退避重试，等待期间遵守 kill switch；关闭 VPN 后停止。
- 规则变更异步应用，不阻塞 daemon 事件循环；清理失败保留可重试状态并向调用方上报错误，不得以成功回复掩盖残留；关闭时等待 DNS 监听与子任务退出，保证立即重连可重新绑定端口。

## 9. 里程碑
| 阶段 | 内容 |
|---|---|
| M0 | daemon 骨架，接入 libopenconnect，账号密码认证，建立/断开隧道，全隧道模式，断开后退出，socket activation 按需启动 |
| M1 | 域名分流：fwmark、策略路由、本地 DNS、域名规则、白名单默认 |
| M2 | 应用分流：cgroup v2、nft socket match、launcher |
| M3 | Web 管理：REST/WS、前端页面、规则 CRUD |
| M4 | 稳健性：回滚恢复、kill switch、IPv6、日志、打包 |
| M5 | 限制收敛：解析器适配、CNAME/TTL 化 IP 集合、传输保护、异步生命周期与清理重试、测试补强 |

## 10. 测试与质量
- 规则匹配、优先级、配置解析单测。
- 网络集成测试在 `ip netns` 中运行（需特权）。
- 解析器接管测试覆盖 NetworkManager/dnsmasq/systemd-resolved 场景、外部改写与恢复冲突、立即重连释放端口。
- DNS 测试覆盖 CNAME-only、HTTPS/SVCB、TTL 过期、SERVFAIL/REFUSED/NXDOMAIN/NODATA、TCP 截断与无效响应。
- 生命周期测试覆盖规则异步应用、清理失败上报与重试、全局锁互斥、并发查询与慢上游下断开重连。
- 生命周期测试：断开后进程退出且无残留资源；socket activation 在有 systemd 的环境端到端验证（容器内无 systemd，手动启动测试）。
- Rust 必须通过：
  - `cargo fmt --check`
  - `cargo clippy --all-targets --all-features -- -D warnings`
  - `cargo test --all-targets --all-features`

## 11. 风险
- libopenconnect FFI：构建依赖（libopenconnect-dev、libclang、pkg-config）、LGPL 动态链接；库内密码无法 zeroize；库崩溃会拖垮特权 daemon，回调不得 unwind。
- 域名分流在 CDN/ECH/DoH/直连 IP 场景失效。
- 系统解析器接管与宿主 DNS 管理器冲突：M1 依赖普通 `resolv.conf`，外部改写会静默失效；恢复也可能覆盖外部新配置，需 M5 适配与冲突检测。
- DNS 缓存语义错误：CNAME 目标重匹配、HTTPS/SVCB 地址提示、TTL 与临时失败处理不当会造成泄漏或旧 IP 残留。
- 清理失败与信号竞争：网络/DNS 清理失败后进程内状态不重试会留下残留，错误必须上报且可在重启/重试中收敛。
- 应用分流对不可迁移进程失效；Flatpak 应用需经 `splitun-launch flatpak run <app-id>` 启动，已运行实例不会被迁移。应用 cgroup 不随连接或 daemon 退出删除；规则 matcher 变化后旧组内的进程不会被自动迁移；每规则 per-app DNS 监听器上限为 64。
- 内核依赖：cgroup v2、nftables、策略路由、TUN。
- 按需启动依赖 systemd socket activation；容器内无 systemd 无法端到端验证；无 systemd 环境不支持自动拉起。
- Web 内存缓存解锁密钥：同用户进程可读、Web 被攻破即失守；用 5 分钟空闲 TTL、到期/登出清零、禁止落盘与日志来缩小窗口。

## 12. 技术栈
- 语言：Rust stable（edition 2024），首版仅 Linux。
- 异步运行时：tokio。
- 启动方式：systemd socket activation（解析 `LISTEN_FDS`）；socket 单元常驻，service 不自动启动、不自动重启；最小能力 `CAP_NET_ADMIN` + `CAP_NET_BIND_SERVICE`，此外需要写入 `/etc/resolv.conf` 与 `/run/splitun`、`/var/lib/splitun`（以 root 部署时由属主权限满足）。
- 工作区布局：
  - `crates/splitun-protocol`：RPC、规则、事件等共享类型。
  - `crates/splitun-daemon`：lib + daemon 二进制（vpn/net/dns/policy/session/store/api 模块）。
  - `crates/splitun-openconnect`：libopenconnect 的安全封装（bindgen + C shim + FFI 回调）。
  - `crates/splitun-web`：非特权 Web 服务，嵌入前端产物。
  - `web/`：Svelte + Vite + TypeScript 前端。
- VPN：通过 FFI 动态链接系统 libopenconnect（LGPL）；用 `openconnect_vpninfo_new` 注册回调，账号密码在 `process_auth_form` 中通过 `openconnect_set_option_value` 填写，不入 argv、不进日志；TUN 由 daemon 创建后经 `openconnect_setup_tun_fd` 交给库，不用 vpnc-script；阻塞调用放在专用线程，用 `openconnect_setup_cmd_pipe` 发送 CANCEL 等命令；变参日志回调由一小段 C shim（`cc` 编译）格式化后转发给 Rust。
- 构建依赖：libopenconnect-dev / pkg-config / libclang（bindgen）/ C 编译器；运行时动态链接 libopenconnect。
- 网络：rtnetlink 配置地址、路由、ip rule；nftables 规则整份生成后 `nft -f -` 原子加载；TUN 由 daemon 用 `tun` 创建并交给库，在 setup_tun/reconnected 回调中读取 `openconnect_get_ip_info` 通知控制线程应用配置。
- DNS：`hickory-proto` 解析/构造报文，自实现 UDP/TCP 转发；监听 `127.0.0.53:53`。
- 持久化：`serde` + `toml`；密码库为 JSON 信封（Argon2id + AES-256-GCM），配合 `zeroize`。
- IPC：Unix socket，换行分隔 JSON（NDJSON），消息类型集中在 `splitun-protocol`。
- Web 后端：`axum` + `tower-http` + WebSocket；仅监听 `127.0.0.1`。
- 前端：Svelte 5 + Vite + TypeScript；生产构建产物用 `rust-embed` 嵌入 `splitun-web`。
- 日志/错误：`tracing`；库层用 `thiserror`，二进制入口用 `anyhow`。
- 测试：`cargo test`；网络集成测试在 `ip netns` 中运行（需特权）；CI 至少跑 fmt / clippy / test。

## 13. 设计哲学
1. 单特权面：只有 daemon 触碰内核网络接口并执行 VPN；Web 非特权，只能通过 UDS 提交意图。例外：解锁密钥可在 Web 内存缓存，5 分钟无操作后失效（空闲 TTL）。
2. 声明式收敛：会话运行期间 daemon 内存是唯一真相（连接状态不持久化）；每次变更编译完整期望状态（路由、规则、DNS），整份应用，失败回滚；启动时可幂等重复执行以清理残留。
3. 默认安全：白名单默认直连；断线按 kill switch fail-closed（M4）；密码只在内存或加密库中，日志脱敏，不落命令行。
4. 复用边界清晰：协议交给 libopenconnect（FFI 动态链接）；安全封装层集中处理 unsafe 与回调边界，回调内 catch_unwind，不把 FFI 细节扩散到 daemon；接受库崩溃可能拖垮 daemon 的风险，靠幂等启动收敛与进程重启兜底。
5. 不过度抽象：按职责分模块，不做插件系统、多平台抽象层；只在确有第二个实现时才定义 trait。
6. 显式失败：错误必须上报 UI 与日志，不静默回退；状态机状态明确。
7. 简单优先：内核能解决的协议不重写；配置文件能解决的不上数据库；整份重算能解决的不做增量状态机。
8. 测试验证意图：规则编译、回滚、泄漏防护用 netns 集成测试覆盖，纯逻辑用单测覆盖。

## 14. 可扩展性
原则：通过稳定的数据模型、版本化接口和可替换的模块边界扩展，不引入运行时插件系统。

### 扩展点
- VPN 驱动：`VpnEngine` 抽象命令与事件；首版为 libopenconnect 实现，测试用 fake。换协议或换绑定只替换该层。
- 分流规则：`Rule.match` 为 serde 标签枚举（当前 `domain` / `app` / `flatpak`），后续加 CIDR、端口等类型只需加变体、匹配与 Plan 编译、Web 表单；优先级与求值语义不变，求值集中在 `policy`。
- 数据面：`policy` 产出平台无关的声明式 `Plan`，Linux `net` 模块负责编译为 nftables/路由并应用、回滚；未来平台只需新的 Plan 编译器与应用器。
- 认证：首版仅账号密码；支持用户名/密码同表单或分步表单，认证表单与状态事件模型为后续 SSO/二次认证留出增量路径，不改会话状态机。凭据来源（本次输入与加密库）可增加新来源，不改认证流程。
- 管理面：REST `/api/v1` 与 UDS NDJSON 共享 `splitun-protocol` 类型；CLI 或前端可复用 daemon API。新增资源与消息为增量变更，破坏性变更开 `/api/v2`。
- 持久化：配置与密码库带 `schema_version`，启动时迁移；不兼容版本显式报错。

### 兼容性约束
- 新增字段与枚举变体保持向后兼容；未知类型或未知字段必须显式报错，不静默忽略。
- 规则求值与优先级语义是契约，改动必须同步测试与文档。
- 协议消息以 `type` 区分并带版本号；Web 与 daemon 启动时校验协议版本。

### 不做的扩展
- 不做动态库/脚本插件、通用策略 DSL、多平台抽象层。
- `trait` 仅在已有两个实现（`VpnEngine` 的 openconnect/fake）或存在明确替换需求时定义，不为每个模块建 trait。

## 15. 按需启动
- 未启用 VPN 时 daemon 不运行；常驻的是 systemd socket 单元，监听 `/run/splitun/control.sock`（root:splitun，0660），首个连接触发 service 启动。
- service 不设开机启动、不自动重启；单实例由 systemd 保证，手动启动时用 flock 锁文件防止多实例；网络/DNS 全局状态另由 `/run/splitun/state.lock` 保护，与 `--socket` 路径无关。
- `splitun.service` 设置 `StartLimitIntervalSec=0`：daemon 会在每个空闲请求后退出并由 socket 再次拉起，页面刷新等场景的多次快速启停不应触发 systemd 默认的启动频率限制。
- 存活条件：VPN 会话或重连进行中、或正在处理请求；无会话且请求处理完，清理后退出。Web 只在连接/清理期间保持对 daemon 的状态事件订阅；浏览器端事件 WebSocket 可保持打开，但空闲时不会唤醒或保持 daemon 存活。
- 每次启动先幂等清理残留 tun/nft/ip rule/DNS，并仅清理不在当前规则期望集合中的空应用 cgroup，再进入未连接状态；关闭 VPN 时 CANCEL 会话 → 清理网络/DNS → 清空本次密码 → 回复/推送 → 退出。连接失败同样清理后退出。
- 清理失败时保留可重试状态并返回错误；关闭 DNS/监听任务后再完成退出，避免端口和状态残留。
- 应用 cgroup 不随 VPN 关闭或 daemon 退出删除；连接前 `join_app` 可入组，连接建立后 nftables 规则覆盖已在组内的进程。规则 matcher 变化会使用新 cgroup，旧组内进程不被自动迁移。
- 查询类请求也会触发启动，daemon 返回未连接后退出。
- 凭据影响：daemon 退出即锁定密码库；Web 缓存的解锁密钥在 5 分钟无操作内（空闲 TTL）仍可自动解锁新启动的 daemon，过期后需重输 SplitTun 密码。已建立的 VPN 会话不因缓存失效中断。keyring/TPM 后续可选。
- 依赖：首版要求 systemd 才能自动拉起；无 systemd 环境需手动启动 daemon（容器内无 systemd，生命周期用直接启动测试，socket activation 在宿主机验证）。

## 16. M1 限制与收敛计划

M1 先固定最小可用范围；除声明性限制外，以下各项不视为最终设计，按 M5 收敛：

| 限制 | M1 现状 | 收敛方向 |
|---|---|---|
| 系统 DNS 接管 | 要求 `/etc/resolv.conf` 为普通文件，由 daemon 接管 127.0.0.53；不兼容符号链接，也不检测外部改写 | 解析器适配层：识别 NetworkManager/dnsmasq/systemd-resolved；原子替换并记录预期内容；外部改写时恢复不覆盖新配置；重连/网络切换后复核 |
| CNAME/SVCB | 仅按查询名提取 A；CNAME-only 响应后客户端查询目标域名会重新匹配规则；HTTPS/SVCB 中的 IPv4 hint 不处理 | 维护 CNAME→规则动作关联并沿链解析；从 HTTPS/SVCB 提取 IPv4 hint；规则变更和 TTL 到期时清理关联 |
| IP 集合生命周期 | 会话内只累积不删除，不按 TTL 过期；空答案或临时失败不清空 | 按域名/记录 TTL 维护集合；引用计数或宽限期保留在用 IP；过期后回收，规则移除立即收敛 |
| VPN 传输与 DNS 地址 | 服务器 IPv4 无法解析时不装 bypass 规则；VPN DNS 恰好等于服务器地址未特殊处理 | 从 libopenconnect 获取可靠传输端点/代理信息并保护传输连接；DNS 目标与传输端点冲突时显式选择可达路径 |
| 生命周期并发 | `set_rules` 在主循环等待应用；清理失败不重试；DNS 查询并发无上限 | 网络/DNS 操作 actor 或队列，主循环只处理消息；清理状态保留并重试，失败进入 API；查询并发、超时与监听任务释放纳入关闭流程 |
| 规则与 IPv6 | 规则仅内存；IPv6 关闭 | 规则/配置持久化归 M3/store；IPv6 分流归 M4/M5，与 kill switch 联动 |
| 声明性限制 | DoH/DoT/ECH/直连 IP、非 launcher 进程等 | 不承诺绕过，继续在文档中声明；只保证 DNS 可观察路径和 launcher 路径的准确性 |

M5 验收：宿主使用 NetworkManager+dnsmasq 或 systemd-resolved 时接管/恢复正常且不覆盖外部新配置；CNAME-only 与 HTTPS/SVCB 场景不泄漏；清理失败可通过重试或下次启动收敛；高并发/慢上游下断开后可立即重连；上述场景有对应自动化测试。
