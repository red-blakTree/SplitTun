# SplitTun

[![CI](https://github.com/red-blakTree/SplitTun/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/red-blakTree/SplitTun/actions/workflows/ci.yml)
[![RPM](https://github.com/red-blakTree/SplitTun/actions/workflows/rpm.yml/badge.svg?branch=main)](https://github.com/red-blakTree/SplitTun/actions/workflows/rpm.yml)

SplitTun 是面向 Linux 的 OpenConnect（AnyConnect 兼容）客户端。它用一个 root daemon 维护 VPN 隧道、nftables 策略路由和本地 DNS，按域名、应用或 Flatpak 应用决定流量走 VPN 还是直连，并提供仅监听本机的 Web 管理界面。

默认采用**白名单模式**：只有命中规则的流量进入 VPN，其余保持直连。

当前主要验证环境是 openSUSE Tumbleweed。RPM 由 GitHub Actions 在 Ubuntu runner 上构建，见[安装](#安装)。

## 功能特性

- **域名分流**：接管 `/etc/resolv.conf` 和本机 DNS，记录规则域名的解析结果并写入 nftables 集合；默认直连，按 `priority` 升序首个命中生效。
- **应用分流**：通过 cgroup v2 + nftables `socket cgroupv2` 匹配进程；附带非特权 launcher `splitun-launch`；支持按 Flatpak 应用 ID 匹配。应用规则命中的 DNS 查询按规则优先级解析；应用可在连接 VPN 前启动并入组，cgroup 生命周期与连接解耦。
- **Kill switch**：连接中、重连中和断线退避期间，对规则内已知 IPv4 流量及 VPN 应用 cgroup 执行丢弃，DNS 查询 fail-closed。
- **IPv6 条件双栈**：服务器下发 IPv6 配置且本地安装成功时，VPN 匹配的 IPv6 流量走隧道；否则 IPv6 不建立隧道，命中 VPN 规则的域名与应用的 IPv6 流量被丢弃。
- **传输保护**：VPN 服务器及代理传输端点走 bypass；通过 `SO_MARK` 和预解析端点避免隧道自环。
- **Web 管理界面**：概览、VPN 配置、分流规则、应用选择、日志、设置六个页面；状态经 `/api/v1/events` 实时推送，空闲时不轮询 daemon。每次进入都需要输入 SplitTun 密码，5 分钟无操作后自动锁定。
- **密码库**：SplitTun 密码经 Argon2id 派生密钥，AES-256-GCM 加密保存 profile 的服务器地址、用户名、“记住密码”的 VPN 密码与服务器列表；解锁密钥只在 Web 内存缓存，5 分钟无操作后清零，退出登录立即清零。
- **自动获取服务器列表**：每次连接成功后解析 VPN 服务器下发的 AnyConnect XML 配置中的 `ServerList`，在“VPN 配置”页展示，可一键用于新建 profile。
- **持久化与日志**：配置、规则、密码库、DNS 恢复状态和 daemon 日志保存在 `/var/lib/splitun`。
- **按需启动**：通过 systemd socket activation 启停 daemon；无会话且请求处理完成后退出。

设计细节与边界条件见 [docs/outline.md](docs/outline.md)，Web API 契约见 [docs/web-api.md](docs/web-api.md)。

## 架构

```text
浏览器 ──HTTP/WS（仅 127.0.0.1）──> splitun-web（非特权）
                                    │  Unix socket + NDJSON
                                    ▼
                               splitun-daemon（root，单实例）
                               ├── libopenconnect（VPN 隧道）
                               ├── nftables / 策略路由 / TUN
                               ├── 本地 DNS 转发与接管
                               ├── cgroup v2 应用分类
                               └── 配置、密码库、日志
```

- daemon 是网络状态和配置的唯一写者；Web 只提交意图。
- 特权面只在 daemon；Web 崩溃不影响已建立的隧道。
- Web 通过控制 socket 的状态事件订阅转发实时变化，浏览器端 `/api/v1/events` 的 WebSocket 在空闲时保持打开但不会唤醒 daemon。

## 环境要求

- Linux 与 systemd；当前验证环境为 openSUSE Tumbleweed。
- 运行 daemon 需要 root（或 `CAP_NET_ADMIN`、`CAP_NET_BIND_SERVICE`），并能写入 `/etc/resolv.conf`、`/run/splitun`、`/var/lib/splitun`。
- 需要 `/dev/net/tun`、`nft`（nftables >= 1.0.7，支持 `destroy` 命令）、内核策略路由能力，以及运行时 `libopenconnect`。
- 使用应用规则还需要 cgroup v2 挂载在 `/sys/fs/cgroup`、可写 `/sys/fs/cgroup/splitun`（`splitun.service` 启动前会自动创建该目录），以及内核 nftables 的 `socket cgroupv2` 支持；Flatpak 应用规则还需要 `bwrap`（bubblewrap）。
- 从源码构建需要 stable Rust（edition 2024）、C 编译器、`pkg-config`、libopenconnect 开发文件和 libclang；只有修改前端时才需要 Bun。

## 安装

`splitun-launch` 与 `splitun-web` 通过 `splitun` 组访问控制 socket（`/run/splitun` 目录为 `0750 root:splitun`，socket 为 `0660 root:splitun`）。安装后需将使用这些命令的用户加入该组并重新登录：

```bash
sudo usermod -aG splitun "$USER"
```

### GitHub Actions 构建的 RPM

[`.github/workflows/rpm.yml`](.github/workflows/rpm.yml) 在 GitHub Actions 的 Ubuntu runner 上构建 RPM：

- 触发条件：推送到 `main`、推送 `v*` tag、修改打包相关文件的 Pull Request，或手动 `workflow_dispatch`。
- 产物通过 Actions artifact 发布，包含 `x86_64` 二进制 RPM 和源码 RPM。
- 版本来自 [packaging/rpm/splitun.spec](packaging/rpm/splitun.spec)；工作流会先校验 spec、`Cargo.toml` 与 tag（如有）的版本一致。

从对应 Actions run 下载 artifact 后安装：

```bash
# openSUSE
sudo zypper install ./splitun-<version>-<release>.x86_64.rpm
# Fedora
sudo dnf install ./splitun-<version>-<release>.x86_64.rpm
sudo systemctl enable --now splitun.socket splitun-web.service
```

安装包会创建 `splitun` 系统组，安装 systemd 单元、sysusers/tmpfiles 配置，并在 `/usr/libexec/splitun` 放置 daemon。RPM 中的二进制在 Ubuntu runner 上链接系统库；目标发行版需要提供兼容的 glibc 与 libopenconnect ABI。

### 从源码安装

先安装构建依赖：

```bash
# openSUSE Tumbleweed
sudo zypper install --no-recommends openconnect-devel clang-devel pkg-config gcc

# Debian / Ubuntu
sudo apt-get install --no-install-recommends build-essential pkg-config libopenconnect-dev clang libclang-dev
```

同时需要 stable Rust 工具链。前端构建产物 `web/dist` 已随仓库提供；不修改前端时可跳过 Bun。

```bash
cargo build --release --locked

# 仅在修改前端后执行
(cd web && bun install --frozen-lockfile && bun run check && bun run build)
```

安装到 systemd 环境：

```bash
sudo install -Dm644 systemd/splitun-sysusers.conf /usr/lib/sysusers.d/splitun.conf
sudo systemd-sysusers /usr/lib/sysusers.d/splitun.conf
sudo install -Dm755 target/release/splitun-daemon /usr/libexec/splitun/splitun-daemon
sudo install -Dm755 target/release/splitun-launch /usr/bin/splitun-launch
sudo install -Dm755 target/release/splitun-web /usr/bin/splitun-web
sudo install -Dm644 systemd/splitun.socket /usr/lib/systemd/system/splitun.socket
sudo install -Dm644 systemd/splitun.service /usr/lib/systemd/system/splitun.service
sudo install -Dm644 systemd/splitun-web.service /usr/lib/systemd/system/splitun-web.service
sudo install -Dm644 systemd/splitun-tmpfiles.conf /usr/lib/tmpfiles.d/splitun.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/splitun.conf
sudo systemctl daemon-reload
sudo systemctl enable --now splitun.socket splitun-web.service
```

`splitun.socket` 常驻，首个控制连接会启动 daemon；`splitun.service` 不设置开机启动，由 socket 按需触发。无会话且请求处理完后 daemon 自动退出。

### 手动运行（无 systemd）

同时使用 Web 时，手动启动的 daemon 需要 `--stay-alive`：

```bash
sudo ./target/release/splitun-daemon --socket /run/splitun/control.sock --stay-alive
./target/release/splitun-web --listen 127.0.0.1:8787 --socket /run/splitun/control.sock
```

Web 必须能连接控制 socket（root、同 UID 或 `splitun` 组）。`splitun-web` 启动时会把访问 URL 打印到 stderr。手动模式不会删除已存在的 socket 文件；上次异常退出留下旧 socket 时显式加 `--remove-stale-socket`。

## 快速开始

1. 启动服务（见上一节），从 journal 获取启动 URL：

   ```bash
   journalctl -u splitun-web -n 20
   ```

   打开打印出的 `http://127.0.0.1:8787/`。首次进入时设置 SplitTun 密码（至少 8 个字符）；之后每次进入都需要输入该密码。登录会话与解锁密钥共享空闲计时，页面操作会刷新倒计时，5 分钟无操作后自动回到登录页。

2. 打开“VPN 配置”创建 profile。服务器地址、用户名与密码都由 SplitTun 密码加密保存；开启“记住密码”后连接时无需再次输入 VPN 密码，否则每次连接时输入密码。
3. 打开“分流规则”添加域名、应用或 Flatpak 规则。默认所有流量直连，只有命中 VPN 规则的流量进入隧道。
4. 连接 profile。状态会实时更新；连接过程中可以取消，“概览”和侧边栏显示当前状态、Kill switch 与清理状态。
5. 应用分流需要把应用作为 `splitun-launch` 的子命令启动：

   ```bash
   splitun-launch firefox
   splitun-launch /usr/bin/curl https://example.com
   splitun-launch flatpak run org.mozilla.firefox
   ```

   **应用规则只对经 `splitun-launch` 启动并进入 cgroup 的进程生效**；直接启动或已经在运行的应用不会被迁移。Flatpak 应用使用 `flatpak` 规则按应用 ID（如 `org.mozilla.firefox`）匹配；应用选择页会为每个应用与 Flatpak 应用显示可复制的 launcher 命令。`splitun-launch` 运行 `flatpak run` 时会用 `bwrap` 在该进程的挂载命名空间中隐藏 systemd 用户会话，使 Flatpak 不创建 `app-flatpak-*.scope`、应用进程留在 SplitTun 的 cgroup 中；命中 Flatpak 规则但找不到 `bwrap` 时 launcher 会拒绝启动。**无需先连接 VPN**：`splitun-launch` 在连接前、连接中同样会把进程放入按规则 matcher 稳定命名的应用 cgroup，VPN 连接后 nftables 规则自动覆盖已在组内的进程；断开连接或 daemon 退出不会删除这些 cgroup。应用规则命中的 DNS 查询经 per-app 本地监听器按同一 `priority` 与域名规则合并判定（较小的 `priority` 胜出）；应用规则胜出时答案不写入全局 DNS 缓存。

## Web 管理界面

| 页面 | 内容 |
|---|---|
| 概览 | 启动连接/断开连接（断开需确认）、实时连接状态、Kill switch、DNS 接管与缓存摘要、最近日志；连接/断开后摘要自动刷新 |
| VPN 配置 | profile 管理（支持搜索）、连接/取消/断开（断开需确认）、记住密码、自动获取的服务器列表 |
| 分流规则 | 域名/应用/Flatpak 规则的增删改、启用切换、priority 排序与搜索，支持按类型/动作/启用状态过滤 |
| 应用选择 | 扫描当前运行的 `/proc` 可执行文件与 Flatpak 应用，可单选或批量创建 app/flatpak 规则（动作与 priority 可选）并提供 launcher 命令 |
| 日志 | 历史日志（200–2000 条可调）、实时流、级别/关键字过滤、复制与导出；切换页面后日志与过滤状态保留 |
| 设置 | 系统信息、清理错误、SplitTun 密码与加密说明 |

- 界面只监听 `127.0.0.1`，单管理员使用。
- 支持 `light`/`dark` 配色（可手动切换或跟随系统）与响应式布局；操作结果以全局 toast 提示，错误信息会映射为中文提示并保留原始技术细节。
- 实时状态来自 daemon 状态事件订阅；空闲时不会轮询 daemon，也不会唤醒空闲 daemon。

## 分流规则语义

规则按 `priority` 升序匹配，首个启用的命中规则生效，未命中时默认直连。`priority` 在所有规则中必须唯一。每个启用中的 app/Flatpak 规则占用一个 per-app DNS 监听器地址；最多 64 条启用中的 app/Flatpak 规则，超出时保存会被拒绝并保留旧规则。

- `match.type = "domain"`：`pattern` 是 Rust 正则表达式，对规范化后的域名（小写、不含末尾点）做**整串匹配**，且忽略大小写。正则隐式位于 `^(?:...)$` 之间；不支持 look-around 与回溯引用。IDN 需要写成 punycode。旧版本的精确域名/前导点后缀规则会自动转换为等价正则并持久化；仍处于旧 schema 1（含明文 profile 凭据）的配置会在首次成功解锁 SplitTun 密码时完成写回。
- `match.type = "app"`：不带 `/` 匹配 `/proc/<pid>/exe` 的文件名；以 `/` 开头按绝对路径匹配。
- `match.type = "flatpak"`：`pattern` 是 Flatpak 应用 ID（例如 `org.mozilla.firefox`）；通过 `splitun-launch flatpak run <app-id>` 启动时生效。
- 同一 app/Flatpak `pattern` 的重复规则共享同一个 cgroup leaf；首个命中的规则决定动作，增删重复规则不会迁移既有进程。
- `action = "vpn"` 或 `"direct"`：显式 `direct` 规则可用于白名单中的例外。

规则示例：

```json
{
  "match": { "type": "domain", "pattern": "^.+\\.example\\.com$" },
  "action": "vpn",
  "priority": 10,
  "enabled": true
}
```

Flatpak 规则示例：`{"match":{"type":"flatpak","pattern":"org.mozilla.firefox"},"action":"vpn","priority":20,"enabled":true}`。

域名规则依赖本地 DNS 观察到的解析结果。CNAME 与 HTTPS/SVCB 目标继承原查询规则的动作；地址按 TTL 过期并保留 60 秒宽限期，空答案和临时失败不清空已有映射。周期预解析只能枚举可确定为字面量域名的正则规则（如 `^vpn\.example\.com$`）；一般正则规则在域名被本地 DNS 观察后生效。VPN 规则域名的 AAAA 查询仅在 IPv6 隧道路径可用时正常返回并保留 HTTPS/SVCB 的 ipv6hint；否则返回空答案，同时将观察到的 IPv6 地址加入丢弃集合。VPN 下发的 IPv6 DNS 服务器只在 IPv6 路径可用时使用。应用规则同样参与 DNS 判路：经 per-app 监听器进入的查询与域名规则按 `priority` 合并，应用规则胜出时使用其动作对应的上游，但不写入全局 IP 集合与关联缓存；即使查询名不是严格 hostname（例如 `_sip._tcp.example.com` 这类服务记录），有效 app origin 也决定其上游，且答案不写缓存。VPN 传输主机名始终按直连处理。

## 数据与文件

| 路径 | 内容 |
|---|---|
| `/var/lib/splitun/config.toml` | profile 元数据（id、名称、记住密码开关）与规则（`schema_version = 3`） |
| `/var/lib/splitun/vault.json` | Argon2id + AES-256-GCM 加密的服务器地址、用户名、已保存密码与服务器列表（600） |
| `/var/lib/splitun/daemon.jsonl` | daemon 持久化日志（600） |
| `/var/lib/splitun/resolv.conf.backup`、`resolv.conf.meta` | 解析器接管备份与恢复元数据（600，持久化） |
| `/run/splitun/control.sock` | Web 与 daemon 的控制 socket |
| `/run/splitun/state.lock`、`<socket>.lock` | 全局状态锁、单实例锁 |
| `/etc/resolv.conf` | 连接期间被接管；断开/恢复时还原 |

`--state-dir` 可以改变 store 与日志目录，但解析器备份/元数据固定位于 `/var/lib/splitun`。`/var/lib/splitun` 需为 0700 且属主为 daemon 运行用户；目录权限异常时 resolver 会显式报错。

## 安全模型

- **权限边界**：只有 daemon 触碰内核网络、VPN 和 `/etc/resolv.conf`；Web 以非特权身份运行，通过 Unix socket 提交请求。控制 socket 使用 `SO_PEERCRED`/`SO_PEERGROUPS` 校验 UID 和组。
- **Web 访问**：只监听 `127.0.0.1`，校验 Host/Origin；每次进入都用 SplitTun 密码登录，成功后才设置 HttpOnly、SameSite=Strict 会话 cookie；会话与解锁密钥在 5 分钟无操作后失效、最多 64 个会话；登录失败有速率限制。旧版本启动 token 机制已移除。
- **SplitTun 密码 / 密码库**：SplitTun 密码只在 Web 派生密钥并缓存，5 分钟无操作后清零，退出登录立即清零；daemon 不缓存密钥，只在单次请求中使用。服务器地址、用户名、已保存密码与服务器列表只存在于加密的 `vault.json`，Web 界面与 API 在登录成功前不提供任何读取路径。旧格式（`schema_version = 1`）中的明文服务器地址/用户名会在首次成功验证 SplitTun 密码时原子迁入密码库并从 `config.toml` 清除；迁移前旧文件仅 root 可读，且不会显示在界面/API 中。密码与密钥不写入浏览器存储，日志脱敏。
- **传输保护**：VPN 服务器主机名在认证前通过直连 DNS 解析，端点加入 nftables bypass；传输 socket 设置 `SO_MARK=0x54`，设置失败会终止当前会话（fail-closed）。依赖库使用代理时，传输端点按观察到的 socket 对端保护，不单独解析代理主机名。
- **泄漏防护**：无 IPv6 隧道路径时 VPN 匹配的 IPv6 流量丢弃；CNAME 关联不会把 VPN 目标降级为直连；无 IPv6 路径时规则域名 AAAA 查询返回空答案；断线期间保持 Kill switch。
- **解析器恢复**：备份和元数据持久化在 `/var/lib/splitun`，启动时从持久目录恢复并处理旧 `/run` 遗留状态；恢复时写入前后复核，不覆盖检测到的外部改写（仍存在极小的 rename 竞态窗口）。
- **日志隐私**：daemon 日志只保留事件、状态与错误类别，不记录 VPN 服务器地址/主机名/IP、自动获取的服务器列表、访问的域名与解析 IP、DNS 上游地址或 VPN 凭据。libopenconnect 的原始进度日志不再输出；旧格式持久化日志在首次启动新版本时清空。systemd journal 中升级前的历史条目无法由程序改写。

密码与运行时权限细节见 [docs/outline.md](docs/outline.md) 的“凭据与安全”和“风险”章节。

## 开发与测试

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cd web && bun install --frozen-lockfile && bun run check && bun run build
```

- CI（[.github/workflows/ci.yml](.github/workflows/ci.yml)）在 push 和 PR 时执行上述 Rust 与前端检查（前端包含 `bun run build`）。
- RPM 工作流（[.github/workflows/rpm.yml](.github/workflows/rpm.yml)）在 Ubuntu runner 上使用 `rpmbuild` 构建 RPM；`Cargo.toml`、spec 版本与 `v*` tag（如有）必须一致。
- `rust-toolchain.toml` 固定使用 stable 工具链。
- `web/dist` 已随仓库提供并由 `splitun-web` 通过 `rust-embed` 内嵌；修改前端后必须重新构建并提交 `web/dist`。
- 容器/CI 环境没有 `CAP_NET_ADMIN`：单元测试和状态机测试在普通权限下运行；nftables、策略路由、TUN、cgroup、解析器接管和 socket activation 的真实网络集成仍需在具备特权的环境验证。

### 仓库结构

```text
crates/splitun-protocol/     RPC 与共享类型
crates/splitun-openconnect/  libopenconnect FFI 封装
crates/splitun-daemon/       root daemon、launcher 与网络/DNS/策略实现
crates/splitun-web/          axum REST/WS 后端与嵌入式前端
web/                         Svelte 5 + Vite + TypeScript 前端
systemd/                     socket/service/sysusers/tmpfiles 配置
packaging/rpm/               RPM spec
docs/                        design outline 与 Web API 契约
.github/workflows/           CI 与 RPM 构建工作流
```

## 故障排查

- **需要重新登录 / 会话到期**：每次进入后 5 分钟无操作会要求重新输入 SplitTun 密码，页面操作会刷新倒计时；`splitun-web` 重启后会话也会失效。可在 `journalctl -u splitun-web -n 20` 查看访问 URL。
- **登录接口返回 429**：60 秒内失败次数达到上限，等待窗口结束即可；请确认输入的是 SplitTun 密码。
- **域名分流不生效**：先在“概览”确认 DNS 已接管；检查 `/etc/resolv.conf`、daemon 日志和 `/var/lib/splitun/resolv.conf.backup`。systemd-resolved 的 NSS 路径、DoH/DoT/ECH 或已缓存的解析结果不受本机 DNS 接管控制。
- **应用规则不生效**：确认使用 `splitun-launch` 启动（Flatpak 使用 `splitun-launch flatpak run <app-id>`），且 `/sys/fs/cgroup` 为 cgroup v2、`/sys/fs/cgroup/splitun` 存在且可写；可用 `cat /proc/<pid>/cgroup` 检查进程所属 cgroup。
- **报 `failed to create cgroup directory /sys/fs/cgroup/splitun: Permission denied`**：daemon 的 systemd 单元只保留 `CAP_NET_ADMIN`、`CAP_NET_BIND_SERVICE`，不能在权限为 `0555` 的 `/sys/fs/cgroup` 下自行创建目录；当前 `splitun.service` 会在启动前以 root 权限创建它。更新单元后执行 `sudo systemctl daemon-reload`，或临时执行 `sudo mkdir -p /sys/fs/cgroup/splitun` 后重试。
- **`splitun.socket` 显示 `trigger-limit-hit`，daemon 日志报 `failed to remove cgroup directory /sys/fs/cgroup/splitun: Permission denied`**：旧版 daemon 在启动清理时尝试删除由 `splitun.service` 创建的 cgroup 根目录，该目录必须保留；失败会让 socket 对同一连接反复激活 daemon 直至触发 socket 的 trigger limit。更新 daemon 后执行 `sudo systemctl reset-failed splitun.service splitun.socket && sudo systemctl start splitun.socket`。
- **一直显示“断开中”**：说明网络/DNS 清理仍在后台重试；在“设置”查看清理错误与 `cleanup_pending`，确认 daemon 有 nft/路由/解析器权限。daemon 会持续重试直到收敛。
- **Web 无法连接 daemon**：确认 `splitun.socket` 已启用、当前用户属于 `splitun` 组，或手动模式下 daemon 以 `--stay-alive` 运行。
- **断开后 Web 提示 `Connection refused` / `splitun.socket` 显示 `service-start-limit-hit`**：daemon 按请求按需启停，旧版 `splitun.service` 未关闭 systemd 的启动频率限制，页面刷新产生的多次快速启停会触发 `StartLimitBurst=5/10s` 并让 socket 进入 failed。更新到带 `StartLimitIntervalSec=0` 的单元后执行 `sudo systemctl daemon-reload && sudo systemctl reset-failed splitun.service splitun.socket && sudo systemctl start splitun.socket`。
- **`splitun-launch` 报 `failed to connect to control socket ...: Permission denied`**：当前用户不属于 `splitun` 组（socket 为 `0660 root:splitun`）；执行 `sudo usermod -aG splitun "$USER"` 后重新登录。
- **忘记 SplitTun 密码**：Web 设置页有说明；只能删除 `/var/lib/splitun/vault.json`，加密保存的服务器地址、用户名、已保存 VPN 密码与服务器列表会一并丢失，profile 名称、记住密码开关与规则保留。
- **需要查看 daemon 的完整日志**：Web 日志页、`journalctl -u splitun.service`，或 `/var/lib/splitun/daemon.jsonl`。

## 已知限制

- 按域名分流无法覆盖 DoH/DoT/ECH、直接用 IP 连接、其他解析器或缓存得到的旧 IP；只有经本地 DNS 观察到的记录及其 HTTPS/SVCB hint 会进入集合。已缓存 AAAA/hosts 中的 IPv6 地址若从未被本地 DNS 观察到，无法加入 IPv6 丢弃集合。
- 服务器未提供 IPv6 配置或本地 IPv6 安装失败时，不建立 IPv6 隧道路径；VPN 匹配的 IPv6（域名集合与应用 cgroup）被丢弃，VPN 规则域名的 AAAA 查询由本地 DNS 返回空答案。IPv6 路径安装成功后，IPv6 流量经策略路由表与 nft SNAT 进入隧道，AAAA 与 ipv6hint 正常放行。服务器返回的裸地址、CIDR 和裸 IPv6 掩码字段会被解析；无法提供有效隧道地址的配置仍按无 IPv6 处理。
- 解析器适配覆盖普通文件、NetworkManager 写入的文件、dnsmasq 与 systemd-resolved stub 符号链接；不管理 systemd-resolved/NetworkManager 自身配置接口。接管依赖 `/etc/resolv.conf`：使用 NSS `nss-resolve` 路径的应用不受控制；宿主 dnsmasq 以 `/etc/resolv.conf` 自身为上游时可能形成转发环，需要配置 `no-resolv` 或改用 NM 注入服务器。接管期间每 2 秒复核，外部改写最多有 2 秒的发现窗口；恢复/接管在写入前后复核，但 rename 前仍有极小竞态窗口。
- 首次连接且 daemon 尚无任何已知 IP 集合时，Kill switch 对域名流量只能做到 DNS fail-closed；已通过 `splitun-launch` 进入应用 cgroup 的进程仍按应用规则丢弃。连接状态、DNS 缓存与 Kill switch 状态不跨 daemon 退出持久化；应用 cgroup 的成员关系由内核保留（cgroup 与连接生命周期解耦），同名目录在下次启动时复用。
- 应用规则只对通过 `splitun-launch` 启动并进入 cgroup 的进程生效；Flatpak 应用需以 `splitun-launch flatpak run <app-id>` 启动（launcher 需要 `bwrap` 来阻止 Flatpak 把进程移入自己的 systemd scope），若 `flatpak run` 复用了已在运行的应用实例，旧实例不会被迁移，从桌面菜单直接启动的 Flatpak 应用也不会命中规则；`#!/usr/bin/env` 包装脚本不会追踪后续解释器；无 shebang 且非 ELF 的可执行文件按 execvp 语义经 `/bin/sh` 运行；相对 shebang 解释器按 launcher 当前工作目录解析；`socket cgroupv2` 无法关联 ICMP 等无 socket 流量。连接前启动的进程在连接后对新连接生效，已建立的长连接不会切换路径；matcher 本身变化会使用新的 cgroup，旧组内的进程不会被自动迁移，待其退出后清理，同一 matcher 的重复规则共享同一个 leaf，增删重复规则不会迁移既有进程。应用规则命中的 DNS 查询经 per-app 本地监听器按优先级与域名规则合并判定，应用规则胜出时答案不写入全局缓存；非 hostname 服务记录（例如 SRV 查询）仍按有效 app origin 的动作选择上游且不写缓存；每个启用中的 app/flatpak 规则需要一个本地 DNS 监听地址（127.0.0.100 起最多 64 个），超出时保存被拒绝并保留旧规则，disabled 规则不计入上限。VPN 规则只对 fwmark 为 0 的出站包打标，进程自行设置其他非零 `SO_MARK` 的流量不会命中 VPN 规则（`0x54` 为 SplitTun bypass mark）。
- 清理失败会后台重试直到成功；若 nft/路由/DNS 永久失败，daemon 会停留在 `disconnecting` 等待收敛，SIGTERM 也需等待清理完成。
- 服务器证书只使用系统信任校验，不接受未知证书。认证支持账号 + 密码表单（用户名和密码可分步提交）；认证组下拉使用服务器默认选中项；含 Token/二次验证、SSO/SAML 或未知字段的表单会显式报错。控制请求和认证上下文中的密码会清零，但 libopenconnect 库内部持有的副本无法清零。
- SplitTun 密码没有自动重置流程；遗忘后只能删除 `/var/lib/splitun/vault.json`。
- `splitun-web` 是本地单管理员界面；会话 cookie 保存在 Web 进程内存中，重启 Web 后需要重新输入 SplitTun 密码。解锁密钥在 5 分钟无操作后清零，到期后整个 Web 会话失效。
- 旧配置迁移需要首次成功输入 SplitTun 密码后才能完成；迁移前旧格式明文仅 root 可读，界面与 API 不显示这些数据。服务器列表只在 VPN 服务器下发 XML `ServerList` 时更新；服务器不下发时列表为空。
- 从保护界面上看，SplitTun 依赖本机用户权限与密码：能读取 `/var/lib/splitun` 的 root 用户在迁移完成前仍能看到旧格式文件中的明文。
- RPM 构建在 GitHub Actions 的 Ubuntu runner 上完成；若目标发行版的 glibc/libopenconnect ABI 与 Ubuntu runner 不兼容，请从源码构建或自行打包。

## 文档与许可证

- [docs/outline.md](docs/outline.md)：目标、架构、分流设计与风险。
- [docs/web-api.md](docs/web-api.md)：HTTP/WebSocket 契约与错误码。
- [packaging/rpm/splitun.spec](packaging/rpm/splitun.spec)：RPM 打包定义。

本项目采用 GPL-3.0-only 许可证，详见 [LICENSE](LICENSE)。
