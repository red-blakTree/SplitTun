# SplitTun 问题修复进度

更新日期：2026-12-24
当前分支：`feat/app-dns-origin-cgroup-placement`
已完成代码提交：`3ea172f feat: enable IPv6 DNS and AAAA path when tunnel IPv6 is installed`；本文件随 `docs: document conditional IPv6 tunneling` 提交

## 任务范围

1. 拆分职责过重的 `session.rs` 与 `daemon.rs`：DNS 缓存/判路、nft plan 构建、监听器管理、规则应用事务。
2. 用 `PlanInputs` 替代 `build_nft_plan` 的 8 个位置参数。
3. 简化 `set_rules` 的返回值并删除 `handle_rule_applied` 中无实际作用的旧告警分支。
4. 为 nft 渲染增加整份输出快照/黄金测试。
5. 消除规则异步应用与 placement 提前同步之间“policy 与 placement 短暂不同代”的窗口。
6. 限制缩小：IPv6 隧道路径与 AAAA 解析；核对解析器适配缺口。

## 已完成

- `bd63102 refactor(session): split DNS cache, nft plan and listener modules`
  - 拆分 `session/cache.rs`、`session/plan.rs`、`session/listeners.rs`，30 个 session 测试分别迁入子模块。
  - `build_nft_plan` 统一使用 `PlanInputs`。
- `913de3a refactor(daemon): simplify rule apply result`
  - `VpnSession::set_rules`/`NetworkSession::set_rules` 返回 `Result<(), String>`；删除 `handle_rule_applied` 的 cleanup warnings 分支。
- `f3e3295 refactor(daemon): apply rule updates transactionally`
  - `AppPlacement` 增加 `StagedPlacement` 的 prepare/commit/rollback 生命周期与单元测试。
  - 新增 `daemon/rule_transaction.rs` 的 `RuleTransaction`、`RuleApplyJob`、`PreparedRuleUpdate`。
  - `Daemon` 改由事务状态管理规则；`join_app` 始终使用已提交 policy 与 placement；pending 期间不切换代，失败回滚 store/placement 并清理 staged cgroup。
  - 新增事务一致性与 `join_app` 提交前后行为测试。
- `d0edeee feat(openconnect): expose IPv6 tunnel configuration`
  - `TunnelConfig` 新增 `ipv6: Option<Ipv6Config>`；解析 `addr6`/`netmask6` 并校验一致性，非法 IPv6 配置告警后按无 IPv6 处理，不影响 IPv4 会话。
- `a745c84 feat(daemon): add IPv6 tunnel data plane and nft SNAT`
  - `NftPlan` 新增 `snat_source_v6`：有 IPv6 路径时 VPN 匹配流量打 `0x53` 标记并在 `ip6` 表 postrouting SNAT；无路径或 kill switch 时继续 drop。新增 golden fixture `nft_ipv6_tunnel.nft`，原有 3 份 golden fixture 保持不变。
  - `AppliedTunnel` 安装/清理 IPv6 `/128` NODAD 地址、策略路由表路由与 fwmark `0x53` 规则；IPv6 任一步失败只回滚 IPv6 组件并返回无 IPv6 状态，IPv4 会话继续。
  - 启动残留清理覆盖 IPv6 策略规则与路由。
  - `PlanInputs` 增加 `snat_source_v6` 并接入 session 所有调用点。
- `3ea172f feat: enable IPv6 DNS and AAAA path when tunnel IPv6 is installed`
  - `DnsRoute.ipv6_tunnel` 严格以 `state.applied` 中实际安装成功的 IPv6 状态为准。
  - 仅在 IPv6 路径可用时放行 AAAA、保留 HTTPS/SVCB `ipv6hint`、使用 VPN 下发的 IPv6 DNS 服务器并预解析 AAAA；否则继续返回空答案并维护丢弃集合。
  - 移除 `openconnect_disable_ipv6` 调用。
- 解析器适配范围已核对：支持普通文件、NetworkManager、dnsmasq、systemd-resolved symlink 与 IPv4/IPv6 nameserver；`nss-resolve` 旁路与 dnsmasq 转发环属于系统级问题，本轮不做功能性修改。

## 验证结果

每个提交后均执行并通过：

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```

最终全量测试结果：全部目标通过（daemon lib 180、launcher 18、openconnect 19、protocol 20、web 37；无失败、无忽略）。

定向测试覆盖：
- placement staged 生命周期：prepare 不修改 committed、rollback 只清理本次 staged、commit 清理旧 cgroup、重叠 stage 按引用保留共享 cgroup、无 cgroup v2 时保持已提交状态。
- daemon 规则事务：pending 期间 policy/placement 保持旧代、失败回滚 store/placement 并删除 staged cgroup、成功提交切代、`join_app` 遵循已提交 policy、异步队列与旧失败不覆盖新更新。
- openconnect IPv6 解析：匹配、双侧缺失、缺失 netmask、地址冲突、前缀越界、无 `/`、非法地址。
- nft golden：原有 3 份 fixture 逐字节匹配，新增 IPv6 tunnel fixture 匹配；IPv6 策略规则字段与无隧道时继续 drop 的测试。
- DNS 条件阻断：`vpn_ipv6_blocked` 随 IPv6 隧道路径可用性变化，`vpn_dns_servers` 与 `dns_route.ipv6_tunnel` 仅在 IPv6 安装成功时启用。

环境边界：容器内无 root，无法实际执行 `nft -f` 或修改宿主网络命名空间；netlink/nft 安装与清理路径通过编译、golden 渲染与纯逻辑单测验证。特权环境可补做人工 smoke：连接下发 IPv6 的服务器后检查 `ip -6 addr show dev splitun0` 为 `/128`、`ip -6 route show table 200` 默认路由、`ip -6 rule show` 为 fwmark `0x53` table 200 priority 1000、`nft list table ip6 splitun` 中 VPN 规则为 mark `0x53` accept 且 postrouting 有 `snat to` 隧道地址；IPv4-only 服务器应无 IPv6 地址/路由/规则且 VPN 匹配 IPv6 仍为 drop。

## 提交记录

1. `bd63102 refactor(session): split DNS cache, nft plan and listener modules`
2. `913de3a refactor(daemon): simplify rule apply result`
3. `f3e3295 refactor(daemon): apply rule updates transactionally`
4. `d0edeee feat(openconnect): expose IPv6 tunnel configuration`
5. `a745c84 feat(daemon): add IPv6 tunnel data plane and nft SNAT`
6. `3ea172f feat: enable IPv6 DNS and AAAA path when tunnel IPv6 is installed`
7. `docs: document conditional IPv6 tunneling`（本次）
