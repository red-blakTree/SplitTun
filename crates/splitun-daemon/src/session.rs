//! Network session coordinating split-tunnel routing, nftables and DNS.
//!
//! State mutations are serialized by a write lock and applied to the shared
//! state through one inner async mutex, so rule updates, DNS answers and
//! tunnel lifecycle steps converge on the same desired IP set. The write lock
//! keeps nftables application ordered without holding the inner mutex while
//! `nft -f` runs, so read paths (such as DNS routing) never wait on nftables.
//! A session is "armed" before authentication completes: the resolver is
//! taken over and VPN-rule traffic is dropped (kill switch) until the tunnel
//! is ready, and again whenever a reconnect attempt is in progress.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::rr::RecordType;
use splitun_openconnect::TunnelConfig;
use splitun_protocol::{DnsEntry, DnsStatus, RuleAction};
use tokio::task::JoinHandle;

use crate::cgroup::{self, CgroupManager, RemoveOutcome};
use crate::dns::{self, DnsAnswer, DnsRoute};
use crate::net::{self, AppliedTunnel, Net, NftMatch, NftPlan, NftRule};
use crate::policy::{self, AppPattern, CompiledMatch, CompiledRule, Policy};
use crate::resolver;
const PRE_RESOLVE_INTERVAL: Duration = Duration::from_secs(60);
const RESOLVER_RECHECK_INTERVAL: Duration = Duration::from_secs(2);
const CACHE_PRUNE_INTERVAL: Duration = Duration::from_secs(5);
const ADDRESS_GRACE_PERIOD: Duration = Duration::from_secs(60);
const MAX_CACHE_ENTRIES: usize = 4096;

#[derive(Clone)]
struct AddressBinding {
    owner: String,
    /// Policy source domain used to revalidate bindings after rule changes.
    source: String,
    priority: Option<u32>,
    action: RuleAction,
    address: Ipv4Addr,
    expires_at: Instant,
}

#[derive(Clone)]
struct Ipv6Binding {
    owner: String,
    source: String,
    priority: Option<u32>,
    action: RuleAction,
    address: Ipv6Addr,
    expires_at: Instant,
}

#[derive(Clone)]
struct CnameAssociation {
    source: String,
    priority: Option<u32>,
    action: RuleAction,
    expires_at: Instant,
}

#[derive(Clone, Default)]
struct DnsCache {
    addresses: Vec<AddressBinding>,
    ipv6_addresses: Vec<Ipv6Binding>,
    associations: HashMap<String, CnameAssociation>,
}

struct TunnelState {
    vpn_dns: Vec<IpAddr>,
    direct_dns: Vec<IpAddr>,
    server_ip: Option<Ipv4Addr>,
    transport_addrs: Vec<IpAddr>,
}

struct SessionState {
    policy: Policy,
    tunnel: Option<TunnelState>,
    cache: DnsCache,
    rule_ipv6: BTreeMap<u32, BTreeSet<Ipv6Addr>>,
    transport_host: Option<String>,
    rule_ips: BTreeMap<u32, BTreeSet<Ipv4Addr>>,
    applied: Option<AppliedTunnel>,
    armed: bool,
    degraded: bool,
    nft_installed: bool,
    dns_taken_over: bool,
    dns_listen_addr: Option<SocketAddr>,
    dns_tasks: Vec<JoinHandle<()>>,
    resolver_task: Option<JoinHandle<()>>,
    cache_task: Option<JoinHandle<()>>,
    pre_resolve_task: Option<JoinHandle<()>>,
    one_shot_tasks: Vec<JoinHandle<()>>,
    cgroup_generation: Option<String>,
    cgroup_dirs: BTreeMap<u32, String>,
    pending_cgroup_cleanup: BTreeSet<String>,
}

pub struct NetworkSession {
    net: Net,
    cgroups: CgroupManager,
    /// Serializes writers and keeps nftables applications in order. Lock
    /// order is `write_lock` before `inner`; readers take only `inner`.
    write_lock: tokio::sync::Mutex<()>,
    inner: tokio::sync::Mutex<SessionState>,
    dns_snapshot: std::sync::Mutex<DnsStatus>,
}

impl NetworkSession {
    pub fn new(net: Net, policy: Policy, transport_host: Option<String>) -> Self {
        Self {
            net,
            cgroups: CgroupManager::system(),
            write_lock: tokio::sync::Mutex::new(()),
            dns_snapshot: std::sync::Mutex::new(DnsStatus {
                taken_over: false,
                listen_addr: None,
                direct_dns: Vec::new(),
                vpn_dns: Vec::new(),
                entries: Vec::new(),
            }),
            inner: tokio::sync::Mutex::new(SessionState {
                policy,
                tunnel: None,
                cache: DnsCache::default(),
                rule_ipv6: BTreeMap::new(),
                transport_host: transport_host.and_then(|host| policy::normalize_domain(&host)),
                rule_ips: BTreeMap::new(),
                applied: None,
                armed: false,
                degraded: false,
                nft_installed: false,
                dns_taken_over: false,
                dns_listen_addr: None,
                dns_tasks: Vec::new(),
                resolver_task: None,
                cache_task: None,
                pre_resolve_task: None,
                one_shot_tasks: Vec::new(),
                cgroup_generation: None,
                cgroup_dirs: BTreeMap::new(),
                pending_cgroup_cleanup: BTreeSet::new(),
            }),
        }
    }

    /// Arm the kill switch before authentication starts: bind and take over
    /// local DNS, prepare cgroups and install nftables rules that drop
    /// VPN-rule traffic until the tunnel is ready.
    pub async fn arm(self: &Arc<Self>) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        if state.armed {
            return Ok(());
        }
        if state.tunnel.is_some() || state.applied.is_some() {
            return Err("network session is already active".into());
        }
        let (udp, tcp, listen_addr) = dns::bind_listeners().await?;
        let dns_listen_addr = udp.local_addr().ok();
        let direct_dns = match resolver::take_over_system(listen_addr) {
            Ok(takeover) => takeover.upstreams,
            Err(error) => return Err(error),
        };
        state.dns_taken_over = true;
        state.dns_listen_addr = dns_listen_addr;
        state.tunnel = Some(TunnelState {
            vpn_dns: Vec::new(),
            direct_dns,
            server_ip: None,
            transport_addrs: Vec::new(),
        });
        state.degraded = true;
        state.armed = true;

        // Resolve the VPN server hostname directly before authentication so
        // its endpoints bypass the tunnel even before libopenconnect connects.
        let direct_servers = state
            .tunnel
            .as_ref()
            .map(|tunnel| tunnel.direct_dns.clone())
            .unwrap_or_default();
        let mut transport_addrs = Vec::new();
        if let Some(host) = state.transport_host.clone()
            && !direct_servers.is_empty()
        {
            let servers: Vec<(IpAddr, u32)> = direct_servers
                .iter()
                .map(|address| (*address, net::BYPASS_MARK))
                .collect();
            for query_type in [RecordType::A, RecordType::AAAA] {
                if let Ok(answer) = dns::resolve_answer(&host, query_type, &servers).await {
                    transport_addrs.extend(
                        answer
                            .addresses
                            .iter()
                            .map(|record| IpAddr::V4(record.address)),
                    );
                    transport_addrs.extend(
                        answer
                            .ipv6_addresses
                            .iter()
                            .map(|record| IpAddr::V6(record.address)),
                    );
                }
            }
        }
        if let Some(tunnel) = state.tunnel.as_mut() {
            tunnel.transport_addrs = transport_addrs;
        }

        let policy = state.policy.clone();
        let now = Instant::now();
        let desired = desired_rule_ips(&state.cache, now);
        let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
        let new_dirs = match ensure_cgroups(&mut state, &self.cgroups, &policy, &BTreeMap::new()) {
            Ok(dirs) => dirs,
            Err(error) => {
                rollback_takeover(&mut state);
                return Err(error);
            }
        };
        let bypass = bypass_addresses(state.tunnel.as_ref());
        let plan = match build_nft_plan(
            &policy,
            &desired,
            &desired_ipv6,
            &new_dirs,
            &bypass,
            true,
            None,
        ) {
            Ok(plan) => plan,
            Err(error) => {
                let failures = rollback_new_cgroups(&self.cgroups, &BTreeMap::new(), &new_dirs);
                record_cgroup_cleanup_failures(&mut state, failures);
                rollback_takeover(&mut state);
                return Err(error);
            }
        };
        drop(state);
        if let Err(error) = net::apply_nft(&plan).await {
            let mut state = self.inner.lock().await;
            let failures = rollback_new_cgroups(&self.cgroups, &BTreeMap::new(), &new_dirs);
            record_cgroup_cleanup_failures(&mut state, failures);
            rollback_takeover(&mut state);
            return Err(error);
        }
        let mut state = self.inner.lock().await;
        state.cgroup_dirs = new_dirs;
        state.rule_ips = desired;
        state.rule_ipv6 = desired_ipv6;
        state.nft_installed = true;

        let udp_task = tokio::spawn(dns::serve_udp(udp, Arc::clone(self)));
        state.dns_tasks.push(udp_task);
        let tcp_task = tokio::spawn(dns::serve_tcp(tcp, Arc::clone(self)));
        state.dns_tasks.push(tcp_task);
        let resolver_task = spawn_resolver_watch(Arc::clone(self));
        state.resolver_task = Some(resolver_task);
        let cache_task = spawn_cache_pruner(Arc::clone(self));
        state.cache_task = Some(cache_task);
        Ok(())
    }

    /// Bring up the TUN device and switch the armed session from the kill
    /// switch to the active split-tunnel path.
    pub async fn tunnel_up(self: &Arc<Self>, config: TunnelConfig) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        if !state.armed || state.tunnel.is_none() {
            return Err("network session is not armed".into());
        }
        if state.applied.is_some() {
            return Err("tunnel is already active".into());
        }

        let applied = self.net.apply_split_tunnel(&config).await?;
        state.applied = Some(applied);

        let vpn_dns = vpn_dns_servers(&config);
        let server_ip = server_ipv4(&config);
        if server_ip.is_none() {
            tracing::warn!(
                "could not determine the IPv4 address of the VPN server; \
                 the nftables server bypass rule is disabled"
            );
        }
        let policy = state.policy.clone();
        let now = Instant::now();
        let desired = desired_rule_ips(&state.cache, now);
        let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
        let transport_addrs = config.transport_addrs.clone();
        let plan = match build_nft_plan(
            &policy,
            &desired,
            &desired_ipv6,
            &state.cgroup_dirs,
            &bypass_for(server_ip, &transport_addrs),
            false,
            state.applied.as_ref().map(AppliedTunnel::address),
        ) {
            Ok(plan) => plan,
            Err(error) => {
                rollback_applied_tunnel(&self.net, &mut state).await;
                mark_degraded(&mut state);
                return Err(error);
            }
        };
        drop(state);
        if let Err(error) = net::apply_nft(&plan).await {
            let mut state = self.inner.lock().await;
            rollback_applied_tunnel(&self.net, &mut state).await;
            mark_degraded(&mut state);
            return Err(error);
        }
        let mut state = self.inner.lock().await;
        state.rule_ips = desired;
        state.rule_ipv6 = desired_ipv6;
        state.degraded = false;
        state.nft_installed = true;
        if let Some(tunnel) = state.tunnel.as_mut() {
            tunnel.vpn_dns = vpn_dns.clone();
            tunnel.server_ip = server_ip;
            tunnel.transport_addrs = transport_addrs;
        }
        if state.policy.has_vpn_domain_rules() && vpn_dns.is_empty() {
            tracing::warn!(
                "VPN domain rules exist but the server provided no usable IPv4 DNS server; \
                 VPN-matched domains will fail to resolve"
            );
        }
        if state.pre_resolve_task.is_none() {
            let pre_resolve_task = spawn_pre_resolve(Arc::clone(self));
            state.pre_resolve_task = Some(pre_resolve_task);
        }
        if let Err(error) = recheck_resolver_locked(&mut state) {
            tracing::warn!("failed to recheck resolver configuration after reconnect: {error}");
        }
        Ok(())
    }

    /// Re-apply the tunnel networking after a reconnect, either driven by
    /// libopenconnect's reconnected callback or by the daemon retry loop.
    pub async fn tunnel_reconnected(self: &Arc<Self>, config: TunnelConfig) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        if state.tunnel.is_none() || !state.armed {
            return Err("reconnect callback without an active tunnel".into());
        }
        if let Some(old) = state.applied.take()
            && let Err(error) = self.net.cleanup(&old).await
        {
            state.applied = Some(old);
            return Err(error);
        }
        let applied = match self.net.apply_split_tunnel(&config).await {
            Ok(applied) => applied,
            Err(error) => {
                mark_degraded(&mut state);
                return Err(error);
            }
        };
        state.applied = Some(applied);

        let vpn_dns = vpn_dns_servers(&config);
        let server_ip = server_ipv4(&config);
        let policy = state.policy.clone();
        let now = Instant::now();
        let desired = desired_rule_ips(&state.cache, now);
        let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
        let transport_addrs = config.transport_addrs.clone();
        let plan = match build_nft_plan(
            &policy,
            &desired,
            &desired_ipv6,
            &state.cgroup_dirs,
            &bypass_for(server_ip, &transport_addrs),
            false,
            state.applied.as_ref().map(AppliedTunnel::address),
        ) {
            Ok(plan) => plan,
            Err(error) => {
                rollback_applied_tunnel(&self.net, &mut state).await;
                mark_degraded(&mut state);
                let kill_plan = build_kill_switch_plan(&state);
                drop(state);
                return Err(match kill_plan {
                    Ok(plan) => match net::apply_nft(&plan).await {
                        Ok(()) => error,
                        Err(kill_error) => {
                            format!("{error}; failed to reinstall kill-switch rules: {kill_error}")
                        }
                    },
                    Err(kill_error) => {
                        format!("{error}; failed to reinstall kill-switch rules: {kill_error}")
                    }
                });
            }
        };
        drop(state);
        if let Err(error) = net::apply_nft(&plan).await {
            let mut state = self.inner.lock().await;
            rollback_applied_tunnel(&self.net, &mut state).await;
            mark_degraded(&mut state);
            let kill_plan = build_kill_switch_plan(&state);
            drop(state);
            return Err(match kill_plan {
                Ok(plan) => match net::apply_nft(&plan).await {
                    Ok(()) => error,
                    Err(kill_error) => {
                        format!("{error}; failed to reinstall kill-switch rules: {kill_error}")
                    }
                },
                Err(kill_error) => {
                    format!("{error}; failed to reinstall kill-switch rules: {kill_error}")
                }
            });
        }
        let mut state = self.inner.lock().await;
        state.rule_ips = desired;
        state.rule_ipv6 = desired_ipv6;
        state.degraded = false;
        state.nft_installed = true;
        if let Some(tunnel) = state.tunnel.as_mut() {
            tunnel.vpn_dns = vpn_dns;
            tunnel.server_ip = server_ip;
            tunnel.transport_addrs = transport_addrs;
        }
        if let Err(error) = recheck_resolver_locked(&mut state) {
            tracing::warn!("failed to recheck resolver configuration after reconnect: {error}");
        }
        tracing::info!("VPN tunnel reconnected; network policy updated");
        Ok(())
    }

    /// Enter the kill-switch state when an established tunnel goes away:
    /// remove the dead tunnel route and drop all VPN-rule traffic while the
    /// worker retries the connection.
    pub async fn set_degraded(&self) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        if state.tunnel.is_none() {
            return Ok(());
        }
        mark_degraded(&mut state);
        let now = Instant::now();
        let desired = desired_rule_ips(&state.cache, now);
        let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
        let bypass = bypass_addresses(state.tunnel.as_ref());
        let plan = build_nft_plan(
            &state.policy,
            &desired,
            &desired_ipv6,
            &state.cgroup_dirs,
            &bypass,
            true,
            None,
        )?;
        drop(state);
        net::apply_nft(&plan).await?;
        let mut state = self.inner.lock().await;
        state.nft_installed = true;
        state.rule_ips = desired;
        state.rule_ipv6 = desired_ipv6;
        // Install the drop rules before removing the old route/rule so there
        // is no window where marked traffic falls back to the main table.
        rollback_applied_tunnel(&self.net, &mut state).await;
        Ok(())
    }

    /// Replace the compiled rule policy and converge the nftables IP set.
    pub async fn set_rules(self: &Arc<Self>, policy: Policy) -> Result<Vec<String>, String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        retry_pending_cgroup_cleanup(&mut state, &self.cgroups);
        let now = Instant::now();
        let new_cache = prune_cache(&policy, &state.cache, state.transport_host.as_deref(), now);
        let desired = desired_rule_ips(&new_cache, now);
        let desired_ipv6 = desired_rule_ipv6(&new_cache, now);
        let mut cleanup_warnings = Vec::new();
        if state.tunnel.is_some() {
            let old_dirs = state.cgroup_dirs.clone();
            let new_dirs = ensure_cgroups(&mut state, &self.cgroups, &policy, &old_dirs)?;
            let plan = match build_nft_plan(
                &policy,
                &desired,
                &desired_ipv6,
                &new_dirs,
                &bypass_addresses(state.tunnel.as_ref()),
                state.degraded,
                state.applied.as_ref().map(AppliedTunnel::address),
            ) {
                Ok(plan) => plan,
                Err(error) => {
                    let failures = rollback_new_cgroups(&self.cgroups, &old_dirs, &new_dirs);
                    record_cgroup_cleanup_failures(&mut state, failures.clone());
                    return Err(with_cleanup_failures(error, failures));
                }
            };
            drop(state);
            if let Err(error) = net::apply_nft(&plan).await {
                let mut state = self.inner.lock().await;
                let failures = rollback_new_cgroups(&self.cgroups, &old_dirs, &new_dirs);
                record_cgroup_cleanup_failures(&mut state, failures.clone());
                return Err(with_cleanup_failures(error, failures));
            }
            state = self.inner.lock().await;
            state.rule_ips = desired;
            state.rule_ipv6 = desired_ipv6;
            state.nft_installed = true;
            let old = std::mem::replace(&mut state.cgroup_dirs, new_dirs);
            let failures = remove_unused_cgroups(&self.cgroups, &old, &state.cgroup_dirs);
            record_cgroup_cleanup_failures(&mut state, failures.clone());
            cleanup_warnings.extend(
                failures
                    .into_iter()
                    .map(|name| format!("failed to remove unused cgroup {name}")),
            );
        } else {
            state.rule_ips.clear();
            state.rule_ipv6.clear();
        }
        state.policy = policy;
        state.cache = new_cache;
        let should_pre_resolve = state
            .tunnel
            .as_ref()
            .is_some_and(|tunnel| !tunnel.vpn_dns.is_empty());
        if should_pre_resolve {
            let session = Arc::clone(self);
            let task = tokio::spawn(async move {
                if let Err(error) = session.pre_resolve_once().await {
                    tracing::warn!("DNS pre-resolution after rule update failed: {error}");
                }
            });
            state.one_shot_tasks.retain(|task| !task.is_finished());
            state.one_shot_tasks.push(task);
        }
        drop(state);
        Ok(cleanup_warnings)
    }

    /// Whether the session currently has nftables rules installed.
    pub async fn kill_switch_armed(&self) -> bool {
        let state = self.inner.lock().await;
        state.armed && state.nft_installed
    }

    /// Names of cgroup directories whose cleanup is still pending.
    pub async fn pending_cleanup(&self) -> Vec<String> {
        let state = self.inner.lock().await;
        state.pending_cgroup_cleanup.iter().cloned().collect()
    }

    /// Read the rule action and upstream list for a DNS question.
    pub async fn dns_route(&self, domain: &str) -> Option<DnsRoute> {
        let state = self.inner.lock().await;
        let tunnel = state.tunnel.as_ref()?;
        let transport_addrs = tunnel.transport_addrs.clone();
        let now = Instant::now();
        let (source, priority, action, track) = route_decision_or_direct(
            &state.policy,
            &state.cache,
            state.transport_host.as_deref(),
            domain,
            now,
        );
        let upstreams = match action {
            RuleAction::Vpn => tunnel.vpn_dns.clone(),
            RuleAction::Direct => tunnel.direct_dns.clone(),
        };
        Some(DnsRoute {
            action,
            upstreams,
            transport_addrs,
            priority,
            source,
            track,
        })
    }

    /// Current DNS takeover and cache information for the management API.
    pub async fn dns_status(&self) -> DnsStatus {
        if let Ok(state) = self.inner.try_lock() {
            let status = build_dns_status(&state);
            if let Ok(mut snapshot) = self.dns_snapshot.lock() {
                *snapshot = status.clone();
            }
            status
        } else {
            self.dns_snapshot
                .lock()
                .map(|snapshot| snapshot.clone())
                .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
        }
    }

    /// Put a launcher process into the cgroup of the app rule matching its
    /// target executable or Flatpak application ID. Returns `None` when no
    /// app rule matches, leaving the process to the default (direct) path.
    /// The caller validates `exe_path` and `flatpak_id` before calling.
    pub async fn join_app(
        &self,
        pid: i32,
        exe_path: &str,
        flatpak_id: Option<&str>,
    ) -> Result<Option<RuleAction>, String> {
        let pid = u32::try_from(pid).map_err(|_| "invalid peer pid".to_string())?;
        if pid == 0 {
            return Err("invalid peer pid".into());
        }
        let _write = self.write_lock.lock().await;
        let state = self.inner.lock().await;
        if state.tunnel.is_none() {
            return Err("VPN tunnel is not active".into());
        }
        let Some((priority, action)) = state.policy.match_app(exe_path, flatpak_id) else {
            return Ok(None);
        };
        let Some(name) = state.cgroup_dirs.get(&priority) else {
            return Err(format!(
                "cgroup for app rule priority {priority} is not prepared"
            ));
        };
        self.cgroups.join(name, pid)?;
        Ok(Some(action))
    }

    /// Record a parsed DNS answer (A/AAAA records, CNAME/alias links and
    /// HTTPS/SVCB hints) under the rule route that produced it.
    pub async fn record_dns_answer(
        &self,
        domain: &str,
        action: RuleAction,
        priority: Option<u32>,
        source: &str,
        answer: &DnsAnswer,
    ) -> Result<(), String> {
        let Some(query) = policy::normalize_domain(domain) else {
            return Ok(());
        };
        let Some(source) = policy::normalize_domain(source) else {
            return Ok(());
        };
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        if state.tunnel.is_none() {
            return Ok(());
        }
        let now = Instant::now();
        let transport_host = state.transport_host.clone();
        let mut cache = state.cache.clone();
        apply_dns_answer(
            &mut cache,
            &query,
            DnsAnswerRoute {
                source: &source,
                action,
                priority,
                transport_host: transport_host.as_deref(),
            },
            answer,
            now,
        );
        // Publish CNAME routing decisions before releasing `inner` so a
        // concurrent query for a CNAME target cannot fall back to Direct while
        // `nft -f` is running. Address bindings are committed only after the
        // nft apply succeeds; on failure this still returns an error and the
        // caller fails closed for VPN answers.
        state.cache.associations = cache.associations.clone();
        let desired = desired_rule_ips(&cache, now);
        let desired_ipv6 = desired_rule_ipv6(&cache, now);
        if desired != state.rule_ips || desired_ipv6 != state.rule_ipv6 {
            let plan = build_nft_plan(
                &state.policy,
                &desired,
                &desired_ipv6,
                &state.cgroup_dirs,
                &bypass_addresses(state.tunnel.as_ref()),
                state.degraded,
                state.applied.as_ref().map(AppliedTunnel::address),
            )?;
            drop(state);
            net::apply_nft(&plan).await?;
            let mut state = self.inner.lock().await;
            state.cache = cache;
            state.rule_ips = desired;
            state.rule_ipv6 = desired_ipv6;
            state.nft_installed = true;
        } else {
            state.cache = cache;
        }
        Ok(())
    }

    /// Tear down everything installed by this session. Idempotent; failed
    /// steps keep their state so a later call can retry them.
    pub async fn shutdown(&self) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        for task in state.dns_tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = state.pre_resolve_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = state.resolver_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = state.cache_task.take() {
            task.abort();
            let _ = task.await;
        }
        for task in state.one_shot_tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        state.dns_listen_addr = None;
        state.tunnel = None;
        state.armed = false;
        state.degraded = false;
        state.rule_ips.clear();
        state.rule_ipv6.clear();
        state.cache = DnsCache::default();

        let mut errors = Vec::new();
        if state.dns_taken_over {
            match resolver::restore_system_resolv_conf() {
                Ok(_) => state.dns_taken_over = false,
                Err(error) => errors.push(error),
            }
        }
        drop(state);
        let nft_result = net::cleanup_nft().await;
        state = self.inner.lock().await;
        if let Err(error) = nft_result {
            errors.push(error);
        } else {
            state.nft_installed = false;
        }
        if let Some(applied) = state.applied.take()
            && let Err(error) = self.net.cleanup(&applied).await
        {
            state.applied = Some(applied);
            errors.push(error);
        }
        let cgroup_dirs = std::mem::take(&mut state.cgroup_dirs);
        for (priority, name) in cgroup_dirs {
            match self.cgroups.remove(&name) {
                Ok(RemoveOutcome::Removed) => {}
                Ok(RemoveOutcome::Busy) => {
                    // A still-populated cgroup cannot be removed without
                    // blocking shutdown; retry it in the background instead.
                    state.pending_cgroup_cleanup.insert(name);
                }
                Err(error) => {
                    errors.push(error);
                    state.cgroup_dirs.insert(priority, name);
                }
            }
        }
        let pending_cgroup_dirs = std::mem::take(&mut state.pending_cgroup_cleanup);
        for name in pending_cgroup_dirs {
            match self.cgroups.remove(&name) {
                Ok(RemoveOutcome::Removed) => {}
                Ok(RemoveOutcome::Busy) => {
                    state.pending_cgroup_cleanup.insert(name);
                }
                Err(error) => {
                    errors.push(error);
                    state.pending_cgroup_cleanup.insert(name);
                }
            }
        }
        let mut background_cleanup = Vec::new();
        if errors.is_empty() && !state.pending_cgroup_cleanup.is_empty() {
            background_cleanup = state.pending_cgroup_cleanup.iter().cloned().collect();
            state.pending_cgroup_cleanup.clear();
        }
        if state.cgroup_dirs.is_empty() && state.pending_cgroup_cleanup.is_empty() {
            state.cgroup_generation = None;
        }
        if !background_cleanup.is_empty() {
            spawn_cgroup_cleanup_retry(self.cgroups.root().to_path_buf(), background_cleanup);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    async fn recheck_resolver_once(&self) -> Result<(), String> {
        let mut state = self.inner.lock().await;
        if state.tunnel.is_none() {
            return Ok(());
        }
        recheck_resolver_locked(&mut state)
    }

    async fn prune_cache_once(&self) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        if state.tunnel.is_none() {
            return Ok(());
        }
        let now = Instant::now();
        let mut cache = state.cache.clone();
        let changed = prune_expired_cache(&mut cache, now);
        if !changed {
            return Ok(());
        }
        let desired = desired_rule_ips(&cache, now);
        let desired_ipv6 = desired_rule_ipv6(&cache, now);
        if desired != state.rule_ips || desired_ipv6 != state.rule_ipv6 {
            let plan = build_nft_plan(
                &state.policy,
                &desired,
                &desired_ipv6,
                &state.cgroup_dirs,
                &bypass_addresses(state.tunnel.as_ref()),
                state.degraded,
                state.applied.as_ref().map(AppliedTunnel::address),
            )?;
            drop(state);
            net::apply_nft(&plan).await?;
            let mut state = self.inner.lock().await;
            state.rule_ips = desired;
            state.rule_ipv6 = desired_ipv6;
            state.nft_installed = true;
            state.cache = cache;
        } else {
            state.cache = cache;
        }
        Ok(())
    }

    async fn pre_resolve_once(&self) -> Result<(), String> {
        let (domains, servers, transport_addrs, transport_host) = {
            let state = self.inner.lock().await;
            let Some(tunnel) = state.tunnel.as_ref() else {
                return Ok(());
            };
            if tunnel.vpn_dns.is_empty() {
                return Ok(());
            }
            (
                state.policy.vpn_exact_domains(),
                tunnel.vpn_dns.clone(),
                tunnel.transport_addrs.clone(),
                state.transport_host.clone(),
            )
        };
        if domains.is_empty() {
            return Ok(());
        }
        let mut failures = 0usize;
        for domain in domains
            .into_iter()
            .filter(|domain| transport_host.as_deref() != Some(domain.as_str()))
        {
            let priority = {
                let state = self.inner.lock().await;
                state
                    .policy
                    .match_domain(&domain)
                    .map(|(priority, _)| priority)
            };
            let Some(priority) = priority else {
                continue;
            };
            let marked_servers: Vec<(IpAddr, u32)> = servers
                .iter()
                .map(|address| {
                    (
                        *address,
                        dns::upstream_mark(RuleAction::Vpn, *address, &transport_addrs),
                    )
                })
                .collect();
            match dns::resolve_answer(&domain, RecordType::A, &marked_servers).await {
                Ok(answer) => {
                    if self
                        .record_dns_answer(
                            &domain,
                            RuleAction::Vpn,
                            Some(priority),
                            &domain,
                            &answer,
                        )
                        .await
                        .is_err()
                    {
                        failures += 1;
                    }
                }
                Err(_) => failures += 1,
            }
        }
        if failures == 0 {
            Ok(())
        } else {
            Err(format!("{failures} queries failed"))
        }
    }
}

fn build_dns_status(state: &SessionState) -> DnsStatus {
    let (direct_dns, vpn_dns) = match state.tunnel.as_ref() {
        Some(tunnel) => (
            tunnel.direct_dns.iter().map(ToString::to_string).collect(),
            tunnel.vpn_dns.iter().map(ToString::to_string).collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let now = Instant::now();
    let mut grouped: BTreeMap<String, (RuleAction, Vec<Ipv4Addr>, Instant)> = BTreeMap::new();
    for binding in &state.cache.addresses {
        if binding.expires_at + ADDRESS_GRACE_PERIOD < now {
            continue;
        }
        let entry = grouped.entry(binding.owner.clone()).or_insert((
            binding.action,
            Vec::new(),
            binding.expires_at,
        ));
        if !entry.1.contains(&binding.address) {
            entry.1.push(binding.address);
        }
        if binding.expires_at > entry.2 {
            entry.2 = binding.expires_at;
        }
    }
    let mut entries: Vec<DnsEntry> = grouped
        .into_iter()
        .map(|(domain, (action, mut addresses, expires_at))| {
            addresses.sort();
            DnsEntry {
                domain,
                action,
                addresses: addresses.iter().map(ToString::to_string).collect(),
                expires_in_seconds: Some(expires_at.saturating_duration_since(now).as_secs()),
            }
        })
        .collect();
    entries.sort_by(|left, right| left.domain.cmp(&right.domain));
    DnsStatus {
        taken_over: state.dns_taken_over,
        listen_addr: state.dns_listen_addr.map(|address| address.to_string()),
        direct_dns,
        vpn_dns,
        entries,
    }
}

fn spawn_pre_resolve(session: Arc<NetworkSession>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            {
                let state = session.inner.lock().await;
                if state.tunnel.is_none() {
                    break;
                }
            }
            if let Err(error) = session.pre_resolve_once().await {
                tracing::warn!("DNS pre-resolution failed: {error}");
            }
            tokio::time::sleep(PRE_RESOLVE_INTERVAL).await;
        }
    })
}

fn spawn_resolver_watch(session: Arc<NetworkSession>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            {
                let state = session.inner.lock().await;
                if state.tunnel.is_none() {
                    break;
                }
            }
            if let Err(error) = session.recheck_resolver_once().await {
                tracing::warn!("resolver recheck failed: {error}");
            }
            tokio::time::sleep(RESOLVER_RECHECK_INTERVAL).await;
        }
    })
}

fn spawn_cache_pruner(session: Arc<NetworkSession>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            {
                let state = session.inner.lock().await;
                if state.tunnel.is_none() {
                    break;
                }
            }
            if let Err(error) = session.prune_cache_once().await {
                tracing::warn!("DNS cache cleanup failed: {error}");
            }
            tokio::time::sleep(CACHE_PRUNE_INTERVAL).await;
        }
    })
}

fn recheck_resolver_locked(state: &mut SessionState) -> Result<(), String> {
    let Some(SocketAddr::V4(address)) = state.dns_listen_addr else {
        return Ok(());
    };
    match resolver::recheck_system_resolv_conf(*address.ip()) {
        Ok(None) => Ok(()),
        Ok(Some(takeover)) => {
            tracing::info!("resolver configuration was changed externally; takeover re-applied");
            if let Some(tunnel) = state.tunnel.as_mut() {
                tunnel.direct_dns = takeover.upstreams;
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn server_ipv4(config: &TunnelConfig) -> Option<Ipv4Addr> {
    match config.server_ip {
        Some(IpAddr::V4(address)) => Some(address),
        _ => None,
    }
}

fn vpn_dns_servers(config: &TunnelConfig) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for address in &config.dns_servers {
        match address {
            IpAddr::V4(_) => servers.push(*address),
            IpAddr::V6(_) => {
                tracing::warn!("ignoring IPv6 VPN DNS server: tunnel IPv6 is disabled");
            }
        }
    }
    servers
}

fn bypass_for(server_ip: Option<Ipv4Addr>, transport_addrs: &[IpAddr]) -> Vec<IpAddr> {
    let mut bypass = Vec::new();
    if let Some(address) = server_ip {
        bypass.push(IpAddr::V4(address));
    }
    for address in transport_addrs {
        if !bypass.contains(address) {
            bypass.push(*address);
        }
    }
    bypass
}

fn bypass_addresses(tunnel: Option<&TunnelState>) -> Vec<IpAddr> {
    tunnel
        .map(|tunnel| bypass_for(tunnel.server_ip, &tunnel.transport_addrs))
        .unwrap_or_default()
}

fn mark_degraded(state: &mut SessionState) {
    state.degraded = true;
    if let Some(tunnel) = state.tunnel.as_mut() {
        // VPN DNS is only reachable through the tunnel; without it those
        // queries must fail rather than leak to the direct network.
        tunnel.vpn_dns.clear();
    }
}

async fn rollback_applied_tunnel(net: &Net, state: &mut SessionState) {
    if let Some(applied) = state.applied.take()
        && let Err(error) = net.cleanup(&applied).await
    {
        tracing::warn!("failed to roll back tunnel network configuration: {error}");
        state.applied = Some(applied);
    }
}

fn build_kill_switch_plan(state: &SessionState) -> Result<NftPlan, String> {
    let now = Instant::now();
    let desired = desired_rule_ips(&state.cache, now);
    let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
    let bypass = bypass_addresses(state.tunnel.as_ref());
    build_nft_plan(
        &state.policy,
        &desired,
        &desired_ipv6,
        &state.cgroup_dirs,
        &bypass,
        true,
        None,
    )
}

fn rollback_takeover(state: &mut SessionState) {
    if state.dns_taken_over {
        match resolver::restore_system_resolv_conf() {
            Ok(_) => state.dns_taken_over = false,
            Err(error) => {
                tracing::warn!("failed to restore resolver after aborted takeover: {error}")
            }
        }
    }
    state.dns_listen_addr = None;
    state.tunnel = None;
    state.degraded = false;
    state.armed = false;
}

fn prune_cache(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    now: Instant,
) -> DnsCache {
    let mut result = DnsCache::default();
    for (name, association) in &cache.associations {
        if now < association.expires_at
            && source_matches(
                policy,
                transport_host,
                &association.source,
                association.priority,
                association.action,
            )
        {
            result
                .associations
                .insert(name.clone(), association.clone());
        }
    }
    result.addresses = cache
        .addresses
        .iter()
        .filter(|binding| {
            now <= binding.expires_at + ADDRESS_GRACE_PERIOD
                && source_matches(
                    policy,
                    transport_host,
                    &binding.source,
                    binding.priority,
                    binding.action,
                )
        })
        .cloned()
        .collect();
    result.ipv6_addresses = cache
        .ipv6_addresses
        .iter()
        .filter(|binding| {
            now <= binding.expires_at + ADDRESS_GRACE_PERIOD
                && source_matches(
                    policy,
                    transport_host,
                    &binding.source,
                    binding.priority,
                    binding.action,
                )
        })
        .cloned()
        .collect();
    result
}

/// Decide which rule path and source domain govern a DNS question.
/// `(source, priority, action, track)`; transport hostnames and inherited
/// CNAME associations are resolved before the policy is consulted.
fn route_decision(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    domain: &str,
    now: Instant,
) -> Option<(String, Option<u32>, RuleAction, bool)> {
    let normalized = policy::normalize_domain(domain)?;
    if transport_host.is_some_and(|host| host == normalized) {
        // Recording the transport hostname's CNAME links as direct keeps
        // alias targets on the direct path without adding any rule set.
        return Some((normalized, None, RuleAction::Direct, true));
    }
    let policy_match = policy.match_domain(&normalized);
    if let Some(association) = cache.associations.get(&normalized)
        && now < association.expires_at
    {
        let inherited_vpn = association.action == RuleAction::Vpn && association.priority.is_some();
        let transport_source = transport_host == Some(association.source.as_str());
        if inherited_vpn || transport_source || policy_match.is_none() {
            return Some((
                association.source.clone(),
                association.priority,
                association.action,
                true,
            ));
        }
    }
    match policy_match {
        Some((priority, action)) => Some((normalized, Some(priority), action, true)),
        None => Some((normalized, None, RuleAction::Direct, true)),
    }
}

/// Like [`route_decision`], but names that are not valid hostname patterns
/// (for example `_sip._tcp.example.com` or the root name) are still
/// forwarded to the direct resolver instead of failing the whole query.
fn route_decision_or_direct(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    domain: &str,
    now: Instant,
) -> (String, Option<u32>, RuleAction, bool) {
    route_decision(policy, cache, transport_host, domain, now).unwrap_or_else(|| {
        (
            domain.trim_end_matches('.').to_ascii_lowercase(),
            None,
            RuleAction::Direct,
            false,
        )
    })
}

/// Routing context for one DNS answer that is being recorded in the cache.
struct DnsAnswerRoute<'a> {
    source: &'a str,
    action: RuleAction,
    priority: Option<u32>,
    transport_host: Option<&'a str>,
}

fn apply_dns_answer(
    cache: &mut DnsCache,
    query: &str,
    route: DnsAnswerRoute<'_>,
    answer: &DnsAnswer,
    now: Instant,
) {
    prune_expired_cache(cache, now);
    let mut pending: Vec<(String, u32)> = vec![(query.to_owned(), u32::MAX)];
    let mut visited: BTreeSet<String> = BTreeSet::new();
    while let Some((owner, inherited_ttl)) = pending.pop() {
        if !visited.insert(owner.clone()) {
            continue;
        }
        for link in &answer.links {
            if link.owner != owner || link.ttl == 0 {
                continue;
            }
            let ttl = if inherited_ttl == u32::MAX {
                link.ttl
            } else {
                inherited_ttl.min(link.ttl)
            };
            insert_cname_association(
                cache,
                &link.target,
                CnameAssociation {
                    source: route.source.to_owned(),
                    priority: route.priority,
                    action: route.action,
                    expires_at: now + Duration::from_secs(u64::from(ttl)),
                },
                route.transport_host,
                now,
            );
            pending.push((link.target.clone(), ttl));
        }
    }
    for record in &answer.addresses {
        if record.ttl == 0 {
            continue;
        }
        let expires_at = now + Duration::from_secs(u64::from(record.ttl));
        if let Some(existing) = cache.addresses.iter_mut().find(|binding| {
            binding.owner == record.owner
                && binding.source == route.source
                && binding.priority == route.priority
                && binding.action == route.action
                && binding.address == record.address
        }) {
            existing.expires_at = expires_at;
        } else {
            cache.addresses.push(AddressBinding {
                owner: record.owner.clone(),
                source: route.source.to_owned(),
                priority: route.priority,
                action: route.action,
                address: record.address,
                expires_at,
            });
        }
    }
    for record in &answer.ipv6_addresses {
        if record.ttl == 0 {
            continue;
        }
        let expires_at = now + Duration::from_secs(u64::from(record.ttl));
        if let Some(existing) = cache.ipv6_addresses.iter_mut().find(|binding| {
            binding.owner == record.owner
                && binding.source == route.source
                && binding.priority == route.priority
                && binding.action == route.action
                && binding.address == record.address
        }) {
            existing.expires_at = expires_at;
        } else {
            cache.ipv6_addresses.push(Ipv6Binding {
                owner: record.owner.clone(),
                source: route.source.to_owned(),
                priority: route.priority,
                action: route.action,
                address: record.address,
                expires_at,
            });
        }
    }
    enforce_cache_bounds(cache);
}

/// Whether an association is stricter than the default Direct path and must
/// not be replaced by a Direct CNAME answer from another source.
fn association_is_protected(association: &CnameAssociation, transport_host: Option<&str>) -> bool {
    association.action == RuleAction::Vpn
        || transport_host.is_some_and(|host| host == association.source)
}

fn insert_cname_association(
    cache: &mut DnsCache,
    target: &str,
    association: CnameAssociation,
    transport_host: Option<&str>,
    now: Instant,
) {
    if let Some(existing) = cache.associations.get(target)
        && now < existing.expires_at
        && association_is_protected(existing, transport_host)
        && association.action != RuleAction::Vpn
    {
        // An unexpired VPN or transport host association is stricter than a
        // Direct association; never let a direct CNAME downgrade the target.
        return;
    }
    cache.associations.insert(target.to_owned(), association);
}

fn enforce_cache_bounds(cache: &mut DnsCache) {
    while cache.addresses.len() > MAX_CACHE_ENTRIES {
        let Some(index) = cache
            .addresses
            .iter()
            .enumerate()
            .min_by_key(|(_, binding)| binding.expires_at)
            .map(|(index, _)| index)
        else {
            break;
        };
        cache.addresses.remove(index);
    }
    while cache.ipv6_addresses.len() > MAX_CACHE_ENTRIES {
        let Some(index) = cache
            .ipv6_addresses
            .iter()
            .enumerate()
            .min_by_key(|(_, binding)| binding.expires_at)
            .map(|(index, _)| index)
        else {
            break;
        };
        cache.ipv6_addresses.remove(index);
    }
    while cache.associations.len() > MAX_CACHE_ENTRIES {
        let Some(key) = cache
            .associations
            .iter()
            .min_by_key(|(_, association)| association.expires_at)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        cache.associations.remove(&key);
    }
}

fn source_matches(
    policy: &Policy,
    transport_host: Option<&str>,
    source: &str,
    priority: Option<u32>,
    action: RuleAction,
) -> bool {
    if action == RuleAction::Direct
        && priority.is_none()
        && transport_host.is_some_and(|host| host == source)
    {
        // Transport hostnames bypass VPN rules by design, so their CNAME
        // aliases stay Direct even when a rule matches the transport host.
        return true;
    }
    match policy.match_domain(source) {
        Some((current_priority, current_action)) => {
            Some(current_priority) == priority && current_action == action
        }
        None => priority.is_none() && action == RuleAction::Direct,
    }
}

fn prune_expired_cache(cache: &mut DnsCache, now: Instant) -> bool {
    let before_associations = cache.associations.len();
    cache
        .associations
        .retain(|_, association| now < association.expires_at);
    let before_addresses = cache.addresses.len();
    cache
        .addresses
        .retain(|binding| now <= binding.expires_at + ADDRESS_GRACE_PERIOD);
    let before_ipv6 = cache.ipv6_addresses.len();
    cache
        .ipv6_addresses
        .retain(|binding| now <= binding.expires_at + ADDRESS_GRACE_PERIOD);
    before_associations != cache.associations.len()
        || before_addresses != cache.addresses.len()
        || before_ipv6 != cache.ipv6_addresses.len()
}

fn desired_rule_ips(cache: &DnsCache, now: Instant) -> BTreeMap<u32, BTreeSet<Ipv4Addr>> {
    let mut sets: BTreeMap<u32, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for binding in &cache.addresses {
        let Some(priority) = binding.priority else {
            continue;
        };
        if now > binding.expires_at + ADDRESS_GRACE_PERIOD {
            continue;
        }
        sets.entry(priority).or_default().insert(binding.address);
    }
    sets
}

fn desired_rule_ipv6(cache: &DnsCache, now: Instant) -> BTreeMap<u32, BTreeSet<Ipv6Addr>> {
    let mut sets: BTreeMap<u32, BTreeSet<Ipv6Addr>> = BTreeMap::new();
    for binding in &cache.ipv6_addresses {
        let Some(priority) = binding.priority else {
            continue;
        };
        if now > binding.expires_at + ADDRESS_GRACE_PERIOD {
            continue;
        }
        sets.entry(priority).or_default().insert(binding.address);
    }
    sets
}

fn build_nft_plan(
    policy: &Policy,
    rule_ips: &BTreeMap<u32, BTreeSet<Ipv4Addr>>,
    ipv6_rule_ips: &BTreeMap<u32, BTreeSet<Ipv6Addr>>,
    cgroup_dirs: &BTreeMap<u32, String>,
    bypass: &[IpAddr],
    kill_switch: bool,
    snat_source: Option<Ipv4Addr>,
) -> Result<NftPlan, String> {
    let mut rules = Vec::with_capacity(policy.compiled_rules().len());
    for rule in policy.compiled_rules() {
        let matcher = match &rule.matcher {
            CompiledMatch::Domain(_) => NftMatch::Ipv4Set {
                name: format!("r_{}", rule.priority),
                addresses: rule_ips.get(&rule.priority).cloned().unwrap_or_default(),
            },
            CompiledMatch::App(_) => {
                let name = cgroup_dirs.get(&rule.priority).ok_or_else(|| {
                    format!(
                        "cgroup for app rule priority {} is not prepared",
                        rule.priority
                    )
                })?;
                NftMatch::Cgroup {
                    path: format!("{}/{name}", cgroup::CGROUP_ROOT_NAME),
                }
            }
        };
        rules.push(NftRule {
            priority: rule.priority,
            action: rule.action,
            matcher,
        });
        if matches!(rule.matcher, CompiledMatch::Domain(_)) {
            rules.push(NftRule {
                priority: rule.priority,
                action: rule.action,
                matcher: NftMatch::Ipv6Set {
                    name: format!("r6_{}", rule.priority),
                    addresses: ipv6_rule_ips
                        .get(&rule.priority)
                        .cloned()
                        .unwrap_or_default(),
                },
            });
        }
    }
    Ok(NftPlan {
        rules,
        bypass: bypass.to_vec(),
        kill_switch,
        snat_source,
    })
}

fn ensure_cgroups(
    state: &mut SessionState,
    cgroups: &CgroupManager,
    policy: &Policy,
    old_dirs: &BTreeMap<u32, String>,
) -> Result<BTreeMap<u32, String>, String> {
    let app_rules: Vec<&CompiledRule> = policy
        .compiled_rules()
        .iter()
        .filter(|rule| matches!(rule.matcher, CompiledMatch::App(_)))
        .collect();
    if app_rules.is_empty() {
        return Ok(BTreeMap::new());
    }
    cgroup::check_cgroup_v2()?;
    if state.cgroup_generation.is_none() {
        state.cgroup_generation = Some(new_cgroup_generation());
    }
    let generation = state
        .cgroup_generation
        .as_deref()
        .expect("cgroup generation was set above");
    let mut dirs = BTreeMap::new();
    let mut created: Vec<String> = Vec::new();
    for rule in app_rules {
        let priority = rule.priority;
        let base = format!("{generation}_p{priority}_{}", app_rule_hash(&rule.matcher));
        let mut name = base.clone();
        let mut suffix = 1u32;
        while !old_dirs.values().any(|existing| existing == &name)
            && cgroups.rule_cgroup_exists(&name)
        {
            suffix += 1;
            name = format!("{base}_{suffix}");
        }
        if let Err(error) = cgroups.create_rule_cgroup(&name) {
            for name in &created {
                if let Err(remove_error) = remove_cgroup_for_cleanup(cgroups, name) {
                    tracing::warn!(
                        cgroup = %name,
                        "failed to roll back cgroup after error: {remove_error}"
                    );
                    state.pending_cgroup_cleanup.insert(name.clone());
                }
            }
            return Err(error);
        }
        if !old_dirs.values().any(|existing| existing == &name) {
            created.push(name.clone());
        }
        dirs.insert(priority, name);
    }
    Ok(dirs)
}

fn app_rule_hash(matcher: &CompiledMatch) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    match matcher {
        CompiledMatch::App(AppPattern::Name(name)) => {
            0u8.hash(&mut hasher);
            name.hash(&mut hasher);
        }
        CompiledMatch::App(AppPattern::Path(path)) => {
            1u8.hash(&mut hasher);
            path.hash(&mut hasher);
        }
        CompiledMatch::App(AppPattern::Flatpak(app_id)) => {
            2u8.hash(&mut hasher);
            app_id.hash(&mut hasher);
        }
        CompiledMatch::Domain(_) => 3u8.hash(&mut hasher),
    }
    format!("{:016x}", hasher.finish())
}

fn rollback_new_cgroups(
    cgroups: &CgroupManager,
    old_dirs: &BTreeMap<u32, String>,
    new_dirs: &BTreeMap<u32, String>,
) -> Vec<String> {
    let mut failures = Vec::new();
    for name in new_dirs.values() {
        if old_dirs.values().any(|existing| existing == name) {
            continue;
        }
        if let Err(error) = remove_cgroup_for_cleanup(cgroups, name) {
            tracing::warn!(cgroup = %name, "failed to roll back cgroup: {error}");
            failures.push(name.clone());
        }
    }
    failures
}

fn remove_unused_cgroups(
    cgroups: &CgroupManager,
    old_dirs: &BTreeMap<u32, String>,
    new_dirs: &BTreeMap<u32, String>,
) -> Vec<String> {
    let mut failures = Vec::new();
    for name in old_dirs.values() {
        if new_dirs.values().any(|existing| existing == name) {
            continue;
        }
        if let Err(error) = remove_cgroup_for_cleanup(cgroups, name) {
            tracing::warn!(cgroup = %name, "failed to remove unused cgroup: {error}");
            failures.push(name.clone());
        }
    }
    failures
}

fn remove_cgroup_for_cleanup(cgroups: &CgroupManager, name: &str) -> Result<(), String> {
    match cgroups.remove(name) {
        Ok(RemoveOutcome::Removed) => Ok(()),
        Ok(RemoveOutcome::Busy) => Err("cgroup still contains processes".into()),
        Err(error) => Err(error),
    }
}

fn record_cgroup_cleanup_failures(state: &mut SessionState, failures: Vec<String>) {
    for name in failures {
        state.pending_cgroup_cleanup.insert(name);
    }
}

fn with_cleanup_failures(message: String, failures: Vec<String>) -> String {
    if failures.is_empty() {
        message
    } else {
        format!(
            "{message}; cgroup cleanup failed for: {}",
            failures.join(", ")
        )
    }
}

fn retry_pending_cgroup_cleanup(state: &mut SessionState, cgroups: &CgroupManager) {
    let pending = std::mem::take(&mut state.pending_cgroup_cleanup);
    for name in pending {
        if let Err(error) = remove_cgroup_for_cleanup(cgroups, &name) {
            tracing::warn!(cgroup = %name, "failed to clean up cgroup; will retry: {error}");
            state.pending_cgroup_cleanup.insert(name);
        }
    }
}

/// Retry removing busy cgroups without delaying daemon shutdown. The task is
/// detached; names carry a per-session generation so it cannot race a later
/// session reusing a different generation.
fn spawn_cgroup_cleanup_retry(root: PathBuf, names: Vec<String>) {
    tokio::spawn(async move {
        let cgroups = CgroupManager::with_root(root);
        let mut remaining = names;
        let mut delay = Duration::from_millis(250);
        loop {
            let mut still_busy = Vec::new();
            for name in remaining {
                match cgroups.remove(&name) {
                    Ok(RemoveOutcome::Removed) => {}
                    Ok(RemoveOutcome::Busy) => still_busy.push(name),
                    Err(error) => {
                        tracing::warn!(
                            cgroup = %name,
                            "failed to clean up cgroup; will retry: {error}"
                        );
                        still_busy.push(name);
                    }
                }
            }
            if still_busy.is_empty() {
                break;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(30));
            remaining = still_busy;
        }
    });
}

fn new_cgroup_generation() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("g{millis}_{}_{counter}", std::process::id())
}

#[cfg(test)]
mod tests {
    use splitun_protocol::{Rule, RuleMatch};

    use super::*;
    use crate::dns::{AddressRecord, Ipv6Record, LinkRecord};

    fn policy(action: RuleAction) -> Policy {
        policy_with_priority(action, 10)
    }

    fn policy_with_priority(action: RuleAction, priority: u32) -> Policy {
        Policy::new(&[Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action,
            priority,
            enabled: true,
        }])
        .unwrap()
    }

    fn empty_ipv6() -> BTreeMap<u32, BTreeSet<Ipv6Addr>> {
        BTreeMap::new()
    }

    fn a_record(owner: &str, address: Ipv4Addr, ttl: u32) -> AddressRecord {
        AddressRecord {
            owner: owner.into(),
            address,
            ttl,
        }
    }

    fn link(owner: &str, target: &str, ttl: u32) -> LinkRecord {
        LinkRecord {
            owner: owner.into(),
            target: target.into(),
            ttl,
        }
    }

    fn answer_with(links: Vec<LinkRecord>, addresses: Vec<AddressRecord>) -> DnsAnswer {
        DnsAnswer {
            links,
            addresses,
            ..DnsAnswer::default()
        }
    }

    fn answer_route<'a>(
        source: &'a str,
        action: RuleAction,
        priority: Option<u32>,
    ) -> DnsAnswerRoute<'a> {
        DnsAnswerRoute {
            source,
            action,
            priority,
            transport_host: None,
        }
    }

    #[test]
    fn desired_rule_ip_sets_are_grouped_by_binding_priority() {
        let now = Instant::now();
        let cache = DnsCache {
            addresses: vec![
                AddressBinding {
                    owner: "www.example.com".into(),
                    source: "www.example.com".into(),
                    priority: Some(10),
                    action: RuleAction::Vpn,
                    address: Ipv4Addr::new(192, 0, 2, 1),
                    expires_at: now + Duration::from_secs(60),
                },
                AddressBinding {
                    owner: "default.example.com".into(),
                    source: "default.example.com".into(),
                    priority: None,
                    action: RuleAction::Direct,
                    address: Ipv4Addr::new(192, 0, 2, 2),
                    expires_at: now + Duration::from_secs(60),
                },
            ],
            ..DnsCache::default()
        };
        assert_eq!(
            desired_rule_ips(&cache, now),
            BTreeMap::from([(10, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]))])
        );
    }

    #[test]
    fn cname_targets_inherit_the_original_rule_and_path() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                vec![link("www.example.com", "cdn.other.test", 60)],
                vec![a_record("cdn.other.test", Ipv4Addr::new(192, 0, 2, 7), 30)],
            ),
            now,
        );
        assert_eq!(
            desired_rule_ips(&cache, now),
            BTreeMap::from([(10, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 7)]))])
        );
        let (source, priority, action, track) =
            route_decision(&policy, &cache, None, "cdn.other.test", now).unwrap();
        assert_eq!(source, "www.example.com");
        assert_eq!(priority, Some(10));
        assert_eq!(action, RuleAction::Vpn);
        assert!(track);
        let later = now + Duration::from_secs(61);
        let (_, priority, action, _) =
            route_decision(&policy, &cache, None, "cdn.other.test", later).unwrap();
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
    }

    #[test]
    fn ttl_expiry_keeps_addresses_during_grace_then_prunes() {
        let now = Instant::now();
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                Vec::new(),
                vec![a_record("www.example.com", Ipv4Addr::new(192, 0, 2, 1), 10)],
            ),
            now,
        );
        let after_ttl = now + Duration::from_secs(20);
        assert!(
            desired_rule_ips(&cache, after_ttl)
                .get(&10)
                .is_some_and(|set| set.contains(&Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert!(!prune_expired_cache(&mut cache, after_ttl));
        let after_grace = now + Duration::from_secs(10 + 61);
        assert!(desired_rule_ips(&cache, after_grace).is_empty());
        assert!(prune_expired_cache(&mut cache, after_grace));
        assert!(cache.addresses.is_empty());
    }

    #[test]
    fn empty_answers_do_not_clear_existing_bindings() {
        let now = Instant::now();
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                Vec::new(),
                vec![a_record("www.example.com", Ipv4Addr::new(192, 0, 2, 1), 60)],
            ),
            now,
        );
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &DnsAnswer::default(),
            now + Duration::from_secs(5),
        );
        assert_eq!(
            desired_rule_ips(&cache, now + Duration::from_secs(5)),
            BTreeMap::from([(10, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]))])
        );
    }

    #[test]
    fn https_svcb_hints_feed_the_ipv4_and_ipv6_drop_sets() {
        let now = Instant::now();
        let answer = DnsAnswer {
            addresses: vec![a_record("svc.example.com", Ipv4Addr::new(192, 0, 2, 9), 60)],
            ipv6_addresses: vec![Ipv6Record {
                owner: "svc.example.com".into(),
                address: "2001:db8::9".parse().unwrap(),
                ttl: 60,
            }],
            links: Vec::new(),
        };
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "svc.example.com",
            answer_route("svc.example.com", RuleAction::Vpn, Some(20)),
            &answer,
            now,
        );
        assert_eq!(
            desired_rule_ips(&cache, now),
            BTreeMap::from([(20, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 9)]))])
        );
        assert_eq!(
            desired_rule_ipv6(&cache, now),
            BTreeMap::from([(
                20,
                BTreeSet::from(["2001:db8::9".parse::<Ipv6Addr>().unwrap()])
            )])
        );
    }

    #[test]
    fn rule_change_prunes_bindings_and_associations_from_the_other_path() {
        let now = Instant::now();
        let old = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                vec![link("www.example.com", "cdn.other.test", 60)],
                vec![a_record("www.example.com", Ipv4Addr::new(192, 0, 2, 1), 60)],
            ),
            now,
        );
        let kept = prune_cache(&old, &cache, None, now);
        assert_eq!(kept.addresses.len(), 1);
        assert!(kept.associations.contains_key("cdn.other.test"));

        let new = policy(RuleAction::Direct);
        let pruned = prune_cache(&new, &cache, None, now);
        assert!(pruned.addresses.is_empty());
        assert!(pruned.associations.is_empty());
        assert!(desired_rule_ips(&pruned, now).is_empty());
    }

    #[test]
    fn transport_hostname_bypasses_vpn_rules() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let cache = DnsCache::default();
        let (_, priority, action, track) = route_decision(
            &policy,
            &cache,
            Some("vpn.example.com"),
            "vpn.example.com",
            now,
        )
        .unwrap();
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
        assert!(track);
    }

    #[test]
    fn nft_plan_uses_app_rule_cgroup_and_domain_rule_set() {
        let policy = Policy::new(&[
            Rule {
                match_rule: RuleMatch::Domain {
                    pattern: "^.+\\.example\\.com$".into(),
                },
                action: RuleAction::Vpn,
                priority: 20,
                enabled: true,
            },
            Rule {
                match_rule: RuleMatch::App {
                    pattern: "curl".into(),
                },
                action: RuleAction::Direct,
                priority: 10,
                enabled: true,
            },
        ])
        .unwrap();
        let sets = BTreeMap::from([(20, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]))]);
        let cgroups = BTreeMap::from([(10, "g1_p10".to_string())]);
        let plan =
            build_nft_plan(&policy, &sets, &empty_ipv6(), &cgroups, &[], false, None).unwrap();
        assert_eq!(plan.rules.len(), 3);
        assert_eq!(plan.rules[0].priority, 10);
        assert_eq!(
            plan.rules[0].matcher,
            NftMatch::Cgroup {
                path: "splitun/g1_p10".into()
            }
        );
        assert_eq!(
            plan.rules[1].matcher,
            NftMatch::Ipv4Set {
                name: "r_20".into(),
                addresses: BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]),
            }
        );
        assert_eq!(
            plan.rules[2].matcher,
            NftMatch::Ipv6Set {
                name: "r6_20".into(),
                addresses: BTreeSet::new(),
            }
        );
    }

    #[test]
    fn nft_plan_carries_the_tunnel_source_for_marked_traffic() {
        let source = Ipv4Addr::new(10, 21, 117, 29);
        let plan = build_nft_plan(
            &Policy::default(),
            &BTreeMap::new(),
            &empty_ipv6(),
            &BTreeMap::new(),
            &[],
            false,
            Some(source),
        )
        .unwrap();
        assert_eq!(plan.snat_source, Some(source));
    }

    #[test]
    fn kill_switch_plan_is_marked_and_keeps_ipv6_drop() {
        let policy = Policy::new(&[Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }])
        .unwrap();
        let plan = build_nft_plan(
            &policy,
            &BTreeMap::new(),
            &empty_ipv6(),
            &BTreeMap::new(),
            &[],
            true,
            None,
        )
        .unwrap();
        assert!(plan.kill_switch);
        let script = net::render_nft_ruleset(&plan);
        assert!(
            script.contains("ip daddr @r_10 meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(
            script.contains("ip6 daddr @r6_10 meta mark != 0x54 drop"),
            "{script}"
        );
    }

    #[test]
    fn nft_plan_fails_when_app_rule_has_no_cgroup() {
        let policy = Policy::new(&[Rule {
            match_rule: RuleMatch::App {
                pattern: "curl".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }])
        .unwrap();
        let error = build_nft_plan(
            &policy,
            &BTreeMap::new(),
            &empty_ipv6(),
            &BTreeMap::new(),
            &[],
            false,
            None,
        )
        .unwrap_err();
        assert!(error.contains("priority 10"), "{error}");
    }

    #[test]
    fn direct_cname_cannot_override_an_explicit_vpn_rule() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "evil.example",
            answer_route("evil.example", RuleAction::Direct, None),
            &answer_with(
                vec![link("evil.example", "www.example.com", 60)],
                Vec::new(),
            ),
            now,
        );
        let (_, priority, action, _) =
            route_decision(&policy, &cache, None, "www.example.com", now).unwrap();
        assert_eq!(priority, Some(10));
        assert_eq!(action, RuleAction::Vpn);
    }

    #[test]
    fn direct_cname_cannot_downgrade_an_inherited_vpn_association() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        // A VPN-rule domain establishes the CNAME target association.
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                vec![link("www.example.com", "cdn.other.test", 60)],
                Vec::new(),
            ),
            now,
        );
        // A direct answer for an attacker-controlled name must not replace it.
        apply_dns_answer(
            &mut cache,
            "evil.direct",
            answer_route("evil.direct", RuleAction::Direct, None),
            &answer_with(vec![link("evil.direct", "cdn.other.test", 300)], Vec::new()),
            now + Duration::from_secs(1),
        );
        let checked_at = now + Duration::from_secs(1);
        let (source, priority, action, track) =
            route_decision(&policy, &cache, None, "cdn.other.test", checked_at).unwrap();
        assert_eq!(source, "www.example.com");
        assert_eq!(priority, Some(10));
        assert_eq!(action, RuleAction::Vpn);
        assert!(track);
        let kept = prune_cache(&policy, &cache, None, checked_at);
        assert!(kept.associations.contains_key("cdn.other.test"));
    }

    #[test]
    fn transport_cname_association_is_not_downgraded_or_pruned() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let transport_host = Some("vpn.example.com");
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "vpn.example.com",
            DnsAnswerRoute {
                source: "vpn.example.com",
                action: RuleAction::Direct,
                priority: None,
                transport_host,
            },
            &answer_with(
                vec![link("vpn.example.com", "transport.other.test", 60)],
                Vec::new(),
            ),
            now,
        );
        apply_dns_answer(
            &mut cache,
            "evil.direct",
            DnsAnswerRoute {
                source: "evil.direct",
                action: RuleAction::Direct,
                priority: None,
                transport_host,
            },
            &answer_with(
                vec![link("evil.direct", "transport.other.test", 300)],
                Vec::new(),
            ),
            now + Duration::from_secs(1),
        );
        let checked_at = now + Duration::from_secs(1);
        let (source, priority, action, track) = route_decision(
            &policy,
            &cache,
            transport_host,
            "transport.other.test",
            checked_at,
        )
        .unwrap();
        assert_eq!(source, "vpn.example.com");
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
        assert!(track);
        let kept = prune_cache(&policy, &cache, transport_host, checked_at);
        assert!(kept.associations.contains_key("transport.other.test"));
    }

    #[test]
    fn non_hostname_dns_queries_are_forwarded_directly() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let cache = DnsCache::default();
        let (_, priority, action, track) =
            route_decision_or_direct(&policy, &cache, None, "_sip._tcp.example.com.", now);
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
        assert!(!track);
        assert!(route_decision(&policy, &cache, None, "_sip._tcp.example.com", now).is_none());
    }

    #[tokio::test]
    async fn dns_route_is_not_blocked_by_the_apply_lock() {
        let net = Net::new(tokio::runtime::Handle::current()).unwrap();
        let session = NetworkSession::new(net, policy(RuleAction::Vpn), None);
        {
            let mut state = session.inner.lock().await;
            state.tunnel = Some(TunnelState {
                vpn_dns: vec!["10.0.0.1".parse().unwrap()],
                direct_dns: vec!["192.0.2.53".parse().unwrap()],
                server_ip: None,
                transport_addrs: Vec::new(),
            });
        }
        let _apply = session.write_lock.lock().await;
        let route =
            tokio::time::timeout(Duration::from_secs(1), session.dns_route("www.example.com"))
                .await
                .expect("dns_route waited for the apply lock")
                .expect("route");
        assert_eq!(route.action, RuleAction::Vpn);
    }

    #[tokio::test]
    async fn dns_learning_waits_for_the_apply_lock() {
        let net = Net::new(tokio::runtime::Handle::current()).unwrap();
        let session = Arc::new(NetworkSession::new(net, policy(RuleAction::Vpn), None));
        {
            let mut state = session.inner.lock().await;
            state.tunnel = Some(TunnelState {
                vpn_dns: vec!["10.0.0.1".parse().unwrap()],
                direct_dns: vec!["192.0.2.53".parse().unwrap()],
                server_ip: None,
                transport_addrs: Vec::new(),
            });
        }
        let apply = session.write_lock.lock().await;
        let worker = Arc::clone(&session);
        let mut task = tokio::spawn(async move {
            let answer = DnsAnswer::default();
            worker
                .record_dns_answer(
                    "www.example.com",
                    RuleAction::Vpn,
                    Some(10),
                    "www.example.com",
                    &answer,
                )
                .await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut task)
                .await
                .is_err()
        );
        drop(apply);
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("record timed out")
            .expect("task panicked");
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn join_app_without_tunnel_is_an_error() {
        let net = Net::new(tokio::runtime::Handle::current()).unwrap();
        let session = NetworkSession::new(net, Policy::default(), None);
        let error = session
            .join_app(std::process::id() as i32, "/usr/bin/curl", None)
            .await
            .unwrap_err();
        assert!(error.contains("not active"), "{error}");
    }
}
