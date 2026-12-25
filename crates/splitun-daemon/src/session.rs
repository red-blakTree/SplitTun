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

mod cache;
mod listeners;
mod plan;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::rr::RecordType;
use splitun_openconnect::TunnelConfig;
use splitun_protocol::{DnsEntry, DnsStatus, RuleAction};
use tokio::task::JoinHandle;

use crate::dns::{self, DnsAnswer, DnsRoute};
use crate::net::{self, AppliedTunnel, Net};
use crate::policy::{self, Policy};
use crate::resolver;

use cache::{
    ADDRESS_GRACE_PERIOD, DnsAnswerRoute, DnsCache, apply_dns_answer, desired_rule_ips,
    desired_rule_ipv6, merged_route_decision, prune_cache, prune_expired_cache,
};
use listeners::{
    OriginListener, build_origin_listeners, install_origin_listeners,
    remove_stale_origin_listeners, stop_origin_listeners,
};
use plan::{
    PlanInputs, build_kill_switch_plan, build_nft_plan, dns_plan_for, dns_plan_for_state,
    origin_addresses,
};
const PRE_RESOLVE_INTERVAL: Duration = Duration::from_secs(60);
const RESOLVER_RECHECK_INTERVAL: Duration = Duration::from_secs(2);
const CACHE_PRUNE_INTERVAL: Duration = Duration::from_secs(5);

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
    /// Per-app DNS listeners keyed by app rule priority.
    dns_origin_listeners: BTreeMap<u32, OriginListener>,
    resolver_task: Option<JoinHandle<()>>,
    cache_task: Option<JoinHandle<()>>,
    pre_resolve_task: Option<JoinHandle<()>>,
    one_shot_tasks: Vec<JoinHandle<()>>,
    cgroup_dirs: BTreeMap<u32, String>,
}

pub struct NetworkSession {
    net: Net,
    /// Serializes writers and keeps nftables applications in order. Lock
    /// order is `write_lock` before `inner`; readers take only `inner`.
    write_lock: tokio::sync::Mutex<()>,
    inner: tokio::sync::Mutex<SessionState>,
    dns_snapshot: std::sync::Mutex<DnsStatus>,
}

impl NetworkSession {
    pub fn new(
        net: Net,
        policy: Policy,
        transport_host: Option<String>,
        cgroup_dirs: BTreeMap<u32, String>,
    ) -> Self {
        Self {
            net,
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
                dns_origin_listeners: BTreeMap::new(),
                resolver_task: None,
                cache_task: None,
                pre_resolve_task: None,
                one_shot_tasks: Vec::new(),
                cgroup_dirs,
            }),
        }
    }

    /// Arm the kill switch before authentication starts: bind and take over
    /// local DNS, bind per-app DNS listeners and install nftables rules that
    /// drop VPN-rule traffic until the tunnel is ready.
    pub async fn arm(self: &Arc<Self>) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        if state.armed {
            return Ok(());
        }
        if state.tunnel.is_some() || state.applied.is_some() {
            return Err("network session is already active".into());
        }
        let policy = state.policy.clone();
        let (udp, tcp, listen_addr) = dns::bind_listeners().await?;
        let dns_listen_addr = udp.local_addr().ok();
        // Bind the per-app DNS listeners before taking over the resolver so a
        // failure leaves the system untouched.
        let origin_bindings =
            build_origin_listeners(&policy, &BTreeMap::new(), dns::DNS_LISTEN_PORT).await?;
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

        let now = Instant::now();
        let desired = desired_rule_ips(&state.cache, now);
        let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
        let new_addresses: BTreeMap<u32, Ipv4Addr> = origin_bindings
            .iter()
            .map(|binding| (binding.priority, binding.address))
            .collect();
        let dns_plan = dns_plan_for(state.dns_listen_addr, &state.cgroup_dirs, &new_addresses);
        let bypass = bypass_addresses(state.tunnel.as_ref());
        let plan = match build_nft_plan(PlanInputs {
            policy: &policy,
            rule_ips: &desired,
            ipv6_rule_ips: &desired_ipv6,
            cgroup_dirs: &state.cgroup_dirs,
            bypass: &bypass,
            kill_switch: true,
            snat_source: None,
            snat_source_v6: None,
            dns: dns_plan.as_ref(),
        }) {
            Ok(plan) => plan,
            Err(error) => {
                rollback_takeover(&mut state);
                return Err(error);
            }
        };
        drop(state);
        if let Err(error) = net::apply_nft(&plan).await {
            let mut state = self.inner.lock().await;
            rollback_takeover(&mut state);
            return Err(error);
        }
        let mut state = self.inner.lock().await;
        state.rule_ips = desired;
        state.rule_ipv6 = desired_ipv6;
        state.nft_installed = true;

        let udp_task = tokio::spawn(dns::serve_udp(udp, Arc::clone(self), None));
        state.dns_tasks.push(udp_task);
        let tcp_task = tokio::spawn(dns::serve_tcp(tcp, Arc::clone(self), None));
        state.dns_tasks.push(tcp_task);
        install_origin_listeners(self, &mut state.dns_origin_listeners, origin_bindings);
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

        let ipv6_available = ipv6_path_available(&state);
        let vpn_dns = vpn_dns_servers(&config, ipv6_available);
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
        let dns_plan = dns_plan_for_state(&state);
        let plan = match build_nft_plan(PlanInputs {
            policy: &policy,
            rule_ips: &desired,
            ipv6_rule_ips: &desired_ipv6,
            cgroup_dirs: &state.cgroup_dirs,
            bypass: &bypass_for(server_ip, &transport_addrs),
            kill_switch: false,
            snat_source: state.applied.as_ref().map(AppliedTunnel::address),
            snat_source_v6: state.applied.as_ref().and_then(AppliedTunnel::ipv6_address),
            dns: dns_plan.as_ref(),
        }) {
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
        if state.policy.has_vpn_rules() && vpn_dns.is_empty() {
            tracing::warn!(
                "VPN rules exist but the server provided no usable IPv4 DNS server; \
                 VPN-matched names will fail to resolve"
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
        // Install the drop rules before tearing down the previous tunnel: the
        // old IPv4/IPv6 policy rules and routes must not disappear while the
        // previous ruleset still marks VPN traffic toward the main table.
        let kill_plan = build_kill_switch_plan(&state)?;
        mark_degraded(&mut state);
        drop(state);
        net::apply_nft(&kill_plan).await?;
        let mut state = self.inner.lock().await;
        state.nft_installed = true;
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

        let ipv6_available = ipv6_path_available(&state);
        let vpn_dns = vpn_dns_servers(&config, ipv6_available);
        let server_ip = server_ipv4(&config);
        let policy = state.policy.clone();
        let now = Instant::now();
        let desired = desired_rule_ips(&state.cache, now);
        let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
        let transport_addrs = config.transport_addrs.clone();
        let dns_plan = dns_plan_for_state(&state);
        let plan = match build_nft_plan(PlanInputs {
            policy: &policy,
            rule_ips: &desired,
            ipv6_rule_ips: &desired_ipv6,
            cgroup_dirs: &state.cgroup_dirs,
            bypass: &bypass_for(server_ip, &transport_addrs),
            kill_switch: false,
            snat_source: state.applied.as_ref().map(AppliedTunnel::address),
            snat_source_v6: state.applied.as_ref().and_then(AppliedTunnel::ipv6_address),
            dns: dns_plan.as_ref(),
        }) {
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
        let dns_plan = dns_plan_for_state(&state);
        let plan = build_nft_plan(PlanInputs {
            policy: &state.policy,
            rule_ips: &desired,
            ipv6_rule_ips: &desired_ipv6,
            cgroup_dirs: &state.cgroup_dirs,
            bypass: &bypass,
            kill_switch: true,
            snat_source: None,
            snat_source_v6: None,
            dns: dns_plan.as_ref(),
        })?;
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
    /// `cgroup_dirs` is the daemon-level placement snapshot for this policy.
    pub async fn set_rules(
        self: &Arc<Self>,
        policy: Policy,
        cgroup_dirs: BTreeMap<u32, String>,
    ) -> Result<(), String> {
        let _write = self.write_lock.lock().await;
        let mut state = self.inner.lock().await;
        let now = Instant::now();
        let new_cache = prune_cache(&policy, &state.cache, state.transport_host.as_deref(), now);
        let desired = desired_rule_ips(&new_cache, now);
        let desired_ipv6 = desired_rule_ipv6(&new_cache, now);
        if state.tunnel.is_some() {
            let existing = origin_addresses(&state);
            let origin_bindings =
                build_origin_listeners(&policy, &existing, dns::DNS_LISTEN_PORT).await?;
            let new_addresses: BTreeMap<u32, Ipv4Addr> = origin_bindings
                .iter()
                .map(|binding| (binding.priority, binding.address))
                .collect();
            let dns_plan = dns_plan_for(state.dns_listen_addr, &cgroup_dirs, &new_addresses);
            let bypass = bypass_addresses(state.tunnel.as_ref());
            let plan = build_nft_plan(PlanInputs {
                policy: &policy,
                rule_ips: &desired,
                ipv6_rule_ips: &desired_ipv6,
                cgroup_dirs: &cgroup_dirs,
                bypass: &bypass,
                kill_switch: state.degraded,
                snat_source: state.applied.as_ref().map(AppliedTunnel::address),
                snat_source_v6: state.applied.as_ref().and_then(AppliedTunnel::ipv6_address),
                dns: dns_plan.as_ref(),
            })?;
            drop(state);
            net::apply_nft(&plan).await?;
            state = self.inner.lock().await;
            state.rule_ips = desired;
            state.rule_ipv6 = desired_ipv6;
            state.nft_installed = true;
            install_origin_listeners(self, &mut state.dns_origin_listeners, origin_bindings);
            let keep: BTreeSet<u32> = new_addresses.keys().copied().collect();
            remove_stale_origin_listeners(&mut state.dns_origin_listeners, &keep).await;
        } else {
            state.rule_ips.clear();
            state.rule_ipv6.clear();
        }
        state.cgroup_dirs = cgroup_dirs;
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
        Ok(())
    }

    /// Whether the session currently has nftables rules installed.
    pub async fn kill_switch_armed(&self) -> bool {
        let state = self.inner.lock().await;
        state.armed && state.nft_installed
    }

    /// Read the rule action and upstream list for a DNS question.
    pub async fn dns_route(&self, domain: &str, origin: Option<u32>) -> Option<DnsRoute> {
        let state = self.inner.lock().await;
        let tunnel = state.tunnel.as_ref()?;
        let transport_addrs = tunnel.transport_addrs.clone();
        let now = Instant::now();
        let decision = merged_route_decision(
            &state.policy,
            &state.cache,
            state.transport_host.as_deref(),
            domain,
            origin,
            now,
        );
        let action = decision.action;
        let upstreams = match action {
            RuleAction::Vpn => tunnel.vpn_dns.clone(),
            RuleAction::Direct => tunnel.direct_dns.clone(),
        };
        Some(DnsRoute {
            action,
            upstreams,
            transport_addrs,
            priority: decision.priority,
            source: decision.source,
            track: decision.track,
            ipv6_tunnel: ipv6_path_available(&state),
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
            let dns_plan = dns_plan_for_state(&state);
            let bypass = bypass_addresses(state.tunnel.as_ref());
            let plan = build_nft_plan(PlanInputs {
                policy: &state.policy,
                rule_ips: &desired,
                ipv6_rule_ips: &desired_ipv6,
                cgroup_dirs: &state.cgroup_dirs,
                bypass: &bypass,
                kill_switch: state.degraded,
                snat_source: state.applied.as_ref().map(AppliedTunnel::address),
                snat_source_v6: state.applied.as_ref().and_then(AppliedTunnel::ipv6_address),
                dns: dns_plan.as_ref(),
            })?;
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
        stop_origin_listeners(std::mem::take(&mut state.dns_origin_listeners)).await;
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
            let dns_plan = dns_plan_for_state(&state);
            let bypass = bypass_addresses(state.tunnel.as_ref());
            let plan = build_nft_plan(PlanInputs {
                policy: &state.policy,
                rule_ips: &desired,
                ipv6_rule_ips: &desired_ipv6,
                cgroup_dirs: &state.cgroup_dirs,
                bypass: &bypass,
                kill_switch: state.degraded,
                snat_source: state.applied.as_ref().map(AppliedTunnel::address),
                snat_source_v6: state.applied.as_ref().and_then(AppliedTunnel::ipv6_address),
                dns: dns_plan.as_ref(),
            })?;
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
        let (domains, servers, transport_addrs, transport_host, ipv6_available) = {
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
                ipv6_path_available(&state),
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
            for query_type in [RecordType::A, RecordType::AAAA] {
                if query_type == RecordType::AAAA && !ipv6_available {
                    continue;
                }
                match dns::resolve_answer(&domain, query_type, &marked_servers).await {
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

fn ipv6_path_available(state: &SessionState) -> bool {
    state
        .applied
        .as_ref()
        .and_then(AppliedTunnel::ipv6_address)
        .is_some()
}

fn vpn_dns_servers(config: &TunnelConfig, ipv6_available: bool) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for address in &config.dns_servers {
        match address {
            IpAddr::V4(_) => servers.push(*address),
            IpAddr::V6(_) if ipv6_available => servers.push(*address),
            IpAddr::V6(_) => {
                tracing::warn!("ignoring IPv6 VPN DNS server: the tunnel has no IPv6 path");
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
    state.dns_origin_listeners.clear();
    state.tunnel = None;
    state.degraded = false;
    state.armed = false;
}

#[cfg(test)]
mod tests {
    use splitun_protocol::{Rule, RuleMatch};

    use super::cache::route_decision_or_direct;
    use super::*;
    use crate::dns::DnsAnswer;

    fn policy(action: RuleAction) -> Policy {
        Policy::new(&[Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action,
            priority: 10,
            enabled: true,
        }])
        .unwrap()
    }

    #[tokio::test]
    async fn dns_route_is_not_blocked_by_the_apply_lock() {
        let net = Net::new(tokio::runtime::Handle::current()).unwrap();
        let session = NetworkSession::new(net, policy(RuleAction::Vpn), None, BTreeMap::new());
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
        let route = tokio::time::timeout(
            Duration::from_secs(1),
            session.dns_route("www.example.com", None),
        )
        .await
        .expect("dns_route waited for the apply lock")
        .expect("route");
        assert_eq!(route.action, RuleAction::Vpn);
    }

    #[tokio::test]
    async fn dns_learning_waits_for_the_apply_lock() {
        let net = Net::new(tokio::runtime::Handle::current()).unwrap();
        let session = Arc::new(NetworkSession::new(
            net,
            policy(RuleAction::Vpn),
            None,
            BTreeMap::new(),
        ));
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
    async fn dns_route_without_origin_matches_route_decision() {
        let net = Net::new(tokio::runtime::Handle::current()).unwrap();
        let policy = policy(RuleAction::Vpn);
        let session = NetworkSession::new(net, policy.clone(), None, BTreeMap::new());
        {
            let mut state = session.inner.lock().await;
            state.tunnel = Some(TunnelState {
                vpn_dns: vec!["10.0.0.1".parse().unwrap()],
                direct_dns: vec!["192.0.2.53".parse().unwrap()],
                server_ip: None,
                transport_addrs: Vec::new(),
            });
        }
        let route = session
            .dns_route("www.example.com", None)
            .await
            .expect("route");
        let (source, priority, action, track) = route_decision_or_direct(
            &policy,
            &DnsCache::default(),
            None,
            "www.example.com",
            Instant::now(),
        );
        assert_eq!(route.source, source);
        assert_eq!(route.priority, priority);
        assert_eq!(route.action, action);
        assert_eq!(route.track, track);
        assert!(!route.ipv6_tunnel);
        assert_eq!(route.upstreams, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn vpn_dns_servers_include_ipv6_only_when_tunnel_available() {
        let config = |dns_servers: Vec<IpAddr>| TunnelConfig {
            ipv4: None,
            ipv6: None,
            mtu: None,
            server_ip: None,
            dns_servers,
            transport_addrs: Vec::new(),
            server_list: Vec::new(),
        };
        let dual = config(vec![
            "10.0.0.1".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ]);
        assert_eq!(
            vpn_dns_servers(&dual, false),
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            vpn_dns_servers(&dual, true),
            vec![
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse::<IpAddr>().unwrap(),
            ]
        );
        let v6_only = config(vec!["2001:db8::53".parse().unwrap()]);
        assert!(vpn_dns_servers(&v6_only, false).is_empty());
    }

    #[tokio::test]
    async fn dns_route_reports_ipv6_tunnel_only_when_ipv6_is_installed() {
        let net = Net::new(tokio::runtime::Handle::current()).unwrap();
        let session = NetworkSession::new(net, policy(RuleAction::Vpn), None, BTreeMap::new());
        {
            let mut state = session.inner.lock().await;
            state.tunnel = Some(TunnelState {
                vpn_dns: vec!["10.0.0.1".parse().unwrap()],
                direct_dns: vec!["192.0.2.53".parse().unwrap()],
                server_ip: None,
                transport_addrs: Vec::new(),
            });
        }
        assert!(
            !session
                .dns_route("www.example.com", None)
                .await
                .unwrap()
                .ipv6_tunnel
        );
        {
            let mut state = session.inner.lock().await;
            state.applied = Some(AppliedTunnel::for_test(None));
        }
        assert!(
            !session
                .dns_route("www.example.com", None)
                .await
                .unwrap()
                .ipv6_tunnel
        );
        {
            let mut state = session.inner.lock().await;
            state.applied = Some(AppliedTunnel::for_test(Some(
                "2001:db8::5".parse().unwrap(),
            )));
        }
        assert!(
            session
                .dns_route("www.example.com", None)
                .await
                .unwrap()
                .ipv6_tunnel
        );
    }
}
