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
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::rr::RecordType;
use splitun_openconnect::TunnelConfig;
use splitun_protocol::{DnsEntry, DnsStatus, RuleAction};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use crate::cgroup;
use crate::dns::{self, DnsAnswer, DnsRoute};
use crate::net::{self, AppliedTunnel, DnsPlan, DnsRedirect, Net, NftMatch, NftPlan, NftRule};
use crate::policy::{self, CompiledMatch, Policy};
use crate::resolver;
const PRE_RESOLVE_INTERVAL: Duration = Duration::from_secs(60);
const RESOLVER_RECHECK_INTERVAL: Duration = Duration::from_secs(2);
const CACHE_PRUNE_INTERVAL: Duration = Duration::from_secs(5);
const ADDRESS_GRACE_PERIOD: Duration = Duration::from_secs(60);
const MAX_CACHE_ENTRIES: usize = 4096;

/// First loopback address used for per-app DNS listeners; each app rule's
/// listener gets the next free address starting here.
const APP_DNS_LISTEN_BASE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 100);
/// Maximum number of app rules that can have a per-app DNS listener.
const MAX_APP_DNS_LISTENERS: u8 = 64;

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

/// DNS listeners serving queries asked by the processes of one app rule.
struct OriginListener {
    address: Ipv4Addr,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

/// Per-app DNS listeners prepared for a policy update. `sockets` is `None`
/// when the existing listener for the same rule priority is reused.
struct OriginBinding {
    priority: u32,
    address: Ipv4Addr,
    sockets: Option<(UdpSocket, TcpListener)>,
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
        let plan = match build_nft_plan(
            &policy,
            &desired,
            &desired_ipv6,
            &state.cgroup_dirs,
            &bypass,
            true,
            None,
            dns_plan.as_ref(),
        ) {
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
        for binding in origin_bindings {
            let Some((udp, tcp)) = binding.sockets else {
                continue;
            };
            let udp_task = tokio::spawn(dns::serve_udp(
                udp,
                Arc::clone(self),
                Some(binding.priority),
            ));
            let tcp_task = tokio::spawn(dns::serve_tcp(
                tcp,
                Arc::clone(self),
                Some(binding.priority),
            ));
            state.dns_origin_listeners.insert(
                binding.priority,
                OriginListener {
                    address: binding.address,
                    udp_task,
                    tcp_task,
                },
            );
        }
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
        let dns_plan = dns_plan_for_state(&state);
        let plan = match build_nft_plan(
            &policy,
            &desired,
            &desired_ipv6,
            &state.cgroup_dirs,
            &bypass_for(server_ip, &transport_addrs),
            false,
            state.applied.as_ref().map(AppliedTunnel::address),
            dns_plan.as_ref(),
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
        let dns_plan = dns_plan_for_state(&state);
        let plan = match build_nft_plan(
            &policy,
            &desired,
            &desired_ipv6,
            &state.cgroup_dirs,
            &bypass_for(server_ip, &transport_addrs),
            false,
            state.applied.as_ref().map(AppliedTunnel::address),
            dns_plan.as_ref(),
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
        let dns_plan = dns_plan_for_state(&state);
        let plan = build_nft_plan(
            &state.policy,
            &desired,
            &desired_ipv6,
            &state.cgroup_dirs,
            &bypass,
            true,
            None,
            dns_plan.as_ref(),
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
    /// `cgroup_dirs` is the daemon-level placement snapshot for this policy.
    pub async fn set_rules(
        self: &Arc<Self>,
        policy: Policy,
        cgroup_dirs: BTreeMap<u32, String>,
    ) -> Result<Vec<String>, String> {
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
            let plan = build_nft_plan(
                &policy,
                &desired,
                &desired_ipv6,
                &cgroup_dirs,
                &bypass_addresses(state.tunnel.as_ref()),
                state.degraded,
                state.applied.as_ref().map(AppliedTunnel::address),
                dns_plan.as_ref(),
            )?;
            drop(state);
            net::apply_nft(&plan).await?;
            state = self.inner.lock().await;
            state.rule_ips = desired;
            state.rule_ipv6 = desired_ipv6;
            state.nft_installed = true;
            for binding in origin_bindings {
                let Some((udp, tcp)) = binding.sockets else {
                    continue;
                };
                let udp_task = tokio::spawn(dns::serve_udp(
                    udp,
                    Arc::clone(self),
                    Some(binding.priority),
                ));
                let tcp_task = tokio::spawn(dns::serve_tcp(
                    tcp,
                    Arc::clone(self),
                    Some(binding.priority),
                ));
                state.dns_origin_listeners.insert(
                    binding.priority,
                    OriginListener {
                        address: binding.address,
                        udp_task,
                        tcp_task,
                    },
                );
            }
            let stale: Vec<u32> = state
                .dns_origin_listeners
                .keys()
                .filter(|priority| !new_addresses.contains_key(priority))
                .copied()
                .collect();
            for priority in stale {
                if let Some(listener) = state.dns_origin_listeners.remove(&priority) {
                    listener.udp_task.abort();
                    let _ = listener.udp_task.await;
                    listener.tcp_task.abort();
                    let _ = listener.tcp_task.await;
                }
            }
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
        Ok(Vec::new())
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
            let plan = build_nft_plan(
                &state.policy,
                &desired,
                &desired_ipv6,
                &state.cgroup_dirs,
                &bypass_addresses(state.tunnel.as_ref()),
                state.degraded,
                state.applied.as_ref().map(AppliedTunnel::address),
                dns_plan.as_ref(),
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
        let origin_listeners = std::mem::take(&mut state.dns_origin_listeners);
        for listener in origin_listeners.into_values() {
            listener.udp_task.abort();
            let _ = listener.udp_task.await;
            listener.tcp_task.abort();
            let _ = listener.tcp_task.await;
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
            let plan = build_nft_plan(
                &state.policy,
                &desired,
                &desired_ipv6,
                &state.cgroup_dirs,
                &bypass_addresses(state.tunnel.as_ref()),
                state.degraded,
                state.applied.as_ref().map(AppliedTunnel::address),
                dns_plan.as_ref(),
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
    let dns_plan = dns_plan_for_state(state);
    build_nft_plan(
        &state.policy,
        &desired,
        &desired_ipv6,
        &state.cgroup_dirs,
        &bypass,
        true,
        None,
        dns_plan.as_ref(),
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
    state.dns_origin_listeners.clear();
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

/// Effective DNS decision for a query, taking the app rule that issued it into
/// account when the query arrived on a per-app listener.
struct OriginDecision {
    source: String,
    priority: Option<u32>,
    action: RuleAction,
    track: bool,
}

/// Merge the domain-rule decision with the app rule identified by `origin`.
/// Domain rules with a lower priority number win over the app rule, matching
/// the nftables output chain order; otherwise the app rule decides the path.
/// Decisions taken from an app rule are not tracked in the IP-set cache because
/// app rules are matched by cgroup, not by resolved addresses.
fn merged_route_decision(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    domain: &str,
    origin: Option<u32>,
    now: Instant,
) -> OriginDecision {
    let Some(normalized) = policy::normalize_domain(domain) else {
        return OriginDecision {
            source: domain.trim_end_matches('.').to_ascii_lowercase(),
            priority: None,
            action: RuleAction::Direct,
            track: false,
        };
    };
    if transport_host == Some(normalized.as_str()) {
        return OriginDecision {
            source: normalized,
            priority: None,
            action: RuleAction::Direct,
            track: true,
        };
    }
    let (source, priority, action, track) =
        route_decision_or_direct(policy, cache, transport_host, domain, now);
    let Some(app_priority) = origin else {
        return OriginDecision {
            source,
            priority,
            action,
            track,
        };
    };
    let Some(rule) = policy.compiled_rules().iter().find(|rule| {
        matches!(rule.matcher, CompiledMatch::App(_)) && rule.priority == app_priority
    }) else {
        // The listener outlived its rule; resolve directly without tracking
        // rather than trusting a stale app decision.
        return OriginDecision {
            source: normalized,
            priority: Some(app_priority),
            action: RuleAction::Direct,
            track: false,
        };
    };
    if priority.is_some_and(|domain_priority| domain_priority < app_priority) {
        return OriginDecision {
            source,
            priority,
            action,
            track,
        };
    }
    OriginDecision {
        source: normalized,
        priority: Some(app_priority),
        action: rule.action,
        track: false,
    }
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

// The plan is assembled from independent session state inputs; grouping them
// into a struct solely to satisfy the lint would not simplify the function.
#[allow(clippy::too_many_arguments)]
fn build_nft_plan(
    policy: &Policy,
    rule_ips: &BTreeMap<u32, BTreeSet<Ipv4Addr>>,
    ipv6_rule_ips: &BTreeMap<u32, BTreeSet<Ipv6Addr>>,
    cgroup_dirs: &BTreeMap<u32, String>,
    bypass: &[IpAddr],
    kill_switch: bool,
    snat_source: Option<Ipv4Addr>,
    dns: Option<&DnsPlan>,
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
        dns: dns.cloned(),
    })
}

/// Current per-app DNS listener addresses keyed by app rule priority.
fn origin_addresses(state: &SessionState) -> BTreeMap<u32, Ipv4Addr> {
    state
        .dns_origin_listeners
        .iter()
        .map(|(priority, listener)| (*priority, listener.address))
        .collect()
}

/// Build the per-app DNS plan from listener addresses and prepared cgroup
/// directories. Rules without a listener are skipped; `None` means no redirect
/// is needed.
fn dns_plan_for(
    listen_addr: Option<SocketAddr>,
    cgroup_dirs: &BTreeMap<u32, String>,
    addresses: &BTreeMap<u32, Ipv4Addr>,
) -> Option<DnsPlan> {
    let Some(SocketAddr::V4(address)) = listen_addr else {
        return None;
    };
    let redirects: Vec<DnsRedirect> = cgroup_dirs
        .iter()
        .filter_map(|(priority, name)| {
            addresses.get(priority).map(|target| DnsRedirect {
                cgroup_path: format!("{}/{name}", cgroup::CGROUP_ROOT_NAME),
                target: *target,
            })
        })
        .collect();
    if redirects.is_empty() {
        return None;
    }
    Some(DnsPlan {
        listen_addr: *address.ip(),
        redirects,
    })
}

fn dns_plan_for_state(state: &SessionState) -> Option<DnsPlan> {
    let addresses = origin_addresses(state);
    dns_plan_for(state.dns_listen_addr, &state.cgroup_dirs, &addresses)
}

/// Bind or reuse one loopback DNS listener per app rule in `policy` on `port`.
///
/// Existing listeners for a priority that is still present are reused without
/// rebinding. Addresses held by any stale listener are skipped until that
/// listener is torn down. Every bind error is treated as the candidate address
/// being unavailable and the next loopback address is tried; the final error is
/// reported when none of the slots can be bound.
async fn build_origin_listeners(
    policy: &Policy,
    existing: &BTreeMap<u32, Ipv4Addr>,
    port: u16,
) -> Result<Vec<OriginBinding>, String> {
    let priorities = policy.app_rule_priorities();
    if priorities.len() > usize::from(MAX_APP_DNS_LISTENERS) {
        return Err("too many app rules for per-app DNS listeners".into());
    }
    let base = APP_DNS_LISTEN_BASE.octets();
    let mut next_last = base[3];
    let max_last = base[3].saturating_add(MAX_APP_DNS_LISTENERS);
    let mut used: BTreeSet<Ipv4Addr> = existing.values().copied().collect();
    let mut bindings = Vec::with_capacity(priorities.len());
    for priority in priorities {
        if let Some(address) = existing.get(&priority) {
            bindings.push(OriginBinding {
                priority,
                address: *address,
                sockets: None,
            });
            continue;
        }
        let mut bound = None;
        let mut last_error = None;
        while next_last < max_last {
            let candidate = Ipv4Addr::new(base[0], base[1], base[2], next_last);
            next_last += 1;
            if used.contains(&candidate) {
                continue;
            }
            match dns::bind_listeners_at(candidate, port, 0).await {
                Ok((udp, tcp, address)) => {
                    bound = Some((address, udp, tcp));
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        match bound {
            Some((address, udp, tcp)) => {
                used.insert(address);
                bindings.push(OriginBinding {
                    priority,
                    address,
                    sockets: Some((udp, tcp)),
                });
            }
            None => {
                return Err(last_error
                    .unwrap_or_else(|| "too many app rules for per-app DNS listeners".into()));
            }
        }
    }
    Ok(bindings)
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
        let plan = build_nft_plan(
            &policy,
            &sets,
            &empty_ipv6(),
            &cgroups,
            &[],
            false,
            None,
            None,
        )
        .unwrap();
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
            None,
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

    fn app_rule(action: RuleAction, priority: u32) -> Rule {
        Rule {
            match_rule: RuleMatch::App {
                pattern: "curl".into(),
            },
            action,
            priority,
            enabled: true,
        }
    }

    fn domain_rule(pattern: &str, action: RuleAction, priority: u32) -> Rule {
        Rule {
            match_rule: RuleMatch::Domain {
                pattern: pattern.into(),
            },
            action,
            priority,
            enabled: true,
        }
    }

    #[test]
    fn app_vpn_without_domain_rule_routes_dns_via_vpn() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(!decision.track);
    }

    #[test]
    fn lower_priority_domain_rule_loses_to_app_rule() {
        let policy = Policy::new(&[
            app_rule(RuleAction::Vpn, 10),
            domain_rule("intranet\\.example", RuleAction::Vpn, 20),
        ])
        .unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(!decision.track);
    }

    #[test]
    fn app_direct_overrides_matching_lower_priority_domain_vpn() {
        let policy = Policy::new(&[
            app_rule(RuleAction::Direct, 10),
            domain_rule("intranet\\.example", RuleAction::Vpn, 20),
        ])
        .unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(!decision.track);
    }

    #[test]
    fn higher_priority_domain_rule_beats_app_rule() {
        let policy = Policy::new(&[
            domain_rule("intranet\\.example", RuleAction::Vpn, 10),
            app_rule(RuleAction::Vpn, 20),
        ])
        .unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(20),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(decision.track);
    }

    #[test]
    fn transport_host_stays_direct_even_for_vpn_app() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            Some("vpn.example.com"),
            "vpn.example.com",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "vpn.example.com");
        assert_eq!(decision.priority, None);
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(decision.track);
    }

    #[test]
    fn invalid_domain_stays_direct_for_app_origin() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "_sip._tcp.example.com",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "_sip._tcp.example.com");
        assert_eq!(decision.priority, None);
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(!decision.track);
    }

    #[test]
    fn origin_for_missing_rule_is_direct_untracked() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(99),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(99));
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(!decision.track);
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
        assert_eq!(route.upstreams, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn build_nft_plan_carries_dns_plan() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let cgroups = BTreeMap::from([(10, "g1_p10".to_string())]);
        let dns = DnsPlan {
            listen_addr: Ipv4Addr::new(127, 0, 0, 53),
            redirects: vec![DnsRedirect {
                cgroup_path: "splitun/g1_p10".into(),
                target: Ipv4Addr::new(127, 0, 0, 100),
            }],
        };
        let plan = build_nft_plan(
            &policy,
            &BTreeMap::new(),
            &empty_ipv6(),
            &cgroups,
            &[],
            false,
            None,
            Some(&dns),
        )
        .unwrap();
        assert_eq!(plan.dns, Some(dns));
    }

    #[test]
    fn dns_plan_maps_app_priorities_to_origin_listeners() {
        let listen_addr = Some(SocketAddr::from(([127, 0, 0, 53], 53)));
        let cgroup_dirs = BTreeMap::from([
            (20, "g1_p20".to_string()),
            (15, "g1_p15".to_string()),
            (10, "g1_p10".to_string()),
        ]);
        let addresses = BTreeMap::from([
            (20, Ipv4Addr::new(127, 0, 0, 101)),
            (10, Ipv4Addr::new(127, 0, 0, 100)),
        ]);
        let plan = dns_plan_for(listen_addr, &cgroup_dirs, &addresses).expect("plan");
        assert_eq!(plan.listen_addr, Ipv4Addr::new(127, 0, 0, 53));
        assert_eq!(
            plan.redirects,
            vec![
                DnsRedirect {
                    cgroup_path: "splitun/g1_p10".into(),
                    target: Ipv4Addr::new(127, 0, 0, 100),
                },
                DnsRedirect {
                    cgroup_path: "splitun/g1_p20".into(),
                    target: Ipv4Addr::new(127, 0, 0, 101),
                },
            ]
        );
    }
    fn free_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 100), 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn origin_listeners_get_distinct_addresses_and_reuse_by_priority() {
        let port = free_loopback_port();
        let policy =
            Policy::new(&[app_rule(RuleAction::Vpn, 10), app_rule(RuleAction::Vpn, 20)]).unwrap();
        let bindings = build_origin_listeners(&policy, &BTreeMap::new(), port)
            .await
            .unwrap();
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].address, Ipv4Addr::new(127, 0, 0, 100));
        assert_eq!(bindings[1].address, Ipv4Addr::new(127, 0, 0, 101));
        assert!(bindings[0].sockets.is_some());
        assert!(bindings[1].sockets.is_some());

        let existing = BTreeMap::from([(10, bindings[0].address)]);
        let reused = build_origin_listeners(&policy, &existing, port)
            .await
            .unwrap();
        assert_eq!(reused[0].address, bindings[0].address);
        assert!(reused[0].sockets.is_none());
        // The first run's sockets are still held here, so the second rule skips
        // both its previous address and the reused one.
        assert_eq!(reused[1].address, Ipv4Addr::new(127, 0, 0, 102));
        assert!(reused[1].sockets.is_some());
    }

    #[tokio::test]
    async fn origin_listeners_skip_occupied_addresses() {
        let port = free_loopback_port();
        let occupied = tokio::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 100), port))
            .await
            .unwrap();
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let bindings = build_origin_listeners(&policy, &BTreeMap::new(), port)
            .await
            .unwrap();
        assert_eq!(bindings[0].address, Ipv4Addr::new(127, 0, 0, 101));
        drop(occupied);
    }

    #[tokio::test]
    async fn origin_listeners_reject_more_app_rules_than_addresses() {
        let rules: Vec<Rule> = (0..=MAX_APP_DNS_LISTENERS)
            .map(|priority| Rule {
                match_rule: RuleMatch::App {
                    pattern: format!("app{priority}"),
                },
                action: RuleAction::Vpn,
                priority: u32::from(priority),
                enabled: true,
            })
            .collect();
        let policy = Policy::new(&rules).unwrap();
        let error = match build_origin_listeners(&policy, &BTreeMap::new(), 0).await {
            Ok(_) => panic!("expected the app rule limit to be enforced"),
            Err(error) => error,
        };
        assert!(error.contains("too many app rules"), "{error}");
    }
}
