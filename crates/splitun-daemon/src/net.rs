//! TUN device creation and the Linux split-tunnel data plane.
//!
//! M1 no longer installs global routes. Matching destinations get a firewall
//! mark from an nftables set and are routed through a dedicated policy table
//! whose default route points at the TUN device. Routes, policy rules and the
//! nftables table are all marked so startup cleanup can remove stale state.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use futures_util::TryStreamExt;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::address::{AddressAttribute, AddressFlags};
use netlink_packet_route::route::{RouteMessage, RouteProtocol, RouteScope};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::{AddressMessageBuilder, Handle, IpVersion, LinkUnspec, RouteMessageBuilder};
use splitun_openconnect::{Ipv6Config, TunnelConfig};
use splitun_protocol::RuleAction as PolicyAction;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tun::{Configuration, Device};

pub const TUN_NAME: &str = "splitun0";

/// Firewall mark applied to traffic whose destination resolved through a
/// VPN-action rule.
pub const FWMARK: u32 = 0x53;
/// Mark set on the daemon's direct DNS sockets so the nftables rule never
/// re-marks them even if their destination is also in the VPN set.
pub const BYPASS_MARK: u32 = 0x54;
/// Dedicated routing table used only by packets carrying [`FWMARK`].
pub const POLICY_TABLE: u32 = 200;
/// Priority of the fwmark policy rule.
pub const POLICY_RULE_PRIORITY: u32 = 1000;

/// Route protocol value used to mark routes owned by SplitTun. 200 is not
/// assigned to a standard routing daemon; marking our routes lets startup
/// cleanup remove stale routes left behind by a killed daemon.
const SPLITUN_ROUTE_PROTOCOL: RouteProtocol = RouteProtocol::Other(200);

const NFT_TABLE: &str = "splitun";
const CGROUP_LEVEL: u32 = 2;

/// Kernel settings that can install IPv6 addresses or routes from unsolicited
/// router advertisements on the TUN interface.
const IPV6_AUTOCONFIGURATION_SYSCTLS: [&str; 4] = [
    "accept_ra",
    "accept_ra_defrtr",
    "autoconf",
    "accept_redirects",
];

/// Disable every IPv6 autoconfiguration source for the named interface.
/// A missing directory means IPv6 is unavailable in this kernel or network
/// namespace, so there is nothing to disable and an IPv4-only tunnel remains
/// usable.
fn disable_ipv6_autoconfiguration_in(dir: &Path) -> Result<(), String> {
    match fs::metadata(dir) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "failed to inspect IPv6 sysctl directory {}: {error}",
                dir.display()
            ));
        }
    }
    for key in IPV6_AUTOCONFIGURATION_SYSCTLS {
        let path = dir.join(key);
        fs::write(&path, "0").map_err(|error| {
            format!(
                "failed to disable IPv6 {key} via {}: {error}",
                path.display()
            )
        })?;
    }
    Ok(())
}

/// One compiled rule in the nftables output chain. The chain evaluates rules
/// in priority order so app and domain rules share the documented precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftRule {
    pub priority: u32,
    pub action: PolicyAction,
    pub matcher: NftMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftMatch {
    Ipv4Set {
        name: String,
        addresses: BTreeSet<Ipv4Addr>,
    },
    /// IPv6 destinations matched by VPN rules are marked into the IPv6 tunnel
    /// when a tunnel path exists, otherwise they are dropped instead of
    /// leaking outside the tunnel.
    Ipv6Set {
        name: String,
        addresses: BTreeSet<Ipv6Addr>,
    },
    /// Path relative to the cgroup v2 root, e.g. `splitun/g1_p10`.
    Cgroup { path: String },
}

/// One DNAT rule that redirects DNS queries from a rule's cgroup to the
/// listener bound for that rule's origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRedirect {
    pub cgroup_path: String,
    pub target: Ipv4Addr,
}

/// Per-app DNS origin routing installed alongside the split-tunnel rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPlan {
    pub listen_addr: Ipv4Addr,
    pub redirects: Vec<DnsRedirect>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NftPlan {
    pub rules: Vec<NftRule>,
    /// Transport endpoints (IPv4 or IPv6) that must always bypass the split
    /// tunnel so the VPN connection itself stays reachable.
    pub bypass: Vec<IpAddr>,
    /// While true, traffic matched by VPN rules is dropped instead of marked
    /// (kill switch while the tunnel is connecting or reconnecting).
    pub kill_switch: bool,
    /// Tunnel IPv4 address used to correct the source address of marked
    /// packets. Sockets choose their source before the output hook runs, so
    /// packets marked only in nftables would still carry the physical
    /// interface's address; SNAT makes the VPN peer see the tunnel address
    /// and conntrack translates replies back to the socket.
    pub snat_source: Option<Ipv4Addr>,
    /// Tunnel IPv6 address used for SNAT of marked IPv6 packets when an IPv6
    /// path is installed. `None` keeps VPN-matched IPv6 traffic dropping.
    pub snat_source_v6: Option<Ipv6Addr>,
    /// Per-app DNS listeners and the cgroup-scoped DNAT rules that feed them.
    /// `None` keeps DNS on the domain rules only.
    pub dns: Option<DnsPlan>,
}
/// IPv6 components installed for one tunnel session; absent when the server
/// did not provide IPv6 configuration or installation failed.
#[derive(Clone)]
struct AppliedIpv6 {
    address: Ipv6Addr,
    prefix_len: u8,
    route: RouteMessage,
    rule: RuleMessage,
}

/// State installed for one tunnel session; removed when the session ends.
#[derive(Clone)]
pub struct AppliedTunnel {
    ifindex: u32,
    address: Ipv4Addr,
    prefix_len: u8,
    route: RouteMessage,
    rule: RuleMessage,
    ipv6: Option<AppliedIpv6>,
}

impl AppliedTunnel {
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    pub fn ipv6_address(&self) -> Option<Ipv6Addr> {
        self.ipv6.as_ref().map(|ipv6| ipv6.address)
    }

    #[cfg(test)]
    pub(crate) fn for_test(ipv6: Option<Ipv6Addr>) -> Self {
        Self {
            ifindex: 0,
            address: Ipv4Addr::new(127, 0, 0, 1),
            prefix_len: 32,
            route: RouteMessage::default(),
            rule: RuleMessage::default(),
            ipv6: ipv6.map(|address| AppliedIpv6 {
                address,
                prefix_len: 128,
                route: RouteMessage::default(),
                rule: RuleMessage::default(),
            }),
        }
    }
}

pub struct Net {
    handle: Handle,
}

impl Net {
    /// Create a netlink handle; `runtime` owns the connection task.
    pub fn new(runtime: tokio::runtime::Handle) -> Result<Self, String> {
        let (connection, handle, _) = rtnetlink::new_connection()
            .map_err(|e| format!("failed to open rtnetlink connection: {e}"))?;
        runtime.spawn(connection);
        Ok(Self { handle })
    }

    /// Configure the TUN interface and install the split-tunnel policy route
    /// and fwmark rule. No main-table route is touched.
    pub async fn apply_split_tunnel(&self, config: &TunnelConfig) -> Result<AppliedTunnel, String> {
        let Some(ipv4) = config.ipv4.as_ref() else {
            return Err("server did not provide an IPv4 address".into());
        };
        let ifindex = interface_index()?;

        // The interface is created by libopenconnect but is not up yet. Close
        // RA/SLAAC/redirect routes before it becomes reachable.
        disable_ipv6_autoconfiguration_in(&Path::new("/proc/sys/net/ipv6/conf").join(TUN_NAME))?;

        let mut link = LinkUnspec::new_with_index(ifindex).up();
        if let Some(mtu) = config.mtu {
            link = link.mtu(mtu);
        }
        self.handle
            .link()
            .set(link.build())
            .execute()
            .await
            .map_err(|e| format!("failed to configure {TUN_NAME}: {e}"))?;

        self.handle
            .address()
            .add(ifindex, IpAddr::V4(ipv4.address), ipv4.prefix_len)
            .execute()
            .await
            .map_err(|e| format!("failed to add {ipv4} to {TUN_NAME}: {e}"))?;

        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .output_interface(ifindex)
            .scope(RouteScope::Link)
            .protocol(SPLITUN_ROUTE_PROTOCOL)
            .table_id(POLICY_TABLE)
            .build();
        if let Err(error) = self.handle.route().add(route.clone()).execute().await {
            self.rollback_address(ifindex, IpAddr::V4(ipv4.address), ipv4.prefix_len)
                .await;
            return Err(match error {
                rtnetlink::Error::NetlinkError(err) if err.raw_code().abs() == libc::EEXIST => {
                    format!("route in table {POLICY_TABLE} already exists; refusing to override it")
                }
                other => format!("failed to add split-tunnel route: {other}"),
            });
        }

        let mut request = self.handle.rule().add();
        *request.message_mut() = policy_rule_message();
        if let Err(error) = request.execute().await {
            self.rollback_route(route).await;
            self.rollback_address(ifindex, IpAddr::V4(ipv4.address), ipv4.prefix_len)
                .await;
            return Err(match error {
                rtnetlink::Error::NetlinkError(err) if err.raw_code().abs() == libc::EEXIST => {
                    format!(
                        "policy rule fwmark 0x{FWMARK:x} table {POLICY_TABLE} already exists; refusing to override it"
                    )
                }
                other => format!("failed to add fwmark policy rule: {other}"),
            });
        }

        let ipv6 = match config.ipv6.as_ref() {
            Some(ipv6) => self.apply_ipv6(ifindex, ipv6).await,
            None => None,
        };

        Ok(AppliedTunnel {
            ifindex,
            address: ipv4.address,
            prefix_len: ipv4.prefix_len,
            route,
            rule: policy_rule_message(),
            ipv6,
        })
    }

    /// Install the optional IPv6 tunnel path. Any failure rolls back only the
    /// IPv6 components and returns `None` so the IPv4 session still works and
    /// callers keep IPv6 fail-closed.
    async fn apply_ipv6(&self, ifindex: u32, ipv6: &Ipv6Config) -> Option<AppliedIpv6> {
        // Install the server prefix as a host address and skip DAD: a /128
        // avoids installing a connected route that would capture the IPv6
        // prefix on the main table before policy routing.
        let mut address_request = self
            .handle
            .address()
            .add(ifindex, IpAddr::V6(ipv6.address), 128);
        address_request
            .message_mut()
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Nodad));
        if let Err(error) = address_request.execute().await {
            tracing::warn!(
                "failed to add IPv6 address {} to {TUN_NAME}: {error}",
                ipv6.address
            );
            return None;
        }

        let route = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
            .output_interface(ifindex)
            .scope(RouteScope::Link)
            .protocol(SPLITUN_ROUTE_PROTOCOL)
            .table_id(POLICY_TABLE)
            .build();
        if let Err(error) = self.handle.route().add(route.clone()).execute().await {
            tracing::warn!("failed to add IPv6 split-tunnel route: {error}");
            self.rollback_address(ifindex, IpAddr::V6(ipv6.address), 128)
                .await;
            return None;
        }

        let mut request = self.handle.rule().add();
        *request.message_mut() = ipv6_policy_rule_message();
        if let Err(error) = request.execute().await {
            tracing::warn!("failed to add IPv6 fwmark policy rule: {error}");
            self.rollback_route(route).await;
            self.rollback_address(ifindex, IpAddr::V6(ipv6.address), 128)
                .await;
            return None;
        }

        Some(AppliedIpv6 {
            address: ipv6.address,
            prefix_len: 128,
            route,
            rule: ipv6_policy_rule_message(),
        })
    }

    /// Remove the policy rule, route and address previously installed by
    /// [`Self::apply_split_tunnel`].
    pub async fn cleanup(&self, applied: &AppliedTunnel) -> Result<(), String> {
        let mut first_error = None;
        if let Err(error) = self.handle.rule().del(applied.rule.clone()).execute().await
            && !is_benign_cleanup_error(&error)
            && first_error.is_none()
        {
            tracing::warn!("failed to delete fwmark policy rule during cleanup: {error}");
            first_error = Some(format!(
                "failed to delete fwmark policy rule during cleanup: {error}"
            ));
        }
        if let Err(error) = self
            .handle
            .route()
            .del(applied.route.clone())
            .execute()
            .await
            && !is_benign_cleanup_error(&error)
            && first_error.is_none()
        {
            tracing::warn!("failed to delete split-tunnel route during cleanup: {error}");
            first_error = Some(format!(
                "failed to delete split-tunnel route during cleanup: {error}"
            ));
        }
        if let Err(error) = self
            .delete_address(
                applied.ifindex,
                IpAddr::V4(applied.address),
                applied.prefix_len,
            )
            .await
            && first_error.is_none()
        {
            first_error = Some(error);
        }
        if let Some(ipv6) = &applied.ipv6 {
            if let Err(error) = self.handle.rule().del(ipv6.rule.clone()).execute().await
                && !is_benign_cleanup_error(&error)
                && first_error.is_none()
            {
                tracing::warn!("failed to delete IPv6 fwmark policy rule during cleanup: {error}");
                first_error = Some(format!(
                    "failed to delete IPv6 fwmark policy rule during cleanup: {error}"
                ));
            }
            if let Err(error) = self.handle.route().del(ipv6.route.clone()).execute().await
                && !is_benign_cleanup_error(&error)
                && first_error.is_none()
            {
                tracing::warn!("failed to delete IPv6 split-tunnel route during cleanup: {error}");
                first_error = Some(format!(
                    "failed to delete IPv6 split-tunnel route during cleanup: {error}"
                ));
            }
            if let Err(error) = self
                .delete_address(applied.ifindex, IpAddr::V6(ipv6.address), ipv6.prefix_len)
                .await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn rollback_route(&self, route: RouteMessage) {
        if let Err(error) = self.handle.route().del(route).execute().await
            && !is_benign_cleanup_error(&error)
        {
            tracing::warn!("failed to roll back split-tunnel route: {error}");
        }
    }

    async fn rollback_address(&self, ifindex: u32, address: IpAddr, prefix_len: u8) {
        if let Err(error) = self.delete_address(ifindex, address, prefix_len).await {
            tracing::warn!("failed to roll back tunnel address: {error}");
        }
    }

    async fn delete_address(
        &self,
        ifindex: u32,
        address: IpAddr,
        prefix_len: u8,
    ) -> Result<(), String> {
        let message = match address {
            IpAddr::V4(address) => AddressMessageBuilder::<Ipv4Addr>::new()
                .index(ifindex)
                .address(address, prefix_len)
                .build(),
            IpAddr::V6(address) => AddressMessageBuilder::<Ipv6Addr>::new()
                .index(ifindex)
                .address(address, prefix_len)
                .build(),
        };
        if let Err(error) = self.handle.address().del(message).execute().await
            && !is_benign_cleanup_error(&error)
        {
            tracing::warn!("failed to delete tunnel address during cleanup: {error}");
            return Err(format!(
                "failed to delete tunnel address during cleanup: {error}"
            ));
        }
        Ok(())
    }
}

fn policy_rule_message() -> RuleMessage {
    policy_rule_message_for(AddressFamily::Inet)
}

fn ipv6_policy_rule_message() -> RuleMessage {
    policy_rule_message_for(AddressFamily::Inet6)
}

fn policy_rule_message_for(family: AddressFamily) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = family;
    message.header.action = RuleAction::ToTable;
    message.header.table = POLICY_TABLE as u8;
    message.attributes.push(RuleAttribute::FwMark(FWMARK));
    message.attributes.push(RuleAttribute::FwMask(u32::MAX));
    message
        .attributes
        .push(RuleAttribute::Priority(POLICY_RULE_PRIORITY));
    message
}

fn is_benign_cleanup_error(error: &rtnetlink::Error) -> bool {
    is_netlink_errno(error, libc::ENOENT)
        || is_netlink_errno(error, libc::ESRCH)
        || is_netlink_errno(error, libc::ENODEV)
        || is_netlink_errno(error, libc::EADDRNOTAVAIL)
}

fn is_netlink_errno(error: &rtnetlink::Error, errno: i32) -> bool {
    matches!(
        error,
        rtnetlink::Error::NetlinkError(message) if message.raw_code().abs() == errno
    )
}

fn interface_index() -> Result<u32, String> {
    let name = CString::new(TUN_NAME).expect("TUN name has no NUL");
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(format!(
            "interface {TUN_NAME} not found: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(index)
    }
}

/// Create the TUN device owned by this process. Its file descriptor keeps the
/// interface alive; closing the last fd removes the interface and its routes.
pub fn create_tun(name: &str) -> Result<OwnedFd, String> {
    let mut config = Configuration::default();
    config.tun_name(name);
    let device = Device::new(&config).map_err(|e| format!("failed to create TUN {name}: {e}"))?;
    let fd = std::os::fd::IntoRawFd::into_raw_fd(device);
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Render the complete nftables ruleset for the current compiled rules.
/// Rules appear in ascending priority order: the first matching term decides
/// the mark and stops chain evaluation. Unmatched traffic keeps its mark and
/// stays direct (including packets carrying the bypass mark).
pub fn render_nft_ruleset(plan: &NftPlan) -> String {
    let mut rules: Vec<&NftRule> = plan.rules.iter().collect();
    rules.sort_by_key(|rule| rule.priority);

    let dns = plan.dns.as_ref().filter(|dns| !dns.redirects.is_empty());

    let mut script = String::new();
    script.push_str(&format!("destroy table ip {NFT_TABLE}\n"));
    script.push_str(&format!("destroy table ip6 {NFT_TABLE}\n"));
    script.push_str(&format!("table ip {NFT_TABLE} {{\n"));
    for rule in &rules {
        if let NftMatch::Ipv4Set { name, addresses } = &rule.matcher {
            script.push_str(&format!("    set {name} {{\n"));
            script.push_str("        type ipv4_addr\n");
            if !addresses.is_empty() {
                script.push_str("        elements = { ");
                for (index, ip) in addresses.iter().enumerate() {
                    if index > 0 {
                        script.push_str(", ");
                    }
                    script.push_str(&ip.to_string());
                }
                script.push_str(" }\n");
            }
            script.push_str("    }\n");
        }
    }
    script.push_str("    chain output {\n");
    script.push_str("        type route hook output priority mangle; policy accept;\n");
    for address in &plan.bypass {
        if let IpAddr::V4(address) = address {
            script.push_str(&format!("        ip daddr {address} accept\n"));
        }
    }
    if let Some(dns) = dns {
        // Local DNS addresses must never be matched by a VPN IP-set rule so
        // the query can reach the origin listener bound below.
        let mut local_addrs = Vec::with_capacity(dns.redirects.len() + 1);
        local_addrs.push(dns.listen_addr);
        for redirect in &dns.redirects {
            if !local_addrs.contains(&redirect.target) {
                local_addrs.push(redirect.target);
            }
        }
        for address in &local_addrs {
            script.push_str(&format!("        ip daddr {address} accept\n"));
        }
    }
    for rule in &rules {
        let matcher = match &rule.matcher {
            NftMatch::Ipv4Set { name, .. } => format!("ip daddr @{name}"),
            NftMatch::Cgroup { path } => {
                format!("socket cgroupv2 level {CGROUP_LEVEL} \"{path}\"")
            }
            NftMatch::Ipv6Set { .. } => continue,
        };
        script.push_str(&render_term(&matcher, rule.action, plan.kill_switch));
    }
    script.push_str("    }\n");
    if let Some(source) = plan.snat_source {
        script.push_str("    chain postrouting {\n");
        script.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
        script.push_str(&format!(
            "        meta mark 0x{FWMARK:x} snat to {source}\n"
        ));
        script.push_str("    }\n");
    }
    if let Some(dns) = dns {
        script.push_str("    chain dns_origin {\n");
        script.push_str("        type nat hook output priority dstnat; policy accept;\n");
        for redirect in &dns.redirects {
            for protocol in ["udp", "tcp"] {
                script.push_str(&format!(
                    "        ip daddr {} {protocol} dport 53 socket cgroupv2 level {CGROUP_LEVEL} \"{}\" dnat to {}:53\n",
                    dns.listen_addr, redirect.cgroup_path, redirect.target
                ));
            }
        }
        script.push_str("    }\n");
    }
    script.push_str("}\n");

    script.push_str(&format!("table ip6 {NFT_TABLE} {{\n"));
    for rule in &rules {
        if let NftMatch::Ipv6Set { name, addresses } = &rule.matcher {
            script.push_str(&format!("    set {name} {{\n"));
            script.push_str("        type ipv6_addr\n");
            if !addresses.is_empty() {
                script.push_str("        elements = { ");
                for (index, ip) in addresses.iter().enumerate() {
                    if index > 0 {
                        script.push_str(", ");
                    }
                    script.push_str(&ip.to_string());
                }
                script.push_str(" }\n");
            }
            script.push_str("    }\n");
        }
    }
    script.push_str("    chain output {\n");
    script.push_str("        type route hook output priority mangle; policy accept;\n");
    for address in &plan.bypass {
        if let IpAddr::V6(address) = address {
            script.push_str(&format!("        ip6 daddr {address} accept\n"));
        }
    }
    for rule in &rules {
        let matcher = match &rule.matcher {
            NftMatch::Ipv6Set { name, .. } => format!("ip6 daddr @{name}"),
            NftMatch::Cgroup { path } => {
                format!("socket cgroupv2 level {CGROUP_LEVEL} \"{path}\"")
            }
            NftMatch::Ipv4Set { .. } => continue,
        };
        // Without an installed IPv6 tunnel path, VPN-matched IPv6 traffic is
        // dropped; with one it is marked into the IPv6 tunnel unless the kill
        // switch is armed.
        let drop_ipv6 = plan.kill_switch || plan.snat_source_v6.is_none();
        script.push_str(&render_term(&matcher, rule.action, drop_ipv6));
    }
    script.push_str("    }\n");
    if let Some(source) = plan.snat_source_v6 {
        script.push_str("    chain postrouting {\n");
        script.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
        script.push_str(&format!(
            "        meta mark 0x{FWMARK:x} snat to {source}\n"
        ));
        script.push_str("    }\n");
    }
    script.push_str("}\n");
    script
}

fn render_term(matcher: &str, action: PolicyAction, kill_switch: bool) -> String {
    match (action, kill_switch) {
        (PolicyAction::Vpn, true) => {
            format!("        {matcher} meta mark != 0x{BYPASS_MARK:x} drop\n")
        }
        (PolicyAction::Vpn, false) => {
            format!("        {matcher} meta mark 0 meta mark set 0x{FWMARK:x} accept\n")
        }
        (PolicyAction::Direct, _) => format!("        {matcher} accept\n"),
    }
}

/// Atomically replace the SplitTun nftables table with the desired ruleset.
pub async fn apply_nft(plan: &NftPlan) -> Result<(), String> {
    run_nft_script(&render_nft_ruleset(plan)).await
}

/// Idempotently remove the SplitTun nftables table.
pub async fn cleanup_nft() -> Result<(), String> {
    run_nft_script(&format!(
        "destroy table ip {NFT_TABLE}\ndestroy table ip6 {NFT_TABLE}\n"
    ))
    .await
}

async fn run_nft_script(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to run nft: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to open nft stdin".to_string())?;
    if let Err(error) = stdin.write_all(script.as_bytes()).await {
        let _ = child.kill().await;
        return Err(format!("failed to write nft ruleset: {error}"));
    }
    drop(stdin);
    let output = match tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await
    {
        Ok(result) => result.map_err(|e| format!("failed to wait for nft: {e}"))?,
        Err(_) => return Err("nft did not finish within 30 seconds".into()),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("nft -f - failed: {}", stderr.trim()));
    }
    Ok(())
}

/// Idempotently remove tunnel state left by an earlier daemon run: nftables
/// table, fwmark rule, routes marked with our protocol and the TUN interface.
pub async fn cleanup_residual() -> Result<(), String> {
    let mut errors = Vec::new();
    if let Err(error) = cleanup_nft().await {
        errors.push(error);
    }

    let (connection, handle, _) = rtnetlink::new_connection()
        .map_err(|e| format!("failed to open rtnetlink connection: {e}"))?;
    let task = tokio::spawn(connection);
    if let Err(error) = cleanup_residual_with_handle(&handle).await {
        errors.push(error);
    }
    task.abort();

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

async fn cleanup_residual_with_handle(handle: &Handle) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut rules = handle.rule().get(IpVersion::V4).execute();
    let mut stale_rules = Vec::new();
    while let Some(rule) = rules
        .try_next()
        .await
        .map_err(|e| format!("failed to dump IPv4 policy rules: {e}"))?
    {
        if is_split_policy_rule(&rule) {
            stale_rules.push(rule);
        }
    }
    for rule in stale_rules {
        if let Err(error) = handle.rule().del(rule).execute().await
            && !is_benign_cleanup_error(&error)
        {
            let message = format!("failed to remove residual SplitTun policy rule: {error}");
            tracing::warn!("{message}");
            errors.push(message);
        }
    }

    let mut ipv6_rules = handle.rule().get(IpVersion::V6).execute();
    let mut stale_ipv6_rules = Vec::new();
    while let Some(rule) = ipv6_rules
        .try_next()
        .await
        .map_err(|e| format!("failed to dump IPv6 policy rules: {e}"))?
    {
        if is_split_policy_rule(&rule) {
            stale_ipv6_rules.push(rule);
        }
    }
    for rule in stale_ipv6_rules {
        if let Err(error) = handle.rule().del(rule).execute().await
            && !is_benign_cleanup_error(&error)
        {
            let message = format!("failed to remove residual SplitTun IPv6 policy rule: {error}");
            tracing::warn!("{message}");
            errors.push(message);
        }
    }

    let mut routes = handle
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
        .execute();
    let mut stale = Vec::new();
    while let Some(route) = routes
        .try_next()
        .await
        .map_err(|e| format!("failed to dump IPv4 routes: {e}"))?
    {
        if route.header.protocol == SPLITUN_ROUTE_PROTOCOL {
            stale.push(route);
        }
    }
    for route in stale {
        if let Err(error) = handle.route().del(route).execute().await
            && !is_benign_cleanup_error(&error)
        {
            let message = format!("failed to remove residual SplitTun route: {error}");
            tracing::warn!("{message}");
            errors.push(message);
        }
    }

    let mut ipv6_routes = handle
        .route()
        .get(RouteMessageBuilder::<Ipv6Addr>::new().build())
        .execute();
    let mut stale_ipv6 = Vec::new();
    while let Some(route) = ipv6_routes
        .try_next()
        .await
        .map_err(|e| format!("failed to dump IPv6 routes: {e}"))?
    {
        if route.header.protocol == SPLITUN_ROUTE_PROTOCOL {
            stale_ipv6.push(route);
        }
    }
    for route in stale_ipv6 {
        if let Err(error) = handle.route().del(route).execute().await
            && !is_benign_cleanup_error(&error)
        {
            let message = format!("failed to remove residual SplitTun IPv6 route: {error}");
            tracing::warn!("{message}");
            errors.push(message);
        }
    }

    let name = CString::new(TUN_NAME).expect("TUN name has no NUL");
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index != 0
        && let Err(error) = handle.link().del(index).execute().await
        && !is_benign_cleanup_error(&error)
    {
        let message = format!("failed to remove residual TUN {TUN_NAME}: {error}");
        tracing::warn!("{message}");
        errors.push(message);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn is_split_policy_rule(rule: &RuleMessage) -> bool {
    let fwmark = rule
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::FwMark(mark) => Some(*mark),
            _ => None,
        });
    if fwmark != Some(FWMARK) {
        return false;
    }
    let table = rule
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(rule.header.table as u32);
    table == POLICY_TABLE
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_sysctl_root(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "splitun-net-sysctl-test-{}-{name}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn disable_ipv6_autoconfiguration_writes_zeroes_and_errors_when_missing() {
        let root = temp_sysctl_root("ipv6-autoconf");
        let missing = root.join("ipv6-disabled");
        assert!(disable_ipv6_autoconfiguration_in(&missing).is_ok());

        fs::create_dir_all(&root).unwrap();
        assert!(disable_ipv6_autoconfiguration_in(&root).is_ok());
        for key in IPV6_AUTOCONFIGURATION_SYSCTLS {
            assert_eq!(fs::read_to_string(root.join(key)).unwrap(), "0", "{key}");
        }

        fs::remove_file(root.join("accept_ra")).unwrap();
        fs::create_dir_all(root.join("accept_ra")).unwrap();
        let error = disable_ipv6_autoconfiguration_in(&root).unwrap_err();
        assert!(error.contains("accept_ra"), "{error}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn policy_rule_carries_mark_mask_and_table() {
        let rule = policy_rule_message();
        assert_eq!(rule.header.family, AddressFamily::Inet);
        assert_eq!(rule.header.action, RuleAction::ToTable);
        assert_eq!(rule.header.table as u32, POLICY_TABLE);
        assert!(rule.attributes.contains(&RuleAttribute::FwMark(FWMARK)));
        assert!(rule.attributes.contains(&RuleAttribute::FwMask(u32::MAX)));
        assert!(
            rule.attributes
                .contains(&RuleAttribute::Priority(POLICY_RULE_PRIORITY))
        );
        assert!(is_split_policy_rule(&rule));
    }

    #[test]
    fn nft_ruleset_orders_domain_and_app_rules_by_priority() {
        let mut ips = BTreeSet::new();
        ips.insert(Ipv4Addr::new(203, 0, 113, 10));
        ips.insert(Ipv4Addr::new(192, 0, 2, 7));
        let plan = NftPlan {
            rules: vec![
                NftRule {
                    priority: 20,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv4Set {
                        name: "r_20".into(),
                        addresses: ips,
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Direct,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p10".into(),
                    },
                },
                NftRule {
                    priority: 5,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv4Set {
                        name: "r_5".into(),
                        addresses: BTreeSet::new(),
                    },
                },
            ],
            bypass: vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                IpAddr::V6("2001:db8::1".parse().unwrap()),
            ],
            kill_switch: false,
            snat_source: None,
            snat_source_v6: None,
            dns: None,
        };
        let script = render_nft_ruleset(&plan);
        assert!(script.starts_with("destroy table ip splitun\n"), "{script}");
        assert!(
            script.contains("elements = { 192.0.2.7, 203.0.113.10 }"),
            "{script}"
        );
        assert!(script.contains("ip daddr 198.51.100.1 accept"), "{script}");
        assert!(script.contains("ip6 daddr 2001:db8::1 accept"), "{script}");
        assert!(script.contains("destroy table ip6 splitun"), "{script}");
        assert!(script.contains("table ip6 splitun {"), "{script}");
        assert!(
            script.contains("set r_5 {\n        type ipv4_addr\n    }"),
            "{script}"
        );
        let bypass = script.find("ip daddr 198.51.100.1 accept").unwrap();
        let vpn5 = script
            .find("ip daddr @r_5 meta mark 0 meta mark set 0x53 accept")
            .unwrap();
        let app10 = script
            .find("socket cgroupv2 level 2 \"splitun/g1_p10\" accept")
            .unwrap();
        let vpn20 = script
            .find("ip daddr @r_20 meta mark 0 meta mark set 0x53 accept")
            .unwrap();
        assert!(bypass < vpn5 && vpn5 < app10 && app10 < vpn20, "{script}");
        assert!(!script.contains("@vpn4"), "{script}");
    }

    #[test]
    fn nft_ruleset_without_rules_has_no_terms() {
        let script = render_nft_ruleset(&NftPlan::default());
        assert!(!script.contains("elements"), "{script}");
        assert!(!script.contains("accept\n"), "{script}");
        assert!(script.contains("chain output"), "{script}");
        assert!(!script.contains("postrouting"), "{script}");
    }

    #[test]
    fn marked_traffic_is_snated_to_the_tunnel_address() {
        let plan = NftPlan {
            snat_source: Some(Ipv4Addr::new(10, 21, 117, 29)),
            ..NftPlan::default()
        };
        let script = render_nft_ruleset(&plan);
        assert!(
            script.contains("type nat hook postrouting priority srcnat"),
            "{script}"
        );
        assert!(
            script.contains("meta mark 0x53 snat to 10.21.117.29"),
            "{script}"
        );
    }

    #[test]
    fn kill_switch_plan_drops_vpn_matches_and_always_blocks_ipv6() {
        let plan = NftPlan {
            rules: vec![
                NftRule {
                    priority: 10,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv4Set {
                        name: "r_10".into(),
                        addresses: BTreeSet::from([Ipv4Addr::new(192, 0, 2, 7)]),
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv6Set {
                        name: "r6_10".into(),
                        addresses: BTreeSet::from(["2001:db8::7".parse().unwrap()]),
                    },
                },
                NftRule {
                    priority: 20,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p20".into(),
                    },
                },
                NftRule {
                    priority: 30,
                    action: PolicyAction::Direct,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p30".into(),
                    },
                },
            ],
            bypass: Vec::new(),
            kill_switch: true,
            snat_source: None,
            snat_source_v6: None,
            dns: None,
        };
        let script = render_nft_ruleset(&plan);
        assert!(
            script.contains("ip daddr @r_10 meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(
            script.contains("ip6 daddr @r6_10 meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(
            script.contains("socket cgroupv2 level 2 \"splitun/g1_p20\" meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(
            script.contains("socket cgroupv2 level 2 \"splitun/g1_p30\" accept"),
            "{script}"
        );
        assert!(!script.contains("meta mark set 0x53"), "{script}");
    }

    #[test]
    fn dns_plan_renders_origin_nat_chain_and_local_accepts() {
        let plan = NftPlan {
            rules: vec![NftRule {
                priority: 10,
                action: PolicyAction::Vpn,
                matcher: NftMatch::Cgroup {
                    path: "splitun/app_name_abc".into(),
                },
            }],
            bypass: Vec::new(),
            kill_switch: false,
            snat_source: None,
            snat_source_v6: None,
            dns: Some(DnsPlan {
                listen_addr: Ipv4Addr::new(127, 0, 0, 53),
                redirects: vec![DnsRedirect {
                    cgroup_path: "splitun/app_name_abc".into(),
                    target: Ipv4Addr::new(127, 0, 0, 100),
                }],
            }),
        };
        let script = render_nft_ruleset(&plan);
        assert!(script.contains("    chain dns_origin {\n"), "{script}");
        assert!(
            script.contains("        type nat hook output priority dstnat; policy accept;\n"),
            "{script}"
        );
        assert!(
            script.contains(
                "        ip daddr 127.0.0.53 udp dport 53 socket cgroupv2 level 2 \"splitun/app_name_abc\" dnat to 127.0.0.100:53\n"
            ),
            "{script}"
        );
        assert!(
            script.contains(
                "        ip daddr 127.0.0.53 tcp dport 53 socket cgroupv2 level 2 \"splitun/app_name_abc\" dnat to 127.0.0.100:53\n"
            ),
            "{script}"
        );
        assert!(
            script.contains("        ip daddr 127.0.0.53 accept\n"),
            "{script}"
        );
        assert!(
            script.contains("        ip daddr 127.0.0.100 accept\n"),
            "{script}"
        );
        let listen_accept = script
            .find("ip daddr 127.0.0.53 accept")
            .expect("listen accept");
        let target_accept = script
            .find("ip daddr 127.0.0.100 accept")
            .expect("target accept");
        let rule_term = script
            .find(
                "socket cgroupv2 level 2 \"splitun/app_name_abc\" meta mark 0 meta mark set 0x53 accept",
            )
            .expect("cgroup rule");
        assert!(listen_accept < target_accept, "{script}");
        assert!(target_accept < rule_term, "{script}");
        let origin_chain = script.find("chain dns_origin").expect("origin chain");
        let ipv6_table = script.find("table ip6 splitun {").expect("ipv6 table");
        assert!(origin_chain < ipv6_table, "{script}");
    }

    #[test]
    fn dns_plan_without_redirects_renders_no_origin_chain() {
        let plan = NftPlan {
            dns: Some(DnsPlan {
                listen_addr: Ipv4Addr::new(127, 0, 0, 53),
                redirects: Vec::new(),
            }),
            ..NftPlan::default()
        };
        let script = render_nft_ruleset(&plan);
        assert!(!script.contains("dns_origin"), "{script}");
        assert!(!script.contains("dnat"), "{script}");
        assert!(!script.contains("accept\n"), "{script}");
    }

    fn ipv6_tunnel_plan() -> NftPlan {
        NftPlan {
            rules: vec![
                NftRule {
                    priority: 10,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p10".into(),
                    },
                },
                NftRule {
                    priority: 20,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv6Set {
                        name: "r6_20".into(),
                        addresses: BTreeSet::from(["2001:db8::20".parse().unwrap()]),
                    },
                },
            ],
            bypass: vec![IpAddr::V6("2001:db8::1".parse().unwrap())],
            kill_switch: false,
            snat_source: None,
            snat_source_v6: Some("2001:db8::5".parse().unwrap()),
            dns: None,
        }
    }

    fn golden_full_plan() -> NftPlan {
        NftPlan {
            rules: vec![
                NftRule {
                    priority: 30,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p30".into(),
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv4Set {
                        name: "r_10".into(),
                        addresses: BTreeSet::from([
                            Ipv4Addr::new(192, 0, 2, 7),
                            Ipv4Addr::new(203, 0, 113, 10),
                        ]),
                    },
                },
                NftRule {
                    priority: 20,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p20".into(),
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv6Set {
                        name: "r6_10".into(),
                        addresses: BTreeSet::from(["2001:db8::7".parse().unwrap()]),
                    },
                },
            ],
            bypass: vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                IpAddr::V6("2001:db8::10".parse().unwrap()),
            ],
            kill_switch: false,
            snat_source: Some(Ipv4Addr::new(10, 21, 117, 29)),
            snat_source_v6: None,
            dns: Some(DnsPlan {
                listen_addr: Ipv4Addr::new(127, 0, 0, 53),
                redirects: vec![
                    DnsRedirect {
                        cgroup_path: "splitun/g1_p20".into(),
                        target: Ipv4Addr::new(127, 0, 0, 100),
                    },
                    DnsRedirect {
                        cgroup_path: "splitun/g1_p30".into(),
                        target: Ipv4Addr::new(127, 0, 0, 101),
                    },
                ],
            }),
        }
    }

    fn golden_kill_switch_plan() -> NftPlan {
        NftPlan {
            rules: vec![
                NftRule {
                    priority: 30,
                    action: PolicyAction::Direct,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p30".into(),
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv4Set {
                        name: "r_10".into(),
                        addresses: BTreeSet::from([
                            Ipv4Addr::new(192, 0, 2, 7),
                            Ipv4Addr::new(203, 0, 113, 7),
                        ]),
                    },
                },
                NftRule {
                    priority: 20,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p20".into(),
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv6Set {
                        name: "r6_10".into(),
                        addresses: BTreeSet::from(["2001:db8::7".parse().unwrap()]),
                    },
                },
            ],
            bypass: vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                IpAddr::V6("2001:db8::10".parse().unwrap()),
            ],
            kill_switch: true,
            snat_source: None,
            snat_source_v6: None,
            dns: None,
        }
    }

    fn golden_mixed_plan() -> NftPlan {
        NftPlan {
            rules: vec![
                NftRule {
                    priority: 40,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p40".into(),
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Direct,
                    matcher: NftMatch::Ipv4Set {
                        name: "r_10".into(),
                        addresses: BTreeSet::from([
                            Ipv4Addr::new(192, 0, 2, 10),
                            Ipv4Addr::new(203, 0, 113, 20),
                        ]),
                    },
                },
                NftRule {
                    priority: 30,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv6Set {
                        name: "r6_30".into(),
                        addresses: BTreeSet::from(["2001:db8::30".parse().unwrap()]),
                    },
                },
                NftRule {
                    priority: 20,
                    action: PolicyAction::Direct,
                    matcher: NftMatch::Cgroup {
                        path: "splitun/g1_p20".into(),
                    },
                },
                NftRule {
                    priority: 30,
                    action: PolicyAction::Vpn,
                    matcher: NftMatch::Ipv4Set {
                        name: "r_30".into(),
                        addresses: BTreeSet::new(),
                    },
                },
                NftRule {
                    priority: 10,
                    action: PolicyAction::Direct,
                    matcher: NftMatch::Ipv6Set {
                        name: "r6_10".into(),
                        addresses: BTreeSet::from(["2001:db8::10".parse().unwrap()]),
                    },
                },
            ],
            bypass: Vec::new(),
            kill_switch: false,
            snat_source: None,
            snat_source_v6: None,
            dns: None,
        }
    }

    // nftables applies the output chain in order and the rendered script is
    // handed to `nft -f` as-is, so a moved rule, changed indentation, or a chain
    // in a different table can change behavior or fail to load even when every
    // individual term is still present. Substring assertions cannot catch those
    // regressions; these golden tests compare the complete script byte-for-byte.
    #[test]
    fn nft_ruleset_matches_golden_full_domain_app_dns_snat_bypass_plan() {
        let script = render_nft_ruleset(&golden_full_plan());
        assert_eq!(
            script,
            include_str!("../tests/golden/nft_domain_app_dns_snat_bypass.nft"),
            "full ruleset output changed; update the golden fixture only for an intentional output change"
        );
    }

    #[test]
    fn nft_ruleset_matches_golden_kill_switch_plan() {
        let script = render_nft_ruleset(&golden_kill_switch_plan());
        assert_eq!(
            script,
            include_str!("../tests/golden/nft_kill_switch.nft"),
            "kill-switch ruleset output changed; update the golden fixture only for an intentional output change"
        );
    }

    #[test]
    fn nft_ruleset_matches_golden_mixed_direct_vpn_ipv6_plan() {
        let script = render_nft_ruleset(&golden_mixed_plan());
        assert_eq!(
            script,
            include_str!("../tests/golden/nft_mixed_direct_vpn_ipv6.nft"),
            "mixed ruleset output changed; update the golden fixture only for an intentional output change"
        );
    }

    #[test]
    fn applied_tunnel_reports_ipv6_address() {
        assert_eq!(AppliedTunnel::for_test(None).ipv6_address(), None);
        let address = "2001:db8::5".parse().unwrap();
        assert_eq!(
            AppliedTunnel::for_test(Some(address)).ipv6_address(),
            Some(address)
        );
    }

    #[test]
    fn ipv6_policy_rule_carries_mark_mask_and_table() {
        let rule = ipv6_policy_rule_message();
        assert_eq!(rule.header.family, AddressFamily::Inet6);
        assert_eq!(rule.header.action, RuleAction::ToTable);
        assert_eq!(rule.header.table as u32, POLICY_TABLE);
        assert!(rule.attributes.contains(&RuleAttribute::FwMark(FWMARK)));
        assert!(rule.attributes.contains(&RuleAttribute::FwMask(u32::MAX)));
        assert!(
            rule.attributes
                .contains(&RuleAttribute::Priority(POLICY_RULE_PRIORITY))
        );
        assert!(is_split_policy_rule(&rule));
    }

    #[test]
    fn nft_ruleset_matches_golden_ipv6_tunnel_plan() {
        let script = render_nft_ruleset(&ipv6_tunnel_plan());
        assert_eq!(
            script,
            include_str!("../tests/golden/nft_ipv6_tunnel.nft"),
            "IPv6 tunnel ruleset output changed; update the golden fixture only for an intentional output change"
        );
    }

    #[test]
    fn ipv6_tunnel_marks_vpn_matches_and_snats() {
        let mut plan = ipv6_tunnel_plan();
        let script = render_nft_ruleset(&plan);
        assert!(
            script.contains(
                "socket cgroupv2 level 2 \"splitun/g1_p10\" meta mark 0 meta mark set 0x53 accept"
            ),
            "{script}"
        );
        assert!(
            script.contains("ip6 daddr @r6_20 meta mark 0 meta mark set 0x53 accept"),
            "{script}"
        );
        assert!(
            script.contains("meta mark 0x53 snat to 2001:db8::5"),
            "{script}"
        );

        plan.kill_switch = true;
        let script = render_nft_ruleset(&plan);
        assert!(
            script.contains("socket cgroupv2 level 2 \"splitun/g1_p10\" meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(
            script.contains("ip6 daddr @r6_20 meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(!script.contains("meta mark set 0x53"), "{script}");
    }

    #[test]
    fn ipv6_without_tunnel_keeps_dropping_vpn_matches() {
        let plan = NftPlan {
            rules: vec![NftRule {
                priority: 10,
                action: PolicyAction::Vpn,
                matcher: NftMatch::Ipv6Set {
                    name: "r6_10".into(),
                    addresses: BTreeSet::from(["2001:db8::10".parse().unwrap()]),
                },
            }],
            snat_source_v6: None,
            ..NftPlan::default()
        };
        let script = render_nft_ruleset(&plan);
        assert!(
            script.contains("ip6 daddr @r6_10 meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(!script.contains("snat to"), "{script}");
    }
}
