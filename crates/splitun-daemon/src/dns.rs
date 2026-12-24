//! Local DNS forwarding, resolver takeover and DNS response inspection.
//!
//! The daemon listens on 127.0.0.53:53. While a tunnel is up it replaces the
//! system resolver with that listener and forwards direct queries to the
//! upstreams saved from the original resolver configuration. Domains matched
//! by a VPN rule are resolved through the server-provided VPN DNS servers and
//! their A records are reported back so the data-plane IP set can be updated.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::{Name, RData, RecordType};
use socket2::{Domain, Protocol, Socket, Type};
use splitun_protocol::RuleAction;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::net::{BYPASS_MARK, FWMARK};
use crate::policy;
use crate::session::NetworkSession;

/// First loopback address tried for the local DNS listener; when it is in
/// use (for example by systemd-resolved) the next 127.0.0.x address is used.
pub const DNS_LISTEN_BASE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);
pub const DNS_LISTEN_PORT: u16 = 53;

const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INFLIGHT_DNS_QUERIES: usize = 256;
const MAX_DNS_TCP_CONNECTIONS: usize = 128;

#[derive(Debug, Clone)]
pub struct DnsRoute {
    pub action: RuleAction,
    pub upstreams: Vec<IpAddr>,
    /// Transport endpoints (VPN server / proxy) that must bypass the tunnel.
    pub transport_addrs: Vec<IpAddr>,
    /// Rule priority of the route (None for default direct or transport bypass).
    pub priority: Option<u32>,
    /// Policy source domain whose rule decides the path (used for pruning).
    pub source: String,
    /// Whether the answer should be recorded in the split-tunnel cache.
    pub track: bool,
    /// Whether an IPv6 tunnel path is installed for VPN-matched traffic.
    pub ipv6_tunnel: bool,
}

fn vpn_ipv6_blocked(route: &DnsRoute) -> bool {
    route.action == RuleAction::Vpn && !route.ipv6_tunnel
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRecord {
    pub owner: String,
    pub address: Ipv4Addr,
    pub ttl: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Record {
    pub owner: String,
    pub address: Ipv6Addr,
    pub ttl: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRecord {
    pub owner: String,
    pub target: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsAnswer {
    pub addresses: Vec<AddressRecord>,
    pub ipv6_addresses: Vec<Ipv6Record>,
    pub links: Vec<LinkRecord>,
}

/// Bind the local UDP and TCP DNS listeners on the first free loopback
/// address starting at 127.0.0.53. Returns the sockets and the chosen address.
pub async fn bind_listeners() -> Result<(UdpSocket, TcpListener, Ipv4Addr), String> {
    bind_listeners_at(DNS_LISTEN_BASE, DNS_LISTEN_PORT, 8).await
}

/// Bind UDP+TCP listeners starting at `base` and `port`, trying up to
/// `max_offsets` consecutive last-octet addresses on address-in-use.
pub async fn bind_listeners_at(
    base: Ipv4Addr,
    port: u16,
    max_offsets: u8,
) -> Result<(UdpSocket, TcpListener, Ipv4Addr), String> {
    let octets = base.octets();
    let mut last_error = String::new();
    for offset in 0..=max_offsets {
        let Some(last) = octets[3].checked_add(offset) else {
            break;
        };
        if last == 0 || last == 255 {
            break;
        }
        let candidate = Ipv4Addr::new(octets[0], octets[1], octets[2], last);
        let address = SocketAddr::new(IpAddr::V4(candidate), port);
        let udp = match UdpSocket::bind(address).await {
            Ok(udp) => udp,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                last_error = error.to_string();
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "failed to bind DNS UDP listener on {address}: {error}"
                ));
            }
        };
        let tcp = match TcpListener::bind(address).await {
            Ok(tcp) => tcp,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                drop(udp);
                last_error = error.to_string();
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "failed to bind DNS TCP listener on {address}: {error}"
                ));
            }
        };
        return Ok((udp, tcp, candidate));
    }
    Err(format!(
        "failed to bind DNS listeners starting at {base}:{port}: {last_error}"
    ))
}

pub fn build_query(domain: &str, query_type: RecordType) -> Result<Vec<u8>, String> {
    let name = Name::from_ascii(format!("{domain}."))
        .map_err(|e| format!("invalid domain name {domain:?}: {e}"))?;
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, query_type));
    message
        .to_vec()
        .map_err(|e| format!("failed to encode DNS query: {e}"))
}

pub fn extract_a_records(response: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    let message = Message::from_vec(response).map_err(|e| format!("invalid DNS response: {e}"))?;
    let mut addresses = Vec::new();
    for record in message
        .answers
        .iter()
        .chain(message.additionals.iter())
        .chain(message.authorities.iter())
    {
        if let Some(IpAddr::V4(address)) = record.data.ip_addr()
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Inspect a DNS response for A/AAAA records, CNAME/alias links and
/// HTTPS/SVCB address hints. Owners and targets are normalized DNS names.
pub fn inspect_answer(response: &[u8]) -> Result<DnsAnswer, String> {
    let message = Message::from_vec(response).map_err(|e| format!("invalid DNS response: {e}"))?;
    let mut answer = DnsAnswer::default();
    for record in &message.answers {
        let owner = policy::normalize_domain(&record.name.to_ascii());
        match &record.data {
            RData::A(address) => {
                if let Some(owner) = owner
                    && !answer
                        .addresses
                        .iter()
                        .any(|entry| entry.owner == owner && entry.address == address.0)
                {
                    answer.addresses.push(AddressRecord {
                        owner,
                        address: address.0,
                        ttl: record.ttl,
                    });
                }
            }
            RData::AAAA(address) => {
                if let Some(owner) = owner
                    && !answer
                        .ipv6_addresses
                        .iter()
                        .any(|entry| entry.owner == owner && entry.address == address.0)
                {
                    answer.ipv6_addresses.push(Ipv6Record {
                        owner,
                        address: address.0,
                        ttl: record.ttl,
                    });
                }
            }
            RData::CNAME(target) => {
                if let Some(owner) = owner
                    && let Some(target) = policy::normalize_domain(&target.to_ascii())
                {
                    push_link(&mut answer.links, owner, target, record.ttl);
                }
            }
            RData::HTTPS(https) => {
                inspect_svcb(&https.0, owner, record.ttl, &mut answer);
            }
            RData::SVCB(svcb) => {
                inspect_svcb(svcb, owner, record.ttl, &mut answer);
            }
            _ => {}
        }
    }
    Ok(answer)
}

fn inspect_svcb(
    svcb: &hickory_proto::rr::rdata::SVCB,
    owner: Option<String>,
    ttl: u32,
    answer: &mut DnsAnswer,
) {
    let Some(owner) = owner else {
        return;
    };
    if svcb.svc_priority == 0 {
        if let Some(target) = policy::normalize_domain(&svcb.target_name.to_ascii()) {
            push_link(&mut answer.links, owner, target, ttl);
        }
        return;
    }
    for (_, value) in &svcb.svc_params {
        match value {
            SvcParamValue::Ipv4Hint(hints) => {
                for address in &hints.0 {
                    if !answer
                        .addresses
                        .iter()
                        .any(|entry| entry.owner == owner && entry.address == address.0)
                    {
                        answer.addresses.push(AddressRecord {
                            owner: owner.clone(),
                            address: address.0,
                            ttl,
                        });
                    }
                }
            }
            SvcParamValue::Ipv6Hint(hints) => {
                for address in &hints.0 {
                    if !answer
                        .ipv6_addresses
                        .iter()
                        .any(|entry| entry.owner == owner && entry.address == address.0)
                    {
                        answer.ipv6_addresses.push(Ipv6Record {
                            owner: owner.clone(),
                            address: address.0,
                            ttl,
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

fn push_link(links: &mut Vec<LinkRecord>, owner: String, target: String, ttl: u32) {
    if !links
        .iter()
        .any(|link| link.owner == owner && link.target == target)
    {
        links.push(LinkRecord { owner, target, ttl });
    }
}

/// Remove IPv6 addresses and `ipv6hint` parameters from a VPN-path response
/// so a client can never learn an IPv6 destination that bypasses the
/// IPv4-only tunnel. The original response (with IPv6 data) is still used to
/// populate the IPv6 drop set.
fn sanitize_vpn_response(response: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut message =
        Message::from_vec(response).map_err(|e| format!("invalid DNS response: {e}"))?;
    let mut changed = false;
    for records in [
        &mut message.answers,
        &mut message.additionals,
        &mut message.authorities,
    ] {
        records.retain_mut(|record| match &mut record.data {
            RData::AAAA(_) => {
                changed = true;
                false
            }
            RData::HTTPS(https) => {
                let before = https.0.svc_params.len();
                https
                    .0
                    .svc_params
                    .retain(|(_, value)| !matches!(value, SvcParamValue::Ipv6Hint(_)));
                changed |= before != https.0.svc_params.len();
                true
            }
            RData::SVCB(svcb) => {
                let before = svcb.svc_params.len();
                svcb.svc_params
                    .retain(|(_, value)| !matches!(value, SvcParamValue::Ipv6Hint(_)));
                changed |= before != svcb.svc_params.len();
                true
            }
            _ => true,
        });
    }
    if changed {
        message
            .to_vec()
            .map(Some)
            .map_err(|e| format!("failed to encode sanitized DNS response: {e}"))
    } else {
        Ok(None)
    }
}

/// Resolve one domain's A records through the given upstream servers.
pub async fn resolve_a(
    domain: &str,
    servers: &[IpAddr],
    mark: Option<u32>,
) -> Result<Vec<Ipv4Addr>, String> {
    let query = build_query(domain, RecordType::A)?;
    let response = forward_raw(&query, servers, mark, DNS_TIMEOUT).await?;
    extract_a_records(&response)
}

/// Resolve a query and return the parsed answer. Each upstream carries its
/// own socket mark so a VPN DNS server that is also the transport endpoint
/// is reached through the direct path instead of looping into the tunnel.
pub async fn resolve_answer(
    domain: &str,
    query_type: RecordType,
    servers: &[(IpAddr, u32)],
) -> Result<DnsAnswer, String> {
    let query = build_query(domain, query_type)?;
    let response = forward_marked(&query, servers, DNS_TIMEOUT).await?;
    inspect_answer(&response)
}

/// Mark selection for one upstream server. Transport endpoints always bypass
/// the tunnel; this makes the path explicit when the VPN DNS server is also
/// the VPN server address.
pub fn upstream_mark(action: RuleAction, address: IpAddr, transport_addrs: &[IpAddr]) -> u32 {
    match action {
        RuleAction::Vpn => {
            if transport_addrs.contains(&address) {
                BYPASS_MARK
            } else {
                FWMARK
            }
        }
        RuleAction::Direct => BYPASS_MARK,
    }
}

async fn forward_marked(
    query: &[u8],
    servers: &[(IpAddr, u32)],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if servers.is_empty() {
        return Err("no DNS upstream server available".into());
    }
    let targets: Vec<(SocketAddr, Option<u32>)> = servers
        .iter()
        .map(|(address, mark)| (SocketAddr::new(*address, 53), Some(*mark)))
        .collect();
    forward_to_marked(query, &targets, timeout).await
}

/// Forward a DNS query to the given upstream servers. UDP is tried first and
/// TCP is used for truncated responses or when UDP fails.
pub async fn forward_raw(
    query: &[u8],
    servers: &[IpAddr],
    mark: Option<u32>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if servers.is_empty() {
        return Err("no DNS upstream server available".into());
    }
    let targets: Vec<SocketAddr> = servers
        .iter()
        .map(|address| SocketAddr::new(*address, 53))
        .collect();
    let targets: Vec<(SocketAddr, Option<u32>)> =
        targets.into_iter().map(|target| (target, mark)).collect();
    forward_to_marked(query, &targets, timeout).await
}

#[cfg(test)]
async fn forward_to(
    query: &[u8],
    targets: &[SocketAddr],
    mark: Option<u32>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let targets: Vec<(SocketAddr, Option<u32>)> =
        targets.iter().map(|target| (*target, mark)).collect();
    forward_to_marked(query, &targets, timeout).await
}

async fn forward_to_marked(
    query: &[u8],
    targets: &[(SocketAddr, Option<u32>)],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let query_message = Message::from_vec(query).map_err(|e| format!("invalid DNS query: {e}"))?;
    let mut last_error = None;
    for (target, mark) in targets {
        let target = *target;
        let mark = *mark;
        match query_udp(query, target, mark, timeout).await {
            Ok(response) => match validate_response(&query_message, &response) {
                Ok(message) if message.metadata.truncation => {
                    match tcp_attempt(query, target, mark, timeout, &query_message).await {
                        Ok(response) => return Ok(response),
                        Err(error) => {
                            last_error = Some(format!("TCP retry to {target} failed: {error}"));
                        }
                    }
                }
                Ok(message) if response_should_retry(&message) => {
                    last_error = Some(format!(
                        "{target} returned {:?}",
                        message.metadata.response_code
                    ));
                }
                Ok(_) => return Ok(response),
                Err(error) => {
                    match tcp_attempt(query, target, mark, timeout, &query_message).await {
                        Ok(response) => return Ok(response),
                        Err(tcp_error) => {
                            last_error = Some(format!(
                                "invalid UDP response from {target} ({error}); TCP failed: {tcp_error}"
                            ));
                        }
                    }
                }
            },
            Err(udp_error) => {
                match tcp_attempt(query, target, mark, timeout, &query_message).await {
                    Ok(response) => return Ok(response),
                    Err(tcp_error) => {
                        last_error = Some(format!(
                            "{target} failed via UDP ({udp_error}) and TCP ({tcp_error})"
                        ));
                    }
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| "no DNS upstream server available".into()))
}

fn validate_response(query: &Message, response: &[u8]) -> Result<Message, String> {
    if response.is_empty() {
        return Err("empty DNS response".into());
    }
    let message = Message::from_vec(response).map_err(|e| format!("invalid DNS response: {e}"))?;
    if message.metadata.message_type != MessageType::Response {
        return Err("DNS response has the wrong message type".into());
    }
    if message.metadata.id != query.metadata.id {
        return Err("DNS response ID does not match the query".into());
    }
    if message.queries != query.queries {
        return Err("DNS response question does not match the query".into());
    }
    Ok(message)
}

fn response_should_retry(message: &Message) -> bool {
    matches!(
        message.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::NotImp
    )
}

async fn tcp_attempt(
    query: &[u8],
    target: SocketAddr,
    mark: Option<u32>,
    timeout: Duration,
    query_message: &Message,
) -> Result<Vec<u8>, String> {
    let response = query_tcp(query, target, mark, timeout).await?;
    let message = validate_response(query_message, &response)?;
    if message.metadata.truncation {
        return Err("TCP response is still truncated".into());
    }
    if response_should_retry(&message) {
        return Err(format!("returned {:?}", message.metadata.response_code));
    }
    Ok(response)
}

async fn query_udp(
    query: &[u8],
    target: SocketAddr,
    mark: Option<u32>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let bind_address = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let std_socket = std::net::UdpSocket::bind(bind_address)
        .map_err(|e| format!("failed to bind DNS UDP socket: {e}"))?;
    if let Some(mark) = mark {
        set_socket_mark(std_socket.as_raw_fd(), mark)
            .map_err(|e| format!("failed to set DNS socket mark: {e}"))?;
    }
    std_socket
        .set_nonblocking(true)
        .map_err(|e| format!("failed to configure DNS UDP socket: {e}"))?;
    let socket = UdpSocket::from_std(std_socket)
        .map_err(|e| format!("failed to register DNS UDP socket: {e}"))?;
    socket
        .connect(target)
        .await
        .map_err(|e| format!("failed to connect DNS UDP socket to {target}: {e}"))?;
    socket
        .send(query)
        .await
        .map_err(|e| format!("failed to send DNS query to {target}: {e}"))?;
    let mut buffer = vec![0u8; 65535];
    let length = tokio::time::timeout(timeout, socket.recv(&mut buffer))
        .await
        .map_err(|_| format!("DNS query to {target} timed out"))?
        .map_err(|e| format!("DNS query to {target} failed: {e}"))?;
    buffer.truncate(length);
    Ok(buffer)
}

async fn query_tcp(
    query: &[u8],
    target: SocketAddr,
    mark: Option<u32>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let query_len = u16::try_from(query.len())
        .map_err(|_| "DNS query is too large for TCP framing".to_string())?;
    let socket = Socket::new(
        if target.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::STREAM,
        Some(Protocol::TCP),
    )
    .map_err(|e| format!("failed to create DNS TCP socket: {e}"))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| format!("failed to configure DNS TCP socket: {e}"))?;
    if let Some(mark) = mark {
        socket
            .set_mark(mark)
            .map_err(|e| format!("failed to set DNS socket mark: {e}"))?;
    }
    match socket.connect(&target.into()) {
        Ok(()) => {}
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(error) => return Err(format!("failed to connect to {target}: {error}")),
    }
    let stream: std::net::TcpStream = socket.into();
    let mut stream = TcpStream::from_std(stream)
        .map_err(|e| format!("failed to register DNS TCP socket: {e}"))?;

    tokio::time::timeout(timeout, async {
        stream
            .writable()
            .await
            .map_err(|e| format!("DNS TCP socket to {target} failed: {e}"))?;
        if let Some(error) = stream
            .take_error()
            .map_err(|e| format!("DNS TCP socket to {target} failed: {e}"))?
        {
            return Err(format!("DNS TCP connection to {target} failed: {error}"));
        }
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&query_len.to_be_bytes());
        framed.extend_from_slice(query);
        stream
            .write_all(&framed)
            .await
            .map_err(|e| format!("failed to send DNS query to {target}: {e}"))?;
        let mut length_bytes = [0u8; 2];
        stream
            .read_exact(&mut length_bytes)
            .await
            .map_err(|e| format!("failed to read DNS response length from {target}: {e}"))?;
        let response_len = u16::from_be_bytes(length_bytes) as usize;
        let mut response = vec![0u8; response_len];
        stream
            .read_exact(&mut response)
            .await
            .map_err(|e| format!("failed to read DNS response from {target}: {e}"))?;
        Ok(response)
    })
    .await
    .map_err(|_| format!("DNS TCP query to {target} timed out"))?
}

fn set_socket_mark(fd: RawFd, mark: u32) -> io::Result<()> {
    // SAFETY: `mark` is a live u32 and the length matches its size; setsockopt
    // only reads the value for the duration of the call.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            std::ptr::from_ref(&mark).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn build_response(message: &Message, response_code: ResponseCode) -> Option<Vec<u8>> {
    let mut response = Message::new(
        message.metadata.id,
        MessageType::Response,
        message.metadata.op_code,
    );
    response.queries = message.queries.clone();
    response.metadata.recursion_desired = message.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = response_code;
    response.edns = message.edns.clone();
    response.to_vec().ok()
}

async fn handle_query(
    session: &Arc<NetworkSession>,
    raw: &[u8],
    origin: Option<u32>,
) -> Option<Vec<u8>> {
    let message = match Message::from_vec(raw) {
        Ok(message) => message,
        Err(_) => {
            tracing::debug!("malformed DNS query");
            return formerr_from_raw(raw);
        }
    };
    if message.metadata.message_type != MessageType::Query {
        return None;
    }
    let Some(question) = message.queries.first() else {
        return build_response(&message, ResponseCode::FormErr);
    };
    let domain = question.name().to_ascii();
    let query_type = question.query_type();
    let Some(route) = session.dns_route(&domain, origin).await else {
        return build_response(&message, ResponseCode::ServFail);
    };
    if vpn_ipv6_blocked(&route) && query_type == RecordType::AAAA {
        // Without an IPv6 tunnel path, returning no AAAA records for
        // VPN-matched names prevents IPv6 traffic from bypassing the tunnel.
        // Still resolve the AAAA record through the VPN path so its addresses
        // can be added to the IPv6 drop set for clients using cached answers.
        if route.track
            && !route.upstreams.is_empty()
            && let Some(normalized) = policy::normalize_domain(&domain)
            && let Ok(question) = build_query(&normalized, RecordType::AAAA)
        {
            let targets: Vec<(IpAddr, u32)> = route
                .upstreams
                .iter()
                .map(|address| {
                    (
                        *address,
                        upstream_mark(route.action, *address, &route.transport_addrs),
                    )
                })
                .collect();
            match forward_marked(&question, &targets, DNS_TIMEOUT).await {
                Ok(response) => match inspect_answer(&response) {
                    Ok(answer) => {
                        if session
                            .record_dns_answer(
                                &domain,
                                route.action,
                                route.priority,
                                &route.source,
                                &answer,
                            )
                            .await
                            .is_err()
                        {
                            tracing::warn!("failed to update IPv6 drop set");
                        }
                    }
                    Err(_) => {
                        tracing::warn!("failed to inspect AAAA answer for the IPv6 drop set");
                    }
                },
                Err(_) => {
                    tracing::debug!("AAAA learning query through VPN DNS failed");
                }
            }
        }
        return build_response(&message, ResponseCode::NoError);
    }
    if route.upstreams.is_empty() {
        tracing::warn!(
            action = ?route.action,
            "no DNS upstream server available for query"
        );
        return build_response(&message, ResponseCode::ServFail);
    }
    let targets: Vec<(IpAddr, u32)> = route
        .upstreams
        .iter()
        .map(|address| {
            (
                *address,
                upstream_mark(route.action, *address, &route.transport_addrs),
            )
        })
        .collect();
    match forward_marked(raw, &targets, DNS_TIMEOUT).await {
        Ok(response) => {
            let response_message = match Message::from_vec(&response) {
                Ok(message) => message,
                Err(_) => {
                    tracing::warn!("upstream returned an invalid DNS response");
                    return build_response(&message, ResponseCode::ServFail);
                }
            };
            if response_message.metadata.response_code == ResponseCode::NoError && route.track {
                match inspect_answer(&response) {
                    Ok(answer) => {
                        if session
                            .record_dns_answer(
                                &domain,
                                route.action,
                                route.priority,
                                &route.source,
                                &answer,
                            )
                            .await
                            .is_err()
                        {
                            tracing::warn!("failed to update split-tunnel DNS state");
                            if route.action == RuleAction::Vpn {
                                return build_response(&message, ResponseCode::ServFail);
                            }
                        }
                    }
                    Err(_) => {
                        tracing::warn!("failed to inspect DNS response");
                        return build_response(&message, ResponseCode::ServFail);
                    }
                }
            }
            if vpn_ipv6_blocked(&route) {
                match sanitize_vpn_response(&response) {
                    Ok(Some(sanitized)) => Some(sanitized),
                    Ok(None) => Some(response),
                    Err(_) => {
                        tracing::warn!("failed to sanitize VPN DNS response");
                        build_response(&message, ResponseCode::ServFail)
                    }
                }
            } else {
                Some(response)
            }
        }
        Err(_) => {
            tracing::warn!(action = ?route.action, "DNS query failed");
            build_response(&message, ResponseCode::ServFail)
        }
    }
}

fn formerr_from_raw(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 2 {
        return None;
    }
    let mut response = vec![0u8; 12];
    response[0..2].copy_from_slice(&raw[0..2]);
    let query_flags = raw.get(2).copied().unwrap_or(0);
    // QR=1, copy the query opcode and RD bit.
    response[2] = 0x80 | (query_flags & 0x79);
    // RA=1, RCODE=FormErr.
    response[3] = 0x81;
    Some(response)
}

pub async fn serve_udp(socket: UdpSocket, session: Arc<NetworkSession>, origin: Option<u32>) {
    let mut buffer = vec![0u8; 65535];
    let (response_tx, mut response_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(64);
    let limiter = Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buffer) => match received {
                Ok((length, peer)) => {
                    let query = buffer[..length].to_vec();
                    let session = Arc::clone(&session);
                    let response_tx = response_tx.clone();
                    if let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() {
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Some(response) = handle_query(&session, &query, origin).await {
                                let _ = response_tx.send((response, peer)).await;
                            }
                        });
                    } else {
                        tracing::debug!("dropping DNS UDP query: concurrency limit reached");
                    }
                }
                Err(error) => {
                    tracing::warn!("DNS UDP listener failed: {error}");
                    break;
                }
            },
            Some((response, peer)) = response_rx.recv() => {
                if let Err(error) = socket.send_to(&response, peer).await {
                    tracing::debug!("failed to send DNS response to {peer}: {error}");
                }
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result
                    && error.is_panic()
                {
                    tracing::warn!("DNS UDP query task panicked");
                }
            }
        }
    }
}

pub async fn serve_tcp(listener: TcpListener, session: Arc<NetworkSession>, origin: Option<u32>) {
    let limiter = Arc::new(Semaphore::new(MAX_DNS_TCP_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _peer)) => {
                    let session = Arc::clone(&session);
                    if let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() {
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Err(error) = serve_tcp_connection(stream, session, origin).await {
                                tracing::debug!("DNS TCP connection ended: {error}");
                            }
                        });
                    } else {
                        tracing::debug!("dropping DNS TCP connection: concurrency limit reached");
                    }
                }
                Err(error) => {
                    tracing::warn!("DNS TCP listener failed: {error}");
                    break;
                }
            },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result
                    && error.is_panic()
                {
                    tracing::warn!("DNS TCP connection task panicked");
                }
            }
        }
    }
}

async fn serve_tcp_connection(
    mut stream: TcpStream,
    session: Arc<NetworkSession>,
    origin: Option<u32>,
) -> io::Result<()> {
    loop {
        let query =
            match tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, read_tcp_query(&mut stream)).await {
                Err(_) => return Ok(()),
                Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Ok(Err(error)) => return Err(error),
                Ok(Ok(query)) => query,
            };
        let Some(response) = handle_query(&session, &query, origin).await else {
            return Ok(());
        };
        let response_length = u16::try_from(response.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "DNS response too large for TCP")
        })?;
        stream.write_all(&response_length.to_be_bytes()).await?;
        stream.write_all(&response).await?;
    }
}

async fn read_tcp_query(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut length_bytes = [0u8; 2];
    stream.read_exact(&mut length_bytes).await?;
    let query_length = u16::from_be_bytes(length_bytes) as usize;
    let mut query = vec![0u8; query_length];
    stream.read_exact(&mut query).await?;
    Ok(query)
}

#[cfg(test)]
mod tests {

    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};

    use super::*;

    fn dns_query(domain: &str) -> Vec<u8> {
        build_query(domain, RecordType::A).unwrap()
    }

    #[tokio::test]
    async fn falls_back_to_next_loopback_address_when_first_is_busy() {
        let port = {
            let mut chosen = None;
            for _ in 0..50 {
                let udp = UdpSocket::bind("127.0.0.53:0").await.unwrap();
                let port = udp.local_addr().unwrap().port();
                if let Ok(tcp) = TcpListener::bind(("127.0.0.53", port)).await {
                    chosen = Some((port, udp, tcp));
                    break;
                }
            }
            chosen.expect("could find a free loopback port")
        };
        let (port, _occupied_udp, _occupied_tcp) = port;
        let (udp, tcp, address) = bind_listeners_at(Ipv4Addr::new(127, 0, 0, 53), port, 2)
            .await
            .unwrap();
        assert_eq!(address, Ipv4Addr::new(127, 0, 0, 54));
        assert_eq!(udp.local_addr().unwrap().port(), port);
        assert_eq!(tcp.local_addr().unwrap().port(), port);
    }

    #[test]
    fn malformed_queries_get_a_minimal_formerr() {
        let raw = [0x12, 0x34, 0x01, 0x00];
        let response = formerr_from_raw(&raw).unwrap();
        assert_eq!(&response[0..2], &[0x12, 0x34]);
        assert_eq!(response[2] & 0x80, 0x80);
        assert_eq!(response[2] & 0x01, 0x01);
        assert_eq!(response[3] & 0x0f, 1);
        assert!(formerr_from_raw(&[0x12]).is_none());
    }

    #[test]
    fn response_validation_rejects_mismatched_id_and_question() {
        let query = Message::from_vec(&dns_query("www.example.com")).unwrap();
        let valid = build_response(&query, ResponseCode::NoError).unwrap();
        assert!(validate_response(&query, &valid).is_ok());

        let mut mismatched = Message::from_vec(&valid).unwrap();
        mismatched.metadata.id ^= 1;
        assert!(
            validate_response(&query, &mismatched.to_vec().unwrap())
                .unwrap_err()
                .contains("ID")
        );
    }

    #[test]
    fn extracts_a_records_from_response() {
        let mut response = Message::new(0x1234, MessageType::Response, OpCode::Query);
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            RData::A(A::new(192, 0, 2, 2)),
        ));
        let bytes = response.to_vec().unwrap();
        assert_eq!(
            extract_a_records(&bytes).unwrap(),
            vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
    }

    #[test]
    fn error_response_preserves_question() {
        let query = Message::from_vec(&dns_query("www.example.com")).unwrap();
        let bytes = build_response(&query, ResponseCode::ServFail).unwrap();
        let response = Message::from_vec(&bytes).unwrap();
        assert_eq!(response.metadata.message_type, MessageType::Response);
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(response.queries, query.queries);
        assert!(response.answers.is_empty());
    }

    #[tokio::test]
    async fn forwards_udp_query_to_local_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let query = dns_query("www.example.com");
        let query_message = Message::from_vec(&query).unwrap();
        let expected = build_response(&query_message, ResponseCode::NoError).unwrap();
        let reply = expected.clone();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (_, peer) = server.recv_from(&mut buffer).await.unwrap();
            server.send_to(&reply, peer).await.unwrap();
        });

        let response = forward_to(&query, &[target], None, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(response, expected);
    }

    #[tokio::test]
    async fn tries_next_upstream_after_servfail() {
        let query = dns_query("www.example.com");
        let query_message = Message::from_vec(&query).unwrap();
        let servfail = build_response(&query_message, ResponseCode::ServFail).unwrap();
        let success = build_response(&query_message, ResponseCode::NoError).unwrap();

        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_target = first.local_addr().unwrap();
        let reply = servfail;
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (_, peer) = first.recv_from(&mut buffer).await.unwrap();
            first.send_to(&reply, peer).await.unwrap();
        });

        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second_target = second.local_addr().unwrap();
        let reply = success.clone();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (_, peer) = second.recv_from(&mut buffer).await.unwrap();
            second.send_to(&reply, peer).await.unwrap();
        });

        let response = forward_to(
            &query,
            &[first_target, second_target],
            None,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(response, success);
    }

    #[tokio::test]
    async fn queries_tcp_with_length_framing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let query = dns_query("www.example.com");
        let expected = query.clone();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut length_bytes = [0u8; 2];
            stream.read_exact(&mut length_bytes).await.unwrap();
            let mut request = vec![0u8; u16::from_be_bytes(length_bytes) as usize];
            stream.read_exact(&mut request).await.unwrap();
            let response_length = u16::try_from(request.len()).unwrap();
            stream
                .write_all(&response_length.to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&request).await.unwrap();
        });

        let response = query_tcp(&query, target, None, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(response, expected);
    }

    #[test]
    fn inspect_answer_extracts_cname_links_and_https_address_hints() {
        use hickory_proto::rr::rdata::svcb::{IpHint, SvcParamKey};
        use hickory_proto::rr::rdata::{A, AAAA, CNAME, HTTPS, SVCB};

        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("www.example.com.").unwrap(),
            120,
            RData::CNAME(CNAME(Name::from_ascii("cdn.example.net.").unwrap())),
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("cdn.example.net.").unwrap(),
            60,
            RData::A(A::new(192, 0, 2, 9)),
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("svc.example.com.").unwrap(),
            300,
            RData::HTTPS(HTTPS(SVCB::new(
                1,
                Name::from_ascii("cds.example.net.").unwrap(),
                vec![
                    (
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![A::new(198, 51, 100, 7)])),
                    ),
                    (
                        SvcParamKey::Ipv6Hint,
                        SvcParamValue::Ipv6Hint(IpHint(vec![AAAA::new(
                            0x2001, 0x0db8, 0, 0, 0, 0, 0, 7,
                        )])),
                    ),
                ],
            ))),
        ));
        let bytes = message.to_vec().unwrap();
        let answer = inspect_answer(&bytes).unwrap();
        assert_eq!(
            answer.links,
            vec![LinkRecord {
                owner: "www.example.com".into(),
                target: "cdn.example.net".into(),
                ttl: 120,
            }]
        );
        assert!(answer.addresses.iter().any(|record| {
            record.owner == "cdn.example.net" && record.address == Ipv4Addr::new(192, 0, 2, 9)
        }));
        assert!(answer.addresses.iter().any(|record| {
            record.owner == "svc.example.com"
                && record.address == Ipv4Addr::new(198, 51, 100, 7)
                && record.ttl == 300
        }));
        assert!(answer.ipv6_addresses.iter().any(|record| {
            record.owner == "svc.example.com"
                && record.address == "2001:db8::7".parse::<Ipv6Addr>().unwrap()
        }));
    }

    #[test]
    fn vpn_ipv6_blocking_follows_tunnel_availability() {
        let route = |action, ipv6_tunnel| DnsRoute {
            action,
            upstreams: Vec::new(),
            transport_addrs: Vec::new(),
            priority: None,
            source: "example.com".into(),
            track: false,
            ipv6_tunnel,
        };
        assert!(vpn_ipv6_blocked(&route(RuleAction::Vpn, false)));
        assert!(!vpn_ipv6_blocked(&route(RuleAction::Vpn, true)));
        assert!(!vpn_ipv6_blocked(&route(RuleAction::Direct, false)));
        assert!(!vpn_ipv6_blocked(&route(RuleAction::Direct, true)));
    }

    #[test]
    fn vpn_dns_server_that_is_also_the_transport_endpoint_uses_bypass_mark() {
        let server = "10.0.0.1".parse::<IpAddr>().unwrap();
        let transport = vec![server];
        assert_eq!(
            upstream_mark(RuleAction::Vpn, server, &transport),
            BYPASS_MARK
        );
        assert_eq!(
            upstream_mark(RuleAction::Vpn, "10.0.0.2".parse().unwrap(), &transport),
            FWMARK
        );
        assert_eq!(
            upstream_mark(RuleAction::Direct, server, &transport),
            BYPASS_MARK
        );
    }

    #[test]
    fn vpn_responses_have_aaaa_and_ipv6_hints_removed() {
        use hickory_proto::rr::rdata::svcb::{IpHint, SvcParamKey};
        use hickory_proto::rr::rdata::{A, AAAA, HTTPS, SVCB};

        let mut message = Message::new(0x4321, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("www.example.com.").unwrap(),
            60,
            RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("svc.example.com.").unwrap(),
            60,
            RData::HTTPS(HTTPS(SVCB::new(
                1,
                Name::from_ascii("cds.example.net.").unwrap(),
                vec![
                    (
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![A::new(198, 51, 100, 7)])),
                    ),
                    (
                        SvcParamKey::Ipv6Hint,
                        SvcParamValue::Ipv6Hint(IpHint(vec![AAAA::new(
                            0x2001, 0xdb8, 0, 0, 0, 0, 0, 2,
                        )])),
                    ),
                ],
            ))),
        ));
        let original = message.to_vec().unwrap();
        let sanitized = sanitize_vpn_response(&original)
            .unwrap()
            .expect("response should be changed");
        let parsed = Message::from_vec(&sanitized).unwrap();
        assert!(
            parsed
                .answers
                .iter()
                .all(|record| !matches!(record.data, RData::AAAA(_)))
        );
        let https = parsed
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::HTTPS(https) => Some(&https.0),
                _ => None,
            })
            .unwrap();
        assert!(
            !https
                .svc_params
                .iter()
                .any(|(_, value)| matches!(value, SvcParamValue::Ipv6Hint(_)))
        );
        assert!(
            https
                .svc_params
                .iter()
                .any(|(key, _)| *key == SvcParamKey::Ipv4Hint)
        );
    }

    #[tokio::test]
    async fn listeners_are_released_for_immediate_rebind_after_shutdown() {
        let port = {
            let mut chosen = None;
            for _ in 0..50 {
                let udp = UdpSocket::bind("127.0.0.53:0").await.unwrap();
                let port = udp.local_addr().unwrap().port();
                if let Ok(tcp) = TcpListener::bind(("127.0.0.53", port)).await {
                    chosen = Some((port, udp, tcp));
                    break;
                }
            }
            chosen.expect("free loopback port").0
        };
        let (udp, tcp, address) = bind_listeners_at(Ipv4Addr::new(127, 0, 0, 54), port, 1)
            .await
            .unwrap();
        let net = crate::net::Net::new(tokio::runtime::Handle::current()).unwrap();
        let session = Arc::new(NetworkSession::new(
            net,
            crate::policy::Policy::default(),
            None,
            std::collections::BTreeMap::new(),
        ));
        let udp_task = tokio::spawn(serve_udp(udp, Arc::clone(&session), None));
        let tcp_task = tokio::spawn(serve_tcp(tcp, Arc::clone(&session), None));
        let query = dns_query("www.example.com");
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect((address, port)).await.unwrap();
        for _ in 0..32 {
            client.send(&query).await.unwrap();
        }
        udp_task.abort();
        tcp_task.abort();
        let _ = udp_task.await;
        let _ = tcp_task.await;
        // Rebind the same port immediately after the listeners were stopped.
        let rebound_udp = UdpSocket::bind((address, port)).await;
        let rebound_tcp = TcpListener::bind((address, port)).await;
        assert!(rebound_udp.is_ok(), "UDP port was not released");
        assert!(rebound_tcp.is_ok(), "TCP port was not released");
    }
}
