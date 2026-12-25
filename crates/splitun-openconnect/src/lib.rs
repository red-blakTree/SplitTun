//! Safe wrapper around the parts of libopenconnect used by the daemon.
//!
//! All `unsafe`, FFI callbacks and the C variadic log shim live here. Callbacks
//! never unwind into C: every entry point catches panics and records an error.

#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, Mutex};

use thiserror::Error;
use zeroize::Zeroizing;

mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

unsafe extern "C" {
    fn splitun_oc_progress(privdata: *mut c_void, level: c_int, fmt: *const c_char, ...);
}

const MAX_AUTH_FORMS: u32 = 4;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid credential: {0}")]
    InvalidCredential(&'static str),
    #[error("openconnect: {0}")]
    Library(String),
    #[error("tunnel configuration: {0}")]
    TunnelConfig(String),
    #[error("callback failed: {0}")]
    Callback(String),
    #[error("invalid server URL: {0}")]
    InvalidServerUrl(String),
    #[error("transport socket protection failed: {0}")]
    ProtectSocket(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Config {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Config {
    pub address: Ipv6Addr,
    pub prefix_len: u8,
}

/// One server entry from the AnyConnect XML profile supplied by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredServer {
    pub host_name: String,
    pub host_address: String,
}

/// Owned copy of the tunnel parameters reported by libopenconnect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub ipv4: Option<Ipv4Config>,
    pub ipv6: Option<Ipv6Config>,
    pub mtu: Option<u32>,
    /// Address of the VPN server the library connected to, used to keep the
    /// tunnel's transport connection out of the tunnel itself.
    pub server_ip: Option<IpAddr>,
    /// DNS servers pushed by the VPN server, in server-provided order.
    pub dns_servers: Vec<IpAddr>,
    /// Transport endpoints observed while connecting (server/proxy sockets).
    /// They must bypass the split tunnel and any VPN DNS mark conflict.
    pub transport_addrs: Vec<IpAddr>,
    /// Server list entries from the XML profile pushed by the VPN server.
    pub server_list: Vec<DiscoveredServer>,
}

pub struct SessionConfig {
    pub server_url: String,
    pub username: String,
    pub password: Zeroizing<String>,
    /// TUN file descriptor owned by the caller; kept open for the whole session.
    pub tun_fd: OwnedFd,
    /// Socket mark applied to libopenconnect's transport sockets so they
    /// always bypass the split-tunnel nftables rules.
    pub protect_socket_mark: Option<u32>,
}

pub struct SessionCallbacks {
    pub on_tunnel_up: Box<dyn FnMut(TunnelConfig) -> Result<(), String> + Send>,
    pub on_reconnected: Box<dyn FnMut(TunnelConfig) -> Result<(), String> + Send>,
}

struct CancelState {
    requested: bool,
    fd: Option<OwnedFd>,
}

#[derive(Clone)]
pub struct CancelHandle {
    state: Arc<Mutex<CancelState>>,
}

impl Default for CancelHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelHandle {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(CancelState {
                requested: false,
                fd: None,
            })),
        }
    }

    pub fn cancel(&self) {
        let mut state = self.lock();
        state.requested = true;
        if let Some(fd) = state.fd.as_ref() {
            write_cancel(fd.as_raw_fd());
        }
    }

    /// Ask the library to return from a blocking call because of an internal
    /// callback failure, without marking the session as user-cancelled.
    fn interrupt(&self) {
        let state = self.lock();
        if let Some(fd) = state.fd.as_ref() {
            write_cancel(fd.as_raw_fd());
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.lock().requested
    }

    fn set_fd(&self, fd: OwnedFd) {
        let mut state = self.lock();
        state.fd = Some(fd);
        if state.requested
            && let Some(fd) = state.fd.as_ref()
        {
            write_cancel(fd.as_raw_fd());
        }
    }

    /// Stop writing to the library's command pipe. The cancellation request
    /// itself stays latched so the caller's reconnect/cleanup loop can still
    /// observe it after `run()` returns.
    fn clear_command_pipe(&self) {
        let mut state = self.lock();
        state.fd = None;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CancelState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn write_cancel(fd: RawFd) {
    let byte = ffi::OC_CMD_CANCEL;
    // A failed write means the library is already gone; there is nothing to do.
    let _ = unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
}

struct CallbackContext {
    username: String,
    password: RefCell<Zeroizing<String>>,
    callbacks: RefCell<SessionCallbacks>,
    vpninfo: Cell<*mut ffi::openconnect_info>,
    tun_fd: OwnedFd,
    protect_socket_mark: Option<u32>,
    transport_addrs: RefCell<BTreeSet<IpAddr>>,
    cancel: CancelHandle,
    error: RefCell<Option<Error>>,
    auth_attempts: Cell<u32>,
    username_submitted: Cell<bool>,
    password_submitted: Cell<bool>,
    server_list: RefCell<Vec<DiscoveredServer>>,
}

impl CallbackContext {
    fn record_error(&self, error: Error) {
        let mut slot = self.error.borrow_mut();
        if slot.is_none() {
            *slot = Some(error);
        }
    }

    fn fail(&self, error: Error) {
        tracing::debug!(target: "splitun::openconnect", "session failure: {error}");
        self.record_error(error);
        self.cancel.interrupt();
    }

    fn take_error(&self) -> Option<Error> {
        self.error.borrow_mut().take()
    }

    fn clear_password(&self) {
        *self.password.borrow_mut() = Zeroizing::new(String::new());
    }

    fn handle_tunnel_ready(&self, reconnect: bool) {
        let vpninfo = self.vpninfo.get();
        if vpninfo.is_null() {
            self.fail(Error::Library("callback without vpninfo".into()));
            return;
        }

        // The daemon created the TUN device itself; hand its fd to the library
        // before doing anything that can fail. This makes tun_is_up() true so
        // the library never falls back to creating a device or a vpnc-script.
        if !reconnect {
            let ret = unsafe { ffi::openconnect_setup_tun_fd(vpninfo, self.tun_fd.as_raw_fd()) };
            if ret != 0 {
                self.fail(Error::Library(format!(
                    "openconnect_setup_tun_fd returned {ret}"
                )));
                return;
            }
        }

        let transport_addrs: Vec<IpAddr> = self.transport_addrs.borrow().iter().copied().collect();
        let mut config = match unsafe { read_tunnel_config(vpninfo, &transport_addrs) } {
            Ok(config) => config,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        config.server_list = self.server_list.borrow().clone();

        let result = {
            let mut callbacks = self.callbacks.borrow_mut();
            if reconnect {
                (callbacks.on_reconnected)(config)
            } else {
                (callbacks.on_tunnel_up)(config)
            }
        };
        if let Err(message) = result {
            self.fail(Error::Callback(message));
        }
    }

    fn process_auth_form(&self, form: *mut ffi::oc_auth_form) -> Result<(), Error> {
        if form.is_null() {
            return Err(Error::Callback("null authentication form".into()));
        }
        let attempts = self.auth_attempts.get() + 1;
        self.auth_attempts.set(attempts);

        let form = unsafe { &*form };
        if let Some(detail) =
            unsafe { cstr_option(form.error) }.filter(|detail| !detail.trim().is_empty())
        {
            return Err(Error::Callback(format!("authentication failed: {detail}")));
        }
        if attempts > MAX_AUTH_FORMS {
            return Err(Error::Callback(format!(
                "unsupported authentication form: server requested more than {MAX_AUTH_FORMS} forms"
            )));
        }

        let mut opt = form.opts;
        let mut username_opt: Option<*mut ffi::oc_form_opt> = None;
        let mut password_opt: Option<*mut ffi::oc_form_opt> = None;

        while !opt.is_null() {
            let current = unsafe { &*opt };
            if current.flags & ffi::OC_FORM_OPT_IGNORE != 0 {
                opt = current.next;
                continue;
            }
            let name = unsafe { cstr_option(current.name) }.unwrap_or_default();
            match current.type_ as u32 {
                ffi::OC_FORM_OPT_TEXT => {
                    if name == "username" {
                        username_opt = Some(opt);
                    } else {
                        return Err(Error::Callback(format!(
                            "unsupported authentication form text field '{name}'"
                        )));
                    }
                }
                ffi::OC_FORM_OPT_PASSWORD => {
                    if name == "password" {
                        password_opt = Some(opt);
                    } else {
                        return Err(Error::Callback(format!(
                            "unsupported authentication form password field '{name}'"
                        )));
                    }
                }
                ffi::OC_FORM_OPT_HIDDEN => {
                    // Hidden values are supplied by the server.
                }
                ffi::OC_FORM_OPT_SELECT => {
                    let is_group_select = form.authgroup_opt.cast::<ffi::oc_form_opt>() == opt;
                    if !is_group_select {
                        return Err(Error::Callback(format!(
                            "unsupported authentication form select field '{name}'"
                        )));
                    }
                    // libopenconnect does not copy authgroup_selection into
                    // the form option; it expects the UI to set the chosen
                    // choice's name as the option value.
                    let select = unsafe { &*(opt as *const ffi::oc_form_opt_select) };
                    if select.nr_choices <= 0 {
                        return Err(Error::Callback(
                            "authentication form group selection has no choices".into(),
                        ));
                    }
                    let selection = form.authgroup_selection;
                    if selection < 0 || selection >= select.nr_choices {
                        return Err(Error::Callback(format!(
                            "invalid authentication group selection index {selection}"
                        )));
                    }
                    let choice = unsafe { *select.choices.add(selection as usize) };
                    if choice.is_null() {
                        return Err(Error::Callback(
                            "authentication form has a null group choice".into(),
                        ));
                    }
                    let choice_name = unsafe { (*choice).name };
                    set_option_value_cstr(opt, choice_name)?;
                }
                other => {
                    return Err(Error::Callback(format!(
                        "unsupported authentication form option type {other}"
                    )));
                }
            }
            opt = current.next;
        }

        if username_opt.is_none() && password_opt.is_none() {
            return Err(Error::Callback(
                "unsupported authentication form: missing username or password field".into(),
            ));
        }
        // Some AnyConnect-compatible servers ask for username and password in
        // separate forms. Filling either one present is fine, but never
        // resubmit the same credential after the server asks again.
        if password_opt.is_some() && self.password_submitted.get() {
            return Err(Error::Callback(
                "authentication failed: server requested the password again".into(),
            ));
        }
        if username_opt.is_some() && password_opt.is_none() && self.username_submitted.get() {
            return Err(Error::Callback(
                "authentication failed: server requested the username again".into(),
            ));
        }
        if let Some(opt) = username_opt {
            set_option_value(opt, &self.username)?;
            self.username_submitted.set(true);
        }
        if let Some(opt) = password_opt {
            let password = self.password.borrow();
            set_option_value(opt, password.as_str())?;
            self.password_submitted.set(true);
        }
        Ok(())
    }

    fn protect_socket(&self, fd: RawFd) {
        if let Some(mark) = self.protect_socket_mark {
            // SAFETY: `mark` is a live u32 and `fd` is valid for the duration
            // of the library callback; setsockopt only reads the value.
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
                // A transport socket without its bypass mark can be captured
                // by the split-tunnel rules. Report the failure as a session
                // error and interrupt libopenconnect instead of letting the
                // tunnel continue in a partially protected state.
                self.fail(Error::ProtectSocket(format!(
                    "failed to set SO_MARK on transport socket: {}",
                    std::io::Error::last_os_error()
                )));
                return;
            }
        }
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: `storage` and `length` are valid and large enough for any
        // socket address the kernel returns.
        let result = unsafe {
            libc::getpeername(
                fd,
                (&mut storage as *mut libc::sockaddr_storage).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return;
        }
        let address = match storage.ss_family as i32 {
            libc::AF_INET => {
                // SAFETY: ss_family is AF_INET, so the storage holds a
                // sockaddr_in.
                let sin = unsafe { &*(&storage as *const _ as *const libc::sockaddr_in) };
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            }
            libc::AF_INET6 => {
                // SAFETY: ss_family is AF_INET6, so the storage holds a
                // sockaddr_in6.
                let sin6 = unsafe { &*(&storage as *const _ as *const libc::sockaddr_in6) };
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        };
        if let Some(address) = address {
            self.transport_addrs.borrow_mut().insert(address);
        }
    }
}

extern "C" fn protect_socket_cb(privdata: *mut c_void, fd: c_int) {
    guarded_callback(privdata, "protect_socket", |context| {
        context.protect_socket(fd);
    });
}

fn set_option_value(opt: *mut ffi::oc_form_opt, value: &str) -> Result<(), Error> {
    if value.as_bytes().contains(&0) {
        return Err(Error::InvalidCredential("contains NUL byte"));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len() + 1));
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    let ret = unsafe { ffi::openconnect_set_option_value(opt, bytes.as_ptr().cast()) };
    if ret != 0 {
        Err(Error::Library(format!(
            "openconnect_set_option_value returned {ret}"
        )))
    } else {
        Ok(())
    }
}

fn set_option_value_cstr(opt: *mut ffi::oc_form_opt, value: *const c_char) -> Result<(), Error> {
    if value.is_null() {
        return Err(Error::Callback(
            "authentication form option has no value".into(),
        ));
    }
    let ret = unsafe { ffi::openconnect_set_option_value(opt, value) };
    if ret != 0 {
        Err(Error::Library(format!(
            "openconnect_set_option_value returned {ret}"
        )))
    } else {
        Ok(())
    }
}

extern "C" fn validate_peer_cert_cb(privdata: *mut c_void, reason: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let reason = unsafe { cstr_option(reason) }.unwrap_or_else(|| "unknown".into());
        if let Some(context) = context_from(privdata) {
            context.record_error(Error::Callback(format!(
                "server certificate rejected: {reason}"
            )));
        }
        1
    }))
    .unwrap_or(1)
}

extern "C" fn write_new_config_cb(
    privdata: *mut c_void,
    buf: *const c_char,
    buflen: c_int,
) -> c_int {
    // The server-pushed XML profile may carry a ServerList. Parsing failures
    // are ignored: the server list is informational and must never break an
    // otherwise working connection. Never log the XML content itself.
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(context) = context_from(privdata) else {
            return;
        };
        if buf.is_null() || buflen <= 0 {
            return;
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.cast::<u8>(), buflen as usize) };
        let xml = String::from_utf8_lossy(bytes);
        let servers = parse_server_list(&xml);
        if !servers.is_empty() {
            *context.server_list.borrow_mut() = servers;
        }
    }));
    if result.is_err() {
        tracing::debug!(
            target: "splitun::openconnect",
            "failed to process the server-provided configuration"
        );
    }
    0
}

fn parse_server_list(xml: &str) -> Vec<DiscoveredServer> {
    let mut servers = Vec::new();
    for server_list in element_contents(xml, "ServerList") {
        for entry in element_contents(server_list, "HostEntry") {
            let host_name = child_text(entry, "HostName");
            let host_address = child_text(entry, "HostAddress");
            if host_address.is_empty() {
                continue;
            }
            let host_name = if host_name.is_empty() {
                host_address.clone()
            } else {
                host_name
            };
            let server = DiscoveredServer {
                host_name,
                host_address,
            };
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }
    servers
}

/// Return the raw contents of every `<tag ...>...</tag>` element in `xml`.
/// The AnyConnect profile format is simple enough that a full XML parser is
/// unnecessary here; unmatched or unrelated tags are ignored.
fn element_contents<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut contents = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(first) = after.chars().next() else {
            break;
        };
        if first != '>' && first != '/' && !first.is_whitespace() {
            rest = after;
            continue;
        }
        let Some(open_end) = after.find('>') else {
            break;
        };
        if after[..open_end].trim_end().ends_with('/') {
            rest = &after[open_end + 1..];
            continue;
        }
        let body = &after[open_end + 1..];
        let Some(close_at) = body.find(&close) else {
            break;
        };
        contents.push(&body[..close_at]);
        rest = &body[close_at + close.len()..];
    }
    contents
}

fn child_text(element: &str, tag: &str) -> String {
    element_contents(element, tag)
        .first()
        .map(|raw| decode_xml_text(raw).trim().to_owned())
        .unwrap_or_default()
}

fn decode_xml_text(raw: &str) -> String {
    let mut decoded = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(position) = rest.find('&') {
        decoded.push_str(&rest[..position]);
        let after = &rest[position + 1..];
        let Some(end) = after.find(';') else {
            decoded.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..end];
        let value = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|code| u32::from_str_radix(code, 16).ok())
                .or_else(|| {
                    entity
                        .strip_prefix('#')
                        .and_then(|code| code.parse::<u32>().ok())
                })
                .and_then(char::from_u32),
        };
        if let Some(value) = value {
            decoded.push(value);
            rest = &after[end + 1..];
        } else {
            decoded.push('&');
            rest = after;
        }
    }
    decoded.push_str(rest);
    decoded
}

extern "C" fn process_auth_form_cb(privdata: *mut c_void, form: *mut ffi::oc_auth_form) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(context) = context_from(privdata) else {
            return ffi::OC_FORM_RESULT_ERR as c_int;
        };
        match context.process_auth_form(form) {
            Ok(()) => ffi::OC_FORM_RESULT_OK as c_int,
            Err(error) => {
                context.record_error(error);
                ffi::OC_FORM_RESULT_ERR as c_int
            }
        }
    }));
    result.unwrap_or(ffi::OC_FORM_RESULT_ERR as c_int)
}

extern "C" fn setup_tun_cb(privdata: *mut c_void) {
    guarded_callback(privdata, "setup_tun", |context| {
        context.handle_tunnel_ready(false);
    });
}

extern "C" fn reconnected_cb(privdata: *mut c_void) {
    guarded_callback(privdata, "reconnected", |context| {
        context.handle_tunnel_ready(true);
    });
}

/// Runs an FFI callback body without letting a panic unwind across `extern "C"`.
/// A panic in the body becomes a recorded session error and interrupts the
/// library; the outer guard also contains panics from error reporting itself.
fn guarded_callback(
    privdata: *mut c_void,
    name: &'static str,
    body: impl FnOnce(&CallbackContext),
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(context) = context_from(privdata) else {
            return;
        };
        if catch_unwind(AssertUnwindSafe(|| body(context))).is_err() {
            context.fail(Error::Callback(format!("panic in {name} callback")));
        }
    }));
}

fn context_from<'a>(privdata: *mut c_void) -> Option<&'a CallbackContext> {
    if privdata.is_null() {
        None
    } else {
        Some(unsafe { &*(privdata as *const CallbackContext) })
    }
}

/// Log entry point used by the C progress shim.
///
/// # Safety
/// Arguments may be null or arbitrary; this function does not dereference them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn splitun_oc_log(
    _privdata: *mut c_void,
    _level: c_int,
    _message: *const c_char,
) {
    // Intentionally do not forward libopenconnect's progress messages to the
    // log pipeline: they contain server URLs, hostnames and IP addresses. The
    // daemon records higher-level connection state without destinations.
}

unsafe fn cstr_option(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        None
    } else {
        Some(
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned(),
        )
    }
}

unsafe fn read_tunnel_config(
    vpninfo: *mut ffi::openconnect_info,
    observed_transport: &[IpAddr],
) -> Result<TunnelConfig, Error> {
    let mut info: *const ffi::oc_ip_info = ptr::null();
    let ret = unsafe {
        ffi::openconnect_get_ip_info(vpninfo, &mut info, ptr::null_mut(), ptr::null_mut())
    };
    if ret != 0 || info.is_null() {
        return Err(Error::Library(format!(
            "openconnect_get_ip_info returned {ret}"
        )));
    }
    let info = unsafe { &*info };

    let ipv4 = match (unsafe { cstr_option(info.addr) }, unsafe {
        cstr_option(info.netmask)
    }) {
        (None, None) => None,
        (Some(address), Some(netmask)) => {
            let address = address
                .parse::<Ipv4Addr>()
                .map_err(|_| Error::TunnelConfig("invalid IPv4 address from server".into()))?;
            let netmask = netmask
                .parse::<Ipv4Addr>()
                .map_err(|_| Error::TunnelConfig("invalid IPv4 netmask from server".into()))?;
            let prefix_len = prefix_len_from_netmask(netmask).ok_or_else(|| {
                Error::TunnelConfig("non-contiguous IPv4 netmask from server".into())
            })?;
            Some(Ipv4Config {
                address,
                prefix_len,
            })
        }
        _ => {
            return Err(Error::TunnelConfig(
                "server supplied an incomplete IPv4 configuration".into(),
            ));
        }
    };

    let ipv6 = match parse_ipv6_config(unsafe { cstr_option(info.addr6) }, unsafe {
        cstr_option(info.netmask6)
    }) {
        Ok(ipv6) => ipv6,
        Err(error) => {
            tracing::warn!(
                target: "splitun::openconnect",
                "ignoring invalid IPv6 tunnel configuration: {error}"
            );
            None
        }
    };

    let mtu = u32::try_from(info.mtu).ok().filter(|mtu| *mtu > 0);

    let server_ip =
        unsafe { cstr_option(ffi::openconnect_get_hostname(vpninfo)) }.and_then(|host| {
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(&host);
            host.parse::<IpAddr>().ok()
        });
    let mut transport_addrs: BTreeSet<IpAddr> = observed_transport.iter().copied().collect();
    if let Some(server_ip) = server_ip {
        transport_addrs.insert(server_ip);
    }

    let mut dns_servers = Vec::new();
    for entry in info.dns {
        let Some(value) = (unsafe { cstr_option(entry) }) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let address = value
            .parse::<IpAddr>()
            .map_err(|_| Error::TunnelConfig("invalid DNS server address from server".into()))?;
        if !dns_servers.contains(&address) {
            dns_servers.push(address);
        }
    }

    Ok(TunnelConfig {
        ipv4,
        ipv6,
        mtu,
        server_ip,
        dns_servers,
        transport_addrs: transport_addrs.into_iter().collect(),
        server_list: Vec::new(),
    })
}

fn parse_ipv6_config(
    addr6: Option<String>,
    netmask6: Option<String>,
) -> Result<Option<Ipv6Config>, Error> {
    let addr6 = addr6
        .filter(|value| !value.is_empty())
        .map(|value| parse_ipv6_field(&value))
        .transpose()?;
    let netmask6 = netmask6
        .filter(|value| !value.is_empty())
        .map(|value| parse_ipv6_field(&value))
        .transpose()?;

    match (addr6, netmask6) {
        (None, None) => Ok(None),
        (Some((address, prefix)), None) => Ok(Some(Ipv6Config {
            address,
            prefix_len: prefix.unwrap_or(128),
        })),
        (None, Some((address, Some(prefix)))) => Ok(Some(Ipv6Config {
            address,
            prefix_len: prefix,
        })),
        (Some((address, _)), Some((netmask_address, Some(prefix)))) => {
            if address != netmask_address {
                return Err(Error::TunnelConfig(
                    "server supplied conflicting IPv6 addresses".into(),
                ));
            }
            Ok(Some(Ipv6Config {
                address,
                prefix_len: prefix,
            }))
        }
        (Some((address, prefix)), Some((other_address, None))) => {
            // A bare netmask can be a real mask or libopenconnect's
            // Address-IP6 quirk that puts the tunnel address in `netmask6`.
            if address == other_address {
                Ok(Some(Ipv6Config {
                    address,
                    prefix_len: prefix.unwrap_or(128),
                }))
            } else if let Some(prefix_len) = prefix_len_from_ipv6_netmask(other_address) {
                Ok(Some(Ipv6Config {
                    address,
                    prefix_len,
                }))
            } else {
                Err(Error::TunnelConfig(
                    "server supplied conflicting IPv6 addresses".into(),
                ))
            }
        }
        (None, Some((address, None))) => {
            if prefix_len_from_ipv6_netmask(address).is_some() {
                return Err(Error::TunnelConfig(
                    "server supplied an incomplete IPv6 configuration".into(),
                ));
            }
            Ok(Some(Ipv6Config {
                address,
                prefix_len: 128,
            }))
        }
    }
}

fn parse_ipv6_field(value: &str) -> Result<(Ipv6Addr, Option<u8>), Error> {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    let address = address
        .parse::<Ipv6Addr>()
        .map_err(|_| Error::TunnelConfig("invalid IPv6 address from server".into()))?;
    let prefix = prefix
        .map(|prefix| {
            prefix
                .parse::<u8>()
                .ok()
                .filter(|len| *len <= 128)
                .ok_or_else(|| Error::TunnelConfig("invalid IPv6 prefix length from server".into()))
        })
        .transpose()?;
    Ok((address, prefix))
}

fn prefix_len_from_ipv6_netmask(mask: Ipv6Addr) -> Option<u8> {
    let bits = u128::from(mask);
    let inverted = !bits;
    if inverted & inverted.wrapping_add(1) == 0 {
        Some(bits.count_ones() as u8)
    } else {
        None
    }
}

fn prefix_len_from_netmask(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let inverted = !bits;
    if inverted & inverted.wrapping_add(1) == 0 {
        Some(bits.count_ones() as u8)
    } else {
        None
    }
}

impl fmt::Display for Ipv4Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

impl fmt::Display for Ipv6Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

/// Runs a full OpenConnect session on the current thread until it ends.
///
/// `cancel` must be the same handle whose [`CancelHandle::cancel`] the caller
/// uses to stop the session; it is wired to the library's command pipe.
pub fn run(
    config: SessionConfig,
    callbacks: SessionCallbacks,
    cancel: CancelHandle,
) -> Result<(), Error> {
    validate_server_url(&config.server_url)?;
    let context = Box::new(CallbackContext {
        username: config.username,
        password: RefCell::new(config.password),
        callbacks: RefCell::new(callbacks),
        vpninfo: Cell::new(ptr::null_mut()),
        tun_fd: config.tun_fd,
        cancel: cancel.clone(),
        error: RefCell::new(None),
        auth_attempts: Cell::new(0),
        username_submitted: Cell::new(false),
        password_submitted: Cell::new(false),
        server_list: RefCell::new(Vec::new()),
        protect_socket_mark: config.protect_socket_mark,
        transport_addrs: RefCell::new(BTreeSet::new()),
    });

    let vpninfo = unsafe {
        ffi::openconnect_vpninfo_new(
            c"SplitTun".as_ptr(),
            Some(validate_peer_cert_cb),
            Some(write_new_config_cb),
            Some(process_auth_form_cb),
            Some(splitun_oc_progress),
            (&*context as *const CallbackContext).cast_mut().cast(),
        )
    };
    if vpninfo.is_null() {
        return Err(Error::Library(
            "openconnect_vpninfo_new returned NULL".into(),
        ));
    }
    context.vpninfo.set(vpninfo);

    let outcome = unsafe { drive(vpninfo, &config.server_url, &context) };
    let recorded_error = context.take_error();

    // Stop accepting cancels before the library closes the command pipe.
    cancel.clear_command_pipe();
    context.vpninfo.set(ptr::null_mut());
    unsafe { ffi::openconnect_vpninfo_free(vpninfo) };

    match recorded_error {
        Some(error) => Err(error),
        None => outcome,
    }
}

unsafe fn drive(
    vpninfo: *mut ffi::openconnect_info,
    server_url: &str,
    context: &CallbackContext,
) -> Result<(), Error> {
    unsafe {
        ffi::openconnect_set_loglevel(vpninfo, ffi::PRG_INFO as c_int);
        ffi::openconnect_set_setup_tun_handler(vpninfo, Some(setup_tun_cb));
        ffi::openconnect_set_reconnected_handler(vpninfo, Some(reconnected_cb));
        ffi::openconnect_set_protect_socket_handler(vpninfo, Some(protect_socket_cb));
    }

    let mut url = Vec::with_capacity(server_url.len() + 1);
    url.extend_from_slice(server_url.as_bytes());
    url.push(0);
    let ret = unsafe { ffi::openconnect_parse_url(vpninfo, url.as_ptr().cast()) };
    if ret != 0 {
        return Err(Error::Library(format!(
            "failed to parse server URL (openconnect_parse_url returned {ret})"
        )));
    }

    let cmd_fd = unsafe { ffi::openconnect_setup_cmd_pipe(vpninfo) };
    if cmd_fd < 0 {
        return Err(Error::Library("openconnect_setup_cmd_pipe failed".into()));
    }
    let dup = unsafe { libc::dup(cmd_fd) };
    if dup < 0 {
        return Err(Error::Library(format!(
            "failed to duplicate command pipe: {}",
            std::io::Error::last_os_error()
        )));
    }
    context.cancel.set_fd(unsafe { OwnedFd::from_raw_fd(dup) });

    let ret = unsafe { ffi::openconnect_obtain_cookie(vpninfo) };
    if let Some(error) = context.take_error() {
        return Err(error);
    }
    if ret != 0 {
        if context.cancel.is_cancelled() {
            return Ok(());
        }
        return Err(Error::Library(format!(
            "authentication failed (openconnect_obtain_cookie returned {ret})"
        )));
    }
    // The password is only needed for the initial authentication form.
    context.clear_password();

    let ret = unsafe { ffi::openconnect_make_cstp_connection(vpninfo) };
    if let Some(error) = context.take_error() {
        return Err(error);
    }
    if ret != 0 {
        if context.cancel.is_cancelled() {
            return Ok(());
        }
        return Err(Error::Library(format!(
            "failed to establish CSTP connection (openconnect_make_cstp_connection returned {ret})"
        )));
    }

    // M0 has no daemon-managed reconnect loop, so reconnect_timeout is 0.
    let ret = unsafe { ffi::openconnect_mainloop(vpninfo, 0, 0) };
    if let Some(error) = context.take_error() {
        return Err(error);
    }
    if context.cancel.is_cancelled() {
        return Ok(());
    }
    Err(Error::Library(format!(
        "session ended unexpectedly (openconnect_mainloop returned {ret})"
    )))
}

/// Mirrors the profile validation done by the daemon so the FFI boundary is
/// safe even for `Request::Connect`, which bypasses profile validation.
/// `openconnect_parse_url` takes a C string and would silently truncate a URL
/// at an embedded NUL byte.
fn validate_server_url(server_url: &str) -> Result<(), Error> {
    if !(server_url.starts_with("http://") || server_url.starts_with("https://")) {
        return Err(Error::InvalidServerUrl("must be an http(s) URL".into()));
    }
    if server_url
        .chars()
        .any(|character| character == '\0' || character.is_whitespace())
    {
        return Err(Error::InvalidServerUrl(
            "must not contain NUL bytes or whitespace".into(),
        ));
    }
    let authority = server_url
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
        .unwrap_or_default();
    if authority.contains('@') {
        return Err(Error::InvalidServerUrl(
            "must not contain userinfo; credentials belong in the vault".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    fn test_context() -> Box<CallbackContext> {
        let tun_fd = std::fs::File::open("/dev/null").unwrap().into();
        Box::new(CallbackContext {
            username: "alice".into(),
            password: RefCell::new(Zeroizing::new("secret".into())),
            callbacks: RefCell::new(SessionCallbacks {
                on_tunnel_up: Box::new(|_| Ok(())),
                on_reconnected: Box::new(|_| Ok(())),
            }),
            vpninfo: Cell::new(ptr::null_mut()),
            tun_fd,
            cancel: CancelHandle::new(),
            error: RefCell::new(None),
            auth_attempts: Cell::new(0),
            username_submitted: Cell::new(false),
            password_submitted: Cell::new(false),
            server_list: RefCell::new(Vec::new()),
            protect_socket_mark: None,
            transport_addrs: RefCell::new(BTreeSet::new()),
        })
    }

    fn empty_option() -> ffi::oc_form_opt {
        // SAFETY: all-zero is a valid empty option; pointers are filled in below.
        unsafe { std::mem::zeroed() }
    }

    fn ipv6_config(address: &str, prefix_len: u8) -> Option<Ipv6Config> {
        Some(Ipv6Config {
            address: address.parse().unwrap(),
            prefix_len,
        })
    }

    #[test]
    fn parse_ipv6_config_accepts_complete_matching_config() {
        assert_eq!(
            parse_ipv6_config(Some("2001:db8::5".into()), Some("2001:db8::5/64".into())).unwrap(),
            ipv6_config("2001:db8::5", 64)
        );
        assert_eq!(
            parse_ipv6_config(None, Some("2001:db8::5/64".into())).unwrap(),
            ipv6_config("2001:db8::5", 64)
        );
        assert_eq!(parse_ipv6_config(None, None).unwrap(), None);
        assert_eq!(
            parse_ipv6_config(Some(String::new()), Some(String::new())).unwrap(),
            None
        );

        // libopenconnect can emit the address alone, a prefix on either side,
        // or the Address-IP6 quirk with no separate addr6 value.
        assert_eq!(
            parse_ipv6_config(Some("2001:db8::5".into()), None).unwrap(),
            ipv6_config("2001:db8::5", 128)
        );
        assert_eq!(
            parse_ipv6_config(Some("2001:db8::5/64".into()), None).unwrap(),
            ipv6_config("2001:db8::5", 64)
        );
        assert_eq!(
            parse_ipv6_config(
                Some("2001:db8::5".into()),
                Some("ffff:ffff:ffff:ffff::".into())
            )
            .unwrap(),
            ipv6_config("2001:db8::5", 64)
        );
        assert_eq!(
            parse_ipv6_config(Some("2001:db8::5/64".into()), Some("2001:db8::5".into())).unwrap(),
            ipv6_config("2001:db8::5", 64)
        );
        assert_eq!(
            parse_ipv6_config(
                Some("2001:db8::5".into()),
                Some("2001:0db8:0000:0000:0000:0000:0000:0005".into())
            )
            .unwrap(),
            ipv6_config("2001:db8::5", 128)
        );
        assert_eq!(
            parse_ipv6_config(None, Some("2001:db8::5".into())).unwrap(),
            ipv6_config("2001:db8::5", 128)
        );
    }

    #[test]
    fn parse_ipv6_config_rejects_incomplete_or_invalid_config() {
        for (addr6, netmask6) in [
            // A bare netmask with no address cannot be distinguished from a
            // bare tunnel address when it is a valid contiguous mask.
            (None, Some("ffff:ffff:ffff:ffff::")),
            (Some("2001:db8::6"), Some("2001:db8::5/64")),
            (Some("2001:db8::6"), Some("ffff:0:ffff::")),
            (Some("not-an-address"), Some("2001:db8::5/64")),
            (None, Some("2001:db8::5/129")),
            (None, Some("nope/64")),
            (None, Some("/64")),
            (Some("nope"), None),
        ] {
            let result = parse_ipv6_config(addr6.map(str::to_owned), netmask6.map(str::to_owned));
            assert!(
                matches!(result, Err(Error::TunnelConfig(_))),
                "{addr6:?} {netmask6:?} -> {result:?}"
            );
        }
    }

    #[test]
    fn netmask_prefix_len() {
        assert_eq!(
            prefix_len_from_netmask(Ipv4Addr::new(255, 255, 255, 0)),
            Some(24)
        );
        assert_eq!(
            prefix_len_from_netmask(Ipv4Addr::new(255, 255, 255, 255)),
            Some(32)
        );
        assert_eq!(prefix_len_from_netmask(Ipv4Addr::new(0, 0, 0, 0)), Some(0));
        assert_eq!(prefix_len_from_netmask(Ipv4Addr::new(255, 0, 255, 0)), None);
    }

    #[test]
    fn server_list_parses_host_entries_and_deduplicates() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
            <AnyConnectProfile>
              <ServerList>
                <HostEntry>
                  <HostName>Office</HostName>
                  <HostAddress>vpn.example.com</HostAddress>
                </HostEntry>
                <HostEntry>
                  <HostName>Office</HostName>
                  <HostAddress>vpn.example.com</HostAddress>
                </HostEntry>
                <HostEntry>
                  <HostAddress>vpn2.example.com</HostAddress>
                </HostEntry>
                <HostEntry>
                  <HostName>Missing address</HostName>
                </HostEntry>
              </ServerList>
            </AnyConnectProfile>"#;
        assert_eq!(
            parse_server_list(xml),
            vec![
                DiscoveredServer {
                    host_name: "Office".into(),
                    host_address: "vpn.example.com".into(),
                },
                DiscoveredServer {
                    host_name: "vpn2.example.com".into(),
                    host_address: "vpn2.example.com".into(),
                },
            ]
        );
    }

    #[test]
    fn server_list_parse_failure_is_not_fatal() {
        assert!(parse_server_list("not xml").is_empty());
        assert!(parse_server_list("<AnyConnectProfile/>").is_empty());
    }

    #[test]
    fn cancellation_stays_latched_after_command_pipe_is_cleared() {
        let cancel = CancelHandle::new();
        cancel.cancel();
        cancel.clear_command_pipe();
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn internal_interrupt_does_not_mark_user_cancellation() {
        let cancel = CancelHandle::new();
        cancel.interrupt();
        assert!(!cancel.is_cancelled());
    }

    #[test]
    fn fills_username_and_password_fields() {
        let context = test_context();
        let username_name = CString::new("username").unwrap();
        let password_name = CString::new("password").unwrap();
        let mut options = [empty_option(), empty_option()];
        options[0].type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        options[0].name = username_name.as_ptr().cast_mut();
        options[1].type_ = ffi::OC_FORM_OPT_PASSWORD as c_int;
        options[1].name = password_name.as_ptr().cast_mut();
        // SAFETY: the array lives until the pointers are consumed.
        unsafe {
            options[0].next = options.as_mut_ptr().add(1);
        }
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = options.as_mut_ptr();

        context.process_auth_form(&mut form).unwrap();

        let username = unsafe { CStr::from_ptr(options[0]._value) }
            .to_str()
            .unwrap();
        let password = unsafe { CStr::from_ptr(options[1]._value) }
            .to_str()
            .unwrap();
        assert_eq!(username, "alice");
        assert_eq!(password, "secret");
        // openconnect_set_option_value strdup()s the values.
        unsafe {
            libc::free(options[0]._value.cast());
            libc::free(options[1]._value.cast());
        }
    }

    #[test]
    fn fills_selected_group_choice() {
        let context = test_context();
        let group_list_name = CString::new("group_list").unwrap();
        let username_name = CString::new("username").unwrap();
        let password_name = CString::new("password").unwrap();
        let staff = CString::new("staff").unwrap();
        let admins = CString::new("admins").unwrap();

        let mut staff_choice = ffi::oc_choice {
            name: staff.as_ptr().cast_mut(),
            label: staff.as_ptr().cast_mut(),
            auth_type: ptr::null_mut(),
            override_name: ptr::null_mut(),
            override_label: ptr::null_mut(),
        };
        let mut admins_choice = ffi::oc_choice {
            name: admins.as_ptr().cast_mut(),
            label: admins.as_ptr().cast_mut(),
            auth_type: ptr::null_mut(),
            override_name: ptr::null_mut(),
            override_label: ptr::null_mut(),
        };
        let mut choices = [
            &mut staff_choice as *mut ffi::oc_choice,
            &mut admins_choice as *mut ffi::oc_choice,
        ];
        let mut select = ffi::oc_form_opt_select {
            form: empty_option(),
            nr_choices: 2,
            choices: choices.as_mut_ptr(),
        };
        select.form.type_ = ffi::OC_FORM_OPT_SELECT as c_int;
        select.form.name = group_list_name.as_ptr().cast_mut();

        let mut options = [empty_option(), empty_option()];
        options[0].type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        options[0].name = username_name.as_ptr().cast_mut();
        options[1].type_ = ffi::OC_FORM_OPT_PASSWORD as c_int;
        options[1].name = password_name.as_ptr().cast_mut();
        // SAFETY: all arrays live until the form is processed.
        unsafe {
            options[0].next = options.as_mut_ptr().add(1);
            select.form.next = options.as_mut_ptr();
        }

        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut select.form;
        form.authgroup_opt = &mut select;
        form.authgroup_selection = 1;

        context.process_auth_form(&mut form).unwrap();

        let group = unsafe { CStr::from_ptr(select.form._value) }
            .to_str()
            .unwrap();
        assert_eq!(group, "admins");
        // openconnect_set_option_value strdup()s the text/password values, but
        // points a select value at the choice name.
        unsafe {
            libc::free(options[0]._value.cast());
            libc::free(options[1]._value.cast());
        }
    }

    #[test]
    fn skips_ignored_form_fields() {
        let context = test_context();
        let ignored_name = CString::new("secondary_username").unwrap();
        let username_name = CString::new("username").unwrap();
        let password_name = CString::new("password").unwrap();
        let mut options = [empty_option(), empty_option(), empty_option()];
        options[0].type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        options[0].name = ignored_name.as_ptr().cast_mut();
        options[0].flags = ffi::OC_FORM_OPT_IGNORE;
        options[1].type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        options[1].name = username_name.as_ptr().cast_mut();
        options[2].type_ = ffi::OC_FORM_OPT_PASSWORD as c_int;
        options[2].name = password_name.as_ptr().cast_mut();
        // SAFETY: the array lives until the form is processed.
        unsafe {
            options[0].next = options.as_mut_ptr().add(1);
            options[1].next = options.as_mut_ptr().add(2);
        }
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = options.as_mut_ptr();

        context.process_auth_form(&mut form).unwrap();

        assert!(options[0]._value.is_null());
        unsafe {
            assert_eq!(CStr::from_ptr(options[1]._value).to_str().unwrap(), "alice");
            assert_eq!(
                CStr::from_ptr(options[2]._value).to_str().unwrap(),
                "secret"
            );
            libc::free(options[1]._value.cast());
            libc::free(options[2]._value.cast());
        }
    }

    #[test]
    fn rejects_unsupported_form_field() {
        let context = test_context();
        let token_name = CString::new("token").unwrap();
        let mut option = empty_option();
        option.type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        option.name = token_name.as_ptr().cast_mut();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut option;

        assert!(context.process_auth_form(&mut form).is_err());
    }

    #[test]
    fn fills_username_then_password_in_separate_forms() {
        let context = test_context();
        let username_name = CString::new("username").unwrap();
        let mut username = empty_option();
        username.type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        username.name = username_name.as_ptr().cast_mut();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut username;
        context.process_auth_form(&mut form).unwrap();
        unsafe {
            assert_eq!(CStr::from_ptr(username._value).to_str().unwrap(), "alice");
            libc::free(username._value.cast());
        }

        let password_name = CString::new("password").unwrap();
        let mut password = empty_option();
        password.type_ = ffi::OC_FORM_OPT_PASSWORD as c_int;
        password.name = password_name.as_ptr().cast_mut();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut password;
        context.process_auth_form(&mut form).unwrap();
        unsafe {
            assert_eq!(CStr::from_ptr(password._value).to_str().unwrap(), "secret");
            libc::free(password._value.cast());
        }
    }

    #[test]
    fn rejects_repeated_password_submission() {
        let context = test_context();
        let password_name = CString::new("password").unwrap();
        let mut first = empty_option();
        first.type_ = ffi::OC_FORM_OPT_PASSWORD as c_int;
        first.name = password_name.as_ptr().cast_mut();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut first;
        context.process_auth_form(&mut form).unwrap();
        unsafe {
            libc::free(first._value.cast());
        }

        let mut second = empty_option();
        second.type_ = ffi::OC_FORM_OPT_PASSWORD as c_int;
        second.name = password_name.as_ptr().cast_mut();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut second;
        let error = context.process_auth_form(&mut form).unwrap_err();
        assert!(error.to_string().contains("password again"), "{error}");
        assert!(second._value.is_null());
    }

    #[test]
    fn rejects_repeated_username_form() {
        let context = test_context();
        let username_name = CString::new("username").unwrap();
        let mut first = empty_option();
        first.type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        first.name = username_name.as_ptr().cast_mut();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut first;
        context.process_auth_form(&mut form).unwrap();
        unsafe {
            libc::free(first._value.cast());
        }

        let mut second = empty_option();
        second.type_ = ffi::OC_FORM_OPT_TEXT as c_int;
        second.name = username_name.as_ptr().cast_mut();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.opts = &mut second;
        let error = context.process_auth_form(&mut form).unwrap_err();
        assert!(error.to_string().contains("username again"), "{error}");
        assert!(second._value.is_null());
    }

    #[test]
    fn reports_server_form_error() {
        let context = test_context();
        let message = CString::new("invalid credentials").unwrap();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };
        form.error = message.as_ptr().cast_mut();
        let error = context.process_auth_form(&mut form).unwrap_err();
        assert!(error.to_string().contains("invalid credentials"), "{error}");
    }

    #[test]
    fn rejects_form_without_credentials() {
        let context = test_context();
        let mut form: ffi::oc_auth_form = unsafe { std::mem::zeroed() };

        assert!(context.process_auth_form(&mut form).is_err());
    }

    #[test]
    fn validates_server_url_before_ffi() {
        assert!(validate_server_url("https://vpn.example.com").is_ok());
        assert!(validate_server_url("http://vpn.example.com/path?x=1").is_ok());
        for invalid in [
            "",
            "ftp://vpn.example.com",
            "https://vpn.example.com\0.evil.example",
            " https://vpn.example.com",
            "https://vpn.example.com\r\n",
            "https://vpn example.com",
            "https://user@vpn.example.com",
            "https://user:pass@vpn.example.com",
        ] {
            assert!(
                matches!(
                    validate_server_url(invalid),
                    Err(Error::InvalidServerUrl(_))
                ),
                "expected {invalid:?} to be rejected"
            );
        }
    }

    #[test]
    fn failed_transport_socket_mark_is_a_session_error() {
        let mut context = test_context();
        context.protect_socket_mark = Some(0x54);
        context.protect_socket(-1);

        let error = context
            .take_error()
            .expect("SO_MARK failure must fail the session, not only warn");
        assert!(matches!(error, Error::ProtectSocket(_)), "{error:?}");
    }

    #[test]
    fn tunnel_callback_panics_are_recorded_as_session_errors() {
        let context = test_context();
        let privdata = (&*context as *const CallbackContext)
            .cast_mut()
            .cast::<c_void>();
        guarded_callback(privdata, "setup_tun", |_| panic!("boom"));

        let error = context
            .take_error()
            .expect("panic must be recorded as a session error");
        assert!(
            matches!(
                &error,
                Error::Callback(message) if message == "panic in setup_tun callback"
            ),
            "{error:?}"
        );
    }
}
