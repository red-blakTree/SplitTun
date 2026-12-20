//! VPN engine boundary and the libopenconnect-backed implementation.
//!
//! The engine owns one worker thread per session. The worker arms the network
//! session (kill switch and local DNS), creates the TUN device, drives
//! libopenconnect and forwards tunnel lifecycle callbacks to the network
//! session. After an established tunnel drops, the worker keeps the session
//! armed and retries with exponential backoff until it is cancelled; the
//! daemon owns the final cleanup so a failed cleanup can be retried.

use std::future::Future;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use splitun_openconnect::{CancelHandle, SessionCallbacks, SessionConfig, TunnelConfig, run};
use splitun_protocol::{DnsStatus, RuleAction, SecretString, ServerEntry};
use tokio::sync::mpsc::UnboundedSender;
use zeroize::Zeroizing;

use crate::net::{self, Net, TUN_NAME};
use crate::policy::Policy;
use crate::session::NetworkSession;

pub const RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
pub const RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(60);
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub struct VpnRequest {
    pub server_url: String,
    pub username: String,
    pub password: SecretString,
    pub policy: Policy,
    /// Hostname of the VPN server, always resolved directly so the transport
    /// connection never depends on a VPN-rule DNS path.
    pub transport_host: Option<String>,
}

#[derive(Debug)]
pub enum VpnEvent {
    /// Resolver takeover and kill-switch rules are installed.
    Armed,
    /// Tunnel is up and the split-tunnel network policy has been applied.
    Connected,
    /// An established tunnel dropped; the kill switch stays armed while the
    /// worker retries.
    Reconnecting { error: String },
    /// The session has ended; the daemon performs and may retry cleanup.
    Stopped { error: Option<String> },
    /// Result of one cleanup attempt spawned by the daemon.
    CleanupFinished { error: Option<String> },
    /// Server entries from the XML profile pushed by the VPN server.
    ServerList { servers: Vec<ServerEntry> },
}

pub trait VpnSession: Send + Sync {
    fn cancel(&self);
    fn set_rules(
        &self,
        policy: Policy,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + '_>>;
    fn join_app(
        &self,
        pid: i32,
        exe_path: String,
        flatpak_id: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<RuleAction>, String>> + Send + '_>>;
    fn dns_status(&self) -> Pin<Box<dyn Future<Output = DnsStatus> + Send + '_>>;
    fn kill_switch_armed(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
    fn pending_cleanup(&self) -> Pin<Box<dyn Future<Output = Vec<String>> + Send + '_>>;
    fn shutdown(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
}

/// The only abstraction over the VPN driver; tests substitute a fake.
pub trait VpnEngine: Send + Sync {
    fn start(
        &self,
        request: VpnRequest,
        events: UnboundedSender<VpnEvent>,
    ) -> Result<Box<dyn VpnSession>, String>;
}

pub struct OpenConnectEngine {
    runtime: tokio::runtime::Handle,
}

impl OpenConnectEngine {
    pub fn new(runtime: tokio::runtime::Handle) -> Self {
        Self { runtime }
    }
}

struct OpenConnectSession {
    cancel: CancelHandle,
    session: Arc<NetworkSession>,
}

impl VpnSession for OpenConnectSession {
    fn cancel(&self) {
        self.cancel.cancel();
    }

    fn set_rules(
        &self,
        policy: Policy,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + '_>> {
        let session = Arc::clone(&self.session);
        Box::pin(async move { session.set_rules(policy).await })
    }

    fn join_app(
        &self,
        pid: i32,
        exe_path: String,
        flatpak_id: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<RuleAction>, String>> + Send + '_>> {
        let session = Arc::clone(&self.session);
        Box::pin(async move {
            session
                .join_app(pid, &exe_path, flatpak_id.as_deref())
                .await
        })
    }

    fn dns_status(&self) -> Pin<Box<dyn Future<Output = DnsStatus> + Send + '_>> {
        let session = Arc::clone(&self.session);
        Box::pin(async move { session.dns_status().await })
    }

    fn kill_switch_armed(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        let session = Arc::clone(&self.session);
        Box::pin(async move { session.kill_switch_armed().await })
    }

    fn pending_cleanup(&self) -> Pin<Box<dyn Future<Output = Vec<String>> + Send + '_>> {
        let session = Arc::clone(&self.session);
        Box::pin(async move { session.pending_cleanup().await })
    }

    fn shutdown(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        let session = Arc::clone(&self.session);
        Box::pin(async move { session.shutdown().await })
    }
}

impl VpnEngine for OpenConnectEngine {
    fn start(
        &self,
        request: VpnRequest,
        events: UnboundedSender<VpnEvent>,
    ) -> Result<Box<dyn VpnSession>, String> {
        let cancel = CancelHandle::new();
        let worker_cancel = cancel.clone();
        let runtime = self.runtime.clone();
        let worker_events = events.clone();
        let net = Net::new(self.runtime.clone())?;
        let session = Arc::new(NetworkSession::new(
            net,
            request.policy.clone(),
            request.transport_host.clone(),
        ));
        let worker_session = Arc::clone(&session);

        std::thread::Builder::new()
            .name("splitun-vpn".into())
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    worker_main(
                        request,
                        worker_session,
                        worker_events.clone(),
                        runtime,
                        worker_cancel,
                    )
                }));
                let worker_error = match outcome {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error),
                    Err(_) => Some("VPN worker thread panicked".into()),
                };
                let _ = worker_events.send(VpnEvent::Stopped {
                    error: worker_error,
                });
            })
            .map_err(|e| format!("failed to spawn VPN worker thread: {e}"))?;

        Ok(Box::new(OpenConnectSession { cancel, session }))
    }
}

fn worker_main(
    request: VpnRequest,
    session: Arc<NetworkSession>,
    events: UnboundedSender<VpnEvent>,
    runtime: tokio::runtime::Handle,
    cancel: CancelHandle,
) -> Result<(), String> {
    // Arm the kill switch and resolver takeover before authentication so the
    // tunnel never starts in a fail-open state.
    runtime.block_on(session.arm())?;
    let _ = events.send(VpnEvent::Armed);
    // Keep the TUN interface alive across reconnect attempts so packets that
    // are still marked for the tunnel cannot fall back to the main table
    // while the kill switch is being installed.
    let tun_keepalive = net::create_tun(TUN_NAME)?;

    let VpnRequest {
        server_url,
        username,
        password: secret_password,
        ..
    } = request;
    let password = Zeroizing::new(secret_password.expose().to_owned());
    drop(secret_password);

    let ever_connected = Arc::new(AtomicBool::new(false));
    let connection_fresh = Arc::new(AtomicBool::new(false));
    let mut backoff = RECONNECT_INITIAL_BACKOFF;

    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let tun_fd = match duplicate_fd(&tun_keepalive) {
            Ok(fd) => fd,
            Err(error) => {
                if !ever_connected.load(Ordering::SeqCst) {
                    return Err(error);
                }
                let _ = events.send(VpnEvent::Reconnecting {
                    error: error.clone(),
                });
                tracing::warn!("failed to duplicate TUN file descriptor: {error}");
                if !ensure_kill_switch(&runtime, &session, &cancel) {
                    return Ok(());
                }
                if !sleep_with_cancel(&cancel, backoff) {
                    return Ok(());
                }
                backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
                continue;
            }
        };

        let on_tunnel_up = {
            let session = Arc::clone(&session);
            let runtime = runtime.clone();
            let events = events.clone();
            let ever_connected = Arc::clone(&ever_connected);
            let connection_fresh = Arc::clone(&connection_fresh);
            move |config: TunnelConfig| -> Result<(), String> {
                let servers = discovered_servers(&config);
                let first = !ever_connected.swap(true, Ordering::SeqCst);
                let result = if first {
                    runtime.block_on(session.tunnel_up(config))
                } else {
                    runtime.block_on(session.tunnel_reconnected(config))
                };
                if let Err(error) = result {
                    if first {
                        ever_connected.store(false, Ordering::SeqCst);
                    }
                    return Err(error);
                }
                connection_fresh.store(true, Ordering::SeqCst);
                if !servers.is_empty() {
                    let _ = events.send(VpnEvent::ServerList { servers });
                }
                let _ = events.send(VpnEvent::Connected);
                Ok(())
            }
        };
        let on_reconnected = {
            let session = Arc::clone(&session);
            let runtime = runtime.clone();
            let events = events.clone();
            let connection_fresh = Arc::clone(&connection_fresh);
            move |config: TunnelConfig| -> Result<(), String> {
                let servers = discovered_servers(&config);
                runtime.block_on(session.tunnel_reconnected(config))?;
                connection_fresh.store(true, Ordering::SeqCst);
                if !servers.is_empty() {
                    let _ = events.send(VpnEvent::ServerList { servers });
                }
                let _ = events.send(VpnEvent::Connected);
                Ok(())
            }
        };

        let config = SessionConfig {
            server_url: server_url.clone(),
            username: username.clone(),
            password: Zeroizing::new(password.as_str().to_owned()),
            tun_fd,
            protect_socket_mark: Some(net::BYPASS_MARK),
        };
        let callbacks = SessionCallbacks {
            on_tunnel_up: Box::new(on_tunnel_up),
            on_reconnected: Box::new(on_reconnected),
        };

        let outcome = run(config, callbacks, cancel.clone());
        match outcome {
            Ok(()) => {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                if !ever_connected.load(Ordering::SeqCst) {
                    // Cancelled during initial authentication.
                    return Ok(());
                }
                let error = "session ended unexpectedly".to_string();
                tracing::warn!("{error}; retrying");
                let _ = events.send(VpnEvent::Reconnecting { error });
                if !ensure_kill_switch(&runtime, &session, &cancel) {
                    return Ok(());
                }
            }
            Err(error) => {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                if !ever_connected.load(Ordering::SeqCst) {
                    return Err(error.to_string());
                }
                tracing::warn!("VPN session ended; retrying");
                let _ = events.send(VpnEvent::Reconnecting {
                    error: error.to_string(),
                });
                if !ensure_kill_switch(&runtime, &session, &cancel) {
                    return Ok(());
                }
            }
        }

        if connection_fresh.swap(false, Ordering::SeqCst) {
            backoff = RECONNECT_INITIAL_BACKOFF;
        }
        if !sleep_with_cancel(&cancel, backoff) {
            return Ok(());
        }
        backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
    }
}

fn discovered_servers(config: &TunnelConfig) -> Vec<ServerEntry> {
    config
        .server_list
        .iter()
        .map(|server| ServerEntry {
            host_name: server.host_name.clone(),
            host_address: server.host_address.clone(),
        })
        .collect()
}

fn duplicate_fd(fd: &OwnedFd) -> Result<OwnedFd, String> {
    // SAFETY: dup is called on a live file descriptor; the result is wrapped
    // in an OwnedFd that closes it on drop.
    let duplicate = unsafe { libc::dup(fd.as_raw_fd()) };
    if duplicate < 0 {
        Err(format!(
            "failed to duplicate TUN file descriptor: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
    }
}

/// Install the kill switch, retrying with backoff until it succeeds or the
/// session is cancelled. Returns false when cancelled.
fn ensure_kill_switch(
    runtime: &tokio::runtime::Handle,
    session: &Arc<NetworkSession>,
    cancel: &CancelHandle,
) -> bool {
    let mut delay = Duration::from_millis(250);
    loop {
        match runtime.block_on(session.set_degraded()) {
            Ok(()) => return true,
            Err(error) => {
                tracing::warn!("failed to arm kill switch; will retry: {error}");
                if !sleep_with_cancel(cancel, delay) {
                    return false;
                }
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
}

/// Sleep for `duration`, returning `false` if the session was cancelled.
fn sleep_with_cancel(cancel: &CancelHandle, duration: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < duration {
        if cancel.is_cancelled() {
            return false;
        }
        let remaining = duration.saturating_sub(start.elapsed());
        std::thread::sleep(remaining.min(CANCEL_POLL_INTERVAL));
    }
    !cancel.is_cancelled()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_is_interrupted_by_cancel() {
        let cancel = CancelHandle::new();
        let handle = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            handle.cancel();
        });
        let started = Instant::now();
        assert!(!sleep_with_cancel(&cancel, Duration::from_secs(5)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn sleep_returns_true_without_cancel() {
        let cancel = CancelHandle::new();
        assert!(sleep_with_cancel(&cancel, Duration::from_millis(10)));
    }
}
