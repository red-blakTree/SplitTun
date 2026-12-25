//! Daemon state machine and control-socket session handling.
//!
//! The daemon lives only while a VPN session is active or a request is in
//! flight. Once it is idle and every request has been answered, it exits; the
//! systemd socket stays around to start it again on the next connection.

mod rule_transaction;

use splitun_protocol::{
    AppInfo, ConnectionInfo, ConnectionState, DaemonState, DnsStatus, Request, Response, Rule,
    SecretString, ServerEntry, SystemInfo, validate_flatpak_id, validate_join_app,
};
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::{Zeroize, Zeroizing};

use crate::api::{self, AuthContext, PeerCredentials};
use crate::logs::LogHub;
use crate::placement::{AppPlacement, StagedPlacement};
use crate::policy::Policy;
use crate::store::Store;
use crate::vpn::{VpnEngine, VpnEvent, VpnRequest, VpnSession};
use rule_transaction::{PrepareError, PreparedRuleUpdate, RuleApplyJob, RuleTransaction};

const MAX_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
struct ConnectionPeer {
    credentials: PeerCredentials,
    start_time: Option<u64>,
}

impl ConnectionPeer {
    fn capture(credentials: PeerCredentials) -> Self {
        let start_time = match process_start_time(credentials.pid) {
            Ok(start_time) => Some(start_time),
            Err(error) => {
                tracing::debug!(
                    pid = credentials.pid,
                    "failed to read peer process start time: {error}"
                );
                None
            }
        };
        Self {
            credentials,
            start_time,
        }
    }

    fn verify_process(&self) -> Result<(), String> {
        let pid = self.credentials.pid;
        if pid <= 0 {
            return Err("invalid peer pid".into());
        }
        let Some(expected_start) = self.start_time else {
            return Err(
                "peer process identity was not captured at connection authorization".into(),
            );
        };
        let metadata = fs::metadata(format!("/proc/{pid}"))
            .map_err(|error| format!("failed to inspect /proc/{pid}: {error}"))?;
        if metadata.uid() != self.credentials.uid {
            return Err(format!(
                "pid {pid} is no longer owned by uid {}",
                self.credentials.uid
            ));
        }
        if process_start_time(pid)? != expected_start {
            return Err(format!(
                "pid {pid} was reused after the control connection was authorized"
            ));
        }
        Ok(())
    }
}

fn process_start_time(pid: i32) -> Result<u64, String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| format!("failed to read /proc/{pid}/stat: {error}"))?;
    let (_, fields) = stat
        .rsplit_once(')')
        .ok_or_else(|| format!("malformed /proc/{pid}/stat"))?;
    fields
        .split_whitespace()
        .nth(19)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| format!("malformed start time in /proc/{pid}/stat"))
}

enum Command {
    Request {
        request: Result<Request, String>,
        peer: ConnectionPeer,
        reply: oneshot::Sender<Response>,
    },
    Done,
    Closed,
    Subscribed,
    RuleApplyFinished {
        session_id: u64,
        version: u64,
        rules: Vec<Rule>,
        policy: Policy,
        stage: StagedPlacement,
        result: Result<(), String>,
        reply: oneshot::Sender<Response>,
    },
    Shutdown,
}

pub async fn run(
    listener: UnixListener,
    engine: Arc<dyn VpnEngine>,
    auth: AuthContext,
    activated: bool,
    store: Store,
    stay_alive: bool,
    placement: AppPlacement,
) -> anyhow::Result<()> {
    let (command_tx, mut command_rx) = mpsc::channel::<Command>(32);
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<VpnEvent>();
    let (rule_apply_tx, mut rule_apply_rx) = mpsc::unbounded_channel::<RuleApplyJob>();
    spawn_signal_task(command_tx.clone());
    {
        let command_tx = command_tx.clone();
        tokio::spawn(async move {
            while let Some(job) = rule_apply_rx.recv().await {
                let RuleApplyJob {
                    session_id,
                    version,
                    session,
                    rules,
                    policy,
                    stage,
                    reply,
                } = job;
                let result = session
                    .set_rules(policy.clone(), stage.dirs().clone())
                    .await;
                let _ = command_tx
                    .send(Command::RuleApplyFinished {
                        session_id,
                        version,
                        rules,
                        policy,
                        stage,
                        result,
                        reply,
                    })
                    .await;
            }
        });
    }

    let mut daemon = Daemon::new(engine, event_tx, store, placement).map_err(anyhow::Error::msg)?;
    daemon.rule_apply_tx = Some(rule_apply_tx);
    let state_rx = daemon.state_tx.subscribe();
    let mut open_connections = 0usize;
    let mut in_flight = 0usize;
    let mut handled_requests = 0usize;

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        open_connections += 1;
                        let command_tx = command_tx.clone();
                        let state_rx = state_rx.clone();
                        tokio::spawn(async move {
                            connection_task(stream, command_tx, auth, state_rx).await;
                        });
                    }
                    Err(error) => {
                        tracing::warn!("failed to accept control connection: {error}");
                    }
                }
            }
            Some(command) = command_rx.recv() => {
                match command {
                    Command::Request {
                        request,
                        peer,
                        reply,
                    } => {
                        in_flight += 1;
                        daemon.handle_request(request, peer, reply).await;
                    }
                    Command::Done => {
                        in_flight = in_flight.saturating_sub(1);
                        handled_requests += 1;
                    }
                    Command::Closed => {
                        open_connections = open_connections.saturating_sub(1);
                    }
                    Command::Subscribed => {
                        open_connections = open_connections.saturating_sub(1);
                        handled_requests += 1;
                    }
                    Command::RuleApplyFinished {
                        session_id,
                        version,
                        rules,
                        policy,
                        stage,
                        result,
                        reply,
                    } => {
                        daemon.handle_rule_applied(
                            session_id, version, rules, policy, stage, result, reply,
                        );
                    }
                    Command::Shutdown => {
                        if !daemon.begin_shutdown() {
                            break;
                        }
                    }
                }
            }
            Some(event) = event_rx.recv() => {
                daemon.handle_event(event);
            }
        }

        daemon.publish_state();

        if daemon.should_exit(
            in_flight,
            open_connections,
            handled_requests,
            activated,
            stay_alive,
        ) {
            // Connections may still be queued in the listen backlog when the
            // last handled request closes. Give pending clients a short
            // grace window so concurrent Web requests are not dropped.
            match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
                Ok(Ok((stream, _))) => {
                    open_connections += 1;
                    let command_tx = command_tx.clone();
                    let state_rx = state_rx.clone();
                    tokio::spawn(async move {
                        connection_task(stream, command_tx, auth, state_rx).await;
                    });
                }
                _ => break,
            }
        }
    }

    tracing::info!("no active VPN session; exiting");
    Ok(())
}

struct Daemon {
    engine: Arc<dyn VpnEngine>,
    event_tx: UnboundedSender<VpnEvent>,
    phase: ConnectionState,
    session: Option<Arc<dyn VpnSession>>,
    session_generation: u64,
    rule_tx: RuleTransaction,
    store: Store,
    placement: AppPlacement,
    connection_profile: Option<String>,
    connection_server_url: Option<String>,
    connection_username: Option<String>,
    pending_connect: Option<oneshot::Sender<Response>>,
    pending_disconnect: Option<oneshot::Sender<Response>>,
    shutdown_after_stop: bool,
    cleanup_in_progress: bool,
    cleanup_errors: Vec<String>,
    rule_apply_tx: Option<mpsc::UnboundedSender<RuleApplyJob>>,
    kill_switch_armed: bool,
    state_tx: watch::Sender<DaemonState>,
    pending_server_list: Option<Vec<ServerEntry>>,
}

impl Daemon {
    fn new(
        engine: Arc<dyn VpnEngine>,
        event_tx: UnboundedSender<VpnEvent>,
        store: Store,
        placement: AppPlacement,
    ) -> Result<Self, String> {
        let rules = store.rules();
        let policy = Policy::new(&rules)?;
        let rule_tx = RuleTransaction::new(rules, policy);
        let mut placement = placement;
        if let Err(error) = placement.sync(rule_tx.policy()) {
            tracing::warn!("failed to prepare app cgroups: {error}");
        }
        Ok(Self {
            engine,
            event_tx,
            phase: ConnectionState::Idle,
            session: None,
            session_generation: 0,
            rule_tx,
            store,
            placement,
            connection_profile: None,
            connection_server_url: None,
            connection_username: None,
            pending_connect: None,
            pending_disconnect: None,
            shutdown_after_stop: false,
            cleanup_in_progress: false,
            cleanup_errors: Vec::new(),
            rule_apply_tx: None,
            kill_switch_armed: false,
            pending_server_list: None,
            state_tx: watch::channel(DaemonState {
                connection: ConnectionInfo {
                    state: ConnectionState::Idle,
                    profile_id: None,
                    server_url: None,
                    username: None,
                },
                kill_switch: false,
                cleanup_pending: false,
                cleanup_errors: Vec::new(),
            })
            .0,
        })
    }

    async fn handle_request(
        &mut self,
        request: Result<Request, String>,
        peer: ConnectionPeer,
        reply: oneshot::Sender<Response>,
    ) {
        let request = match request {
            Ok(request) => request,
            Err(message) => {
                let _ = reply.send(Response::error(message));
                return;
            }
        };

        match request {
            Request::Status { .. } => {
                let _ = reply.send(Response::status(self.phase));
            }
            Request::Connect {
                server_url,
                username,
                password,
                ..
            } => {
                self.start_connection(server_url, username, password, None, reply);
            }
            Request::ConnectProfile {
                profile_id,
                password,
                vault_key,
                ..
            } => self.handle_connect_profile(profile_id, password, vault_key, reply),
            Request::GetConnection { .. } => {
                let _ = reply.send(Response::connection(ConnectionInfo {
                    state: self.phase,
                    profile_id: self.connection_profile.clone(),
                    server_url: self.connection_server_url.clone(),
                    username: self.connection_username.clone(),
                }));
            }
            Request::Disconnect { .. } => self.handle_disconnect(reply),
            Request::SetRules { rules, .. } => self.handle_set_rules(rules, reply).await,
            Request::GetRules { .. } => {
                let _ = reply.send(Response::rules(self.rule_tx.rules().to_vec()));
            }
            Request::GetProfiles { vault_key, .. } => {
                match self.store.profiles_with_key(vault_key.expose()) {
                    Ok(profiles) => {
                        let _ = reply.send(Response::profiles(profiles));
                    }
                    Err(error) => {
                        let _ = reply.send(Response::error(error));
                    }
                }
            }
            Request::SetProfiles {
                profiles,
                vault_key,
                ..
            } => {
                if let Err(error) = validate_profiles(&profiles) {
                    let _ = reply.send(Response::error(error));
                    return;
                }
                match self.store.set_profiles(profiles, vault_key.expose()) {
                    Ok(()) => {
                        let _ = reply.send(Response::ok());
                    }
                    Err(error) => {
                        let _ = reply
                            .send(Response::error(format!("failed to save profiles: {error}")));
                    }
                }
            }
            Request::GetVaultInfo { .. } => {
                let _ = reply.send(Response::vault_info(self.store.vault_info()));
            }
            Request::VerifyVaultKey { vault_key, .. } => {
                match self.store.verify_vault_key(vault_key.expose()) {
                    Ok(()) => {
                        let _ = reply.send(Response::ok());
                    }
                    Err(error) => {
                        let _ = reply.send(Response::error(error));
                    }
                }
            }
            Request::SetVaultKey { vault_key, .. } => {
                match self.store.set_vault_key(vault_key.expose()) {
                    Ok(()) => {
                        let _ = reply.send(Response::ok());
                    }
                    Err(error) => {
                        let _ = reply.send(Response::error(error));
                    }
                }
            }
            Request::SetSavedPassword {
                profile_id,
                password,
                vault_key,
                ..
            } => {
                let Some(profile) = self.store.profile_meta(&profile_id) else {
                    let _ = reply.send(Response::error(format!(
                        "unknown profile id {profile_id:?}"
                    )));
                    return;
                };
                if !profile.remember_password {
                    let _ = reply.send(Response::error(format!(
                        "profile {:?} does not remember its password",
                        profile.name
                    )));
                    return;
                }
                match self
                    .store
                    .set_saved_password(&profile_id, &password, vault_key.expose())
                {
                    Ok(()) => {
                        let _ = reply.send(Response::ok());
                    }
                    Err(error) => {
                        let _ = reply
                            .send(Response::error(format!("failed to save password: {error}")));
                    }
                }
            }
            Request::DeleteSavedPassword {
                profile_id,
                vault_key,
                ..
            } => match self
                .store
                .delete_saved_password(&profile_id, vault_key.expose())
            {
                Ok(()) => {
                    let _ = reply.send(Response::ok());
                }
                Err(error) => {
                    let _ = reply.send(Response::error(format!(
                        "failed to delete saved password: {error}"
                    )));
                }
            },
            Request::GetServerList { vault_key, .. } => {
                let discovered = self.pending_server_list.clone();
                match self.store.sync_server_list(discovered, vault_key.expose()) {
                    Ok(servers) => {
                        self.pending_server_list = None;
                        let _ = reply.send(Response::server_list(servers));
                    }
                    Err(error) => {
                        let _ = reply.send(Response::error(format!(
                            "failed to update server list: {error}"
                        )));
                    }
                }
            }
            Request::GetDnsStatus { .. } => {
                let status = match self.session.as_ref() {
                    Some(session) => session.dns_status().await,
                    None => DnsStatus {
                        taken_over: false,
                        listen_addr: None,
                        direct_dns: Vec::new(),
                        vpn_dns: Vec::new(),
                        entries: Vec::new(),
                    },
                };
                let _ = reply.send(Response::dns_status(status));
            }
            Request::ListApps { .. } => {
                let _ = reply.send(Response::apps(scan_apps(Path::new("/proc"))));
            }
            Request::GetLogs { limit, .. } => {
                let limit = if limit == 0 { 200 } else { limit as usize };
                let _ = reply.send(Response::logs(LogHub::global().recent(limit)));
            }
            Request::SubscribeLogs { .. } => {
                let _ = reply.send(Response::error(
                    "log subscriptions are handled by the connection",
                ));
            }
            Request::SubscribeState { .. } => {
                let _ = reply.send(Response::state(self.current_state()));
            }
            Request::GetSystem { .. } => {
                let _ = reply.send(Response::system(SystemInfo {
                    state: self.phase,
                    kill_switch: self.kill_switch_armed,
                    cleanup_pending: self.cleanup_in_progress,
                    cleanup_errors: self.cleanup_errors.clone(),
                }));
            }
            Request::JoinApp {
                exe_path,
                flatpak_id,
                ..
            } => {
                self.handle_join_app(exe_path, flatpak_id, peer, reply)
                    .await;
            }
        }
    }

    fn start_connection(
        &mut self,
        server_url: String,
        username: String,
        password: SecretString,
        profile_id: Option<String>,
        reply: oneshot::Sender<Response>,
    ) {
        if self.phase != ConnectionState::Idle {
            let _ = reply.send(Response::error(format!(
                "cannot connect while {}",
                state_label(self.phase)
            )));
            return;
        }
        let vpn_request = VpnRequest {
            server_url: server_url.clone(),
            username: username.clone(),
            password,
            policy: self.rule_tx.policy().clone(),
            transport_host: server_host(&server_url),
            cgroup_dirs: self.placement.dirs().clone(),
        };
        match self.engine.start(vpn_request, self.event_tx.clone()) {
            Ok(session) => {
                self.pending_server_list = None;
                self.session = Some(Arc::from(session));
                self.session_generation = self.session_generation.wrapping_add(1);
                self.kill_switch_armed = false;
                self.phase = ConnectionState::Connecting;
                self.pending_connect = Some(reply);
                self.connection_profile = profile_id;
                self.connection_server_url = Some(server_url);
                self.connection_username = Some(username);
            }
            Err(error) => {
                let _ = reply.send(Response::error(error));
            }
        }
    }

    fn handle_connect_profile(
        &mut self,
        profile_id: String,
        password: Option<SecretString>,
        vault_key: SecretString,
        reply: oneshot::Sender<Response>,
    ) {
        let Some(meta) = self.store.profile_meta(&profile_id) else {
            let _ = reply.send(Response::error(format!(
                "unknown profile id {profile_id:?}"
            )));
            return;
        };
        let profile = match self.store.profiles_with_key(vault_key.expose()) {
            Ok(profiles) => match profiles.into_iter().find(|item| item.id == profile_id) {
                Some(profile) => profile,
                None => {
                    let _ = reply.send(Response::error(format!(
                        "unknown profile id {profile_id:?}"
                    )));
                    return;
                }
            },
            Err(error) => {
                let _ = reply.send(Response::error(error));
                return;
            }
        };
        let password = match password {
            Some(password) => password,
            None if !meta.remember_password => {
                let _ = reply.send(Response::error(format!(
                    "profile {:?} does not remember its password",
                    meta.name
                )));
                return;
            }
            None => match self.store.saved_password(&profile_id, vault_key.expose()) {
                Ok(Some(password)) => password,
                Ok(None) => {
                    let _ = reply.send(Response::error(format!(
                        "no saved password for profile {profile_id:?}"
                    )));
                    return;
                }
                Err(error) => {
                    let _ = reply.send(Response::error(error));
                    return;
                }
            },
        };
        self.start_connection(
            profile.server_url,
            profile.username,
            password,
            Some(profile.id),
            reply,
        );
    }

    async fn handle_join_app(
        &mut self,
        exe_path: String,
        flatpak_id: Option<String>,
        peer: ConnectionPeer,
        reply: oneshot::Sender<Response>,
    ) {
        if let Err(error) = validate_join_app(&exe_path, flatpak_id.as_deref()) {
            let _ = reply.send(Response::error(error));
            return;
        }
        if let Err(error) = peer.verify_process() {
            let _ = reply.send(Response::error(format!(
                "failed to verify launcher process: {error}"
            )));
            return;
        }
        let result = match u32::try_from(peer.credentials.pid) {
            Ok(pid) => {
                self.placement
                    .join(self.rule_tx.policy(), pid, &exe_path, flatpak_id.as_deref())
            }
            Err(_) => Err("invalid peer pid".into()),
        };
        match result {
            Ok(action) => {
                let _ = reply.send(Response::app_route(action));
            }
            Err(error) => {
                let _ = reply.send(Response::error(format!(
                    "failed to join app cgroup: {error}"
                )));
            }
        }
    }

    async fn handle_set_rules(&mut self, rules: Vec<Rule>, reply: oneshot::Sender<Response>) {
        let policy = match Policy::new(&rules) {
            Ok(policy) => policy,
            Err(error) => {
                let _ = reply.send(Response::error(error));
                return;
            }
        };
        if let Err(error) = policy.validate_app_rule_limit() {
            let _ = reply.send(Response::error(error));
            return;
        }
        let prepared =
            match self
                .rule_tx
                .prepare(rules, policy, &mut self.store, &mut self.placement)
            {
                Ok(prepared) => prepared,
                Err(PrepareError::Placement(error)) => {
                    let _ = reply.send(Response::error(format!(
                        "failed to prepare app cgroups: {error}"
                    )));
                    return;
                }
                Err(PrepareError::Store(error)) => {
                    let _ = reply.send(Response::error(format!("failed to save rules: {error}")));
                    return;
                }
            };
        let session = self.session.as_ref().map(Arc::clone);
        if let Some(session) = session {
            let PreparedRuleUpdate {
                version,
                rules,
                policy,
                stage,
            } = prepared;
            if let Some(sender) = self.rule_apply_tx.clone() {
                let job = RuleApplyJob {
                    session_id: self.session_generation,
                    version,
                    session,
                    rules,
                    policy,
                    stage,
                    reply,
                };
                if let Err(error) = sender.send(job) {
                    let job = error.0;
                    self.rule_tx.rollback_unsubmitted(
                        job.stage,
                        &mut self.store,
                        &mut self.placement,
                    );
                    let _ = job
                        .reply
                        .send(Response::error("rule apply worker is not available"));
                } else {
                    self.rule_tx.accept_queued(version);
                }
                return;
            }
            self.rule_tx.accept_queued(version);
            let result = session
                .set_rules(policy.clone(), stage.dirs().clone())
                .await;
            self.handle_rule_applied(
                self.session_generation,
                version,
                rules,
                policy,
                stage,
                result,
                reply,
            );
            return;
        }
        self.rule_tx.commit_idle(prepared, &mut self.placement);
        let _ = reply.send(Response::ok());
    }

    // The callback carries the whole applied generation plus the requester reply.
    #[allow(clippy::too_many_arguments)]
    fn handle_rule_applied(
        &mut self,
        session_id: u64,
        version: u64,
        rules: Vec<Rule>,
        policy: Policy,
        stage: StagedPlacement,
        result: Result<(), String>,
        reply: oneshot::Sender<Response>,
    ) {
        match result {
            Ok(()) => {
                self.rule_tx.commit_applied(
                    version,
                    rules,
                    policy,
                    stage,
                    &mut self.store,
                    &mut self.placement,
                );
                if session_id != self.session_generation
                    && version == self.rule_tx.rule_version()
                    && let (Some(session), Some(sender)) = (
                        self.session.as_ref().map(Arc::clone),
                        self.rule_apply_tx.clone(),
                    )
                {
                    match self.placement.prepare(self.rule_tx.policy()) {
                        Ok(stage) => {
                            let (reply_tx, _reply_rx) = oneshot::channel();
                            let job = RuleApplyJob {
                                session_id: self.session_generation,
                                version: self.rule_tx.rule_version(),
                                session,
                                rules: self.rule_tx.rules().to_vec(),
                                policy: self.rule_tx.policy().clone(),
                                stage,
                                reply: reply_tx,
                            };
                            if let Err(error) = sender.send(job) {
                                self.placement.rollback(error.0.stage);
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                "failed to prepare app cgroups for rule reapply: {error}"
                            );
                        }
                    }
                }
                let _ = reply.send(Response::ok());
            }
            Err(error) => {
                self.rule_tx
                    .rollback_failed(version, stage, &mut self.store, &mut self.placement);
                let _ = reply.send(Response::error(format!("failed to apply rules: {error}")));
            }
        }
    }

    fn handle_disconnect(&mut self, reply: oneshot::Sender<Response>) {
        match self.phase {
            ConnectionState::Idle => {
                let _ = reply.send(Response::ok());
            }
            ConnectionState::Disconnecting => {
                let message = if self.cleanup_in_progress && !self.cleanup_errors.is_empty() {
                    format!(
                        "disconnect cleanup still pending: {}",
                        self.cleanup_errors.join("; ")
                    )
                } else {
                    "disconnect already in progress".into()
                };
                let _ = reply.send(Response::error(message));
            }
            ConnectionState::Connecting
            | ConnectionState::Connected
            | ConnectionState::Reconnecting => {
                self.phase = ConnectionState::Disconnecting;
                self.pending_disconnect = Some(reply);
                if let Some(session) = self.session.as_ref() {
                    session.cancel();
                } else {
                    self.finish_disconnect(None);
                }
            }
        }
    }

    fn finish_disconnect(&mut self, error: Option<String>) {
        self.phase = ConnectionState::Idle;
        self.cleanup_in_progress = false;
        self.clear_connection_info();
        if let Some(reply) = self.pending_connect.take() {
            let message = match error.as_deref() {
                Some(error) => format!("connection cancelled by disconnect request: {error}"),
                None => "connection cancelled by disconnect request".to_string(),
            };
            let _ = reply.send(Response::error(message));
        }
        if let Some(reply) = self.pending_disconnect.take() {
            let response = match error {
                Some(error) => {
                    Response::error(format!("disconnect completed with errors: {error}"))
                }
                None => Response::ok(),
            };
            let _ = reply.send(response);
        }
    }

    fn handle_event(&mut self, event: VpnEvent) {
        match event {
            VpnEvent::Armed => {
                self.kill_switch_armed = true;
                tracing::info!("DNS takeover and kill-switch rules armed");
            }
            VpnEvent::Connected => match self.phase {
                ConnectionState::Connecting => {
                    self.phase = ConnectionState::Connected;
                    if let Some(reply) = self.pending_connect.take() {
                        let _ = reply.send(Response::ok());
                    }
                    tracing::info!("VPN tunnel connected");
                }
                ConnectionState::Reconnecting => {
                    self.phase = ConnectionState::Connected;
                    tracing::info!("VPN tunnel reconnected");
                }
                other => {
                    tracing::debug!("ignoring connected event while {}", state_label(other));
                }
            },
            VpnEvent::Reconnecting { .. } => {
                if matches!(
                    self.phase,
                    ConnectionState::Connecting | ConnectionState::Connected
                ) {
                    self.phase = ConnectionState::Reconnecting;
                    tracing::warn!("VPN tunnel lost; retrying");
                } else {
                    tracing::debug!(
                        "ignoring reconnecting event while {}",
                        state_label(self.phase)
                    );
                }
            }
            VpnEvent::Stopped { error } => self.handle_stopped(error),
            VpnEvent::CleanupFinished { error } => self.handle_cleanup_finished(error),
            VpnEvent::ServerList { servers } => {
                if !servers.is_empty() {
                    tracing::debug!(
                        "received {} server list entries from the VPN server",
                        servers.len()
                    );
                    self.pending_server_list = Some(servers);
                }
            }
        }
    }

    fn handle_stopped(&mut self, error: Option<String>) {
        let previous = self.phase;
        self.kill_switch_armed = false;
        let session = self.session.take();
        if let Some(reply) = self.pending_connect.take() {
            let message = match (&previous, &error) {
                (ConnectionState::Disconnecting, Some(error)) => {
                    format!("connection cancelled by disconnect request: {error}")
                }
                (ConnectionState::Disconnecting, None) => {
                    "connection cancelled by disconnect request".to_string()
                }
                (_, Some(error)) => error.clone(),
                (_, None) => "connection closed before the tunnel was ready".to_string(),
            };
            let _ = reply.send(Response::error(message));
        }
        match &error {
            Some(_) => {
                tracing::warn!("VPN session stopped ({})", state_label(previous));
            }
            None => tracing::info!("VPN session stopped ({})", state_label(previous)),
        }
        if let Some(session) = session {
            self.cleanup_in_progress = true;
            self.cleanup_errors.clear();
            if self.phase != ConnectionState::Disconnecting {
                self.phase = ConnectionState::Disconnecting;
            }
            let event_tx = self.event_tx.clone();
            tokio::spawn(async move {
                let mut delay = Duration::from_millis(250);
                loop {
                    match session.shutdown().await {
                        Ok(()) => {
                            let _ = event_tx.send(VpnEvent::CleanupFinished { error: None });
                            break;
                        }
                        Err(error) => {
                            let _ = event_tx.send(VpnEvent::CleanupFinished { error: Some(error) });
                            tokio::time::sleep(delay).await;
                            delay = (delay * 2).min(Duration::from_secs(30));
                        }
                    }
                }
            });
        } else {
            self.phase = ConnectionState::Idle;
            self.clear_connection_info();
            if let Some(reply) = self.pending_disconnect.take() {
                let _ = reply.send(Response::ok());
            }
        }
    }

    fn handle_cleanup_finished(&mut self, error: Option<String>) {
        match error {
            Some(error) => {
                tracing::warn!("network cleanup failed; will retry: {error}");
                self.cleanup_errors = vec![error.clone()];
                if let Some(reply) = self.pending_disconnect.take() {
                    let _ = reply.send(Response::error(format!(
                        "disconnect completed with errors: {error}"
                    )));
                }
            }
            None => {
                self.cleanup_in_progress = false;
                self.cleanup_errors.clear();
                self.phase = ConnectionState::Idle;
                self.clear_connection_info();
                if let Some(reply) = self.pending_disconnect.take() {
                    let _ = reply.send(Response::ok());
                }
            }
        }
    }

    fn clear_connection_info(&mut self) {
        self.connection_profile = None;
        self.connection_server_url = None;
        self.connection_username = None;
    }

    fn current_state(&self) -> DaemonState {
        DaemonState {
            connection: ConnectionInfo {
                state: self.phase,
                profile_id: self.connection_profile.clone(),
                server_url: self.connection_server_url.clone(),
                username: self.connection_username.clone(),
            },
            kill_switch: self.kill_switch_armed,
            cleanup_pending: self.cleanup_in_progress,
            cleanup_errors: self.cleanup_errors.clone(),
        }
    }

    /// Publish the current state to watch subscribers. The watch channel keeps
    /// only the latest value, so a slow subscriber cannot make the daemon queue
    /// stale snapshots; identical snapshots are not published again.
    fn publish_state(&self) {
        let state = self.current_state();
        if *self.state_tx.borrow() != state {
            self.state_tx.send_replace(state);
        }
    }

    /// Returns `true` if the daemon must keep running until the session stops.
    fn begin_shutdown(&mut self) -> bool {
        if self.phase == ConnectionState::Idle && !self.cleanup_in_progress {
            return false;
        }
        self.shutdown_after_stop = true;
        if let Some(reply) = self.pending_connect.take() {
            let _ = reply.send(Response::error("daemon is shutting down"));
        }
        if self.phase != ConnectionState::Disconnecting {
            self.phase = ConnectionState::Disconnecting;
        }
        if let Some(session) = self.session.as_ref() {
            session.cancel();
            true
        } else if self.cleanup_in_progress {
            true
        } else {
            self.finish_disconnect(None);
            false
        }
    }

    fn should_exit(
        &self,
        in_flight: usize,
        open_connections: usize,
        handled_requests: usize,
        activated: bool,
        stay_alive: bool,
    ) -> bool {
        self.phase == ConnectionState::Idle
            && self.session.is_none()
            && !self.cleanup_in_progress
            && in_flight == 0
            && (self.shutdown_after_stop
                || (!stay_alive && (handled_requests > 0 || activated) && open_connections == 0))
    }
}

fn server_host(server_url: &str) -> Option<String> {
    let (_, rest) = server_url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        None
    } else {
        Some(host.to_owned())
    }
}

fn validate_profiles(profiles: &[splitun_protocol::Profile]) -> Result<(), String> {
    let mut ids = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    for profile in profiles {
        if profile.id.is_empty()
            || profile.id.len() > 128
            || !profile.id.chars().all(|character| {
                character.is_ascii_alphanumeric() || character == '-' || character == '_'
            })
        {
            return Err(format!(
                "profile id {:?} must contain only ASCII letters, digits, '-' or '_'",
                profile.id
            ));
        }
        if !ids.insert(&profile.id) {
            return Err(format!("duplicate profile id {:?}", profile.id));
        }
        if profile.name.trim().is_empty() {
            return Err("profile name must not be empty".into());
        }
        if !names.insert(&profile.name) {
            return Err(format!("duplicate profile name {:?}", profile.name));
        }
        if !(profile.server_url.starts_with("http://")
            || profile.server_url.starts_with("https://"))
            || profile
                .server_url
                .chars()
                .any(|character| character.is_whitespace() || character == '\0')
        {
            return Err(format!(
                "profile {:?} server_url must be an http(s) URL without whitespace",
                profile.name
            ));
        }
        let authority = profile
            .server_url
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
            .unwrap_or_default();
        if authority.contains('@') {
            return Err(format!(
                "profile {:?} server_url must not contain userinfo (credentials belong in the vault)",
                profile.name
            ));
        }
        if profile.username.is_empty() {
            return Err(format!(
                "profile {:?} username must not be empty",
                profile.name
            ));
        }
    }
    Ok(())
}

fn scan_apps(proc_root: &Path) -> Vec<AppInfo> {
    let mut apps = std::collections::BTreeMap::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let pid_dir = proc_root.join(name);
        let exe_path = fs::read_link(pid_dir.join("exe"))
            .ok()
            .and_then(|path| path.to_str().map(str::to_owned))
            .filter(|path| path.starts_with('/') && !path.ends_with(" (deleted)"));
        if let Some(app_id) = flatpak_app_id(&pid_dir) {
            let key = format!("flatpak:{app_id}");
            apps.entry(key).or_insert_with(|| AppInfo {
                name: app_id.rsplit('.').next().unwrap_or(&app_id).to_owned(),
                exe_path: exe_path.unwrap_or_else(|| format!("flatpak:{app_id}")),
                flatpak_id: Some(app_id),
            });
            continue;
        }
        // Outer bwrap/xdg-dbus-proxy helpers belong to a Flatpak instance's
        // scope but have no readable .flatpak-info; the app entry already
        // represents them.
        if belongs_to_flatpak_scope(&pid_dir) {
            continue;
        }
        let Some(exe_path) = exe_path else {
            continue;
        };
        let executable = exe_path
            .rsplit('/')
            .next()
            .unwrap_or(exe_path.as_str())
            .to_owned();
        apps.entry(exe_path.clone()).or_insert_with(|| AppInfo {
            name: executable,
            exe_path,
            flatpak_id: None,
        });
    }
    apps.into_values().collect()
}

fn belongs_to_flatpak_scope(pid_dir: &Path) -> bool {
    fs::read_to_string(pid_dir.join("cgroup"))
        .ok()
        .is_some_and(|cgroup| cgroup.contains("app-flatpak-"))
}

fn flatpak_app_id(pid_dir: &Path) -> Option<String> {
    let file = fs::File::open(pid_dir.join("root/.flatpak-info")).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > 64 * 1024 {
        return None;
    }
    let mut info = String::new();
    file.take(64 * 1024 + 1).read_to_string(&mut info).ok()?;
    if info.len() > 64 * 1024 {
        return None;
    }
    let mut in_application = false;
    for line in info.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_application = line == "[Application]";
            continue;
        }
        if in_application && let Some(app_id) = line.strip_prefix("name=") {
            let app_id = app_id.trim();
            if validate_flatpak_id(app_id).is_ok() {
                return Some(app_id.to_owned());
            }
        }
    }
    None
}

fn state_label(state: ConnectionState) -> &'static str {
    match state {
        ConnectionState::Idle => "idle",
        ConnectionState::Connecting => "connecting",
        ConnectionState::Connected => "connected",
        ConnectionState::Reconnecting => "reconnecting",
        ConnectionState::Disconnecting => "disconnecting",
    }
}

async fn connection_task(
    stream: UnixStream,
    command_tx: mpsc::Sender<Command>,
    auth: AuthContext,
    state_rx: watch::Receiver<DaemonState>,
) {
    let mut counted_open = true;
    match authorize(&stream, &auth) {
        Ok(peer) => {
            if let Err(error) =
                serve_connection(stream, &command_tx, peer, &mut counted_open, state_rx).await
            {
                tracing::debug!("control connection ended: {error}");
            }
        }
        Err(reason) => {
            tracing::warn!("rejected control connection: {reason}");
        }
    }
    if counted_open {
        let _ = command_tx.send(Command::Closed).await;
    }
}

fn authorize(stream: &UnixStream, auth: &AuthContext) -> Result<ConnectionPeer, String> {
    let credentials = api::peer_credentials(stream.as_raw_fd())
        .map_err(|e| format!("SO_PEERCRED failed: {e}"))?;
    let groups = match api::peer_groups(stream.as_raw_fd()) {
        Ok(groups) => groups,
        Err(error) => {
            tracing::warn!("failed to read peer supplementary groups: {error}");
            Vec::new()
        }
    };
    if api::is_authorized(&credentials, &groups, auth) {
        Ok(ConnectionPeer::capture(credentials))
    } else {
        Err(format!(
            "uid {} gid {} is not authorized",
            credentials.uid, credentials.gid
        ))
    }
}

async fn serve_connection(
    stream: UnixStream,
    command_tx: &mpsc::Sender<Command>,
    peer: ConnectionPeer,
    counted_open: &mut bool,
    state_rx: watch::Receiver<DaemonState>,
) -> io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = LineReader::new(read_half);
    let mut line = Zeroizing::new(Vec::new());
    loop {
        line.zeroize();
        match reader.read_line(&mut line).await? {
            LineRead::Eof => return Ok(()),
            LineRead::TooLong => {
                line.zeroize();
                write_response(&mut write_half, &Response::error("request line too long")).await?;
                return Ok(());
            }
            LineRead::Line => {}
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let request = api::parse_request_line(&line);
        line.zeroize();
        if let Ok(Request::SubscribeLogs { .. }) = &request {
            let mut receiver = LogHub::global().subscribe();
            write_response(&mut write_half, &Response::ok()).await?;
            *counted_open = false;
            if command_tx.send(Command::Subscribed).await.is_err() {
                return Ok(());
            }
            loop {
                tokio::select! {
                    entry = receiver.recv() => match entry {
                        Ok(entry) => write_response(&mut write_half, &Response::log(entry)).await?,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
                    },
                    result = reader.wait_for_eof() => {
                        result?;
                        return Ok(());
                    }
                }
            }
        }
        if let Ok(Request::SubscribeState { .. }) = &request {
            let mut state_rx = state_rx;
            // The subscription stays counted as an open connection: the daemon
            // keeps running until the subscriber closes its end.
            write_response(&mut write_half, &Response::ok()).await?;
            let mut last = state_rx.borrow_and_update().clone();
            write_response(&mut write_half, &Response::state(last.clone())).await?;
            loop {
                tokio::select! {
                    changed = state_rx.changed() => {
                        if changed.is_err() {
                            return Ok(());
                        }
                        let state = state_rx.borrow_and_update().clone();
                        if state != last {
                            last = state.clone();
                            write_response(&mut write_half, &Response::state(state)).await?;
                        }
                    }
                    result = reader.wait_for_eof() => {
                        result?;
                        return Ok(());
                    }
                }
            }
        }
        if command_tx
            .send(Command::Request {
                request,
                peer,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Ok(());
        }
        let Ok(response) = reply_rx.await else {
            return Ok(());
        };
        let write_result = write_response(&mut write_half, &response).await;
        let _ = command_tx.send(Command::Done).await;
        write_result?;
    }
}

enum LineRead {
    Line,
    Eof,
    TooLong,
}

/// Reads newline-delimited requests while keeping every intermediate copy in
/// zeroizing buffers; consumed bytes are wiped before the buffer is reused.
struct LineReader<R> {
    inner: R,
    pending: Zeroizing<Vec<u8>>,
    scratch: Zeroizing<Vec<u8>>,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            pending: Zeroizing::new(Vec::new()),
            scratch: Zeroizing::new(vec![0u8; 4096]),
        }
    }

    async fn read_line(&mut self, line: &mut Zeroizing<Vec<u8>>) -> io::Result<LineRead> {
        loop {
            if let Some(position) = self.pending.iter().position(|byte| *byte == b'\n') {
                if position > MAX_LINE_BYTES {
                    return Ok(LineRead::TooLong);
                }
                line.extend_from_slice(&self.pending[..position]);
                trim_carriage_return(line);
                let consumed = position + 1;
                let mut remainder = Zeroizing::new(Vec::with_capacity(
                    self.pending.len().saturating_sub(consumed),
                ));
                remainder.extend_from_slice(&self.pending[consumed..]);
                self.pending.zeroize();
                self.pending.extend_from_slice(&remainder);
                return Ok(LineRead::Line);
            }
            if self.pending.len() > MAX_LINE_BYTES {
                return Ok(LineRead::TooLong);
            }
            let read = self.inner.read(&mut self.scratch[..]).await?;
            if read == 0 {
                if self.pending.is_empty() {
                    return Ok(LineRead::Eof);
                }
                if self.pending.len() > MAX_LINE_BYTES {
                    return Ok(LineRead::TooLong);
                }
                // A final unterminated line is still a valid request.
                line.extend_from_slice(&self.pending);
                trim_carriage_return(line);
                self.pending.zeroize();
                return Ok(LineRead::Line);
            }
            self.pending.extend_from_slice(&self.scratch[..read]);
            self.scratch[..read].zeroize();
        }
    }

    /// Discard further input until the peer closes the connection. Used after
    /// switching a connection into one-way log streaming mode.
    async fn wait_for_eof(&mut self) -> io::Result<()> {
        loop {
            let read = self.inner.read(&mut self.scratch[..]).await?;
            if read == 0 {
                return Ok(());
            }
            self.scratch[..read].zeroize();
        }
    }
}

fn trim_carriage_return(line: &mut Zeroizing<Vec<u8>>) {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
}

async fn write_response(writer: &mut OwnedWriteHalf, response: &Response) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(response).map_err(io::Error::other)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

fn spawn_signal_task(command_tx: mpsc::Sender<Command>) {
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!("failed to install SIGTERM handler: {error}");
                return;
            }
        };
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!("failed to install SIGINT handler: {error}");
                return;
            }
        };
        let mut first = true;
        loop {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
            if first {
                first = false;
                if command_tx.send(Command::Shutdown).await.is_err() {
                    break;
                }
            } else {
                tracing::error!(
                    "second termination signal received while shutdown/cleanup is pending; forcing exit"
                );
                std::process::exit(1);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use splitun_protocol::{DaemonState, RuleAction, RuleMatch, SecretString};
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    use super::*;

    use crate::cgroup::CgroupManager;

    struct TempSocket {
        path: PathBuf,
    }

    impl TempSocket {
        fn new(name: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "splitun-test-{}-{name}-{}.sock",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_file(&path);
            Self { path }
        }
    }

    impl Drop for TempSocket {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[derive(Clone, Copy)]
    enum FakeStart {
        Connected,
        Connecting,
        Error,
    }

    struct FakeEngine {
        mode: FakeStart,
        reject_rules: bool,
        shutdown_failures: usize,
    }

    struct FakeSession {
        events: UnboundedSender<VpnEvent>,
        reject_rules: bool,
        shutdown_failures: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl VpnSession for FakeSession {
        fn cancel(&self) {
            let _ = self.events.send(VpnEvent::Stopped { error: None });
        }

        fn set_rules(
            &self,
            _policy: Policy,
            _cgroup_dirs: BTreeMap<u32, String>,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
            let reject = self.reject_rules;
            Box::pin(async move {
                if reject {
                    Err("fake session rejected rules".into())
                } else {
                    Ok(())
                }
            })
        }

        fn dns_status(&self) -> Pin<Box<dyn Future<Output = DnsStatus> + Send + '_>> {
            Box::pin(async move {
                DnsStatus {
                    taken_over: false,
                    listen_addr: None,
                    direct_dns: Vec::new(),
                    vpn_dns: Vec::new(),
                    entries: Vec::new(),
                }
            })
        }

        fn kill_switch_armed(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            Box::pin(async move { true })
        }

        fn shutdown(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
            let failures = std::sync::Arc::clone(&self.shutdown_failures);
            Box::pin(async move {
                let mut remaining = failures.load(Ordering::SeqCst);
                let should_fail = loop {
                    if remaining == 0 {
                        break false;
                    }
                    match failures.compare_exchange(
                        remaining,
                        remaining - 1,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => break true,
                        Err(actual) => remaining = actual,
                    }
                };
                if should_fail {
                    Err("fake cleanup failure".into())
                } else {
                    Ok(())
                }
            })
        }
    }

    impl VpnEngine for FakeEngine {
        fn start(
            &self,
            _request: VpnRequest,
            events: UnboundedSender<VpnEvent>,
        ) -> Result<Box<dyn VpnSession>, String> {
            let shutdown_failures =
                std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(self.shutdown_failures));
            match self.mode {
                FakeStart::Error => Err("fake engine refused to start".into()),
                FakeStart::Connected => {
                    let _ = events.send(VpnEvent::Connected);
                    Ok(Box::new(FakeSession {
                        events,
                        reject_rules: self.reject_rules,
                        shutdown_failures,
                    }))
                }
                FakeStart::Connecting => Ok(Box::new(FakeSession {
                    events,
                    reject_rules: self.reject_rules,
                    shutdown_failures,
                })),
            }
        }
    }

    fn auth_context() -> AuthContext {
        AuthContext {
            allowed_gid: None,
            // SAFETY: geteuid is a side-effect-free syscall.
            daemon_uid: unsafe { libc::geteuid() },
        }
    }

    fn self_peer() -> ConnectionPeer {
        // SAFETY: getpid/geteuid/getegid are side-effect-free syscalls.
        ConnectionPeer::capture(PeerCredentials {
            pid: unsafe { libc::getpid() },
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        })
    }

    async fn send_line(stream: &mut UnixStream, line: &str) {
        stream.write_all(line.as_bytes()).await.unwrap();
        stream.write_all(b"\n").await.unwrap();
    }

    async fn read_response(stream: &mut UnixStream) -> Response {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 1];
        loop {
            stream.read_exact(&mut buffer).await.unwrap();
            if buffer[0] == b'\n' {
                break;
            }
            bytes.push(buffer[0]);
        }
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn read_state_until(
        stream: &mut UnixStream,
        condition: impl Fn(&DaemonState) -> bool,
    ) -> DaemonState {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match read_response(stream).await {
                    Response::State { state, .. } if condition(&state) => return state,
                    Response::State { .. } => continue,
                    other => panic!("expected state response, got {other:?}"),
                }
            }
        })
        .await
        .expect("expected state update before timeout")
    }

    async fn connect(path: &Path) -> UnixStream {
        UnixStream::connect(path).await.unwrap()
    }

    async fn spawn_daemon(
        socket: &TempSocket,
        activated: bool,
        mode: FakeStart,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        spawn_daemon_with_rules(socket, activated, mode, false).await
    }

    async fn spawn_daemon_with_rules(
        socket: &TempSocket,
        activated: bool,
        mode: FakeStart,
        reject_rules: bool,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let store = temp_store(socket.path.as_os_str().to_string_lossy().as_ref());
        spawn_daemon_with_store(socket, activated, mode, reject_rules, store).await
    }

    async fn spawn_daemon_with_store(
        socket: &TempSocket,
        activated: bool,
        mode: FakeStart,
        reject_rules: bool,
        store: Store,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let listener = UnixListener::bind(&socket.path).unwrap();
        let engine = Arc::new(FakeEngine {
            mode,
            reject_rules,
            shutdown_failures: 0,
        });
        let placement = test_placement(socket.path.file_stem().unwrap().to_str().unwrap());
        tokio::spawn(run(
            listener,
            engine,
            auth_context(),
            activated,
            store,
            false,
            placement,
        ))
    }

    fn temp_state_dir(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let sanitized: String = name
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() {
                    character
                } else {
                    '_'
                }
            })
            .collect();
        std::env::temp_dir().join(format!(
            "splitun-daemon-test-state-{}-{}-{}",
            std::process::id(),
            sanitized,
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn temp_store(name: &str) -> Store {
        Store::open(temp_state_dir(name)).unwrap()
    }

    fn temp_cgroup_root(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "splitun-daemon-test-cgroup-{}-{name}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    fn test_placement(name: &str) -> AppPlacement {
        AppPlacement::new(CgroupManager::with_root(temp_cgroup_root(name)))
    }

    async fn expect_exit(daemon: tokio::task::JoinHandle<anyhow::Result<()>>) {
        tokio::time::timeout(Duration::from_secs(2), daemon)
            .await
            .expect("daemon should exit")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn status_when_idle_replies_and_daemon_exits() {
        let socket = TempSocket::new("status");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(&mut client, r#"{"type":"status","protocol_version":1}"#).await;
        assert_eq!(
            read_response(&mut client).await,
            Response::status(ConnectionState::Idle)
        );
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn connected_session_keeps_daemon_alive_until_client_closes() {
        let socket = TempSocket::new("connect");
        let mut daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut daemon)
                .await
                .is_err(),
            "daemon must stay alive while a session is connected"
        );

        send_line(&mut client, r#"{"type":"disconnect","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut daemon)
                .await
                .is_err(),
            "daemon must wait for the control connection to close"
        );
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn concurrent_idle_requests_are_both_answered() {
        let socket = TempSocket::new("concurrent");
        let mut daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut first = connect(&socket.path).await;
        let mut second = connect(&socket.path).await;
        send_line(&mut first, r#"{"type":"status","protocol_version":1}"#).await;
        send_line(&mut second, r#"{"type":"status","protocol_version":1}"#).await;
        assert_eq!(
            read_response(&mut first).await,
            Response::status(ConnectionState::Idle)
        );
        assert_eq!(
            read_response(&mut second).await,
            Response::status(ConnectionState::Idle)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut daemon)
                .await
                .is_err(),
            "daemon must not exit while control connections are still open"
        );
        drop(first);
        drop(second);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn pipelined_requests_on_one_connection_are_answered() {
        let socket = TempSocket::new("pipeline");
        let mut daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        client
            .write_all(
                b"{\"type\":\"status\",\"protocol_version\":1}\n{\"type\":\"status\",\"protocol_version\":1}\n",
            )
            .await
            .unwrap();
        assert_eq!(
            read_response(&mut client).await,
            Response::status(ConnectionState::Idle)
        );
        assert_eq!(
            read_response(&mut client).await,
            Response::status(ConnectionState::Idle)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut daemon)
                .await
                .is_err()
        );
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn unsupported_protocol_version_is_an_error() {
        let socket = TempSocket::new("version");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(&mut client, r#"{"type":"status","protocol_version":2}"#).await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn malformed_json_is_an_error() {
        let socket = TempSocket::new("malformed");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(&mut client, "not json").await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn overlong_request_line_is_rejected() {
        let socket = TempSocket::new("toolong");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        client
            .write_all(&vec![b'a'; MAX_LINE_BYTES + 1])
            .await
            .unwrap();
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn connect_failure_replies_error_and_exits() {
        let socket = TempSocket::new("connect-fail");
        let daemon = spawn_daemon(&socket, true, FakeStart::Error).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn disconnect_while_connecting_cancels_session() {
        let socket = TempSocket::new("cancel-connecting");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connecting).await;
        let mut connector = connect(&socket.path).await;
        let mut controller = connect(&socket.path).await;
        send_line(
            &mut connector,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        send_line(
            &mut controller,
            r#"{"type":"disconnect","protocol_version":1}"#,
        )
        .await;
        // The pending connect request is failed and the disconnect succeeds.
        assert!(matches!(
            read_response(&mut connector).await,
            Response::Error { .. }
        ));
        assert_eq!(read_response(&mut controller).await, Response::ok());
        drop(connector);
        drop(controller);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn set_and_get_rules_round_trip() {
        let socket = TempSocket::new("rules");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        let rules = vec![Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }];
        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.example\\.com$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        send_line(&mut client, r#"{"type":"get_rules","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::rules(rules));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn invalid_rules_keep_previous_configuration() {
        let socket = TempSocket::new("bad-rules");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        let rules = vec![Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }];
        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.example\\.com$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"("},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        send_line(&mut client, r#"{"type":"get_rules","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::rules(rules));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn set_rules_rejects_more_app_rules_than_listeners() {
        let socket = TempSocket::new("too-many-app-rules");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.example\\.com$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        let max = usize::from(crate::policy::MAX_APP_DNS_LISTENERS);
        let rules: Vec<String> = (0..=max)
            .map(|priority| {
                format!(
                    r#"{{"match":{{"type":"app","pattern":"app{priority}"}},"action":"vpn","priority":{priority},"enabled":true}}"#
                )
            })
            .collect();
        send_line(
            &mut client,
            &format!(
                r#"{{"type":"set_rules","protocol_version":1,"rules":[{}]}}"#,
                rules.join(",")
            ),
        )
        .await;
        match read_response(&mut client).await {
            Response::Error { message, .. } => {
                assert!(message.contains("65 enabled"), "{message}");
                assert!(message.contains("maximum 64"), "{message}");
                assert!(message.contains("remove or disable app rules"), "{message}");
            }
            response => panic!("expected a capacity error, got {response:?}"),
        }

        send_line(&mut client, r#"{"type":"get_rules","protocol_version":1}"#).await;
        let rules = vec![Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }];
        assert_eq!(read_response(&mut client).await, Response::rules(rules));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn active_session_rule_failure_keeps_previous_configuration() {
        let socket = TempSocket::new("rule-apply-fail");
        let daemon = spawn_daemon_with_rules(&socket, true, FakeStart::Connected, true).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.example\\.com$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        send_line(&mut client, r#"{"type":"get_rules","protocol_version":1}"#).await;
        assert_eq!(
            read_response(&mut client).await,
            Response::rules(Vec::new())
        );
        send_line(&mut client, r#"{"type":"disconnect","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn join_app_without_session_reports_no_action() {
        let socket = TempSocket::new("join-idle");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"join_app","protocol_version":1,"exe_path":"/usr/bin/curl"}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::app_route(None));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn join_app_rejects_relative_executable_path() {
        let socket = TempSocket::new("join-relative");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"join_app","protocol_version":1,"exe_path":"curl"}"#,
        )
        .await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn join_app_rejects_invalid_flatpak_id() {
        let socket = TempSocket::new("join-invalid-flatpak");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"join_app","protocol_version":1,"exe_path":"/usr/bin/flatpak","flatpak_id":"org.example/App"}"#,
        )
        .await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn join_app_with_active_session_uses_app_rules() {
        let socket = TempSocket::new("join-session");
        let mut store = temp_store("join-session");
        store
            .set_rules(vec![
                Rule {
                    match_rule: RuleMatch::App {
                        pattern: "curl".into(),
                    },
                    action: RuleAction::Vpn,
                    priority: 10,
                    enabled: true,
                },
                Rule {
                    match_rule: RuleMatch::Flatpak {
                        pattern: "org.mozilla.firefox".into(),
                    },
                    action: RuleAction::Vpn,
                    priority: 20,
                    enabled: true,
                },
            ])
            .unwrap();
        let daemon =
            spawn_daemon_with_store(&socket, true, FakeStart::Connected, false, store).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        send_line(
            &mut client,
            r#"{"type":"join_app","protocol_version":1,"exe_path":"/usr/bin/curl"}"#,
        )
        .await;
        assert_eq!(
            read_response(&mut client).await,
            Response::app_route(Some(RuleAction::Vpn))
        );
        send_line(
            &mut client,
            r#"{"type":"join_app","protocol_version":1,"exe_path":"/usr/bin/flatpak","flatpak_id":"org.mozilla.firefox"}"#,
        )
        .await;
        assert_eq!(
            read_response(&mut client).await,
            Response::app_route(Some(RuleAction::Vpn))
        );
        send_line(&mut client, r#"{"type":"disconnect","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn join_app_while_idle_places_process_and_daemon_exits() {
        let socket = TempSocket::new("join-idle-rule");
        let mut store = temp_store("join-idle-rule");
        store
            .set_rules(vec![Rule {
                match_rule: RuleMatch::App {
                    pattern: "curl".into(),
                },
                action: RuleAction::Vpn,
                priority: 10,
                enabled: true,
            }])
            .unwrap();
        let daemon =
            spawn_daemon_with_store(&socket, true, FakeStart::Connected, false, store).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"join_app","protocol_version":1,"exe_path":"/usr/bin/curl"}"#,
        )
        .await;
        assert_eq!(
            read_response(&mut client).await,
            Response::app_route(Some(RuleAction::Vpn))
        );
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn set_rules_while_idle_prepares_app_cgroups() {
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let root = temp_cgroup_root("idle-rule-cgroup");
        let placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connected,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx,
            temp_store("idle-rule-cgroup"),
            placement,
        )
        .unwrap();
        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::SetRules {
                    protocol_version: 1,
                    rules: vec![Rule {
                        match_rule: RuleMatch::App {
                            pattern: "curl".into(),
                        },
                        action: RuleAction::Vpn,
                        priority: 10,
                        enabled: true,
                    }],
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        assert_eq!(reply_rx.await.unwrap(), Response::ok());
        let entries: Vec<_> = std::fs::read_dir(&root).unwrap().collect();
        assert_eq!(entries.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pending_rule_update_keeps_committed_placement_and_policy() {
        let root = temp_cgroup_root("pending-rule");
        let dir = temp_state_dir("pending-rule");
        let old_rule = Rule {
            match_rule: RuleMatch::App {
                pattern: "curl".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        };
        let new_rule = Rule {
            match_rule: RuleMatch::App {
                pattern: "wget".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        };
        let mut store = Store::open(&dir).unwrap();
        store.set_rules(vec![old_rule.clone()]).unwrap();
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connected,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx.clone(),
            store,
            AppPlacement::new(CgroupManager::with_root(root.clone())),
        )
        .unwrap();
        daemon.session = Some(Arc::new(FakeSession {
            events: event_tx,
            reject_rules: false,
            shutdown_failures: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }));
        let (rule_tx, mut rule_rx) = mpsc::unbounded_channel();
        daemon.rule_apply_tx = Some(rule_tx);

        let old_dirs = daemon.placement.dirs().clone();
        let old_name = old_dirs.get(&10).unwrap().clone();
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/curl", None),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/wget", None),
            None
        );

        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::SetRules {
                    protocol_version: 1,
                    rules: vec![new_rule.clone()],
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        let job = tokio::time::timeout(Duration::from_secs(2), rule_rx.recv())
            .await
            .expect("rule apply job should be queued")
            .expect("rule apply job");
        let new_name = job.stage.dirs().get(&10).unwrap().clone();
        assert_ne!(new_name, old_name);
        assert!(root.join(&new_name).is_dir());
        assert!(root.join(&old_name).is_dir());
        // While the update is pending, committed placement and policy stay on
        // the old generation, even though the store already holds the new one.
        assert_eq!(daemon.placement.dirs(), &old_dirs);
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/curl", None),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/wget", None),
            None
        );
        let persisted = daemon.store.rules();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].match_rule, new_rule.match_rule);

        // Failure rolls store, policy and placement back to the old generation
        // and removes the staged cgroup.
        let RuleApplyJob {
            session_id,
            version,
            session: _,
            rules,
            policy,
            stage,
            reply,
        } = job;
        daemon.handle_rule_applied(
            session_id,
            version,
            rules,
            policy,
            stage,
            Err("session rejected update".into()),
            reply,
        );
        assert!(matches!(reply_rx.await.unwrap(), Response::Error { .. }));
        assert_eq!(daemon.placement.dirs(), &old_dirs);
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/curl", None),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/wget", None),
            None
        );
        let restored = daemon.store.rules();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].match_rule, old_rule.match_rule);
        assert!(!root.join(&new_name).exists());
        assert!(root.join(&old_name).is_dir());

        // A successful update commits policy, rules and placement together.
        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::SetRules {
                    protocol_version: 1,
                    rules: vec![new_rule.clone()],
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        let job = tokio::time::timeout(Duration::from_secs(2), rule_rx.recv())
            .await
            .expect("second rule apply job should be queued")
            .expect("second rule apply job");
        let RuleApplyJob {
            session_id,
            version,
            session: _,
            rules,
            policy,
            stage,
            reply,
        } = job;
        daemon.handle_rule_applied(session_id, version, rules, policy, stage, Ok(()), reply);
        assert_eq!(reply_rx.await.unwrap(), Response::ok());
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/wget", None),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(
            daemon.rule_tx.policy().match_app("/usr/bin/curl", None),
            None
        );
        assert_eq!(daemon.placement.dirs().get(&10), Some(&new_name));
        assert!(!root.join(&old_name).exists());
        assert!(root.join(&new_name).is_dir());
        let persisted = daemon.store.rules();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].match_rule, new_rule.match_rule);

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn join_app_follows_committed_policy_while_update_is_pending() {
        let root = temp_cgroup_root("join-pending-rule");
        let dir = temp_state_dir("join-pending-rule");
        let old_rule = Rule {
            match_rule: RuleMatch::App {
                pattern: "curl".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        };
        let new_rule = Rule {
            match_rule: RuleMatch::App {
                pattern: "curl".into(),
            },
            action: RuleAction::Direct,
            priority: 10,
            enabled: true,
        };
        let mut store = Store::open(&dir).unwrap();
        store.set_rules(vec![old_rule]).unwrap();
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connected,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx.clone(),
            store,
            AppPlacement::new(CgroupManager::with_root(root.clone())),
        )
        .unwrap();
        daemon.session = Some(Arc::new(FakeSession {
            events: event_tx,
            reject_rules: false,
            shutdown_failures: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }));
        let (rule_tx, mut rule_rx) = mpsc::unbounded_channel();
        daemon.rule_apply_tx = Some(rule_tx);

        let (join_reply, join_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::JoinApp {
                    protocol_version: 1,
                    exe_path: "/usr/bin/curl".into(),
                    flatpak_id: None,
                }),
                self_peer(),
                join_reply,
            )
            .await;
        assert_eq!(
            join_rx.await.unwrap(),
            Response::app_route(Some(RuleAction::Vpn))
        );

        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::SetRules {
                    protocol_version: 1,
                    rules: vec![new_rule],
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        let job = tokio::time::timeout(Duration::from_secs(2), rule_rx.recv())
            .await
            .expect("rule apply job should be queued")
            .expect("rule apply job");

        let (join_reply, join_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::JoinApp {
                    protocol_version: 1,
                    exe_path: "/usr/bin/curl".into(),
                    flatpak_id: None,
                }),
                self_peer(),
                join_reply,
            )
            .await;
        assert_eq!(
            join_rx.await.unwrap(),
            Response::app_route(Some(RuleAction::Vpn))
        );

        let RuleApplyJob {
            session_id,
            version,
            session: _,
            rules,
            policy,
            stage,
            reply,
        } = job;
        daemon.handle_rule_applied(session_id, version, rules, policy, stage, Ok(()), reply);
        assert_eq!(reply_rx.await.unwrap(), Response::ok());

        let (join_reply, join_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::JoinApp {
                    protocol_version: 1,
                    exe_path: "/usr/bin/curl".into(),
                    flatpak_id: None,
                }),
                self_peer(),
                join_reply,
            )
            .await;
        assert_eq!(
            join_rx.await.unwrap(),
            Response::app_route(Some(RuleAction::Direct))
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_identity_check_rejects_different_uid() {
        let peer = self_peer();
        peer.verify_process().unwrap();
        let mut other = peer;
        other.credentials.uid = if peer.credentials.uid == 0 { 1 } else { 0 };
        let error = other.verify_process().unwrap_err();
        assert!(error.contains("owned by uid"), "{error}");
    }

    #[tokio::test]
    async fn join_app_during_connecting_is_allowed() {
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut store = temp_store("join-connecting");
        store
            .set_rules(vec![Rule {
                match_rule: RuleMatch::App {
                    pattern: "curl".into(),
                },
                action: RuleAction::Vpn,
                priority: 10,
                enabled: true,
            }])
            .unwrap();
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connecting,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx,
            store,
            test_placement("join-connecting"),
        )
        .unwrap();
        let (connect_reply, _connect_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::Connect {
                    protocol_version: 1,
                    server_url: "https://vpn.example.com".into(),
                    username: "alice".into(),
                    password: SecretString::new("secret"),
                }),
                self_peer(),
                connect_reply,
            )
            .await;
        assert_eq!(daemon.phase, ConnectionState::Connecting);

        let (join_reply, join_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::JoinApp {
                    protocol_version: 1,
                    exe_path: "/usr/bin/curl".into(),
                    flatpak_id: None,
                }),
                self_peer(),
                join_reply,
            )
            .await;
        assert_eq!(
            join_rx.await.unwrap(),
            Response::app_route(Some(RuleAction::Vpn))
        );
    }

    #[tokio::test]
    async fn shutdown_command_cancels_session_and_waits_for_stop() {
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connecting,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx,
            temp_store("shutdown"),
            test_placement("shutdown"),
        )
        .unwrap();
        let (reply_tx, _reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::Connect {
                    protocol_version: 1,
                    server_url: "https://vpn.example.com".into(),
                    username: "alice".into(),
                    password: SecretString::new("secret"),
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        assert_eq!(daemon.phase, ConnectionState::Connecting);

        assert!(daemon.begin_shutdown());
        assert_eq!(daemon.phase, ConnectionState::Disconnecting);
        let stopped = event_rx.try_recv().unwrap();
        assert!(matches!(stopped, VpnEvent::Stopped { error: None }));
        daemon.handle_event(stopped);
        assert_eq!(daemon.phase, ConnectionState::Disconnecting);
        let cleanup = tokio::time::timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .expect("cleanup event should arrive")
            .unwrap();
        assert!(matches!(cleanup, VpnEvent::CleanupFinished { error: None }));
        daemon.handle_event(cleanup);
        assert_eq!(daemon.phase, ConnectionState::Idle);
        assert!(daemon.should_exit(0, 1, 0, true, false));
    }

    #[tokio::test]
    async fn rules_and_profiles_persist_across_daemon_restart() {
        let dir = temp_state_dir("persist");
        let first_socket = TempSocket::new("persist-first");
        let daemon = spawn_daemon_with_store(
            &first_socket,
            true,
            FakeStart::Connected,
            false,
            Store::open(&dir).unwrap(),
        )
        .await;
        let mut client = connect(&first_socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.example\\.com$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        send_line(
            &mut client,
            r#"{"type":"set_vault_key","protocol_version":1,"vault_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        send_line(
            &mut client,
            r#"{"type":"set_profiles","protocol_version":1,"profiles":[{"id":"p1","name":"work","server_url":"https://vpn.example.com","username":"alice","remember_password":true}],"vault_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        drop(client);
        expect_exit(daemon).await;

        let second_socket = TempSocket::new("persist-second");
        let daemon = spawn_daemon_with_store(
            &second_socket,
            true,
            FakeStart::Connected,
            false,
            Store::open(&dir).unwrap(),
        )
        .await;
        let mut client = connect(&second_socket.path).await;
        send_line(&mut client, r#"{"type":"get_rules","protocol_version":1}"#).await;
        match read_response(&mut client).await {
            Response::Rules { rules, .. } => {
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0].priority, 10);
            }
            other => panic!("expected rules, got {other:?}"),
        }
        send_line(
            &mut client,
            r#"{"type":"get_profiles","protocol_version":1,"vault_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
        )
        .await;
        match read_response(&mut client).await {
            Response::Profiles { profiles, .. } => {
                assert_eq!(profiles.len(), 1);
                assert_eq!(profiles[0].id, "p1");
            }
            other => panic!("expected profiles, got {other:?}"),
        }
        drop(client);
        expect_exit(daemon).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn saved_password_flow_connects_profile_with_vault_key() {
        use base64::Engine as _;
        let socket = TempSocket::new("vault-flow");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        let key = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);

        let set_key =
            format!(r#"{{"type":"set_vault_key","protocol_version":1,"vault_key":"{key}"}}"#);
        send_line(&mut client, &set_key).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        let set_profiles = format!(
            r#"{{"type":"set_profiles","protocol_version":1,"profiles":[{{"id":"p1","name":"work","server_url":"https://vpn.example.com","username":"alice","remember_password":true}}],"vault_key":"{key}"}}"#
        );
        send_line(&mut client, &set_profiles).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        let set_password = format!(
            r#"{{"type":"set_saved_password","protocol_version":1,"profile_id":"p1","password":"s3cret","vault_key":"{key}"}}"#
        );
        send_line(&mut client, &set_password).await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        let wrong_key = base64::engine::general_purpose::STANDARD.encode([4u8; 32]);
        let verify_wrong = format!(
            r#"{{"type":"verify_vault_key","protocol_version":1,"vault_key":"{wrong_key}"}}"#
        );
        send_line(&mut client, &verify_wrong).await;
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        let verify_ok =
            format!(r#"{{"type":"verify_vault_key","protocol_version":1,"vault_key":"{key}"}}"#);
        send_line(&mut client, &verify_ok).await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        let connect = format!(
            r#"{{"type":"connect_profile","protocol_version":1,"profile_id":"p1","vault_key":"{key}"}}"#
        );
        send_line(&mut client, &connect).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        send_line(
            &mut client,
            r#"{"type":"get_connection","protocol_version":1}"#,
        )
        .await;
        match read_response(&mut client).await {
            Response::Connection { info, .. } => {
                assert_eq!(info.profile_id.as_deref(), Some("p1"));
                assert_eq!(info.server_url.as_deref(), Some("https://vpn.example.com"));
            }
            other => panic!("expected connection info, got {other:?}"),
        }
        send_line(&mut client, r#"{"type":"disconnect","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn discovered_server_list_is_persisted_through_protocol() {
        use base64::Engine as _;
        let dir = temp_state_dir("server-list");
        let key = base64::engine::general_purpose::STANDARD.encode([5u8; 32]);
        let mut store = Store::open(&dir).unwrap();
        store.set_vault_key(&key).unwrap();
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connected,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx,
            store,
            test_placement("server-list"),
        )
        .unwrap();
        let discovered = vec![ServerEntry {
            host_name: "Office".into(),
            host_address: "vpn.example.com".into(),
        }];
        daemon.handle_event(VpnEvent::ServerList {
            servers: discovered.clone(),
        });

        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::GetServerList {
                    protocol_version: 1,
                    vault_key: SecretString::new(key.clone()),
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        match reply_rx.await.unwrap() {
            Response::ServerList { servers, .. } => assert_eq!(servers, discovered),
            other => panic!("expected server list, got {other:?}"),
        }

        let wrong = base64::engine::general_purpose::STANDARD.encode([6u8; 32]);
        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::GetServerList {
                    protocol_version: 1,
                    vault_key: SecretString::new(wrong),
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        assert!(matches!(reply_rx.await.unwrap(), Response::Error { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn log_subscription_streams_live_entries() {
        let socket = TempSocket::new("subscribe-logs");
        let daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"subscribe_logs","protocol_version":1}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        // An idle activated daemon exits once no session remains, even while a
        // log subscription is open; the connection task simply ends with it.
        daemon.await.expect("daemon should exit").unwrap();
        crate::logs::LogHub::global().push("INFO", "test", "hello from test".into());
        let found = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match read_response(&mut client).await {
                    Response::Log { entry, .. } if entry.message == "hello from test" => {
                        break true;
                    }
                    Response::Log { .. } => continue,
                    _ => break false,
                }
            }
        })
        .await
        .expect("log should arrive before timeout");
        assert!(found, "expected live log entry");
    }

    #[tokio::test]
    async fn state_subscription_pushes_snapshot_and_changes() {
        let socket = TempSocket::new("subscribe-state");
        let mut daemon = spawn_daemon(&socket, true, FakeStart::Connected).await;
        let mut subscriber = connect(&socket.path).await;
        send_line(
            &mut subscriber,
            r#"{"type":"subscribe_state","protocol_version":1}"#,
        )
        .await;
        assert_eq!(read_response(&mut subscriber).await, Response::ok());
        match read_response(&mut subscriber).await {
            Response::State { state, .. } => {
                assert_eq!(state.connection.state, ConnectionState::Idle);
                assert!(!state.kill_switch);
                assert!(!state.cleanup_pending);
                assert!(state.cleanup_errors.is_empty());
            }
            other => panic!("expected initial state, got {other:?}"),
        }

        // A subscription is an open connection and must keep the daemon alive
        // even when there is no session and no request in flight.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut daemon)
                .await
                .is_err(),
            "daemon must stay alive while a state subscriber is connected"
        );

        let mut control = connect(&socket.path).await;
        send_line(&mut control, r#"{"type":"status","protocol_version":1}"#).await;
        assert_eq!(
            read_response(&mut control).await,
            Response::status(ConnectionState::Idle)
        );
        // A request that does not change daemon state must not trigger a
        // duplicate state event.
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                read_state_until(&mut subscriber, |_| true)
            )
            .await
            .is_err(),
            "unchanged state must not be pushed again"
        );

        send_line(
            &mut control,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert_eq!(read_response(&mut control).await, Response::ok());
        let connected = read_state_until(&mut subscriber, |state| {
            state.connection.state == ConnectionState::Connected
        })
        .await;
        assert_eq!(
            connected.connection.server_url.as_deref(),
            Some("https://vpn.example.com")
        );

        send_line(
            &mut control,
            r#"{"type":"disconnect","protocol_version":1}"#,
        )
        .await;
        assert_eq!(read_response(&mut control).await, Response::ok());
        let idle = read_state_until(&mut subscriber, |state| {
            state.connection.state == ConnectionState::Idle
        })
        .await;
        assert!(!idle.cleanup_pending);
        assert!(idle.cleanup_errors.is_empty());

        drop(control);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut daemon)
                .await
                .is_err(),
            "daemon must wait for the state subscriber to close"
        );
        drop(subscriber);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn subscribe_state_request_returns_current_snapshot() {
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connected,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx,
            temp_store("state-snapshot"),
            test_placement("state-snapshot"),
        )
        .unwrap();
        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::SubscribeState {
                    protocol_version: 1,
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        match reply_rx.await.unwrap() {
            Response::State { state, .. } => {
                assert_eq!(state, daemon.current_state());
                assert_eq!(state.connection.state, ConnectionState::Idle);
            }
            other => panic!("expected state snapshot, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cleanup_failure_is_reported_and_retried_until_success() {
        let socket = TempSocket::new("cleanup-retry");
        let listener = UnixListener::bind(&socket.path).unwrap();
        let engine = Arc::new(FakeEngine {
            mode: FakeStart::Connected,
            reject_rules: false,
            shutdown_failures: 1,
        });
        let store = temp_store("cleanup-retry");
        let daemon = tokio::spawn(run(
            listener,
            engine,
            auth_context(),
            true,
            store,
            false,
            test_placement("cleanup-retry"),
        ));
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        send_line(&mut client, r#"{"type":"disconnect","protocol_version":1}"#).await;
        match read_response(&mut client).await {
            Response::Error { message, .. } => {
                assert!(message.contains("cleanup"), "{message}");
            }
            other => panic!("expected cleanup error, got {other:?}"),
        }
        // The daemon must stay alive and retry until cleanup succeeds.
        let converged = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                send_line(&mut client, r#"{"type":"status","protocol_version":1}"#).await;
                match read_response(&mut client).await {
                    Response::Status {
                        state: ConnectionState::Idle,
                        ..
                    } => break true,
                    Response::Status { .. } => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    _ => break false,
                }
            }
        })
        .await
        .expect("cleanup retry should converge");
        assert!(converged, "daemon did not return to idle");
        send_line(&mut client, r#"{"type":"get_system","protocol_version":1}"#).await;
        match read_response(&mut client).await {
            Response::System { info, .. } => {
                assert!(!info.cleanup_pending);
                assert!(info.cleanup_errors.is_empty());
            }
            other => panic!("expected system info, got {other:?}"),
        }
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn reconnect_state_can_be_cancelled_and_reports_cleanup() {
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let mut daemon = Daemon::new(
            Arc::new(FakeEngine {
                mode: FakeStart::Connected,
                reject_rules: false,
                shutdown_failures: 0,
            }),
            event_tx,
            temp_store("reconnecting"),
            test_placement("reconnecting"),
        )
        .unwrap();
        let (reply_tx, reply_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::Connect {
                    protocol_version: 1,
                    server_url: "https://vpn.example.com".into(),
                    username: "alice".into(),
                    password: SecretString::new("secret"),
                }),
                self_peer(),
                reply_tx,
            )
            .await;
        let event = event_rx.recv().await.unwrap();
        daemon.handle_event(event);
        assert_eq!(reply_rx.await.unwrap(), Response::ok());
        assert_eq!(daemon.phase, ConnectionState::Connected);

        daemon.handle_event(VpnEvent::Reconnecting {
            error: "tunnel dropped".into(),
        });
        assert_eq!(daemon.phase, ConnectionState::Reconnecting);
        let (disconnect_tx, disconnect_rx) = oneshot::channel();
        daemon
            .handle_request(
                Ok(Request::Disconnect {
                    protocol_version: 1,
                }),
                self_peer(),
                disconnect_tx,
            )
            .await;
        assert_eq!(daemon.phase, ConnectionState::Disconnecting);
        let stopped = event_rx.recv().await.unwrap();
        assert!(matches!(stopped, VpnEvent::Stopped { error: None }));
        daemon.handle_event(stopped);
        let cleanup = tokio::time::timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .expect("cleanup should finish")
            .unwrap();
        daemon.handle_event(cleanup);
        assert_eq!(disconnect_rx.await.unwrap(), Response::ok());
        assert_eq!(daemon.phase, ConnectionState::Idle);
        assert!(daemon.connection_profile.is_none());
        assert!(!daemon.cleanup_in_progress);
    }

    struct GatedEngine {
        gate: std::sync::Arc<tokio::sync::Semaphore>,
        reject_first: bool,
        apply_entered: std::sync::Arc<AtomicU64>,
    }

    struct GatedSession {
        events: UnboundedSender<VpnEvent>,
        gate: std::sync::Arc<tokio::sync::Semaphore>,
        reject_first: bool,
        apply_entered: std::sync::Arc<AtomicU64>,
        apply_attempts: std::sync::Arc<AtomicU64>,
    }

    impl VpnSession for GatedSession {
        fn cancel(&self) {
            let _ = self.events.send(VpnEvent::Stopped { error: None });
        }

        fn set_rules(
            &self,
            _policy: Policy,
            _cgroup_dirs: BTreeMap<u32, String>,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
            let gate = std::sync::Arc::clone(&self.gate);
            let reject_first = self.reject_first;
            let apply_entered = std::sync::Arc::clone(&self.apply_entered);
            let apply_attempts = std::sync::Arc::clone(&self.apply_attempts);
            Box::pin(async move {
                apply_entered.fetch_add(1, Ordering::SeqCst);
                let permit = gate.acquire().await.map_err(|error| error.to_string())?;
                permit.forget();
                if reject_first && apply_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err("fake session rejected the first rule update".into())
                } else {
                    Ok(())
                }
            })
        }

        fn dns_status(&self) -> Pin<Box<dyn Future<Output = DnsStatus> + Send + '_>> {
            Box::pin(async {
                DnsStatus {
                    taken_over: false,
                    listen_addr: None,
                    direct_dns: Vec::new(),
                    vpn_dns: Vec::new(),
                    entries: Vec::new(),
                }
            })
        }

        fn kill_switch_armed(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            Box::pin(async { true })
        }

        fn shutdown(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
    }

    impl VpnEngine for GatedEngine {
        fn start(
            &self,
            _request: VpnRequest,
            events: UnboundedSender<VpnEvent>,
        ) -> Result<Box<dyn VpnSession>, String> {
            let _ = events.send(VpnEvent::Connected);
            Ok(Box::new(GatedSession {
                events,
                gate: std::sync::Arc::clone(&self.gate),
                reject_first: self.reject_first,
                apply_entered: std::sync::Arc::clone(&self.apply_entered),
                apply_attempts: std::sync::Arc::new(AtomicU64::new(0)),
            }))
        }
    }

    #[tokio::test]
    async fn rule_changes_do_not_block_the_daemon_event_loop() {
        let socket = TempSocket::new("async-rules");
        let listener = UnixListener::bind(&socket.path).unwrap();
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let engine = std::sync::Arc::new(GatedEngine {
            gate: std::sync::Arc::clone(&gate),
            reject_first: false,
            apply_entered: std::sync::Arc::new(AtomicU64::new(0)),
        });
        let store = temp_store("async-rules");
        let daemon = tokio::spawn(run(
            listener,
            engine,
            auth_context(),
            true,
            store,
            false,
            test_placement("async-rules"),
        ));
        let mut client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.example\\.com$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        // While the session is still applying rules, another request must be
        // answered by the daemon main loop.
        let mut status_client = connect(&socket.path).await;
        send_line(
            &mut status_client,
            r#"{"type":"status","protocol_version":1}"#,
        )
        .await;
        let status =
            tokio::time::timeout(Duration::from_secs(1), read_response(&mut status_client))
                .await
                .expect("status must not wait for rule application");
        assert_eq!(status, Response::status(ConnectionState::Connected));

        gate.add_permits(1);
        let apply = tokio::time::timeout(Duration::from_secs(1), read_response(&mut client))
            .await
            .expect("rule application should finish");
        assert_eq!(apply, Response::ok());
        send_line(&mut client, r#"{"type":"disconnect","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        drop(status_client);
        drop(client);
        expect_exit(daemon).await;
    }

    #[tokio::test]
    async fn failed_rule_update_does_not_discard_a_later_successful_update() {
        let socket = TempSocket::new("concurrent-rules");
        let listener = UnixListener::bind(&socket.path).unwrap();
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let apply_entered = std::sync::Arc::new(AtomicU64::new(0));
        let engine = std::sync::Arc::new(GatedEngine {
            gate: std::sync::Arc::clone(&gate),
            reject_first: true,
            apply_entered: std::sync::Arc::clone(&apply_entered),
        });
        let dir = temp_state_dir("concurrent-rules");
        let store = Store::open(&dir).unwrap();
        let daemon = tokio::spawn(run(
            listener,
            engine,
            auth_context(),
            true,
            store,
            false,
            test_placement("concurrent-rules"),
        ));
        let mut client = connect(&socket.path).await;
        let mut second_client = connect(&socket.path).await;
        send_line(
            &mut client,
            r#"{"type":"connect","protocol_version":1,"server_url":"https://vpn.example.com","username":"alice","password":"secret"}"#,
        )
        .await;
        assert_eq!(read_response(&mut client).await, Response::ok());

        send_line(
            &mut client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.first\\.example$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while apply_entered.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("first rule update should start applying");

        send_line(
            &mut second_client,
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"^.+\\.second\\.example$"},"action":"vpn","priority":10,"enabled":true}]}"#,
        )
        .await;
        let second_rule = RuleMatch::Domain {
            pattern: "^.+\\.second\\.example$".into(),
        };
        // The second update queues behind the blocked first one and is
        // persisted before its own apply can finish.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let rules = Store::open(&dir).unwrap().rules();
                if rules.len() == 1 && rules[0].match_rule == second_rule {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("second rule update should be persisted while queued");

        gate.add_permits(1);
        assert!(matches!(
            read_response(&mut client).await,
            Response::Error { .. }
        ));
        // The failed first update must not roll the store back over the newer
        // update that the second request already persisted.
        let persisted = Store::open(&dir).unwrap().rules();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].match_rule, second_rule);

        gate.add_permits(1);
        assert_eq!(read_response(&mut second_client).await, Response::ok());
        send_line(
            &mut second_client,
            r#"{"type":"get_rules","protocol_version":1}"#,
        )
        .await;
        match read_response(&mut second_client).await {
            Response::Rules { rules, .. } => {
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0].match_rule, second_rule);
            }
            other => panic!("expected rules, got {other:?}"),
        }
        let persisted = Store::open(&dir).unwrap().rules();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].match_rule, second_rule);

        send_line(&mut client, r#"{"type":"disconnect","protocol_version":1}"#).await;
        assert_eq!(read_response(&mut client).await, Response::ok());
        drop(client);
        drop(second_client);
        expect_exit(daemon).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_apps_recognizes_flatpak_processes() {
        let dir = std::env::temp_dir().join(format!(
            "splitun-scan-apps-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("123/root")).unwrap();
        fs::create_dir_all(dir.join("456/root")).unwrap();
        fs::create_dir_all(dir.join("789/root")).unwrap();
        fs::create_dir_all(dir.join("321/root")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/flatpak", dir.join("123/exe")).unwrap();
        // A malformed or unrelated section must not be mistaken for the app ID.
        fs::write(
            dir.join("123/root/.flatpak-info"),
            "[Instance]\nname=ignored\n[Application]\nname=org.mozilla.firefox\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/usr/bin/curl", dir.join("456/exe")).unwrap();
        // An outer Flatpak helper (bwrap) has no .flatpak-info and must not
        // be listed as a separate application.
        std::os::unix::fs::symlink("/usr/bin/bwrap", dir.join("789/exe")).unwrap();
        fs::write(
            dir.join("789/cgroup"),
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-123.scope\n",
        )
        .unwrap();
        // A Flatpak app whose exe link is unreadable still appears by app ID.
        fs::write(
            dir.join("321/root/.flatpak-info"),
            "[Application]\nname=org.gnome.Loupe\n",
        )
        .unwrap();

        let apps = scan_apps(&dir);
        assert_eq!(apps.len(), 3);
        assert!(apps.contains(&AppInfo {
            name: "firefox".into(),
            exe_path: "/usr/bin/flatpak".into(),
            flatpak_id: Some("org.mozilla.firefox".into()),
        }));
        assert!(apps.contains(&AppInfo {
            name: "Loupe".into(),
            exe_path: "flatpak:org.gnome.Loupe".into(),
            flatpak_id: Some("org.gnome.Loupe".into()),
        }));
        assert!(apps.contains(&AppInfo {
            name: "curl".into(),
            exe_path: "/usr/bin/curl".into(),
            flatpak_id: None,
        }));
        assert!(apps.iter().all(|app| app.exe_path != "/usr/bin/bwrap"));

        let _ = fs::remove_dir_all(&dir);
    }
}
