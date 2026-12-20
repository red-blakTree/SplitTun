//! Web-side daemon state fan-out.
//!
//! At most one state pump subscribes to the daemon's `SubscribeState` stream at
//! a time and publishes every snapshot into a broadcast channel plus a cached
//! latest snapshot. Browser WebSockets only read this hub: opening a WebSocket
//! never wakes an idle daemon. The pump is started by daemon-touching
//! endpoints and stops once the daemon is idle with no cleanup in progress, so
//! the subscription does not change the daemon's idle-exit semantics.

use std::sync::{Arc, Mutex};

use splitun_protocol::{ConnectionState, DaemonState};
use tokio::sync::{Notify, broadcast};

use crate::client::{DaemonClient, StateSubscription};

const EVENT_CHANNEL_CAPACITY: usize = 64;

#[derive(Default)]
struct PumpControl {
    /// Generation of the pump task currently owning the daemon subscription.
    running: Option<u64>,
    next_generation: u64,
    /// Connect requests that must not lose their subscription before the
    /// daemon has observed the resulting state transition.
    pending_connects: usize,
}

#[derive(Clone)]
pub struct EventHub {
    sender: broadcast::Sender<DaemonState>,
    cached: Arc<Mutex<Option<DaemonState>>>,
    control: Arc<Mutex<PumpControl>>,
    wake: Arc<Notify>,
}

impl EventHub {
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            sender,
            cached: Arc::new(Mutex::new(None)),
            control: Arc::new(Mutex::new(PumpControl::default())),
            wake: Arc::new(Notify::new()),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DaemonState> {
        self.sender.subscribe()
    }

    pub fn snapshot(&self) -> Option<DaemonState> {
        self.cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn clear_snapshot(&self) {
        *self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    pub fn publish(&self, state: DaemonState) {
        *self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(state.clone());
        let _ = self.sender.send(state);
    }

    /// Reserve the single pump slot. Returns the generation the spawned task
    /// owns, or `None` when a pump is already running.
    pub fn start_pump(&self) -> Option<u64> {
        let mut control = self.lock_control();
        if control.running.is_some() {
            return None;
        }
        Some(Self::claim_pump(&mut control))
    }

    /// Hold the pump open across a connect request. The returned guard releases
    /// the hold on drop, so a cancelled request cannot keep the daemon alive.
    pub fn begin_connect(&self) -> (ConnectHold, Option<u64>) {
        let mut control = self.lock_control();
        control.pending_connects += 1;
        let generation = if control.running.is_none() {
            Some(Self::claim_pump(&mut control))
        } else {
            None
        };
        (
            ConnectHold {
                hub: self.clone(),
                released: false,
            },
            generation,
        )
    }

    /// Decide whether this pump generation must stop after observing
    /// `state`. The running slot is released atomically when it returns `true`
    /// so a concurrent connect either keeps this pump alive or starts a new one.
    fn pump_should_stop(&self, generation: u64, state: &DaemonState) -> bool {
        let mut control = self.lock_control();
        if control.running != Some(generation) {
            return true;
        }
        if state.connection.state == ConnectionState::Idle
            && !state.cleanup_pending
            && control.pending_connects == 0
        {
            control.running = None;
            true
        } else {
            false
        }
    }

    fn finish_pump(&self, generation: u64) {
        let mut control = self.lock_control();
        if control.running == Some(generation) {
            control.running = None;
        }
    }

    #[cfg(test)]
    pub fn is_pump_running(&self) -> bool {
        self.lock_control().running.is_some()
    }

    async fn wait_for_wake(&self) {
        self.wake.notified().await;
    }

    fn end_connect(&self, _succeeded: bool) {
        let mut control = self.lock_control();
        control.pending_connects = control.pending_connects.saturating_sub(1);
        drop(control);
        // Re-check the last observed state even after a successful connect: the
        // daemon may have returned to idle before this hold was released.
        self.wake.notify_one();
    }

    fn claim_pump(control: &mut PumpControl) -> u64 {
        let generation = control.next_generation;
        control.next_generation = control.next_generation.wrapping_add(1);
        control.running = Some(generation);
        generation
    }

    fn lock_control(&self) -> std::sync::MutexGuard<'_, PumpControl> {
        self.control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}

/// Keeps the pump alive while a connect request is in flight.
pub struct ConnectHold {
    hub: EventHub,
    released: bool,
}

impl ConnectHold {
    /// Finish the connect request; the daemon accepted it or is already done.
    pub fn succeed(mut self) {
        self.released = true;
        self.hub.end_connect(true);
    }

    /// Finish the connect request without a state transition to observe.
    pub fn fail(mut self) {
        self.released = true;
        self.hub.end_connect(false);
    }
}

impl Drop for ConnectHold {
    fn drop(&mut self) {
        if !self.released {
            // The handler future was cancelled; never leave the daemon pinned.
            self.hub.end_connect(false);
        }
    }
}

/// Spawn the pump task that owns the reservation for `generation`.
pub fn spawn_pump(daemon: DaemonClient, hub: EventHub, generation: u64) {
    tokio::spawn(async move {
        run_pump(daemon, hub, generation).await;
    });
}

async fn run_pump(daemon: DaemonClient, hub: EventHub, generation: u64) {
    let mut subscription = match StateSubscription::open(&daemon).await {
        Ok(subscription) => subscription,
        Err(_) => {
            hub.clear_snapshot();
            hub.finish_pump(generation);
            return;
        }
    };
    let mut last_state: Option<DaemonState> = None;
    loop {
        tokio::select! {
            biased;
            state = subscription.next() => match state {
                Ok(Some(state)) => {
                    hub.publish(state.clone());
                    let stop = hub.pump_should_stop(generation, &state);
                    last_state = Some(state);
                    if stop {
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    hub.clear_snapshot();
                    break;
                }
            },
            _ = hub.wait_for_wake() => {
                if let Some(state) = last_state.as_ref()
                    && hub.pump_should_stop(generation, state)
                {
                    break;
                }
            }
        }
    }
    hub.finish_pump(generation);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use splitun_protocol::{
        ConnectionInfo, DaemonState, Request as ControlRequest, Response as ControlResponse,
    };
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    use super::*;
    use crate::client::DaemonClient;

    fn temp_socket(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "splitun-web-events-test-{}-{name}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn sample_state(state: ConnectionState) -> DaemonState {
        DaemonState {
            connection: ConnectionInfo {
                state,
                profile_id: None,
                server_url: None,
                username: None,
            },
            kill_switch: false,
            cleanup_pending: false,
            cleanup_errors: Vec::new(),
        }
    }

    #[test]
    fn connect_hold_prevents_an_early_idle_close() {
        let hub = EventHub::new();
        let idle = sample_state(ConnectionState::Idle);

        let (hold, generation) = hub.begin_connect();
        let generation = generation.expect("idle hub must start a pump for connect");
        // The pump may observe the pre-connect idle snapshot while the request
        // is still on its way to the daemon; it must stay subscribed.
        assert!(!hub.pump_should_stop(generation, &idle));
        hold.fail();
        assert!(hub.pump_should_stop(generation, &idle));

        let (hold, generation) = hub.begin_connect();
        let generation = generation.expect("a released pump can be restarted");
        drop(hold);
        assert!(hub.pump_should_stop(generation, &idle));
        hub.finish_pump(generation);
        let (hold, generation) = hub.begin_connect();
        let generation = generation.expect("a successful connect must release an idle pump");
        hold.succeed();
        assert!(hub.pump_should_stop(generation, &idle));
        hub.finish_pump(generation);
    }

    #[tokio::test]
    async fn pump_publishes_states_and_stops_once_idle() {
        let socket = temp_socket("pump");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: ControlRequest = serde_json::from_str(&line).unwrap();
            assert!(matches!(request, ControlRequest::SubscribeState { .. }));
            let mut stream = reader.into_inner();
            for response in [
                ControlResponse::ok(),
                ControlResponse::state(sample_state(ConnectionState::Connected)),
                ControlResponse::state(sample_state(ConnectionState::Idle)),
            ] {
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                stream.write_all(&bytes).await.unwrap();
            }
            stream.flush().await.unwrap();
            let mut buffer = [0u8; 1];
            let _ = stream.read(&mut buffer).await;
        });

        let client = DaemonClient::new(socket.clone()).with_timeout(Duration::from_secs(2));
        let hub = EventHub::new();
        let mut receiver = hub.subscribe();
        let generation = hub.start_pump().unwrap();
        spawn_pump(client, hub.clone(), generation);

        let connected = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(connected.connection.state, ConnectionState::Connected);
        let idle = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(idle.connection.state, ConnectionState::Idle);
        assert!(
            hub.snapshot()
                .is_some_and(|state| state.connection.state == ConnectionState::Idle)
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while hub.is_pump_running() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!hub.is_pump_running());
        server.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }
    #[tokio::test]
    async fn pump_clears_snapshot_when_daemon_closes() {
        let socket = temp_socket("pump-close");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let mut stream = reader.into_inner();
            for response in [
                ControlResponse::ok(),
                ControlResponse::state(sample_state(ConnectionState::Connected)),
            ] {
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                stream.write_all(&bytes).await.unwrap();
            }
            stream.flush().await.unwrap();
        });

        let client = DaemonClient::new(socket.clone()).with_timeout(Duration::from_secs(2));
        let hub = EventHub::new();
        let mut receiver = hub.subscribe();
        let generation = hub.start_pump().unwrap();
        spawn_pump(client, hub.clone(), generation);

        let connected = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(connected.connection.state, ConnectionState::Connected);

        let deadline = Instant::now() + Duration::from_secs(2);
        while hub.is_pump_running() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!hub.is_pump_running());
        assert!(hub.snapshot().is_none());
        server.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }
}
