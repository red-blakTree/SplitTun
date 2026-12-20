//! Session tokens, Host/Origin validation and request authorization.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderMap};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;

use crate::server::AppState;
use crate::vault::UNLOCK_TTL;

pub const SESSION_COOKIE: &str = "splitun_session";
/// Idle lifetime of a browser session. A session is tied to the cached unlock
/// key and expires when either side has seen no activity for this long.
pub const SESSION_TTL: Duration = UNLOCK_TTL;
/// Upper bound on live sessions; the oldest session is evicted when full.
pub const MAX_SESSIONS: usize = 64;
/// Failed login attempts allowed per window before login is rate limited.
pub const MAX_LOGIN_FAILURES: usize = 10;
pub const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);

/// In-memory browser sessions with an idle TTL and a hard capacity cap.
#[derive(Default)]
pub struct SessionStore {
    last_used: HashMap<String, (Instant, u64)>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, token: String, generation: u64) {
        self.insert_at(token, generation, Instant::now());
    }

    fn insert_at(&mut self, token: String, generation: u64, now: Instant) {
        self.last_used
            .retain(|_, (last_used, _)| now.saturating_duration_since(*last_used) < SESSION_TTL);
        self.last_used.remove(&token);
        if self.last_used.len() >= MAX_SESSIONS
            && let Some(oldest) = self
                .last_used
                .iter()
                .min_by_key(|(_, (last_used, _))| *last_used)
                .map(|(token, _)| token.clone())
        {
            self.last_used.remove(&oldest);
        }
        self.last_used.insert(token, (now, generation));
    }

    pub fn remove(&mut self, token: &str) {
        self.last_used.remove(token);
    }

    pub fn contains(&mut self, token: &str, generation: u64) -> bool {
        self.contains_at(token, generation, Instant::now())
    }

    fn contains_at(&mut self, token: &str, generation: u64, now: Instant) -> bool {
        self.last_used
            .retain(|_, (last_used, _)| now.saturating_duration_since(*last_used) < SESSION_TTL);
        self.last_used
            .get(token)
            .is_some_and(|(_, session_generation)| *session_generation == generation)
    }

    pub fn touch(&mut self, token: &str, generation: u64, now: Instant) -> bool {
        self.touch_at(token, generation, now)
    }

    fn touch_at(&mut self, token: &str, generation: u64, now: Instant) -> bool {
        self.last_used
            .retain(|_, (last_used, _)| now.saturating_duration_since(*last_used) < SESSION_TTL);
        self.last_used
            .get_mut(token)
            .filter(|(_, session_generation)| *session_generation == generation)
            .map(|(last_used, _)| {
                *last_used = now;
            })
            .is_some()
    }
}

/// Sliding window of recent failed login attempts.
#[derive(Default)]
pub struct LoginLimiter {
    failures: VecDeque<Instant>,
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_limited(&mut self) -> bool {
        self.is_limited_at(Instant::now())
    }

    fn is_limited_at(&mut self, now: Instant) -> bool {
        self.prune(now);
        self.failures.len() >= MAX_LOGIN_FAILURES
    }

    pub fn record_failure(&mut self) {
        self.record_failure_at(Instant::now());
    }

    fn record_failure_at(&mut self, now: Instant) {
        self.prune(now);
        self.failures.push_back(now);
    }

    fn prune(&mut self, now: Instant) {
        while let Some(oldest) = self.failures.front() {
            if now.saturating_duration_since(*oldest) >= LOGIN_FAILURE_WINDOW {
                self.failures.pop_front();
            } else {
                break;
            }
        }
    }
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn allowed_hosts(state: &AppState) -> [String; 2] {
    [
        format!("127.0.0.1:{}", state.port),
        format!("localhost:{}", state.port),
    ]
}

pub fn allowed_origins(state: &AppState) -> [String; 2] {
    [
        format!("http://127.0.0.1:{}", state.port),
        format!("http://localhost:{}", state.port),
    ]
}

pub fn host_is_allowed(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    allowed_hosts(state).iter().any(|allowed| allowed == host)
}

pub fn origin_is_allowed(state: &AppState, origin: &str) -> bool {
    allowed_origins(state)
        .iter()
        .any(|allowed| allowed == origin)
}

pub fn session_cookie(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in value.split(';') {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=')
            && name.trim() == SESSION_COOKIE
        {
            return Some(value.trim().to_owned());
        }
    }
    None
}

/// A session is live only while its cookie is known and neither it nor the
/// cached unlock key has expired from inactivity.
pub fn session_is_live(state: &AppState, session: &str) -> bool {
    let generation = {
        let mut cache = state
            .vault
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.is_locked() {
            return false;
        }
        cache.generation()
    };
    state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(session, generation)
}

/// Extend both idle deadlines after an explicit user-activity signal.
pub fn touch_activity(state: &AppState, session: &str, now: Instant) -> bool {
    let generation = {
        let mut cache = state
            .vault
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.is_locked() || !cache.touch(now) {
            return false;
        }
        cache.generation()
    };
    state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .touch(session, generation, now)
}

/// Middleware applied to every request: reject unexpected Host headers so a
/// DNS-rebinding page cannot talk to the local management server.
pub async fn host_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if !host_is_allowed(&state, request.headers()) {
        return error_response(StatusCode::BAD_REQUEST, "invalid Host header");
    }
    next.run(request).await
}

/// Middleware for protected API routes. Requires a live session cookie whose
/// unlock key has not expired; state-changing browser requests must carry an
/// allowed Origin header.
pub async fn auth_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let cookie = session_cookie(headers);
    let generation = {
        let mut cache = state
            .vault
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.is_locked() {
            None
        } else {
            Some(cache.generation())
        }
    };
    let Some(generation) = generation else {
        return error_response(StatusCode::UNAUTHORIZED, "authentication required");
    };
    let Some(cookie) = cookie else {
        return error_response(StatusCode::UNAUTHORIZED, "authentication required");
    };
    let cookie_ok = state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(&cookie, generation);
    if !cookie_ok {
        return error_response(StatusCode::UNAUTHORIZED, "authentication required");
    }

    let is_upgrade = request.method() == Method::GET
        && headers
            .get(header::UPGRADE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let mutating = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    if let Some(origin) = origin
        && !origin_is_allowed(&state, origin)
    {
        return error_response(StatusCode::FORBIDDEN, "origin not allowed");
    }
    if (mutating || is_upgrade) && origin.is_none() {
        return error_response(StatusCode::FORBIDDEN, "missing Origin header");
    }
    next.run(request).await
}

pub fn error_response(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({ "error": message }).to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| status.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_unique_and_url_safe() {
        let first = generate_token();
        let second = generate_token();
        assert_ne!(first, second);
        assert!(!first.contains('='));
        assert!(!first.contains('+'));
        assert!(!first.contains('/'));
    }

    #[test]
    fn session_cookie_is_parsed_from_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_static("other=1; splitun_session=abc123; x=y"),
        );
        assert_eq!(session_cookie(&headers).as_deref(), Some("abc123"));
        headers.insert(header::COOKIE, header::HeaderValue::from_static("other=1"));
        assert_eq!(session_cookie(&headers), None);
    }

    #[test]
    fn sessions_expire_after_ttl_are_capped_and_bound_to_generation() {
        let now = Instant::now();
        let mut store = SessionStore::new();
        store.insert_at("old".into(), 1, now);
        assert!(store.contains_at("old", 1, now + SESSION_TTL - Duration::from_secs(1)));
        assert!(!store.contains_at("old", 2, now + SESSION_TTL - Duration::from_secs(1)));
        assert!(store.touch_at("old", 1, now + SESSION_TTL - Duration::from_secs(1)));
        assert!(store.contains_at("old", 1, now + SESSION_TTL + Duration::from_secs(1)));
        assert!(store.touch_at("old", 1, now + 2 * SESSION_TTL - Duration::from_secs(2)));
        assert!(store.contains_at("old", 1, now + 2 * SESSION_TTL + Duration::from_secs(1)));
        assert!(!store.contains_at("old", 1, now + 3 * SESSION_TTL - Duration::from_secs(2)));

        let mut store = SessionStore::new();
        for index in 0..MAX_SESSIONS {
            store.insert_at(
                format!("session-{index}"),
                1,
                now + Duration::from_millis(index as u64),
            );
        }
        let newest = now + Duration::from_millis(MAX_SESSIONS as u64);
        store.insert_at("extra".into(), 1, newest);
        assert!(!store.contains_at("session-0", 1, newest + Duration::from_millis(1)));
        assert!(store.contains_at("extra", 1, newest + Duration::from_millis(1)));
    }

    #[test]
    fn failed_logins_are_rate_limited_and_recover_after_the_window() {
        let now = Instant::now();
        let mut limiter = LoginLimiter::new();
        for attempt in 0..MAX_LOGIN_FAILURES {
            let at = now + Duration::from_secs(attempt as u64);
            assert!(!limiter.is_limited_at(at));
            limiter.record_failure_at(at);
        }
        let blocked_at = now + Duration::from_secs(MAX_LOGIN_FAILURES as u64);
        assert!(limiter.is_limited_at(blocked_at));
        assert!(!limiter.is_limited_at(blocked_at + LOGIN_FAILURE_WINDOW + Duration::from_secs(1)));
    }
}
