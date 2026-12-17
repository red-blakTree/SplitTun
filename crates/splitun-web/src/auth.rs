//! Startup token generation, Host/Origin validation and request authorization.

use std::collections::{HashMap, HashSet, VecDeque};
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

pub const SESSION_COOKIE: &str = "splitun_session";
/// Absolute lifetime of a browser session from login.
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// Upper bound on live sessions; the oldest session is evicted when full.
pub const MAX_SESSIONS: usize = 64;
/// Failed login attempts allowed per window before login is rate limited.
pub const MAX_LOGIN_FAILURES: usize = 10;
pub const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// A caller-provided startup token must carry at least this much surface:
/// 32 characters drawn from at least 16 distinct symbols.
pub const MIN_STARTUP_TOKEN_LEN: usize = 32;
pub const MIN_STARTUP_TOKEN_SYMBOLS: usize = 16;

/// The startup token must be long and varied enough that guessing is not
/// practical; a fixed token with 128 bits of entropy from base64/hex passes.
pub fn startup_token_is_strong(token: &str) -> bool {
    if token.chars().count() < MIN_STARTUP_TOKEN_LEN {
        return false;
    }
    let symbols: HashSet<char> = token.chars().collect();
    symbols.len() >= MIN_STARTUP_TOKEN_SYMBOLS
}

/// In-memory browser sessions with an absolute TTL and a hard capacity cap.
#[derive(Default)]
pub struct SessionStore {
    issued: HashMap<String, Instant>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, token: String) {
        self.insert_at(token, Instant::now());
    }

    fn insert_at(&mut self, token: String, now: Instant) {
        self.issued
            .retain(|_, issued| now.saturating_duration_since(*issued) < SESSION_TTL);
        self.issued.remove(&token);
        if self.issued.len() >= MAX_SESSIONS
            && let Some(oldest) = self
                .issued
                .iter()
                .min_by_key(|(_, issued)| **issued)
                .map(|(token, _)| token.clone())
        {
            self.issued.remove(&oldest);
        }
        self.issued.insert(token, now);
    }

    pub fn remove(&mut self, token: &str) {
        self.issued.remove(token);
    }

    pub fn contains(&mut self, token: &str) -> bool {
        self.contains_at(token, Instant::now())
    }

    fn contains_at(&mut self, token: &str, now: Instant) -> bool {
        self.issued
            .retain(|_, issued| now.saturating_duration_since(*issued) < SESSION_TTL);
        self.issued.contains_key(token)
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

pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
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

pub fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    Some(token.trim().to_owned())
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

fn token_is_valid(state: &AppState, token: &Option<String>) -> bool {
    let Some(token) = token.as_deref() else {
        return false;
    };
    constant_time_eq(token, &state.startup_token)
}

/// Middleware applied to every request: reject unexpected Host headers so a
/// DNS-rebinding page cannot talk to the local management server.
pub async fn host_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if !host_is_allowed(&state, request.headers()) {
        return error_response(StatusCode::BAD_REQUEST, "invalid Host header");
    }
    next.run(request).await
}

/// Middleware for protected API routes. Uses a session cookie (browser) or a
/// Bearer startup token (CLI/tests); state-changing browser requests must
/// carry an allowed Origin header.
pub async fn auth_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let bearer = bearer_token(headers);
    let cookie = session_cookie(headers);
    let bearer_ok = token_is_valid(&state, &bearer);
    let cookie_ok = cookie.as_deref().is_some_and(|cookie| {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(cookie)
    });
    if !bearer_ok && !cookie_ok {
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
    if (mutating || is_upgrade) && origin.is_none() && !bearer_ok {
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
    fn constant_time_comparison_matches_only_equal_strings() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
    }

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
    fn bearer_token_is_extracted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer_token(&headers).as_deref(), Some("abc"));
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Basic abc"),
        );
        assert_eq!(bearer_token(&headers), None);
    }

    #[test]
    fn sessions_expire_after_ttl_and_are_capped() {
        let now = Instant::now();
        let mut store = SessionStore::new();
        store.insert_at("old".into(), now);
        assert!(store.contains_at("old", now + SESSION_TTL - Duration::from_secs(1)));
        assert!(!store.contains_at("old", now + SESSION_TTL));

        let mut store = SessionStore::new();
        for index in 0..MAX_SESSIONS {
            store.insert_at(
                format!("session-{index}"),
                now + Duration::from_millis(index as u64),
            );
        }
        let newest = now + Duration::from_millis(MAX_SESSIONS as u64);
        store.insert_at("extra".into(), newest);
        assert!(!store.contains_at("session-0", newest + Duration::from_millis(1)));
        assert!(store.contains_at("extra", newest + Duration::from_millis(1)));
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

    #[test]
    fn fixed_startup_tokens_need_length_and_symbol_diversity() {
        assert!(!startup_token_is_strong("test-token"));
        assert!(!startup_token_is_strong(&"a".repeat(64)));
        assert!(!startup_token_is_strong("short-but-distinct-0123456789"));
        assert!(startup_token_is_strong("0123456789abcdef0123456789abcdef"));
        assert!(startup_token_is_strong(&generate_token()));
    }
}
