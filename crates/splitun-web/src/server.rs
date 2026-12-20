//! Axum REST/WebSocket server, static asset embedding and auth wiring.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
use axum::extract::{FromRequestParts, Path, Query, Request, State, WebSocketUpgrade};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::SinkExt;
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use splitun_protocol::{
    AppInfo, ConnectionInfo, ConnectionState, DnsStatus, PROTOCOL_VERSION, Profile,
    Request as ControlRequest, Response as ControlResponse, Rule, SecretString, ServerEntry,
    SystemInfo, VaultInfo,
};
use zeroize::Zeroizing;

use crate::auth::{self, LoginLimiter, SESSION_COOKIE, SessionStore};
use crate::client::{ClientError, DaemonClient, LogSubscription};
use crate::events::{self, EventHub};
use crate::vault::{self, UNLOCK_TTL, VaultCache};

const MIN_PASSWORD_LEN: usize = 8;

#[derive(Clone)]
pub struct AppState {
    pub daemon: DaemonClient,
    pub port: u16,
    pub vault: Arc<Mutex<VaultCache>>,
    pub sessions: Arc<Mutex<SessionStore>>,
    pub login_limiter: Arc<Mutex<LoginLimiter>>,
    pub login_gate: Arc<tokio::sync::Semaphore>,
    pub edit_lock: Arc<tokio::sync::Mutex<()>>,
    pub events: EventHub,
}

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/v1/system", get(get_system))
        .route("/api/v1/vault", get(get_vault))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/session/touch", post(touch_session))
        .route("/api/v1/servers", get(get_servers))
        .route("/api/v1/profiles", get(get_profiles).post(create_profile))
        .route(
            "/api/v1/profiles/{id}",
            put(update_profile).delete(delete_profile),
        )
        .route(
            "/api/v1/profiles/{id}/password",
            post(set_profile_password).delete(delete_profile_password),
        )
        .route(
            "/api/v1/connection",
            get(get_connection).post(connect).delete(disconnect),
        )
        .route(
            "/api/v1/rules",
            get(get_rules).put(put_all_rules).post(create_rule),
        )
        .route(
            "/api/v1/rules/{priority}",
            put(update_rule).delete(delete_rule),
        )
        .route("/api/v1/apps", get(get_apps))
        .route("/api/v1/dns", get(get_dns))
        .route("/api/v1/logs", get(get_logs))
        .route("/api/v1/events", get(get_events))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_guard,
        ));

    Router::new()
        .route("/api/v1/login", post(login))
        .route("/api/v1/auth/status", get(auth_status))
        .route("/", get(index_handler))
        .merge(protected)
        .fallback(static_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::host_guard,
        ))
        .layer(middleware::from_fn(error_envelope))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Defense-in-depth headers for embedded assets and API responses.
async fn security_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let is_api = path == "/api" || path.starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    } else {
        headers
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(HeaderValue::from_static(CONTENT_SECURITY_POLICY));
    }
    response
}

/// Ensure every error response carries the `{"error":"..."}` envelope, including
/// extractor rejections and router-generated 405s that axum emits as plain text.
async fn error_envelope(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    if !response.status().is_client_error() && !response.status().is_server_error() {
        return response;
    }
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    if is_json {
        return response;
    }
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 64 * 1024).await.unwrap_or_default();
    let detail = String::from_utf8_lossy(&bytes);
    let detail = detail.trim();
    let message = if detail.is_empty() {
        parts
            .status
            .canonical_reason()
            .unwrap_or("request failed")
            .to_owned()
    } else {
        detail.to_owned()
    };
    let body = serde_json::json!({ "error": message }).to_string();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = parts.status;
    for (name, value) in parts.headers {
        if let Some(name) = name
            && name != header::CONTENT_TYPE
            && name != header::CONTENT_LENGTH
        {
            response.headers_mut().insert(name, value);
        }
    }
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    Unauthorized(String),
    NotFound(String),
    Conflict(String),
    TooManyRequests(String),
    Unavailable(String),
    Upstream(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            Self::Unauthorized(message) => (StatusCode::UNAUTHORIZED, message),
            Self::NotFound(message) => (StatusCode::NOT_FOUND, message),
            Self::Conflict(message) => (StatusCode::CONFLICT, message),
            Self::TooManyRequests(message) => (StatusCode::TOO_MANY_REQUESTS, message),
            Self::Unavailable(message) => (StatusCode::SERVICE_UNAVAILABLE, message),
            Self::Upstream(message) => (StatusCode::BAD_GATEWAY, message),
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

impl From<ClientError> for ApiError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Unavailable(message) => Self::Unavailable(message),
            ClientError::Rejected(message) => Self::BadRequest(message),
            ClientError::Protocol(message) => Self::Upstream(message),
        }
    }
}

fn vault_lock(state: &AppState) -> std::sync::MutexGuard<'_, VaultCache> {
    state
        .vault
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn current_vault_key(state: &AppState) -> Result<Zeroizing<String>, ApiError> {
    vault_lock(state)
        .key()
        .ok_or_else(|| ApiError::Unauthorized("authentication required".into()))
}

fn unexpected(response: ControlResponse) -> ApiError {
    ApiError::Upstream(format!("unexpected daemon response: {response:?}"))
}

async fn expect_ok(state: &AppState, request: ControlRequest) -> Result<(), ApiError> {
    match state.daemon.request(&request).await? {
        ControlResponse::Ok { .. } => Ok(()),
        other => Err(unexpected(other)),
    }
}

/// Start the daemon state pump when it is not already running. Only
/// daemon-touching endpoints call this; opening a browser WebSocket does not.
fn trigger_pump(state: &AppState) {
    if let Some(generation) = state.events.start_pump() {
        events::spawn_pump(state.daemon.clone(), state.events.clone(), generation);
    }
}

async fn fetch_profiles(state: &AppState, key: &str) -> Result<Vec<Profile>, ApiError> {
    match state
        .daemon
        .request(&ControlRequest::GetProfiles {
            protocol_version: PROTOCOL_VERSION,
            vault_key: SecretString::new(key.to_owned()),
        })
        .await?
    {
        ControlResponse::Profiles { profiles, .. } => Ok(profiles),
        other => Err(unexpected(other)),
    }
}

async fn fetch_server_list(state: &AppState, key: &str) -> Result<Vec<ServerEntry>, ApiError> {
    match state
        .daemon
        .request(&ControlRequest::GetServerList {
            protocol_version: PROTOCOL_VERSION,
            vault_key: SecretString::new(key.to_owned()),
        })
        .await?
    {
        ControlResponse::ServerList { servers, .. } => Ok(servers),
        other => Err(unexpected(other)),
    }
}

async fn fetch_vault_info(state: &AppState) -> Result<VaultInfo, ApiError> {
    match state
        .daemon
        .request(&ControlRequest::GetVaultInfo {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        ControlResponse::VaultInfo { info, .. } => Ok(info),
        other => Err(unexpected(other)),
    }
}

async fn fetch_rules(state: &AppState) -> Result<Vec<Rule>, ApiError> {
    let mut rules = match state
        .daemon
        .request(&ControlRequest::GetRules {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        ControlResponse::Rules { rules, .. } => rules,
        other => return Err(unexpected(other)),
    };
    rules.sort_by_key(|rule| rule.priority);
    Ok(rules)
}

async fn replace_rules(state: &AppState, rules: Vec<Rule>) -> Result<Vec<Rule>, ApiError> {
    expect_ok(
        state,
        ControlRequest::SetRules {
            protocol_version: PROTOCOL_VERSION,
            rules,
        },
    )
    .await?;
    fetch_rules(state).await
}

#[derive(Debug, Serialize)]
struct ProfileView {
    #[serde(flatten)]
    profile: Profile,
    has_saved_password: bool,
}

#[derive(Debug, Serialize)]
struct ProfilesResponse {
    profiles: Vec<ProfileView>,
}

#[derive(Debug, Serialize)]
struct RulesResponse {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
struct LoginBody {
    password: SecretString,
    #[serde(default)]
    create: bool,
}

#[derive(Debug, Deserialize)]
struct ProfileBody {
    #[serde(default)]
    id: Option<String>,
    name: String,
    server_url: String,
    username: String,
    remember_password: bool,
}

#[derive(Debug, Deserialize)]
struct PasswordBody {
    password: SecretString,
}

#[derive(Debug, Deserialize)]
struct ConnectBody {
    profile_id: String,
    #[serde(default)]
    password: Option<SecretString>,
}

#[derive(Debug, Deserialize)]
struct RulesBody {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
struct LogsQuery {
    #[serde(default)]
    limit: Option<u32>,
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Result<Response, ApiError> {
    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        && !auth::origin_is_allowed(&state, origin)
    {
        return Err(ApiError::BadRequest("origin not allowed".into()));
    }
    let _login_attempt = state
        .login_gate
        .acquire()
        .await
        .map_err(|_| ApiError::Unavailable("login gate closed".into()))?;
    {
        let mut limiter = state
            .login_limiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if limiter.is_limited() {
            return Err(ApiError::TooManyRequests(
                "too many failed login attempts; try again later".into(),
            ));
        }
    }
    let start_generation = vault_lock(&state).generation();
    let info = fetch_vault_info(&state).await?;
    let initialized = info.initialized;
    let needs_initialization = !initialized && !info.has_secrets;
    if needs_initialization {
        if !body.create {
            return Err(ApiError::Conflict(
                "SplitTun password is not set; initialize it first".into(),
            ));
        }
        if body.password.expose().chars().count() < MIN_PASSWORD_LEN {
            return Err(ApiError::BadRequest(format!(
                "SplitTun password must be at least {MIN_PASSWORD_LEN} characters"
            )));
        }
    }
    let password = body.password;
    let key = tokio::task::spawn_blocking(move || vault::derive_key(password.expose(), &info))
        .await
        .map_err(|error| ApiError::Upstream(format!("key derivation task failed: {error}")))?
        .map_err(ApiError::BadRequest)?;
    let request = if initialized {
        ControlRequest::VerifyVaultKey {
            protocol_version: PROTOCOL_VERSION,
            vault_key: SecretString::new(key.as_str().to_owned()),
        }
    } else {
        ControlRequest::SetVaultKey {
            protocol_version: PROTOCOL_VERSION,
            vault_key: SecretString::new(key.as_str().to_owned()),
        }
    };
    match state.daemon.request(&request).await {
        Ok(ControlResponse::Ok { .. }) => {}
        Ok(other) => return Err(unexpected(other)),
        Err(ClientError::Rejected(message)) => {
            if message.contains("invalid master password") {
                state
                    .login_limiter
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .record_failure();
                return Err(ApiError::Unauthorized("invalid SplitTun password".into()));
            }
            return Err(vault_key_error(message));
        }
        Err(other) => return Err(ApiError::from(other)),
    }
    let generation = {
        let mut cache = vault_lock(&state);
        cache
            .unlock_if_generation(start_generation, key, Instant::now())
            .ok_or_else(|| {
                ApiError::Conflict(
                    "SplitTun password was locked while logging in; retry the login".into(),
                )
            })?
    };
    // Applying a discovered server list requires the vault key, so do it while
    // the login just unlocked it.
    let key_copy = vault_lock(&state).key();
    if let Some(key) = key_copy
        && let Err(error) = fetch_server_list(&state, key.as_str()).await
    {
        tracing::warn!("failed to sync the discovered server list after login: {error:?}");
    }
    let cache = Arc::clone(&state.vault);
    tokio::spawn(async move {
        loop {
            let wait = {
                let mut cache = cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if cache.generation() != generation || cache.is_locked() {
                    break;
                }
                match cache.expires_in_seconds() {
                    Some(seconds) => Duration::from_secs(seconds.max(1)),
                    None => break,
                }
            };
            tokio::time::sleep(wait).await;
            let mut cache = cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache.generation() != generation {
                break;
            }
            // is_locked() prunes the key at the idle deadline. Activity may have
            // extended it, in which case the loop re-arms for the new deadline.
            let _ = cache.is_locked();
        }
    });
    let session = auth::generate_token();
    state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(session.clone(), generation);
    let cookie = session_cookie_header(&session);
    let mut response = Json(serde_json::json!({
        "ok": true,
        "expires_in_seconds": UNLOCK_TTL.as_secs(),
    }))
    .into_response();
    let value = HeaderValue::from_str(&cookie)
        .map_err(|_| ApiError::Upstream("failed to build session cookie".into()))?;
    response.headers_mut().insert(header::SET_COOKIE, value);
    Ok(response)
}

fn session_cookie_header(session: &str) -> String {
    format!("{SESSION_COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/")
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(session) = auth::session_cookie(&headers) {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&session);
    }
    vault_lock(&state).lock();
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("splitun_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    Ok(response)
}

/// Keep an already unlocked session alive after authenticated user activity.
async fn touch_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = auth::session_cookie(&headers)
        .ok_or_else(|| ApiError::Unauthorized("authentication required".into()))?;
    if !auth::touch_activity(&state, &session, Instant::now()) {
        return Err(ApiError::Unauthorized("authentication required".into()));
    }
    let expires_in_seconds = vault_lock(&state).expires_in_seconds();
    Ok(Json(serde_json::json!({
        "ok": true,
        "expires_in_seconds": expires_in_seconds,
    })))
}

async fn index_handler() -> Result<Response, ApiError> {
    serve_asset("index.html").ok_or_else(|| ApiError::NotFound("Web UI assets are missing".into()))
}

async fn auth_status(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let info = fetch_vault_info(&state).await?;
    Ok(Json(serde_json::json!({
        "initialized": info.initialized,
        "has_secrets": info.has_secrets,
    })))
}

async fn get_system(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let info: SystemInfo = match state
        .daemon
        .request(&ControlRequest::GetSystem {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        ControlResponse::System { info, .. } => info,
        other => return Err(unexpected(other)),
    };
    if info.state != ConnectionState::Idle || info.cleanup_pending {
        trigger_pump(&state);
    }
    let (vault_locked, vault_expires_in_seconds) = {
        let mut cache = vault_lock(&state);
        (cache.is_locked(), cache.expires_in_seconds())
    };
    Ok(Json(serde_json::json!({
        "state": info.state,
        "kill_switch": info.kill_switch,
        "cleanup_pending": info.cleanup_pending,
        "cleanup_errors": info.cleanup_errors,
        "protocol_version": PROTOCOL_VERSION,
        "web_version": env!("CARGO_PKG_VERSION"),
        "vault_locked": vault_locked,
        "vault_expires_in_seconds": vault_expires_in_seconds,
        "daemon_socket": state.daemon.socket().display().to_string(),
    })))
}

async fn get_vault(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let info = fetch_vault_info(&state).await?;
    let (locked, expires_in_seconds) = {
        let mut cache = vault_lock(&state);
        (cache.is_locked(), cache.expires_in_seconds())
    };
    Ok(Json(serde_json::json!({
        "locked": locked,
        "expires_in_seconds": expires_in_seconds,
        "initialized": info.initialized,
        "has_secrets": info.has_secrets,
        "saved_profile_ids": info.saved_profile_ids,
    })))
}

async fn get_servers(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let key = current_vault_key(&state)?;
    let servers = fetch_server_list(&state, key.as_str()).await?;
    Ok(Json(serde_json::json!({ "servers": servers })))
}

fn vault_key_error(message: String) -> ApiError {
    if message.contains("invalid master password") {
        ApiError::Unauthorized("invalid SplitTun password".into())
    } else if message.contains("master password is not set") {
        ApiError::Conflict(message)
    } else {
        ApiError::Upstream(format!("vault error: {message}"))
    }
}

fn generate_profile_id() -> String {
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn get_profiles(State(state): State<AppState>) -> Result<Json<ProfilesResponse>, ApiError> {
    let key = current_vault_key(&state)?;
    let profiles = fetch_profiles(&state, key.as_str()).await?;
    let saved = fetch_vault_info(&state).await?.saved_profile_ids;
    let profiles = profiles
        .into_iter()
        .map(|profile| ProfileView {
            has_saved_password: saved.contains(&profile.id),
            profile,
        })
        .collect();
    Ok(Json(ProfilesResponse { profiles }))
}

async fn create_profile(
    State(state): State<AppState>,
    Json(body): Json<ProfileBody>,
) -> Result<Json<ProfileView>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let key = current_vault_key(&state)?;
    let mut profiles = fetch_profiles(&state, key.as_str()).await?;
    let id = body.id.unwrap_or_else(generate_profile_id);
    if profiles.iter().any(|profile| profile.id == id) {
        return Err(ApiError::BadRequest(format!(
            "profile id {id:?} already exists"
        )));
    }
    let profile = Profile {
        id,
        name: body.name,
        server_url: body.server_url,
        username: body.username,
        remember_password: body.remember_password,
    };
    profiles.push(profile.clone());
    expect_ok(
        &state,
        ControlRequest::SetProfiles {
            protocol_version: PROTOCOL_VERSION,
            profiles,
            vault_key: SecretString::new(key.as_str().to_owned()),
        },
    )
    .await?;
    Ok(Json(ProfileView {
        profile,
        has_saved_password: false,
    }))
}

async fn update_profile(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<ProfileBody>,
) -> Result<Json<ProfileView>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let key = current_vault_key(&state)?;
    let mut profiles = fetch_profiles(&state, key.as_str()).await?;
    let Some(position) = profiles.iter().position(|profile| profile.id == id) else {
        return Err(ApiError::NotFound(format!("profile {id:?} not found")));
    };
    let profile = Profile {
        id,
        name: body.name,
        server_url: body.server_url,
        username: body.username,
        remember_password: body.remember_password,
    };
    profiles[position] = profile.clone();
    expect_ok(
        &state,
        ControlRequest::SetProfiles {
            protocol_version: PROTOCOL_VERSION,
            profiles,
            vault_key: SecretString::new(key.as_str().to_owned()),
        },
    )
    .await?;
    let has_saved_password = fetch_vault_info(&state)
        .await?
        .saved_profile_ids
        .contains(&profile.id);
    Ok(Json(ProfileView {
        profile,
        has_saved_password,
    }))
}

async fn delete_profile(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let key = current_vault_key(&state)?;
    let mut profiles = fetch_profiles(&state, key.as_str()).await?;
    let Some(position) = profiles.iter().position(|profile| profile.id == id) else {
        return Err(ApiError::NotFound(format!("profile {id:?} not found")));
    };
    profiles.remove(position);
    expect_ok(
        &state,
        ControlRequest::SetProfiles {
            protocol_version: PROTOCOL_VERSION,
            profiles,
            vault_key: SecretString::new(key.as_str().to_owned()),
        },
    )
    .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn set_profile_password(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<PasswordBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let key = current_vault_key(&state)?;
    expect_ok(
        &state,
        ControlRequest::SetSavedPassword {
            protocol_version: PROTOCOL_VERSION,
            profile_id: id,
            password: body.password,
            vault_key: SecretString::new(key.as_str().to_owned()),
        },
    )
    .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn delete_profile_password(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let key = current_vault_key(&state)?;
    expect_ok(
        &state,
        ControlRequest::DeleteSavedPassword {
            protocol_version: PROTOCOL_VERSION,
            profile_id: id,
            vault_key: SecretString::new(key.as_str().to_owned()),
        },
    )
    .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn get_connection(State(state): State<AppState>) -> Result<Json<ConnectionInfo>, ApiError> {
    match state
        .daemon
        .request(&ControlRequest::GetConnection {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        ControlResponse::Connection { info, .. } => {
            if info.state != ConnectionState::Idle {
                trigger_pump(&state);
            }
            Ok(Json(info))
        }
        other => Err(unexpected(other)),
    }
}

async fn connect(
    State(state): State<AppState>,
    Json(body): Json<ConnectBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let key = current_vault_key(&state)?;
    let profiles = fetch_profiles(&state, key.as_str()).await?;
    let Some(profile) = profiles
        .into_iter()
        .find(|profile| profile.id == body.profile_id)
    else {
        return Err(ApiError::NotFound(format!(
            "profile {:?} not found",
            body.profile_id
        )));
    };
    let request = match body.password {
        Some(password) => ControlRequest::ConnectProfile {
            protocol_version: PROTOCOL_VERSION,
            profile_id: profile.id,
            password: Some(password),
            vault_key: SecretString::new(key.as_str().to_owned()),
        },
        None => {
            if !profile.remember_password {
                return Err(ApiError::Conflict(format!(
                    "profile {:?} does not remember its password; provide a password",
                    profile.name
                )));
            }
            let saved = fetch_vault_info(&state).await?.saved_profile_ids;
            if !saved.contains(&profile.id) {
                return Err(ApiError::Conflict(format!(
                    "profile {:?} has no saved password; provide a password or save one first",
                    profile.name
                )));
            }
            ControlRequest::ConnectProfile {
                protocol_version: PROTOCOL_VERSION,
                profile_id: profile.id,
                password: None,
                vault_key: SecretString::new(key.as_str().to_owned()),
            }
        }
    };
    let (hold, generation) = state.events.begin_connect();
    if let Some(generation) = generation {
        events::spawn_pump(state.daemon.clone(), state.events.clone(), generation);
    }
    match expect_ok(&state, request).await {
        Ok(()) => {
            hold.succeed();
            trigger_pump(&state);
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        Err(error) => {
            hold.fail();
            Err(error)
        }
    }
}

async fn disconnect(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    expect_ok(
        &state,
        ControlRequest::Disconnect {
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;
    trigger_pump(&state);
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn get_rules(State(state): State<AppState>) -> Result<Json<RulesResponse>, ApiError> {
    Ok(Json(RulesResponse {
        rules: fetch_rules(&state).await?,
    }))
}

async fn put_all_rules(
    State(state): State<AppState>,
    Json(body): Json<RulesBody>,
) -> Result<Json<RulesResponse>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    Ok(Json(RulesResponse {
        rules: replace_rules(&state, body.rules).await?,
    }))
}

async fn create_rule(
    State(state): State<AppState>,
    Json(rule): Json<Rule>,
) -> Result<Json<RulesResponse>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let mut rules = fetch_rules(&state).await?;
    rules.push(rule);
    Ok(Json(RulesResponse {
        rules: replace_rules(&state, rules).await?,
    }))
}

async fn update_rule(
    State(state): State<AppState>,
    Path(priority): Path<u32>,
    Json(rule): Json<Rule>,
) -> Result<Json<RulesResponse>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let mut rules = fetch_rules(&state).await?;
    let Some(position) = rules
        .iter()
        .position(|existing| existing.priority == priority)
    else {
        return Err(ApiError::NotFound(format!(
            "rule with priority {priority} not found"
        )));
    };
    rules[position] = rule;
    Ok(Json(RulesResponse {
        rules: replace_rules(&state, rules).await?,
    }))
}

async fn delete_rule(
    State(state): State<AppState>,
    Path(priority): Path<u32>,
) -> Result<Json<RulesResponse>, ApiError> {
    let _edit = state.edit_lock.lock().await;
    let mut rules = fetch_rules(&state).await?;
    let Some(position) = rules
        .iter()
        .position(|existing| existing.priority == priority)
    else {
        return Err(ApiError::NotFound(format!(
            "rule with priority {priority} not found"
        )));
    };
    rules.remove(position);
    Ok(Json(RulesResponse {
        rules: replace_rules(&state, rules).await?,
    }))
}

async fn get_apps(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let apps: Vec<AppInfo> = match state
        .daemon
        .request(&ControlRequest::ListApps {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        ControlResponse::Apps { apps, .. } => apps,
        other => return Err(unexpected(other)),
    };
    Ok(Json(serde_json::json!({ "apps": apps })))
}

async fn get_dns(State(state): State<AppState>) -> Result<Json<DnsStatus>, ApiError> {
    match state
        .daemon
        .request(&ControlRequest::GetDnsStatus {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        ControlResponse::DnsStatus { status, .. } => Ok(Json(status)),
        other => Err(unexpected(other)),
    }
}

fn is_websocket_request(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
}

async fn get_logs(
    State(state): State<AppState>,
    Query(query): Query<LogsQuery>,
    request: Request,
) -> Response {
    if is_websocket_request(request.headers()) {
        let session = auth::session_cookie(request.headers()).unwrap_or_default();
        let (mut parts, _body) = request.into_parts();
        return match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(upgrade) => upgrade
                .on_upgrade(move |socket| stream_logs(socket, state, session))
                .into_response(),
            Err(rejection) => rejection.into_response(),
        };
    }
    let limit = query.limit.unwrap_or(200);
    match state
        .daemon
        .request(&ControlRequest::GetLogs {
            protocol_version: PROTOCOL_VERSION,
            limit,
        })
        .await
    {
        Ok(ControlResponse::Logs { entries, .. }) => {
            Json(serde_json::json!({ "entries": entries })).into_response()
        }
        Ok(other) => unexpected(other).into_response(),
        Err(error) => ApiError::from(error).into_response(),
    }
}

async fn close_session_expired(socket: &mut WebSocket) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: 4401,
            reason: Utf8Bytes::from_static("session expired"),
        })))
        .await;
}

async fn stream_logs(mut socket: WebSocket, state: AppState, session: String) {
    let mut subscription = match LogSubscription::open(&state.daemon).await {
        Ok(subscription) => subscription,
        Err(error) => {
            let message = serde_json::json!({ "error": error.to_string() }).to_string();
            let _ = socket.send(Message::Text(message.into())).await;
            let _ = socket.close().await;
            return;
        }
    };
    let mut expiry_check = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = expiry_check.tick() => {
                if !auth::session_is_live(&state, &session) {
                    close_session_expired(&mut socket).await;
                    break;
                }
            },
            entry = subscription.next() => match entry {
                Ok(Some(entry)) => {
                    if !auth::session_is_live(&state, &session) {
                        close_session_expired(&mut socket).await;
                        break;
                    }
                    let Ok(text) = serde_json::to_string(&entry) else {
                        continue;
                    };
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = socket.close().await;
                    break;
                }
                Err(error) => {
                    let message = serde_json::json!({ "error": error.to_string() }).to_string();
                    let _ = socket.send(Message::Text(message.into())).await;
                    let _ = socket.close().await;
                    break;
                }
            },
            message = socket.recv() => match message {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }
}

async fn get_events(State(state): State<AppState>, request: Request) -> Response {
    if !is_websocket_request(request.headers()) {
        return ApiError::BadRequest("websocket upgrade required".into()).into_response();
    }
    let session = auth::session_cookie(request.headers()).unwrap_or_default();
    let (mut parts, _body) = request.into_parts();
    match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(upgrade) => upgrade
            .on_upgrade(move |socket| stream_events(socket, state, session))
            .into_response(),
        Err(rejection) => rejection.into_response(),
    }
}

/// Forward hub snapshots to one browser. Opening this socket never contacts
/// the daemon; with no pump running it stays open and waits for later events.
async fn stream_events(mut socket: WebSocket, state: AppState, session: String) {
    // Subscribe before reading the cache so an event published in between is
    // at worst delivered twice, never lost.
    let mut receiver = state.events.subscribe();
    if let Some(snapshot) = state.events.snapshot() {
        let Ok(text) = serde_json::to_string(&snapshot) else {
            return;
        };
        if socket.send(Message::Text(text.into())).await.is_err() {
            return;
        }
    }
    let mut expiry_check = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = expiry_check.tick() => {
                if !auth::session_is_live(&state, &session) {
                    close_session_expired(&mut socket).await;
                    break;
                }
            },
            event = receiver.recv() => match event {
                Ok(event) => {
                    if !auth::session_is_live(&state, &session) {
                        close_session_expired(&mut socket).await;
                        break;
                    }
                    let Ok(text) = serde_json::to_string(&event) else {
                        continue;
                    };
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if !auth::session_is_live(&state, &session) {
                        close_session_expired(&mut socket).await;
                        break;
                    }
                    let Some(snapshot) = state.events.snapshot() else {
                        continue;
                    };
                    let Ok(text) = serde_json::to_string(&snapshot) else {
                        continue;
                    };
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            message = socket.recv() => match message {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
        }
    }
}

async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "api" || path.starts_with("api/") {
        return ApiError::NotFound("not found".into()).into_response();
    }
    let path = if path.is_empty() { "index.html" } else { path };
    if let Some(response) = serve_asset(path) {
        return response;
    }
    serve_asset("index.html")
        .unwrap_or_else(|| ApiError::NotFound("asset not found".into()).into_response())
}

fn serve_asset(path: &str) -> Option<Response> {
    let asset = Assets::get(path)?;
    let mime = content_type(path);
    let mut response = Response::new(axum::body::Body::from(asset.data.into_owned()));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    let cache = if path == "index.html" {
        "no-cache"
    } else {
        "public, max-age=31536000, immutable"
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    Some(response)
}

fn content_type(path: &str) -> &'static str {
    let extension = path.rsplit('.').next().unwrap_or_default();
    match extension {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        "map" => "application/json",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
pub fn state_for_test(daemon: DaemonClient, port: u16) -> AppState {
    AppState {
        daemon,
        port,
        vault: Arc::new(Mutex::new(VaultCache::new())),
        sessions: Arc::new(Mutex::new(SessionStore::new())),
        login_limiter: Arc::new(Mutex::new(LoginLimiter::new())),
        login_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        edit_lock: Arc::new(tokio::sync::Mutex::new(())),
        events: EventHub::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request as HttpRequest, header};
    use splitun_protocol::{ConnectionState, DaemonState};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream, UnixListener};
    use tower::ServiceExt;

    use super::*;
    use crate::client::DaemonClient;

    fn temp_socket(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "splitun-web-server-test-{}-{name}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn state(port: u16) -> AppState {
        state_for_test(
            DaemonClient::new(PathBuf::from("/nonexistent/splitun.sock")),
            port,
        )
    }

    const TEST_SESSION: &str = "session-1";

    fn authenticated_state(daemon: DaemonClient, port: u16) -> AppState {
        let state = state_for_test(daemon, port);
        let generation = state
            .vault
            .lock()
            .unwrap()
            .unlock(Zeroizing::new("test-key".into()), Instant::now());
        state
            .sessions
            .lock()
            .unwrap()
            .insert(TEST_SESSION.into(), generation);
        state
    }

    fn authorized(method: Method, uri: &str, port: u16) -> axum::http::request::Builder {
        request(method, uri, port)
            .header(header::COOKIE, format!("splitun_session={TEST_SESSION}"))
            .header(header::ORIGIN, format!("http://127.0.0.1:{port}"))
    }

    fn request(method: Method, uri: &str, port: u16) -> axum::http::request::Builder {
        HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, format!("127.0.0.1:{port}"))
    }

    async fn spawn_mock_daemon(
        socket: PathBuf,
        response: ControlResponse,
    ) -> tokio::task::JoinHandle<()> {
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let mut stream = reader.into_inner();
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
        })
    }

    #[tokio::test]
    async fn protected_api_requires_a_live_session_and_valid_host() {
        let port = 8787;
        let app = build_router(state(port));
        let response = app
            .clone()
            .oneshot(
                request(Method::GET, "/api/v1/system", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(
                HttpRequest::builder()
                    .method(Method::GET)
                    .uri("/api/v1/system")
                    .header(header::HOST, "evil.example:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn login_sets_the_session_cookie() {
        let port = 8787;
        let socket = temp_socket("login");
        let daemon = spawn_daemon_script(
            socket.clone(),
            vec![
                ControlResponse::vault_info(sample_vault_info(Vec::new())),
                ControlResponse::ok(),
                ControlResponse::server_list(Vec::new()),
            ],
        )
        .await;
        let state = state_for_test(DaemonClient::new(socket.clone()), port);
        let app = build_router(state.clone());
        let response = app
            .clone()
            .oneshot(
                request(Method::POST, "/api/v1/login", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"password":"master"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(cookie.contains("splitun_session="), "{cookie}");
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
        let session = cookie
            .split(';')
            .next()
            .and_then(|part| part.strip_prefix("splitun_session="))
            .unwrap()
            .to_owned();
        assert!(!state.vault.lock().unwrap().is_locked());
        let response = app
            .clone()
            .oneshot(
                request(Method::POST, "/api/v1/logout", port)
                    .header(header::COOKIE, format!("splitun_session={session}"))
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state.vault.lock().unwrap().is_locked());
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn cookie_mutations_require_an_allowed_origin() {
        let port = 8787;
        let state = authenticated_state(
            DaemonClient::new(PathBuf::from("/nonexistent/splitun.sock")),
            port,
        );
        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(
                request(Method::POST, "/api/v1/logout", port)
                    .header(header::COOKIE, format!("splitun_session={TEST_SESSION}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .oneshot(
                request(Method::POST, "/api/v1/logout", port)
                    .header(header::COOKIE, format!("splitun_session={TEST_SESSION}"))
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn system_reads_daemon_info_and_vault_state() {
        let port = 8787;
        let socket = temp_socket("system");
        let daemon = spawn_mock_daemon(
            socket.clone(),
            ControlResponse::system(SystemInfo {
                state: ConnectionState::Idle,
                kill_switch: true,
                cleanup_pending: false,
                cleanup_errors: Vec::new(),
            }),
        )
        .await;
        let state = authenticated_state(DaemonClient::new(socket.clone()), port);
        let app = build_router(state);
        let response = app
            .oneshot(
                authorized(Method::GET, "/api/v1/system", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["state"], "idle");
        assert_eq!(json["kill_switch"], true);
        assert_eq!(json["vault_locked"], false);
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    async fn json_response(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    async fn spawn_daemon_script(
        socket: PathBuf,
        responses: Vec<ControlResponse>,
    ) -> tokio::task::JoinHandle<()> {
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            for response in responses {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let mut stream = reader.into_inner();
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                stream.write_all(&bytes).await.unwrap();
                stream.flush().await.unwrap();
            }
        })
    }

    fn sample_profile(remember_password: bool) -> Profile {
        Profile {
            id: "p1".into(),
            name: "work".into(),
            server_url: "https://vpn.example.com".into(),
            username: "alice".into(),
            remember_password,
        }
    }

    fn sample_vault_info(saved_profile_ids: Vec<String>) -> VaultInfo {
        VaultInfo {
            salt: "MDEyMzQ1Njc4OWFiY2RlZg==".into(),
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
            initialized: true,
            has_secrets: !saved_profile_ids.is_empty(),
            saved_profile_ids,
        }
    }

    fn sample_state_snapshot(connection: ConnectionState) -> DaemonState {
        DaemonState {
            connection: ConnectionInfo {
                state: connection,
                profile_id: None,
                server_url: None,
                username: None,
            },
            kill_switch: false,
            cleanup_pending: false,
            cleanup_errors: Vec::new(),
        }
    }

    #[tokio::test]
    async fn connect_preconditions_return_conflict() {
        let port = 8787;

        // A profile that does not remember its password needs an explicit one.
        let socket = temp_socket("connect-remember");
        let daemon = spawn_daemon_script(
            socket.clone(),
            vec![ControlResponse::profiles(vec![sample_profile(false)])],
        )
        .await;
        let app = build_router(authenticated_state(DaemonClient::new(socket.clone()), port));
        let response = app
            .oneshot(
                authorized(Method::POST, "/api/v1/connection", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"profile_id":"p1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("does not remember its password")
        );
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);

        // Remembering a password is not enough when the vault has no saved one.
        let socket = temp_socket("connect-saved");
        let daemon = spawn_daemon_script(
            socket.clone(),
            vec![
                ControlResponse::profiles(vec![sample_profile(true)]),
                ControlResponse::vault_info(sample_vault_info(Vec::new())),
            ],
        )
        .await;
        let app = build_router(authenticated_state(DaemonClient::new(socket.clone()), port));
        let response = app
            .oneshot(
                authorized(Method::POST, "/api/v1/connection", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"profile_id":"p1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("has no saved password")
        );
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn deleting_a_profile_does_not_expose_the_error_debug_format() {
        let port = 8787;
        let socket = temp_socket("delete-cleanup");
        let daemon = spawn_daemon_script(
            socket.clone(),
            vec![
                ControlResponse::profiles(vec![sample_profile(true)]),
                ControlResponse::error("denied by daemon"),
            ],
        )
        .await;
        let state = authenticated_state(DaemonClient::new(socket.clone()), port);
        let app = build_router(state);
        let response = app
            .oneshot(
                authorized(Method::DELETE, "/api/v1/profiles/p1", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["error"], "denied by daemon");
        assert!(!json.to_string().contains("Rejected("));
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn login_rejects_a_wrong_splitun_password() {
        let port = 8787;
        let socket = temp_socket("login-wrong");
        let daemon = spawn_daemon_script(
            socket.clone(),
            vec![
                ControlResponse::vault_info(sample_vault_info(Vec::new())),
                ControlResponse::error("invalid master password or corrupted vault"),
            ],
        )
        .await;
        let state = state_for_test(DaemonClient::new(socket.clone()), port);
        let app = build_router(state.clone());
        let response = app
            .oneshot(
                request(Method::POST, "/api/v1/login", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"password":"wrong-password"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(json["error"], "invalid SplitTun password");
        assert!(state.vault.lock().unwrap().is_locked());
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn locked_vault_invalidates_existing_sessions() {
        let port = 8787;
        let state = authenticated_state(
            DaemonClient::new(PathBuf::from("/nonexistent/splitun.sock")),
            port,
        );
        state.vault.lock().unwrap().lock();
        let app = build_router(state);
        let response = app
            .oneshot(
                authorized(Method::GET, "/api/v1/system", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_status_reports_initialization_without_a_session() {
        let port = 8787;
        let socket = temp_socket("auth-status");
        let daemon = spawn_mock_daemon(
            socket.clone(),
            ControlResponse::vault_info(sample_vault_info(Vec::new())),
        )
        .await;
        let app = build_router(state_for_test(DaemonClient::new(socket.clone()), port));
        let response = app
            .oneshot(
                request(Method::GET, "/api/v1/auth/status", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["initialized"], true);
        assert_eq!(json["has_secrets"], false);
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn security_headers_and_uniform_error_envelope() {
        let port = 8787;
        let app = build_router(state(port));

        let response = app
            .clone()
            .oneshot(request(Method::GET, "/", port).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
        assert!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("default-src 'self'")
        );

        let response = app
            .oneshot(
                request(Method::POST, "/api/v1/login", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        let (_, json) = json_response(response).await;
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty())
        );
    }

    #[tokio::test]
    async fn failed_logins_are_rate_limited() {
        let port = 8787;
        let socket = temp_socket("login-rate-limit");
        let mut responses = Vec::new();
        for _ in 0..crate::auth::MAX_LOGIN_FAILURES {
            responses.push(ControlResponse::vault_info(sample_vault_info(Vec::new())));
            responses.push(ControlResponse::error(
                "invalid master password or corrupted vault",
            ));
        }
        let daemon = spawn_daemon_script(socket.clone(), responses).await;
        let app = build_router(state_for_test(DaemonClient::new(socket.clone()), port));
        for _ in 0..crate::auth::MAX_LOGIN_FAILURES {
            let response = app
                .clone()
                .oneshot(
                    request(Method::POST, "/api/v1/login", port)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"password":"wrong-password"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let response = app
            .oneshot(
                request(Method::POST, "/api/v1/login", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"password":"wrong-password"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn events_endpoint_requires_authentication_and_a_websocket_upgrade() {
        let port = 8787;
        let app = build_router(authenticated_state(
            DaemonClient::new(PathBuf::from("/nonexistent/splitun.sock")),
            port,
        ));
        let response = app
            .clone()
            .oneshot(
                request(Method::GET, "/api/v1/events", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(
                authorized(Method::GET, "/api/v1/events", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["error"], "websocket upgrade required");
    }

    async fn open_events_websocket(port: u16) -> TcpStream {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let request = format!(
            "GET /api/v1/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: splitun_session={TEST_SESSION}\r\nOrigin: http://127.0.0.1:{port}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        stream
    }

    async fn read_websocket_text(stream: &mut TcpStream) -> String {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0] & 0x0f, 0x1, "expected a text frame");
        assert_eq!(header[1] & 0x80, 0, "server frames are not masked");
        let mut length = usize::from(header[1] & 0x7f);
        if length == 126 {
            let mut extended = [0u8; 2];
            stream.read_exact(&mut extended).await.unwrap();
            length = usize::from(u16::from_be_bytes(extended));
        } else if length == 127 {
            let mut extended = [0u8; 8];
            stream.read_exact(&mut extended).await.unwrap();
            length = u64::from_be_bytes(extended) as usize;
        }
        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload).await.unwrap();
        String::from_utf8(payload).unwrap()
    }

    #[tokio::test]
    async fn events_websocket_streams_snapshots_without_waking_the_daemon() {
        let port_socket = temp_socket("events");
        let _ = std::fs::remove_file(&port_socket);
        let daemon_listener = UnixListener::bind(&port_socket).unwrap();
        let tcp = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let state = authenticated_state(DaemonClient::new(port_socket.clone()), port);
        let hub = state.events.clone();
        let app = build_router(state);
        let server = tokio::spawn(async move {
            axum::serve(tcp, app).await.unwrap();
        });

        let first = sample_state_snapshot(ConnectionState::Connected);
        hub.publish(first.clone());
        let mut stream = open_events_websocket(port).await;
        let text = tokio::time::timeout(Duration::from_secs(2), read_websocket_text(&mut stream))
            .await
            .unwrap();
        assert_eq!(serde_json::from_str::<DaemonState>(&text).unwrap(), first);

        let mut second_stream = open_events_websocket(port).await;
        let text = tokio::time::timeout(
            Duration::from_secs(2),
            read_websocket_text(&mut second_stream),
        )
        .await
        .unwrap();
        assert_eq!(serde_json::from_str::<DaemonState>(&text).unwrap(), first);

        let second = sample_state_snapshot(ConnectionState::Idle);
        hub.publish(second.clone());
        let text = tokio::time::timeout(Duration::from_secs(2), read_websocket_text(&mut stream))
            .await
            .unwrap();
        assert_eq!(serde_json::from_str::<DaemonState>(&text).unwrap(), second);
        let text = tokio::time::timeout(
            Duration::from_secs(2),
            read_websocket_text(&mut second_stream),
        )
        .await
        .unwrap();
        assert_eq!(serde_json::from_str::<DaemonState>(&text).unwrap(), second);

        assert!(
            tokio::time::timeout(Duration::from_millis(200), daemon_listener.accept())
                .await
                .is_err(),
            "opening the events WebSocket must not contact the daemon"
        );
        server.abort();
        let _ = std::fs::remove_file(&port_socket);
    }

    #[tokio::test]
    async fn get_system_starts_the_state_pump_for_a_non_idle_daemon() {
        let port = 8787;
        let socket = temp_socket("system-pump");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: ControlRequest = serde_json::from_str(&line).unwrap();
            assert!(matches!(request, ControlRequest::GetSystem { .. }));
            let mut stream = reader.into_inner();
            let mut bytes = serde_json::to_vec(&ControlResponse::system(SystemInfo {
                state: ConnectionState::Connected,
                kill_switch: true,
                cleanup_pending: false,
                cleanup_errors: Vec::new(),
            }))
            .unwrap();
            bytes.push(b'\n');
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();

            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let request: ControlRequest = serde_json::from_str(&line).unwrap();
            assert!(matches!(request, ControlRequest::SubscribeState { .. }));
            let mut stream = reader.into_inner();
            for response in [
                ControlResponse::ok(),
                ControlResponse::state(sample_state_snapshot(ConnectionState::Connected)),
            ] {
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                stream.write_all(&bytes).await.unwrap();
            }
            stream.flush().await.unwrap();
            let mut buffer = [0u8; 1];
            let _ = stream.read(&mut buffer).await;
        });

        let state = authenticated_state(DaemonClient::new(socket.clone()), port);
        let hub = state.events.clone();
        let app = build_router(state);
        let response = app
            .oneshot(
                authorized(Method::GET, "/api/v1/system", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(state) = hub.snapshot()
                && state.connection.state == ConnectionState::Connected
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "pump did not publish"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        daemon.abort();
        let _ = daemon.await;
        let _ = std::fs::remove_file(&socket);
    }
    #[tokio::test]
    async fn auth_status_reports_legacy_vault_secrets() {
        let port = 8787;
        let socket = temp_socket("auth-status-legacy");
        let legacy_info = VaultInfo {
            salt: "MDEyMzQ1Njc4OWFiY2RlZg==".into(),
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
            initialized: false,
            has_secrets: true,
            saved_profile_ids: Vec::new(),
        };
        let daemon =
            spawn_mock_daemon(socket.clone(), ControlResponse::vault_info(legacy_info)).await;
        let app = build_router(state_for_test(DaemonClient::new(socket.clone()), port));
        let response = app
            .oneshot(
                request(Method::GET, "/api/v1/auth/status", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["initialized"], false);
        assert_eq!(json["has_secrets"], true);
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn legacy_vault_with_secrets_can_be_unlocked_without_create() {
        let port = 8787;
        let socket = temp_socket("login-legacy");
        let legacy_info = VaultInfo {
            salt: "MDEyMzQ1Njc4OWFiY2RlZg==".into(),
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
            initialized: false,
            has_secrets: true,
            saved_profile_ids: Vec::new(),
        };
        let daemon = spawn_daemon_script(
            socket.clone(),
            vec![
                ControlResponse::vault_info(legacy_info),
                ControlResponse::ok(),
                ControlResponse::server_list(Vec::new()),
            ],
        )
        .await;
        let app = build_router(state_for_test(DaemonClient::new(socket.clone()), port));
        let response = app
            .oneshot(
                request(Method::POST, "/api/v1/login", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"password":"short","create":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::SET_COOKIE).is_some());
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn relogin_does_not_revive_an_older_session() {
        let port = 8787;
        let state = authenticated_state(
            DaemonClient::new(PathBuf::from("/nonexistent/splitun.sock")),
            port,
        );
        state.vault.lock().unwrap().lock();
        state
            .vault
            .lock()
            .unwrap()
            .unlock(Zeroizing::new("new-key".into()), Instant::now());
        let app = build_router(state);
        let response = app
            .oneshot(
                authorized(Method::GET, "/api/v1/system", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn concurrent_failed_logins_respect_the_rate_limit() {
        let port = 8787;
        let socket = temp_socket("login-concurrent-rate-limit");
        let mut responses = Vec::new();
        for _ in 0..crate::auth::MAX_LOGIN_FAILURES {
            responses.push(ControlResponse::vault_info(sample_vault_info(Vec::new())));
            responses.push(ControlResponse::error(
                "invalid master password or corrupted vault",
            ));
        }
        let daemon = spawn_daemon_script(socket.clone(), responses).await;
        let app = build_router(state_for_test(DaemonClient::new(socket.clone()), port));
        let mut tasks = Vec::new();
        for _ in 0..=crate::auth::MAX_LOGIN_FAILURES {
            let app = app.clone();
            tasks.push(tokio::spawn(async move {
                app.oneshot(
                    request(Method::POST, "/api/v1/login", port)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"password":"wrong-password"}"#))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }));
        }
        let mut unauthorized = 0;
        let mut limited = 0;
        for task in tasks {
            match task.await.unwrap() {
                StatusCode::UNAUTHORIZED => unauthorized += 1,
                StatusCode::TOO_MANY_REQUESTS => limited += 1,
                status => panic!("unexpected status: {status}"),
            }
        }
        assert_eq!(unauthorized, crate::auth::MAX_LOGIN_FAILURES);
        assert_eq!(limited, 1);
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test]
    async fn session_touch_refreshes_the_idle_deadline() {
        let port = 8787;
        let state = authenticated_state(
            DaemonClient::new(PathBuf::from("/nonexistent/splitun.sock")),
            port,
        );
        let app = build_router(state);
        let response = app
            .oneshot(
                authorized(Method::POST, "/api/v1/session/touch", port)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, json) = json_response(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["ok"], true);
        assert!(json["expires_in_seconds"].as_u64().unwrap() >= 295);
    }
}
