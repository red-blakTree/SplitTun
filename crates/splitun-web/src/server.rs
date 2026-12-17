//! Axum REST/WebSocket server, static asset embedding and auth wiring.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{FromRequestParts, Path, Query, Request, State, WebSocketUpgrade};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{StatusCode, Uri};
use axum::middleware;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::SinkExt;
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use splitun_protocol::{
    AppInfo, ConnectionInfo, DnsStatus, PROTOCOL_VERSION, Profile, Request as ControlRequest,
    Response as ControlResponse, Rule, SecretString, SystemInfo, VaultInfo,
};
use zeroize::Zeroizing;

use crate::auth::{self, SESSION_COOKIE, constant_time_eq};
use crate::client::{ClientError, DaemonClient, LogSubscription};
use crate::vault::{self, UNLOCK_TTL, VaultCache};

#[derive(Clone)]
pub struct AppState {
    pub daemon: DaemonClient,
    pub port: u16,
    pub startup_token: Arc<String>,
    pub vault: Arc<Mutex<VaultCache>>,
    pub sessions: Arc<Mutex<HashSet<String>>>,
    pub edit_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/v1/system", get(get_system))
        .route("/api/v1/vault", get(get_vault))
        .route("/api/v1/vault/unlock", post(unlock_vault))
        .route("/api/v1/vault/lock", post(lock_vault))
        .route("/api/v1/logout", post(logout))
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
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_guard,
        ));

    Router::new()
        .route("/api/v1/login", post(login))
        .route("/", get(index_handler))
        .merge(protected)
        .fallback(static_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::host_guard,
        ))
        .with_state(state)
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    Unauthorized(String),
    NotFound(String),
    Conflict(String),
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
        .ok_or_else(|| ApiError::Conflict("vault is locked".into()))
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

async fn fetch_profiles(state: &AppState) -> Result<Vec<Profile>, ApiError> {
    match state
        .daemon
        .request(&ControlRequest::GetProfiles {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        ControlResponse::Profiles { profiles, .. } => Ok(profiles),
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
    token: SecretString,
}

#[derive(Debug, Deserialize)]
struct IndexQuery {
    #[serde(default)]
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UnlockBody {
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
    if !constant_time_eq(body.token.expose(), &state.startup_token) {
        return Err(ApiError::Unauthorized("invalid startup token".into()));
    }
    let session = auth::generate_token();
    state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(session.clone());
    let cookie = session_cookie_header(&session);
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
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
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("splitun_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    Ok(response)
}

async fn index_handler(
    State(state): State<AppState>,
    Query(query): Query<IndexQuery>,
) -> Result<Response, ApiError> {
    if let Some(token) = query.token
        && constant_time_eq(&token, &state.startup_token)
    {
        let session = auth::generate_token();
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session.clone());
        let cookie = session_cookie_header(&session);
        let value = HeaderValue::from_str(&cookie)
            .map_err(|_| ApiError::Upstream("failed to build session cookie".into()))?;
        let mut response = Redirect::to("/").into_response();
        response.headers_mut().insert(header::SET_COOKIE, value);
        return Ok(response);
    }
    serve_asset("index.html").ok_or_else(|| ApiError::NotFound("Web UI assets are missing".into()))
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

async fn unlock_vault(
    State(state): State<AppState>,
    Json(body): Json<UnlockBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let info = fetch_vault_info(&state).await?;
    let initialized = info.initialized;
    let password = body.password;
    let key = tokio::task::spawn_blocking(move || vault::derive_key(password.expose(), &info))
        .await
        .map_err(|error| ApiError::Upstream(format!("key derivation task failed: {error}")))?
        .map_err(ApiError::BadRequest)?;
    if !initialized {
        if !body.create {
            return Err(ApiError::Conflict(
                "vault master password is not set; initialize it first".into(),
            ));
        }
        let set = ControlRequest::SetVaultKey {
            protocol_version: PROTOCOL_VERSION,
            vault_key: SecretString::new(key.as_str().to_owned()),
        };
        match state.daemon.request(&set).await {
            Ok(ControlResponse::Ok { .. }) => {}
            Ok(other) => return Err(unexpected(other)),
            Err(ClientError::Rejected(message)) => {
                return Err(vault_key_error(message));
            }
            Err(other) => return Err(ApiError::from(other)),
        }
    } else {
        let verify = ControlRequest::VerifyVaultKey {
            protocol_version: PROTOCOL_VERSION,
            vault_key: SecretString::new(key.as_str().to_owned()),
        };
        match state.daemon.request(&verify).await {
            Ok(ControlResponse::Ok { .. }) => {}
            Ok(other) => return Err(unexpected(other)),
            Err(ClientError::Rejected(message)) => {
                return Err(vault_key_error(message));
            }
            Err(other) => return Err(ApiError::from(other)),
        }
    }
    let generation = {
        let mut cache = vault_lock(&state);
        cache.unlock(key, Instant::now())
    };
    let cache = Arc::clone(&state.vault);
    tokio::spawn(async move {
        tokio::time::sleep(UNLOCK_TTL).await;
        cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear_if_generation(generation);
    });
    Ok(Json(serde_json::json!({
        "locked": false,
        "expires_in_seconds": UNLOCK_TTL.as_secs(),
    })))
}

fn vault_key_error(message: String) -> ApiError {
    if message.contains("invalid master password") {
        ApiError::BadRequest("invalid master password".into())
    } else if message.contains("master password is not set") {
        ApiError::Conflict(message)
    } else {
        ApiError::Upstream(format!("vault error: {message}"))
    }
}

async fn lock_vault(State(state): State<AppState>) -> Json<serde_json::Value> {
    vault_lock(&state).lock();
    Json(serde_json::json!({ "locked": true }))
}

fn generate_profile_id() -> String {
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn get_profiles(State(state): State<AppState>) -> Result<Json<ProfilesResponse>, ApiError> {
    let profiles = fetch_profiles(&state).await?;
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
    let mut profiles = fetch_profiles(&state).await?;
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
    let mut profiles = fetch_profiles(&state).await?;
    let Some(position) = profiles.iter().position(|profile| profile.id == id) else {
        return Err(ApiError::NotFound(format!("profile {id:?} not found")));
    };
    let saved = fetch_vault_info(&state)
        .await?
        .saved_profile_ids
        .contains(&id);
    let cleanup_key = if !body.remember_password && saved {
        Some(current_vault_key(&state).map_err(|_| {
            ApiError::Conflict(
                "unlock the vault before disabling remember_password for a profile with a saved password"
                    .into(),
            )
        })?)
    } else {
        None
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
        },
    )
    .await?;
    if let Some(key) = cleanup_key {
        expect_ok(
            &state,
            ControlRequest::DeleteSavedPassword {
                protocol_version: PROTOCOL_VERSION,
                profile_id: profile.id.clone(),
                vault_key: SecretString::new(key.as_str().to_owned()),
            },
        )
        .await?;
    }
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
    let mut profiles = fetch_profiles(&state).await?;
    let Some(position) = profiles.iter().position(|profile| profile.id == id) else {
        return Err(ApiError::NotFound(format!("profile {id:?} not found")));
    };
    let saved = fetch_vault_info(&state).await?.saved_profile_ids;
    let cleanup_key = if saved.contains(&id) {
        Some(current_vault_key(&state).map_err(|_| {
            ApiError::Conflict("unlock the vault before deleting this profile".into())
        })?)
    } else {
        None
    };
    if let Some(key) = cleanup_key
        && let Err(error) = expect_ok(
            &state,
            ControlRequest::DeleteSavedPassword {
                protocol_version: PROTOCOL_VERSION,
                profile_id: id.clone(),
                vault_key: SecretString::new(key.as_str().to_owned()),
            },
        )
        .await
    {
        return Err(ApiError::Upstream(format!(
            "failed to delete saved password before deleting profile: {error:?}"
        )));
    }
    profiles.remove(position);
    expect_ok(
        &state,
        ControlRequest::SetProfiles {
            protocol_version: PROTOCOL_VERSION,
            profiles,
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
        ControlResponse::Connection { info, .. } => Ok(Json(info)),
        other => Err(unexpected(other)),
    }
}

async fn connect(
    State(state): State<AppState>,
    Json(body): Json<ConnectBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let profiles = fetch_profiles(&state).await?;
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
            vault_key: None,
        },
        None => {
            if !profile.remember_password {
                return Err(ApiError::BadRequest(
                    "profile does not remember its password".into(),
                ));
            }
            let key = current_vault_key(&state)?;
            ControlRequest::ConnectProfile {
                protocol_version: PROTOCOL_VERSION,
                profile_id: profile.id,
                password: None,
                vault_key: Some(SecretString::new(key.as_str().to_owned())),
            }
        }
    };
    expect_ok(&state, request).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn disconnect(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    expect_ok(
        &state,
        ControlRequest::Disconnect {
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;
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
        let (mut parts, _body) = request.into_parts();
        return match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(upgrade) => upgrade
                .on_upgrade(move |socket| stream_logs(socket, state))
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

async fn stream_logs(mut socket: WebSocket, state: AppState) {
    let mut subscription = match LogSubscription::open(&state.daemon).await {
        Ok(subscription) => subscription,
        Err(error) => {
            let message = serde_json::json!({ "error": error.to_string() }).to_string();
            let _ = socket.send(Message::Text(message.into())).await;
            let _ = socket.close().await;
            return;
        }
    };
    loop {
        tokio::select! {
            entry = subscription.next() => match entry {
                Ok(Some(entry)) => {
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
pub fn state_for_test(daemon: DaemonClient, port: u16, token: String) -> AppState {
    AppState {
        daemon,
        port,
        startup_token: Arc::new(token),
        vault: Arc::new(Mutex::new(VaultCache::new())),
        sessions: Arc::new(Mutex::new(HashSet::new())),
        edit_lock: Arc::new(tokio::sync::Mutex::new(())),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request as HttpRequest, header};
    use splitun_protocol::ConnectionState;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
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
            "test-token".into(),
        )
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
    async fn protected_api_requires_token_and_valid_host() {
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
                    .header(header::AUTHORIZATION, "Bearer test-token")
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
        let app = build_router(state(port));
        let response = app
            .clone()
            .oneshot(
                request(Method::POST, "/api/v1/login", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"token":"test-token"}"#))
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
        assert!(!cookie.contains("=test-token"), "{cookie}");
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
        let session = cookie
            .split(';')
            .next()
            .and_then(|part| part.strip_prefix("splitun_session="))
            .unwrap()
            .to_owned();
        let response = app
            .clone()
            .oneshot(
                request(Method::POST, "/api/v1/vault/lock", port)
                    .header(header::COOKIE, format!("splitun_session={session}"))
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(
                request(Method::POST, "/api/v1/login", port)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"token":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn cookie_mutations_require_an_allowed_origin() {
        let port = 8787;
        let state = state(port);
        state.sessions.lock().unwrap().insert("session-1".into());
        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(
                request(Method::POST, "/api/v1/vault/lock", port)
                    .header(header::COOKIE, "splitun_session=session-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .oneshot(
                request(Method::POST, "/api/v1/vault/lock", port)
                    .header(header::COOKIE, "splitun_session=session-1")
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
        let state = state_for_test(DaemonClient::new(socket.clone()), port, "test-token".into());
        let app = build_router(state);
        let response = app
            .oneshot(
                request(Method::GET, "/api/v1/system", port)
                    .header(header::AUTHORIZATION, "Bearer test-token")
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
        assert_eq!(json["vault_locked"], true);
        daemon.await.unwrap();
        let _ = std::fs::remove_file(&socket);
    }
}
