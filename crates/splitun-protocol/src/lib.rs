//! Shared wire types for the daemon control socket.
//!
//! Every message is one newline-delimited JSON object with a `type` field and
//! a `protocol_version` field. Unknown message types or fields are rejected by
//! the deserializer instead of being ignored.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const PROTOCOL_VERSION: u32 = 1;

/// A string holding secret material; it is redacted from `Debug` output and
/// zeroized when dropped.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Idle,
    Connecting,
    Connected,
    /// The tunnel dropped and the daemon is retrying with the kill switch
    /// still armed.
    Reconnecting,
    Disconnecting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Vpn,
    Direct,
}

/// Validate a Flatpak application ID such as `org.mozilla.firefox`.
///
/// Flatpak IDs are reverse-DNS identifiers; this rejects empty sections,
/// path separators and unsupported characters.
pub fn validate_flatpak_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("flatpak app id must not be empty".into());
    }
    if id.len() > 255 {
        return Err("flatpak app id is too long".into());
    }
    if !id.contains('.') || id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err("flatpak app id must be a reverse-DNS identifier".into());
    }
    if !id
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
    {
        return Err("flatpak app id contains unsupported characters".into());
    }
    Ok(())
}

/// Validate the app identity sent by the launcher before it execs the target.
pub fn validate_join_app(exe_path: &str, flatpak_id: Option<&str>) -> Result<(), String> {
    if !exe_path.starts_with('/') || exe_path.contains('\0') {
        return Err("exe_path must be an absolute path without NUL bytes".into());
    }
    if let Some(id) = flatpak_id {
        validate_flatpak_id(id)?;
    }
    Ok(())
}

/// What a rule matches. `domain` patterns are Rust regular expressions matched
/// against the whole normalized, lowercase domain name, case-insensitively.
/// `app` patterns without a slash match the executable basename; patterns
/// starting with a slash match the absolute executable path. `flatpak`
/// patterns are Flatpak application IDs such as `org.mozilla.firefox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleMatch {
    Domain { pattern: String },
    App { pattern: String },
    Flatpak { pattern: String },
}
/// A split-tunnel rule. Lower `priority` values are evaluated first; the
/// first enabled matching rule decides the action and no match means direct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(rename = "match")]
    pub match_rule: RuleMatch,
    pub action: RuleAction,
    pub priority: u32,
    pub enabled: bool,
}

/// A VPN profile as seen by an unlocked client. The daemon persists
/// `server_url` and `username` only inside the encrypted vault, next to the
/// remembered password; the profile metadata (id, name, remember_password)
/// stays in the config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub server_url: String,
    pub username: String,
    pub remember_password: bool,
}

/// One VPN server advertised by the server-provided AnyConnect XML profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEntry {
    pub host_name: String,
    pub host_address: String,
}

/// One running executable reported by the daemon for the app selection page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInfo {
    pub name: String,
    pub exe_path: String,
    /// Flatpak application ID when the process runs inside a Flatpak sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flatpak_id: Option<String>,
}

/// One cached DNS resolution used by the split-tunnel IP sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsEntry {
    pub domain: String,
    pub action: RuleAction,
    pub addresses: Vec<String>,
    /// Remaining lifetime of the entry's longest-lived address; `null` means
    /// the entry has no expiry (for example a CNAME association).
    pub expires_in_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsStatus {
    pub taken_over: bool,
    pub listen_addr: Option<String>,
    pub direct_dns: Vec<String>,
    pub vpn_dns: Vec<String>,
    pub entries: Vec<DnsEntry>,
}

/// One structured daemon log line kept in the in-memory ring buffer and
/// streamed to subscribers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionInfo {
    pub state: ConnectionState,
    pub profile_id: Option<String>,
    pub server_url: Option<String>,
    pub username: Option<String>,
}

/// Snapshot of the daemon's observable state, pushed to event subscribers.
/// Unlike `SystemInfo` it carries the full connection details so a client can
/// render the connection page without polling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonState {
    pub connection: ConnectionInfo,
    pub kill_switch: bool,
    pub cleanup_pending: bool,
    pub cleanup_errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemInfo {
    pub state: ConnectionState,
    pub kill_switch: bool,
    pub cleanup_pending: bool,
    pub cleanup_errors: Vec<String>,
}

/// Metadata of the password vault. The salt and KDF parameters are public;
/// the derived key never leaves the Web process except when explicitly sent
/// to the daemon for one vault operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultInfo {
    pub salt: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    /// Whether a master password (verifier) has been set. Until then an
    /// arbitrary key cannot be accepted as the vault password.
    pub initialized: bool,
    pub has_secrets: bool,
    /// Profile ids that currently have a stored password.
    pub saved_profile_ids: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status {
        protocol_version: u32,
    },
    Connect {
        protocol_version: u32,
        server_url: String,
        username: String,
        password: SecretString,
    },
    Disconnect {
        protocol_version: u32,
    },
    SetRules {
        protocol_version: u32,
        rules: Vec<Rule>,
    },
    GetRules {
        protocol_version: u32,
    },
    /// Launcher asks the daemon to place the caller process in the cgroup for
    /// the app rule matching `exe_path` or `flatpak_id` before exec.
    JoinApp {
        protocol_version: u32,
        exe_path: String,
        /// Set when the launcher is about to run `flatpak run`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flatpak_id: Option<String>,
    },
    GetProfiles {
        protocol_version: u32,
        vault_key: SecretString,
    },
    /// Replace the whole profile list. Rules and profiles are persisted by the
    /// daemon, which is the single source of truth.
    SetProfiles {
        protocol_version: u32,
        profiles: Vec<Profile>,
        vault_key: SecretString,
    },
    /// Connect using a stored profile. When `password` is absent the daemon
    /// decrypts the saved vault password with `vault_key`. The profile's
    /// server URL and username are always decrypted with `vault_key`.
    ConnectProfile {
        protocol_version: u32,
        profile_id: String,
        password: Option<SecretString>,
        vault_key: SecretString,
    },
    GetConnection {
        protocol_version: u32,
    },
    GetVaultInfo {
        protocol_version: u32,
    },
    /// Verify that `vault_key` decrypts the stored secrets.
    VerifyVaultKey {
        protocol_version: u32,
        vault_key: SecretString,
    },
    /// Initialize the master password verifier on first use, or verify an
    /// existing one.
    SetVaultKey {
        protocol_version: u32,
        vault_key: SecretString,
    },
    SetSavedPassword {
        protocol_version: u32,
        profile_id: String,
        password: SecretString,
        vault_key: SecretString,
    },
    DeleteSavedPassword {
        protocol_version: u32,
        profile_id: String,
        vault_key: SecretString,
    },
    /// Return the stored server list, first applying any server list
    /// discovered during a successful connection. Decrypting the list
    /// requires the vault key.
    GetServerList {
        protocol_version: u32,
        vault_key: SecretString,
    },
    GetDnsStatus {
        protocol_version: u32,
    },
    ListApps {
        protocol_version: u32,
    },
    GetLogs {
        protocol_version: u32,
        limit: u32,
    },
    /// Switch the connection into log streaming mode: the daemon replies with
    /// `ok` and then pushes `log` responses until the connection closes.
    SubscribeLogs {
        protocol_version: u32,
    },
    /// Switch the connection into state streaming mode: the daemon replies
    /// with `ok`, then pushes the current `state` and every change until the
    /// connection closes.
    SubscribeState {
        protocol_version: u32,
    },
    GetSystem {
        protocol_version: u32,
    },
}

impl Request {
    pub fn protocol_version(&self) -> u32 {
        match self {
            Self::Status { protocol_version }
            | Self::Connect {
                protocol_version, ..
            }
            | Self::Disconnect { protocol_version }
            | Self::SetRules {
                protocol_version, ..
            }
            | Self::GetRules { protocol_version }
            | Self::JoinApp {
                protocol_version, ..
            }
            | Self::GetProfiles {
                protocol_version, ..
            }
            | Self::SetProfiles {
                protocol_version, ..
            }
            | Self::ConnectProfile {
                protocol_version, ..
            }
            | Self::GetConnection { protocol_version }
            | Self::GetVaultInfo { protocol_version }
            | Self::VerifyVaultKey {
                protocol_version, ..
            }
            | Self::SetVaultKey {
                protocol_version, ..
            }
            | Self::SetSavedPassword {
                protocol_version, ..
            }
            | Self::DeleteSavedPassword {
                protocol_version, ..
            }
            | Self::GetServerList {
                protocol_version, ..
            }
            | Self::GetDnsStatus { protocol_version }
            | Self::ListApps { protocol_version }
            | Self::GetLogs {
                protocol_version, ..
            }
            | Self::SubscribeLogs { protocol_version }
            | Self::SubscribeState { protocol_version }
            | Self::GetSystem { protocol_version } => *protocol_version,
        }
    }

    pub fn is_supported(&self) -> bool {
        self.protocol_version() == PROTOCOL_VERSION
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Status {
        protocol_version: u32,
        state: ConnectionState,
    },
    Ok {
        protocol_version: u32,
    },
    Error {
        protocol_version: u32,
        message: String,
    },
    Rules {
        protocol_version: u32,
        rules: Vec<Rule>,
    },
    AppRoute {
        protocol_version: u32,
        action: Option<RuleAction>,
    },
    Profiles {
        protocol_version: u32,
        profiles: Vec<Profile>,
    },
    ServerList {
        protocol_version: u32,
        servers: Vec<ServerEntry>,
    },
    Connection {
        protocol_version: u32,
        info: ConnectionInfo,
    },
    VaultInfo {
        protocol_version: u32,
        info: VaultInfo,
    },
    DnsStatus {
        protocol_version: u32,
        status: DnsStatus,
    },
    Apps {
        protocol_version: u32,
        apps: Vec<AppInfo>,
    },
    Logs {
        protocol_version: u32,
        entries: Vec<LogEntry>,
    },
    Log {
        protocol_version: u32,
        entry: LogEntry,
    },
    System {
        protocol_version: u32,
        info: SystemInfo,
    },
    State {
        protocol_version: u32,
        state: DaemonState,
    },
}

impl Response {
    pub fn status(state: ConnectionState) -> Self {
        Self::Status {
            protocol_version: PROTOCOL_VERSION,
            state,
        }
    }

    pub fn ok() -> Self {
        Self::Ok {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self::Error {
            protocol_version: PROTOCOL_VERSION,
            message: message.into(),
        }
    }

    pub fn rules(rules: Vec<Rule>) -> Self {
        Self::Rules {
            protocol_version: PROTOCOL_VERSION,
            rules,
        }
    }
    pub fn app_route(action: Option<RuleAction>) -> Self {
        Self::AppRoute {
            protocol_version: PROTOCOL_VERSION,
            action,
        }
    }

    pub fn profiles(profiles: Vec<Profile>) -> Self {
        Self::Profiles {
            protocol_version: PROTOCOL_VERSION,
            profiles,
        }
    }

    pub fn server_list(servers: Vec<ServerEntry>) -> Self {
        Self::ServerList {
            protocol_version: PROTOCOL_VERSION,
            servers,
        }
    }

    pub fn connection(info: ConnectionInfo) -> Self {
        Self::Connection {
            protocol_version: PROTOCOL_VERSION,
            info,
        }
    }

    pub fn vault_info(info: VaultInfo) -> Self {
        Self::VaultInfo {
            protocol_version: PROTOCOL_VERSION,
            info,
        }
    }

    pub fn dns_status(status: DnsStatus) -> Self {
        Self::DnsStatus {
            protocol_version: PROTOCOL_VERSION,
            status,
        }
    }

    pub fn apps(apps: Vec<AppInfo>) -> Self {
        Self::Apps {
            protocol_version: PROTOCOL_VERSION,
            apps,
        }
    }

    pub fn logs(entries: Vec<LogEntry>) -> Self {
        Self::Logs {
            protocol_version: PROTOCOL_VERSION,
            entries,
        }
    }

    pub fn log(entry: LogEntry) -> Self {
        Self::Log {
            protocol_version: PROTOCOL_VERSION,
            entry,
        }
    }

    pub fn system(info: SystemInfo) -> Self {
        Self::System {
            protocol_version: PROTOCOL_VERSION,
            info,
        }
    }

    pub fn state(state: DaemonState) -> Self {
        Self::State {
            protocol_version: PROTOCOL_VERSION,
            state,
        }
    }

    pub fn protocol_version(&self) -> u32 {
        match self {
            Self::Status {
                protocol_version, ..
            }
            | Self::Ok { protocol_version }
            | Self::Error {
                protocol_version, ..
            }
            | Self::Rules {
                protocol_version, ..
            }
            | Self::AppRoute {
                protocol_version, ..
            }
            | Self::Profiles {
                protocol_version, ..
            }
            | Self::ServerList {
                protocol_version, ..
            }
            | Self::Connection {
                protocol_version, ..
            }
            | Self::VaultInfo {
                protocol_version, ..
            }
            | Self::DnsStatus {
                protocol_version, ..
            }
            | Self::Apps {
                protocol_version, ..
            }
            | Self::Logs {
                protocol_version, ..
            }
            | Self::Log {
                protocol_version, ..
            }
            | Self::System {
                protocol_version, ..
            }
            | Self::State {
                protocol_version, ..
            } => *protocol_version,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_request(json: &str) -> Result<Request, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn status_request_round_trips() {
        let json = serde_json::to_string(&Request::Status {
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
        assert_eq!(json, r#"{"type":"status","protocol_version":1}"#);
        let request = parse_request(&json).unwrap();
        assert!(matches!(request, Request::Status { .. }));
    }

    #[test]
    fn connect_request_round_trips_without_exposing_password() {
        let request = Request::Connect {
            protocol_version: PROTOCOL_VERSION,
            server_url: "https://vpn.example.com".into(),
            username: "alice".into(),
            password: SecretString::new("s3cret"),
        };
        let json = serde_json::to_string(&request).unwrap();
        let decoded = parse_request(&json).unwrap();
        match decoded {
            Request::Connect {
                server_url,
                username,
                password,
                ..
            } => {
                assert_eq!(server_url, "https://vpn.example.com");
                assert_eq!(username, "alice");
                assert_eq!(password.expose(), "s3cret");
            }
            _ => panic!("expected connect request"),
        }
    }

    #[test]
    fn password_is_redacted_from_debug_output() {
        let secret = SecretString::new("s3cret");
        let debug = format!("{secret:?}");
        assert!(!debug.contains("s3cret"));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = parse_request(r#"{"type":"status","protocol_version":1,"unexpected":true}"#)
            .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn unknown_message_types_are_rejected() {
        assert!(parse_request(r#"{"type":"reboot","protocol_version":1}"#).is_err());
    }

    #[test]
    fn unsupported_protocol_version_is_detected() {
        let request = parse_request(r#"{"type":"status","protocol_version":2}"#).unwrap();
        assert!(!request.is_supported());
    }

    #[test]
    fn responses_round_trip() {
        for response in [
            Response::status(ConnectionState::Connected),
            Response::ok(),
            Response::error("not connected"),
            Response::rules(vec![sample_rule()]),
            Response::app_route(Some(RuleAction::Vpn)),
            Response::app_route(None),
        ] {
            let json = serde_json::to_string(&response).unwrap();
            let decoded: Response = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, response);
            assert_eq!(response.protocol_version(), PROTOCOL_VERSION);
        }
    }

    fn sample_rule() -> Rule {
        Rule {
            match_rule: RuleMatch::Domain {
                pattern: ".example.com".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }
    }

    #[test]
    fn set_rules_request_round_trips() {
        let json = r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":".example.com"},"action":"vpn","priority":10,"enabled":true}]}"#;
        let request = parse_request(json).unwrap();
        match &request {
            Request::SetRules { rules, .. } => {
                assert_eq!(rules, &vec![sample_rule()]);
            }
            _ => panic!("expected set_rules request"),
        }
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
    }

    #[test]
    fn get_rules_request_round_trips() {
        let json = r#"{"type":"get_rules","protocol_version":1}"#;
        let request = parse_request(json).unwrap();
        assert!(matches!(request, Request::GetRules { .. }));
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
    }

    #[test]
    fn rule_unknown_fields_are_rejected() {
        let err = parse_request(
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"domain","pattern":"example.com"},"action":"vpn","priority":1,"enabled":true,"extra":1}]}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn unknown_rule_match_type_is_rejected() {
        let err = parse_request(
            r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"port","number":443},"action":"vpn","priority":1,"enabled":true}]}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown variant"), "{err}");
    }

    #[test]
    fn flatpak_ids_are_validated() {
        for id in [
            "org.mozilla.firefox",
            "com.example.App",
            "org.gnome.Calculator",
        ] {
            assert!(validate_flatpak_id(id).is_ok(), "{id}");
        }
        for id in [
            "",
            "firefox",
            ".org.example",
            "org.example.",
            "org..example",
            "org.example/App",
            "org.example App",
        ] {
            assert!(validate_flatpak_id(id).is_err(), "{id}");
        }
    }

    #[test]
    fn app_rule_round_trips() {
        let json = r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"app","pattern":"curl"},"action":"vpn","priority":10,"enabled":true}]}"#;
        let request = parse_request(json).unwrap();
        match &request {
            Request::SetRules { rules, .. } => {
                assert_eq!(
                    rules[0].match_rule,
                    RuleMatch::App {
                        pattern: "curl".into()
                    }
                );
            }
            _ => panic!("expected set_rules request"),
        }
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
    }

    #[test]
    fn flatpak_rule_round_trips() {
        let json = r#"{"type":"set_rules","protocol_version":1,"rules":[{"match":{"type":"flatpak","pattern":"org.mozilla.firefox"},"action":"vpn","priority":10,"enabled":true}]}"#;
        let request = parse_request(json).unwrap();
        match &request {
            Request::SetRules { rules, .. } => {
                assert_eq!(
                    rules[0].match_rule,
                    RuleMatch::Flatpak {
                        pattern: "org.mozilla.firefox".into()
                    }
                );
            }
            _ => panic!("expected set_rules request"),
        }
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
    }

    #[test]
    fn app_info_round_trips_the_optional_flatpak_id() {
        let app = AppInfo {
            name: "firefox".into(),
            exe_path: "/usr/bin/flatpak".into(),
            flatpak_id: Some("org.mozilla.firefox".into()),
        };
        let json = serde_json::to_string(&app).unwrap();
        assert!(json.contains(r#""flatpak_id":"org.mozilla.firefox""#));
        let decoded: AppInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, app);
    }

    #[test]
    fn join_app_request_round_trips() {
        let json = r#"{"type":"join_app","protocol_version":1,"exe_path":"/usr/bin/curl"}"#;
        let request = parse_request(json).unwrap();
        assert!(matches!(request, Request::JoinApp { .. }));
        assert_eq!(serde_json::to_string(&request).unwrap(), json);

        let json = r#"{"type":"join_app","protocol_version":1,"exe_path":"/usr/bin/flatpak","flatpak_id":"org.mozilla.firefox"}"#;
        let request = parse_request(json).unwrap();
        assert!(matches!(
            request,
            Request::JoinApp {
                flatpak_id: Some(ref id),
                ..
            } if id == "org.mozilla.firefox"
        ));
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
    }

    #[test]
    fn management_requests_round_trip() {
        let json = r#"{"type":"set_profiles","protocol_version":1,"profiles":[{"id":"p1","name":"work","server_url":"https://vpn.example.com","username":"alice","remember_password":true}],"vault_key":"test-key"}"#;
        let request = parse_request(json).unwrap();
        assert_eq!(serde_json::to_string(&request).unwrap(), json);

        let json = r#"{"type":"connect_profile","protocol_version":1,"profile_id":"p1","password":null,"vault_key":"test-key"}"#;
        let request = parse_request(json).unwrap();
        assert!(matches!(
            request,
            Request::ConnectProfile { password: None, .. }
        ));
        assert_eq!(serde_json::to_string(&request).unwrap(), json);

        let json = r#"{"type":"get_server_list","protocol_version":1,"vault_key":"test-key"}"#;
        let request = parse_request(json).unwrap();
        assert!(matches!(request, Request::GetServerList { .. }));
        assert_eq!(serde_json::to_string(&request).unwrap(), json);

        let json = r#"{"type":"subscribe_logs","protocol_version":1}"#;
        let request = parse_request(json).unwrap();
        assert!(matches!(request, Request::SubscribeLogs { .. }));
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
    }

    #[test]
    fn management_responses_round_trip() {
        let entry = LogEntry {
            seq: 7,
            timestamp_ms: 1234,
            level: "INFO".into(),
            target: "splitun_daemon".into(),
            message: "hello".into(),
        };
        let dns = DnsStatus {
            taken_over: true,
            listen_addr: Some("127.0.0.53:53".into()),
            direct_dns: vec!["192.0.2.1".into()],
            vpn_dns: vec!["10.0.0.1".into()],
            entries: vec![DnsEntry {
                domain: "www.example.com".into(),
                action: RuleAction::Vpn,
                addresses: vec!["192.0.2.7".into()],
                expires_in_seconds: Some(60),
            }],
        };
        let connection = ConnectionInfo {
            state: ConnectionState::Connected,
            profile_id: Some("p1".into()),
            server_url: Some("https://vpn.example.com".into()),
            username: Some("alice".into()),
        };
        let system = SystemInfo {
            state: ConnectionState::Idle,
            kill_switch: true,
            cleanup_pending: false,
            cleanup_errors: Vec::new(),
        };
        for response in [
            Response::profiles(vec![Profile {
                id: "p1".into(),
                name: "work".into(),
                server_url: "https://vpn.example.com".into(),
                username: "alice".into(),
                remember_password: true,
            }]),
            Response::server_list(vec![ServerEntry {
                host_name: "Work".into(),
                host_address: "vpn.example.com".into(),
            }]),
            Response::connection(connection),
            Response::vault_info(VaultInfo {
                salt: "c2FsdA==".into(),
                m_cost_kib: 19456,
                t_cost: 2,
                p_cost: 1,
                initialized: true,
                has_secrets: false,
                saved_profile_ids: Vec::new(),
            }),
            Response::dns_status(dns),
            Response::apps(vec![AppInfo {
                name: "curl".into(),
                exe_path: "/usr/bin/curl".into(),
                flatpak_id: None,
            }]),
            Response::logs(vec![entry.clone()]),
            Response::log(entry),
            Response::system(system),
        ] {
            let json = serde_json::to_string(&response).unwrap();
            let decoded: Response = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, response);
        }
    }

    #[test]
    fn subscribe_state_request_round_trips() {
        let json = r#"{"type":"subscribe_state","protocol_version":1}"#;
        let request = parse_request(json).unwrap();
        assert!(matches!(request, Request::SubscribeState { .. }));
        assert_eq!(serde_json::to_string(&request).unwrap(), json);

        let err = parse_request(r#"{"type":"subscribe_state","protocol_version":1,"extra":true}"#)
            .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn state_response_round_trips_and_rejects_unknown_fields() {
        let state = DaemonState {
            connection: ConnectionInfo {
                state: ConnectionState::Reconnecting,
                profile_id: Some("p1".into()),
                server_url: Some("https://vpn.example.com".into()),
                username: Some("alice".into()),
            },
            kill_switch: true,
            cleanup_pending: true,
            cleanup_errors: vec!["cleanup failed".into()],
        };
        let response = Response::state(state);
        let json = serde_json::to_string(&response).unwrap();
        assert!(
            json.starts_with(
                r#"{"type":"state","protocol_version":1,"state":{"connection":{"state":"reconnecting""#
            ),
            "{json}"
        );
        let decoded: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, response);
        assert_eq!(response.protocol_version(), PROTOCOL_VERSION);

        let err = serde_json::from_str::<Response>(
            r#"{"type":"state","protocol_version":1,"state":{"connection":{"state":"idle","profile_id":null,"server_url":null,"username":null},"kill_switch":false,"cleanup_pending":false,"cleanup_errors":[],"unexpected":true}}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }
}
