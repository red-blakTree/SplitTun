//! Persistent profiles, rules and the encrypted vault.
//!
//! The daemon is the single writer. Profile metadata and rules are stored in
//! `config.toml`; profile server URLs, usernames, remembered passwords and the
//! discovered server list live in `vault.json` as an Argon2id-derived
//! AES-256-GCM envelope. The derived key is produced by the Web process and
//! passed per operation; the daemon never stores it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use splitun_protocol::{Profile, Rule, RuleMatch, SecretString, ServerEntry, VaultInfo};
use zeroize::{Zeroize, Zeroizing};

use crate::policy;

pub const DEFAULT_STATE_DIR: &str = "/var/lib/splitun";
pub const CONFIG_FILE_NAME: &str = "config.toml";
pub const VAULT_FILE_NAME: &str = "vault.json";
/// Profile metadata without secret fields. Legacy schema 1 profiles still
/// carry plaintext `server_url`/`username`; they are moved into the vault on
/// the first operation that provides the vault key.
pub const CONFIG_SCHEMA_VERSION: u32 = 3;
pub const LEGACY_CONFIG_SCHEMA_VERSION: u32 = 1;
const RULES_REGEX_CONFIG_SCHEMA_VERSION: u32 = 2;
pub const VAULT_SCHEMA_VERSION: u32 = 2;
pub const LEGACY_VAULT_SCHEMA_VERSION: u32 = 1;

/// Default Argon2id parameters, mirrored by the Web process.
pub const VAULT_M_COST_KIB: u32 = 19_456;
pub const VAULT_T_COST: u32 = 2;
pub const VAULT_P_COST: u32 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const VAULT_KDF: &str = "argon2id";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredConfig {
    schema_version: u32,
    #[serde(default)]
    profiles: Vec<ProfileMeta>,
    #[serde(default)]
    rules: Vec<Rule>,
}

impl Default for StoredConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            profiles: Vec::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub remember_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
}

impl ProfileMeta {
    fn has_plaintext(&self) -> bool {
        self.server_url.is_some() || self.username.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    schema_version: u32,
    kdf: String,
    salt: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    ciphertext: Option<String>,
    /// AES-GCM encryption of a fixed plaintext used to verify the master
    /// password even when no profile password is stored.
    #[serde(default)]
    verifier: Option<String>,
    #[serde(default)]
    saved_profile_ids: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileSecrets {
    server_url: String,
    username: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultSecrets {
    #[serde(default)]
    passwords: BTreeMap<String, String>,
    #[serde(default)]
    profiles: BTreeMap<String, ProfileSecrets>,
    #[serde(default)]
    servers: Vec<ServerEntry>,
}

impl VaultSecrets {
    fn is_empty(&self) -> bool {
        self.passwords.is_empty() && self.profiles.is_empty() && self.servers.is_empty()
    }
}

impl Drop for VaultSecrets {
    fn drop(&mut self) {
        for value in self.passwords.values_mut() {
            value.zeroize();
        }
        for profile in self.profiles.values_mut() {
            profile.server_url.zeroize();
            profile.username.zeroize();
        }
        for server in &mut self.servers {
            server.host_name.zeroize();
            server.host_address.zeroize();
        }
    }
}

pub struct Store {
    dir: PathBuf,
    config: StoredConfig,
    vault: VaultFile,
}

impl Store {
    /// Load (or initialize) the store in `dir`.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, String> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|error| {
            format!(
                "failed to create state directory {}: {error}",
                dir.display()
            )
        })?;
        set_dir_permissions(&dir).map_err(|error| {
            format!(
                "failed to set permissions on state directory {}: {error}",
                dir.display()
            )
        })?;

        let config_path = dir.join(CONFIG_FILE_NAME);
        let mut needs_config_save = false;
        let config = match fs::read_to_string(&config_path) {
            Ok(contents) => {
                let mut config: StoredConfig = toml::from_str(&contents).map_err(|error| {
                    format!("failed to parse {}: {error}", config_path.display())
                })?;
                if config.schema_version != CONFIG_SCHEMA_VERSION
                    && config.schema_version != LEGACY_CONFIG_SCHEMA_VERSION
                    && config.schema_version != RULES_REGEX_CONFIG_SCHEMA_VERSION
                {
                    return Err(format!(
                        "unsupported config schema_version {} in {} (expected {CONFIG_SCHEMA_VERSION})",
                        config.schema_version,
                        config_path.display()
                    ));
                }
                if config.schema_version >= RULES_REGEX_CONFIG_SCHEMA_VERSION
                    && config.profiles.iter().any(ProfileMeta::has_plaintext)
                {
                    return Err(format!(
                        "{} contains plaintext profile credentials in schema_version {CONFIG_SCHEMA_VERSION}",
                        config_path.display()
                    ));
                }
                if config.schema_version < CONFIG_SCHEMA_VERSION {
                    for rule in &mut config.rules {
                        if let RuleMatch::Domain { pattern } = &mut rule.match_rule {
                            *pattern = policy::legacy_domain_pattern_to_regex(pattern).map_err(
                                |error| {
                                    format!(
                                        "failed to migrate domain rule with priority {} in {}: {error}",
                                        rule.priority,
                                        config_path.display()
                                    )
                                },
                            )?;
                        }
                    }
                    if config.schema_version >= RULES_REGEX_CONFIG_SCHEMA_VERSION {
                        config.schema_version = CONFIG_SCHEMA_VERSION;
                        needs_config_save = true;
                    }
                }
                config
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => StoredConfig::default(),
            Err(error) => {
                return Err(format!("failed to read {}: {error}", config_path.display()));
            }
        };

        let vault_path = dir.join(VAULT_FILE_NAME);
        let vault = match fs::read_to_string(&vault_path) {
            Ok(contents) => {
                let vault: VaultFile = serde_json::from_str(&contents).map_err(|error| {
                    format!("failed to parse {}: {error}", vault_path.display())
                })?;
                validate_vault(&vault, &vault_path)?;
                enforce_private_mode(&vault_path)?;
                vault
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let vault = new_vault()?;
                write_private_file(&vault_path, encode_vault(&vault)?.as_bytes())?;
                vault
            }
            Err(error) => {
                return Err(format!("failed to read {}: {error}", vault_path.display()));
            }
        };

        let store = Self { dir, config, vault };
        if config_path.exists() {
            enforce_private_mode(&config_path)?;
        }
        if !config_path.exists() || needs_config_save {
            store.save_config()?;
        }
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn profile_meta(&self, id: &str) -> Option<ProfileMeta> {
        self.config
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
    }

    fn has_legacy_plaintext(&self) -> bool {
        self.config.schema_version != CONFIG_SCHEMA_VERSION
            || self.config.profiles.iter().any(ProfileMeta::has_plaintext)
    }

    /// Move legacy schema 1 plaintext profile credentials into the vault.
    /// The vault is written first so a failed config write cannot lose data.
    fn migrate_legacy(&mut self, key: &str) -> Result<(), String> {
        if !self.has_legacy_plaintext() {
            return Ok(());
        }
        let mut secrets = self.decrypt_secrets(key)?;
        let previous_config = self.config.clone();
        for profile in &mut self.config.profiles {
            if let (Some(server_url), Some(username)) =
                (profile.server_url.take(), profile.username.take())
            {
                secrets.profiles.insert(
                    profile.id.clone(),
                    ProfileSecrets {
                        server_url,
                        username,
                    },
                );
            }
        }
        let missing = self
            .config
            .profiles
            .iter()
            .find(|profile| !secrets.profiles.contains_key(&profile.id))
            .map(|profile| profile.id.clone());
        if let Some(missing) = missing {
            self.config = previous_config;
            return Err(format!(
                "profile {missing:?} is missing server_url/username in legacy config"
            ));
        }
        self.config.schema_version = CONFIG_SCHEMA_VERSION;
        if let Err(error) = self.encrypt_and_save_secrets(&secrets, key) {
            self.config = previous_config;
            return Err(error);
        }
        if let Err(error) = self.save_config() {
            self.config = previous_config;
            return Err(error);
        }
        Ok(())
    }

    pub fn profiles_with_key(&mut self, key: &str) -> Result<Vec<Profile>, String> {
        self.migrate_legacy(key)?;
        let secrets = self.decrypt_secrets(key)?;
        let mut profiles = Vec::with_capacity(self.config.profiles.len());
        for meta in &self.config.profiles {
            // Missing credentials are possible after the vault file was reset;
            // list the profile with empty fields so it can be edited or deleted
            // instead of making the whole profile list unreadable.
            let (server_url, username) = secrets
                .profiles
                .get(&meta.id)
                .map(|credentials| (credentials.server_url.clone(), credentials.username.clone()))
                .unwrap_or_default();
            profiles.push(Profile {
                id: meta.id.clone(),
                name: meta.name.clone(),
                server_url,
                username,
                remember_password: meta.remember_password,
            });
        }
        Ok(profiles)
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.config.rules.clone()
    }

    pub fn set_profiles(&mut self, profiles: Vec<Profile>, key: &str) -> Result<(), String> {
        self.migrate_legacy(key)?;
        let mut secrets = self.decrypt_secrets(key)?;
        let keep: BTreeSet<&str> = profiles
            .iter()
            .filter(|profile| profile.remember_password)
            .map(|profile| profile.id.as_str())
            .collect();
        let mut removed_passwords = Vec::new();
        secrets.passwords.retain(|profile_id, password| {
            if keep.contains(profile_id.as_str()) {
                true
            } else {
                removed_passwords.push(std::mem::take(password));
                false
            }
        });
        for mut password in removed_passwords {
            password.zeroize();
        }
        secrets.profiles = profiles
            .iter()
            .map(|profile| {
                (
                    profile.id.clone(),
                    ProfileSecrets {
                        server_url: profile.server_url.clone(),
                        username: profile.username.clone(),
                    },
                )
            })
            .collect();
        let previous_config = self.config.clone();
        let previous_vault = self.vault.clone();
        self.config.profiles = profiles
            .into_iter()
            .map(|profile| ProfileMeta {
                id: profile.id,
                name: profile.name,
                remember_password: profile.remember_password,
                server_url: None,
                username: None,
            })
            .collect();
        self.config.schema_version = CONFIG_SCHEMA_VERSION;
        if let Err(error) = self.encrypt_and_save_secrets(&secrets, key) {
            self.config = previous_config;
            return Err(error);
        }
        if let Err(error) = self.save_config() {
            self.config = previous_config;
            self.vault = previous_vault;
            return Err(error);
        }
        Ok(())
    }

    pub fn set_rules(&mut self, rules: Vec<Rule>) -> Result<(), String> {
        if self.config.schema_version < CONFIG_SCHEMA_VERSION {
            return Err(
                "legacy configuration must be migrated with the SplitTun password before rules can be changed"
                    .into(),
            );
        }
        let previous = std::mem::replace(&mut self.config.rules, rules);
        if let Err(error) = self.save_config() {
            self.config.rules = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn vault_info(&self) -> VaultInfo {
        VaultInfo {
            salt: self.vault.salt.clone(),
            m_cost_kib: self.vault.m_cost_kib,
            t_cost: self.vault.t_cost,
            p_cost: self.vault.p_cost,
            initialized: self.vault.verifier.is_some(),
            has_secrets: self.vault.ciphertext.is_some(),
            saved_profile_ids: self.vault.saved_profile_ids.clone(),
        }
    }

    pub fn has_saved_password(&self, profile_id: &str) -> bool {
        self.vault
            .saved_profile_ids
            .iter()
            .any(|id| id == profile_id)
    }

    /// Check the master password from the stored verifier (or, for legacy
    /// vaults written before verifiers existed, by decrypting the secrets),
    /// then finish any pending plaintext profile migration.
    pub fn verify_vault_key(&mut self, key: &str) -> Result<(), String> {
        let key_bytes = decode_key(key)?;
        if let Some(verifier) = &self.vault.verifier {
            verify_verifier(&key_bytes, verifier)?;
        } else if self.vault.ciphertext.is_some() {
            let _secrets = self.decrypt_payload(&key_bytes)?;
        } else {
            return Err("vault master password is not set".into());
        }
        self.migrate_legacy(key)
    }

    /// Initialize the master password verifier on first use, or verify an
    /// existing one. Existing legacy secrets must decrypt with `key`.
    pub fn set_vault_key(&mut self, key: &str) -> Result<(), String> {
        let key_bytes = decode_key(key)?;
        if self.vault.verifier.is_some() {
            verify_verifier(
                &key_bytes,
                self.vault.verifier.as_deref().unwrap_or_default(),
            )?;
        } else {
            if self.vault.ciphertext.is_some() {
                let _secrets = self.decrypt_payload(&key_bytes)?;
            }
            let verifier = encrypt_verifier(&key_bytes)?;
            let previous = self.vault.clone();
            self.vault.verifier = Some(verifier);
            self.vault.schema_version = VAULT_SCHEMA_VERSION;
            if let Err(error) = self.save_vault() {
                self.vault = previous;
                return Err(error);
            }
        }
        self.migrate_legacy(key)
    }

    pub fn set_saved_password(
        &mut self,
        profile_id: &str,
        password: &SecretString,
        key: &str,
    ) -> Result<(), String> {
        let mut secrets = self.decrypt_secrets(key)?;
        secrets
            .passwords
            .insert(profile_id.to_owned(), password.expose().to_owned());
        self.encrypt_and_save_secrets(&secrets, key)
    }

    pub fn delete_saved_password(&mut self, profile_id: &str, key: &str) -> Result<(), String> {
        let mut secrets = self.decrypt_secrets(key)?;
        if let Some(mut password) = secrets.passwords.remove(profile_id) {
            password.zeroize();
        }
        self.encrypt_and_save_secrets(&secrets, key)
    }

    /// Decrypt one stored password. Returns `None` when no password is saved
    /// for the profile.
    pub fn saved_password(
        &self,
        profile_id: &str,
        key: &str,
    ) -> Result<Option<SecretString>, String> {
        let mut secrets = self.decrypt_secrets(key)?;
        let password = secrets.passwords.remove(profile_id);
        Ok(password.map(SecretString::new))
    }

    /// Apply a server list discovered during a successful connection and
    /// return the stored list.
    pub fn sync_server_list(
        &mut self,
        discovered: Option<Vec<ServerEntry>>,
        key: &str,
    ) -> Result<Vec<ServerEntry>, String> {
        self.migrate_legacy(key)?;
        if let Some(servers) = discovered
            && !servers.is_empty()
        {
            let mut secrets = self.decrypt_secrets(key)?;
            secrets.servers = servers;
            self.encrypt_and_save_secrets(&secrets, key)?;
        }
        let secrets = self.decrypt_secrets(key)?;
        Ok(secrets.servers.clone())
    }

    fn decrypt_secrets(&self, key: &str) -> Result<VaultSecrets, String> {
        let key = decode_key(key)?;
        if let Some(verifier) = &self.vault.verifier {
            verify_verifier(&key, verifier)?;
        } else if self.vault.ciphertext.is_none() {
            return Err("vault master password is not set".into());
        }
        self.decrypt_payload(&key)
    }

    fn decrypt_payload(&self, key: &[u8]) -> Result<VaultSecrets, String> {
        let (Some(nonce), Some(ciphertext)) = (&self.vault.nonce, &self.vault.ciphertext) else {
            return Ok(VaultSecrets::default());
        };
        let nonce = BASE64
            .decode(nonce)
            .map_err(|_| "vault nonce is not valid base64".to_string())?;
        if nonce.len() != NONCE_LEN {
            return Err("vault nonce has the wrong length".into());
        }
        let ciphertext = BASE64
            .decode(ciphertext)
            .map_err(|_| "vault ciphertext is not valid base64".to_string())?;
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| "vault key has the wrong length".to_string())?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
                .map_err(|_| "invalid master password or corrupted vault".to_string())?,
        );
        match serde_json::from_slice::<VaultSecrets>(&plaintext) {
            Ok(secrets) => Ok(secrets),
            Err(current_error) => serde_json::from_slice::<BTreeMap<String, String>>(&plaintext)
                .map(|passwords| {
                    let mut secrets = VaultSecrets::default();
                    secrets.passwords = passwords;
                    secrets
                })
                .map_err(|_| format!("corrupted vault payload: {current_error}")),
        }
    }

    fn encrypt_and_save_secrets(
        &mut self,
        secrets: &VaultSecrets,
        key: &str,
    ) -> Result<(), String> {
        let key = decode_key(key)?;
        if let Some(verifier) = &self.vault.verifier {
            verify_verifier(&key, verifier)?;
        }
        let saved_profile_ids: Vec<String> = secrets.passwords.keys().cloned().collect();
        let (nonce, ciphertext) = if secrets.is_empty() {
            (None, None)
        } else {
            let plaintext = Zeroizing::new(
                serde_json::to_vec(secrets)
                    .map_err(|error| format!("failed to encode vault payload: {error}"))?,
            );
            let mut nonce = [0u8; NONCE_LEN];
            rand::rng().fill_bytes(&mut nonce);
            let cipher = Aes256Gcm::new_from_slice(&key)
                .map_err(|_| "vault key has the wrong length".to_string())?;
            let ciphertext = cipher
                .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
                .map_err(|_| "failed to encrypt vault".to_string())?;
            (Some(BASE64.encode(nonce)), Some(BASE64.encode(ciphertext)))
        };
        let previous = self.vault.clone();
        if self.vault.verifier.is_none() {
            self.vault.verifier = Some(encrypt_verifier(&key)?);
        }
        self.vault.schema_version = VAULT_SCHEMA_VERSION;
        self.vault.nonce = nonce;
        self.vault.ciphertext = ciphertext;
        self.vault.saved_profile_ids = saved_profile_ids;
        if let Err(error) = self.save_vault() {
            self.vault = previous;
            return Err(error);
        }
        Ok(())
    }

    fn save_config(&self) -> Result<(), String> {
        let contents = toml::to_string(&self.config)
            .map_err(|error| format!("failed to encode config: {error}"))?;
        write_private_file(&self.dir.join(CONFIG_FILE_NAME), contents.as_bytes())
    }

    fn save_vault(&self) -> Result<(), String> {
        let contents = encode_vault(&self.vault)?;
        write_private_file(&self.dir.join(VAULT_FILE_NAME), contents.as_bytes())
    }
}

fn validate_vault(vault: &VaultFile, path: &Path) -> Result<(), String> {
    if vault.schema_version != VAULT_SCHEMA_VERSION
        && vault.schema_version != LEGACY_VAULT_SCHEMA_VERSION
    {
        return Err(format!(
            "unsupported vault schema_version {} in {} (expected {VAULT_SCHEMA_VERSION})",
            vault.schema_version,
            path.display()
        ));
    }
    if vault.kdf != VAULT_KDF {
        return Err(format!(
            "unsupported vault KDF {:?} in {}",
            vault.kdf,
            path.display()
        ));
    }
    let salt = BASE64
        .decode(&vault.salt)
        .map_err(|_| format!("vault salt in {} is not valid base64", path.display()))?;
    if salt.len() != SALT_LEN {
        return Err(format!(
            "vault salt in {} has the wrong length",
            path.display()
        ));
    }
    if vault.m_cost_kib == 0 || vault.t_cost == 0 || vault.p_cost == 0 {
        return Err(format!(
            "vault KDF parameters in {} must be positive",
            path.display()
        ));
    }
    if vault.ciphertext.is_some() != vault.nonce.is_some() {
        return Err(format!(
            "vault nonce and ciphertext in {} must be stored together",
            path.display()
        ));
    }
    if let Some(verifier) = &vault.verifier {
        let bytes = BASE64
            .decode(verifier)
            .map_err(|_| format!("vault verifier in {} is not valid base64", path.display()))?;
        if bytes.len() <= NONCE_LEN {
            return Err(format!(
                "vault verifier in {} has the wrong length",
                path.display()
            ));
        }
    }
    Ok(())
}

fn new_vault() -> Result<VaultFile, String> {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    Ok(VaultFile {
        schema_version: VAULT_SCHEMA_VERSION,
        kdf: VAULT_KDF.to_owned(),
        salt: BASE64.encode(salt),
        m_cost_kib: VAULT_M_COST_KIB,
        t_cost: VAULT_T_COST,
        p_cost: VAULT_P_COST,
        nonce: None,
        ciphertext: None,
        verifier: None,
        saved_profile_ids: Vec::new(),
    })
}

fn encode_vault(vault: &VaultFile) -> Result<String, String> {
    serde_json::to_string_pretty(vault).map_err(|error| format!("failed to encode vault: {error}"))
}

fn decode_key(key: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = BASE64
        .decode(key.trim())
        .map_err(|_| "vault key is not valid base64".to_string())?;
    if bytes.len() != KEY_LEN {
        return Err("vault key must be 32 bytes".into());
    }
    Ok(Zeroizing::new(bytes))
}

const VERIFIER_PLAINTEXT: &[u8] = b"splitun-vault-verifier-v1";

fn encrypt_verifier(key: &[u8]) -> Result<String, String> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| "vault key has the wrong length".to_string())?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), VERIFIER_PLAINTEXT)
        .map_err(|_| "failed to encrypt vault verifier".to_string())?;
    let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ciphertext);
    Ok(BASE64.encode(combined))
}

fn verify_verifier(key: &[u8], encoded: &str) -> Result<(), String> {
    let data = BASE64
        .decode(encoded)
        .map_err(|_| "vault verifier is not valid base64".to_string())?;
    if data.len() <= NONCE_LEN {
        return Err("vault verifier has the wrong length".into());
    }
    let (nonce, ciphertext) = data.split_at(NONCE_LEN);
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| "vault key has the wrong length".to_string())?;
    let plaintext: Zeroizing<Vec<u8>> = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| "invalid master password or corrupted vault".to_string())?,
    );
    if plaintext.as_slice() != VERIFIER_PLAINTEXT {
        return Err("invalid master password or corrupted vault".into());
    }
    Ok(())
}

fn set_dir_permissions(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

fn enforce_private_mode(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
        format!(
            "failed to restrict permissions on {}: {error}",
            path.display()
        )
    })
}

fn sync_parent_dir(path: &Path) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let directory = fs::File::open(parent)
        .map_err(|error| format!("failed to open {} for sync: {error}", parent.display()))?;
    directory
        .sync_all()
        .map_err(|error| format!("failed to sync {}: {error}", parent.display()))
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent directory", path.display()))?;
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let temp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file"),
        BASE64.encode(suffix).replace(['/', '+', '='], "_")
    );
    let temp_path = parent.join(temp_name);
    let result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
            .map_err(|error| format!("failed to create {}: {error}", temp_path.display()))?;
        file.write_all(contents)
            .map_err(|error| format!("failed to write {}: {error}", temp_path.display()))?;
        file.sync_all()
            .map_err(|error| format!("failed to sync {}: {error}", temp_path.display()))?;
        fs::rename(&temp_path, path)
            .map_err(|error| format!("failed to replace {}: {error}", path.display()))?;
        if let Err(error) = sync_parent_dir(path) {
            tracing::warn!("failed to sync parent directory after rename: {error}");
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "splitun-store-test-{}-{name}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn test_key() -> String {
        BASE64.encode([7u8; KEY_LEN])
    }

    #[test]
    fn profiles_and_rules_persist_across_reopen() {
        let dir = temp_dir("config");
        let mut store = Store::open(&dir).unwrap();
        let key = test_key();
        store.set_vault_key(&key).unwrap();
        let profile = Profile {
            id: "p1".into(),
            name: "work".into(),
            server_url: "https://vpn.example.com".into(),
            username: "alice".into(),
            remember_password: true,
        };
        store.set_profiles(vec![profile.clone()], &key).unwrap();
        let rule = Rule {
            match_rule: splitun_protocol::RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action: splitun_protocol::RuleAction::Vpn,
            priority: 10,
            enabled: true,
        };
        store.set_rules(vec![rule.clone()]).unwrap();
        let config_contents = fs::read_to_string(dir.join(CONFIG_FILE_NAME)).unwrap();
        assert!(
            !config_contents.contains("vpn.example.com"),
            "{config_contents}"
        );
        assert!(!config_contents.contains("alice"), "{config_contents}");
        drop(store);

        let mut reopened = Store::open(&dir).unwrap();
        assert_eq!(reopened.profiles_with_key(&key).unwrap(), vec![profile]);
        assert!(reopened.profiles_with_key(&test_key()).is_ok());
        let wrong = BASE64.encode([9u8; KEY_LEN]);
        assert!(reopened.profiles_with_key(&wrong).is_err());
        assert_eq!(reopened.rules(), vec![rule]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_profiles_migrate_into_the_vault_on_key_use() {
        let dir = temp_dir("migration");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(CONFIG_FILE_NAME),
            "schema_version = 1\n[[profiles]]\nid = \"p1\"\nname = \"work\"\nserver_url = \"https://vpn.example.com\"\nusername = \"alice\"\nremember_password = false\n",
        )
        .unwrap();
        let key = test_key();
        let mut store = Store::open(&dir).unwrap();
        // The plaintext stays on disk until a vault key is available.
        assert!(
            fs::read_to_string(dir.join(CONFIG_FILE_NAME))
                .unwrap()
                .contains("vpn.example.com")
        );
        store.set_vault_key(&key).unwrap();
        let profiles = store.profiles_with_key(&key).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].server_url, "https://vpn.example.com");
        assert_eq!(profiles[0].username, "alice");
        let config_contents = fs::read_to_string(dir.join(CONFIG_FILE_NAME)).unwrap();
        assert!(
            config_contents.contains("schema_version = 3"),
            "{config_contents}"
        );
        assert!(
            !config_contents.contains("vpn.example.com"),
            "{config_contents}"
        );
        assert!(!config_contents.contains("alice"), "{config_contents}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_domain_rules_are_migrated_to_regex_on_open() {
        let dir = temp_dir("rule-migration");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(CONFIG_FILE_NAME),
            "schema_version = 2\n\
             \n\
             [[rules]]\n\
             priority = 10\n\
             action = \"vpn\"\n\
             enabled = true\n\
             [rules.match]\n\
             type = \"domain\"\n\
             pattern = \".example.com\"\n\
             \n\
             [[rules]]\n\
             priority = 20\n\
             action = \"direct\"\n\
             enabled = true\n\
             [rules.match]\n\
             type = \"domain\"\n\
             pattern = \"Example.COM\"\n\
             \n\
             [[rules]]\n\
             priority = 30\n\
             action = \"vpn\"\n\
             enabled = true\n\
             [rules.match]\n\
             type = \"app\"\n\
             pattern = \"curl\"\n",
        )
        .unwrap();
        let store = Store::open(&dir).unwrap();
        let rules = store.rules();
        assert_eq!(rules.len(), 3);
        assert_eq!(
            rules[0].match_rule,
            RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            }
        );
        assert_eq!(
            rules[1].match_rule,
            RuleMatch::Domain {
                pattern: "^example\\.com$".into(),
            }
        );
        assert_eq!(
            rules[2].match_rule,
            RuleMatch::App {
                pattern: "curl".into(),
            }
        );
        let contents = fs::read_to_string(dir.join(CONFIG_FILE_NAME)).unwrap();
        assert!(contents.contains("schema_version = 3"), "{contents}");
        assert!(
            !contents.contains("pattern = \".example.com\""),
            "{contents}"
        );
        drop(store);
        let reopened = Store::open(&dir).unwrap();
        assert_eq!(reopened.rules(), rules);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovered_server_list_is_encrypted_and_synced() {
        let dir = temp_dir("servers");
        let mut store = Store::open(&dir).unwrap();
        let key = test_key();
        store.set_vault_key(&key).unwrap();
        let discovered = vec![ServerEntry {
            host_name: "Office".into(),
            host_address: "vpn.example.com".into(),
        }];
        let synced = store
            .sync_server_list(Some(discovered.clone()), &key)
            .unwrap();
        assert_eq!(synced, discovered);
        let vault_contents = fs::read_to_string(dir.join(VAULT_FILE_NAME)).unwrap();
        assert!(
            !vault_contents.contains("vpn.example.com"),
            "{vault_contents}"
        );
        // A sync without new discoveries keeps the stored list.
        assert_eq!(store.sync_server_list(None, &key).unwrap(), discovered);
        let wrong = BASE64.encode([9u8; KEY_LEN]);
        assert!(store.sync_server_list(None, &wrong).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_vault_lists_profiles_without_revealing_credentials() {
        let dir = temp_dir("reset");
        let mut store = Store::open(&dir).unwrap();
        let key = test_key();
        store.set_vault_key(&key).unwrap();
        store
            .set_profiles(
                vec![Profile {
                    id: "p1".into(),
                    name: "work".into(),
                    server_url: "https://vpn.example.com".into(),
                    username: "alice".into(),
                    remember_password: true,
                }],
                &key,
            )
            .unwrap();
        drop(store);
        fs::remove_file(dir.join(VAULT_FILE_NAME)).unwrap();

        let new_key = BASE64.encode([8u8; KEY_LEN]);
        let mut reopened = Store::open(&dir).unwrap();
        reopened.set_vault_key(&new_key).unwrap();
        let profiles = reopened.profiles_with_key(&new_key).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "work");
        assert_eq!(profiles[0].server_url, "");
        assert_eq!(profiles[0].username, "");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_password_round_trips_and_wrong_key_fails() {
        let dir = temp_dir("vault");
        let mut store = Store::open(&dir).unwrap();
        let key = test_key();
        assert!(store.verify_vault_key(&key).is_err());
        store.set_vault_key(&key).unwrap();
        store
            .set_saved_password("p1", &SecretString::new("s3cret"), &key)
            .unwrap();
        store
            .set_saved_password("p2", &SecretString::new("other"), &key)
            .unwrap();
        assert!(store.has_saved_password("p1"));
        assert_eq!(
            store.saved_password("p1", &key).unwrap().unwrap().expose(),
            "s3cret"
        );
        assert!(store.verify_vault_key(&key).is_ok());

        let wrong = BASE64.encode([9u8; KEY_LEN]);
        let error = store.saved_password("p1", &wrong).unwrap_err();
        assert!(error.contains("invalid master password"), "{error}");
        assert!(store.verify_vault_key(&wrong).is_err());

        store.delete_saved_password("p1", &key).unwrap();
        assert!(!store.has_saved_password("p1"));
        assert!(store.saved_password("p1", &key).unwrap().is_none());
        // The master password verifier survives deleting the last secret,
        // so an arbitrary key cannot silently become the new master password.
        assert!(store.verify_vault_key(&key).is_ok());
        assert!(store.verify_vault_key(&wrong).is_err());

        let vault_meta = fs::metadata(dir.join(VAULT_FILE_NAME)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(vault_meta.permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incompatible_schema_versions_are_reported() {
        let dir = temp_dir("schema");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(CONFIG_FILE_NAME),
            "schema_version = 99\nprofiles = []\nrules = []\n",
        )
        .unwrap();
        let error = Store::open(&dir).err().unwrap();
        assert!(error.contains("schema_version 99"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_metadata_is_created_without_secrets() {
        let dir = temp_dir("empty");
        let store = Store::open(&dir).unwrap();
        let info = store.vault_info();
        assert!(!info.initialized);
        assert!(!info.has_secrets);
        assert!(info.saved_profile_ids.is_empty());
        assert!(BASE64.decode(&info.salt).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_state_files_are_restricted_to_private_mode_on_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("permissions");
        drop(Store::open(&dir).unwrap());
        for name in [CONFIG_FILE_NAME, VAULT_FILE_NAME] {
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o644)).unwrap();
        }
        let _store = Store::open(&dir).unwrap();
        for name in [CONFIG_FILE_NAME, VAULT_FILE_NAME] {
            let mode = fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn saved_passwords_are_pruned_when_profiles_are_removed_or_unremembered() {
        let dir = temp_dir("prune-passwords");
        let mut store = Store::open(&dir).unwrap();
        let key = test_key();
        store.set_vault_key(&key).unwrap();
        let profile = Profile {
            id: "p1".into(),
            name: "work".into(),
            server_url: "https://vpn.example.com".into(),
            username: "alice".into(),
            remember_password: true,
        };
        store.set_profiles(vec![profile], &key).unwrap();
        store
            .set_saved_password("p1", &SecretString::new("s3cret"), &key)
            .unwrap();
        assert!(store.has_saved_password("p1"));

        store
            .set_profiles(
                vec![Profile {
                    id: "p1".into(),
                    name: "work".into(),
                    server_url: "https://vpn.example.com".into(),
                    username: "alice".into(),
                    remember_password: false,
                }],
                &key,
            )
            .unwrap();
        assert!(!store.has_saved_password("p1"));
        assert!(store.saved_password("p1", &key).unwrap().is_none());

        store
            .set_profiles(
                vec![Profile {
                    id: "p1".into(),
                    name: "work".into(),
                    server_url: "https://vpn.example.com".into(),
                    username: "alice".into(),
                    remember_password: true,
                }],
                &key,
            )
            .unwrap();
        store
            .set_saved_password("p1", &SecretString::new("s3cret"), &key)
            .unwrap();
        store.set_profiles(Vec::new(), &key).unwrap();
        assert!(!store.has_saved_password("p1"));
        assert!(store.vault_info().saved_profile_ids.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
