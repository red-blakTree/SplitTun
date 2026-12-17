//! Persistent profiles, rules and the encrypted password vault.
//!
//! The daemon is the single writer. Profiles and rules are stored in
//! `config.toml`; saved passwords live in `vault.json` as an Argon2id-derived
//! AES-256-GCM envelope. The derived key is produced by the Web process and
//! passed per operation; the daemon never stores it.

use std::collections::BTreeMap;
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
use splitun_protocol::{Profile, Rule, SecretString, VaultInfo};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_STATE_DIR: &str = "/var/lib/splitun";
pub const CONFIG_FILE_NAME: &str = "config.toml";
pub const VAULT_FILE_NAME: &str = "vault.json";
pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const VAULT_SCHEMA_VERSION: u32 = 1;

/// Default Argon2id parameters, mirrored by the Web process.
pub const VAULT_M_COST_KIB: u32 = 19_456;
pub const VAULT_T_COST: u32 = 2;
pub const VAULT_P_COST: u32 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const VAULT_KDF: &str = "argon2id";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredConfig {
    schema_version: u32,
    #[serde(default)]
    profiles: Vec<Profile>,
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

#[derive(Debug, Serialize, Deserialize)]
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
        let config = match fs::read_to_string(&config_path) {
            Ok(contents) => {
                let config: StoredConfig = toml::from_str(&contents).map_err(|error| {
                    format!("failed to parse {}: {error}", config_path.display())
                })?;
                if config.schema_version != CONFIG_SCHEMA_VERSION {
                    return Err(format!(
                        "unsupported config schema_version {} in {} (expected {CONFIG_SCHEMA_VERSION})",
                        config.schema_version,
                        config_path.display()
                    ));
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
        if !config_path.exists() {
            store.save_config()?;
        }
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn profiles(&self) -> Vec<Profile> {
        self.config.profiles.clone()
    }

    pub fn profile(&self, id: &str) -> Option<Profile> {
        self.config
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.config.rules.clone()
    }

    pub fn set_profiles(&mut self, profiles: Vec<Profile>) -> Result<(), String> {
        let previous = std::mem::replace(&mut self.config.profiles, profiles);
        if let Err(error) = self.save_config() {
            self.config.profiles = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn set_rules(&mut self, rules: Vec<Rule>) -> Result<(), String> {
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
    /// vaults written before verifiers existed, by decrypting the secrets).
    pub fn verify_vault_key(&self, key: &str) -> Result<(), String> {
        let key_bytes = decode_key(key)?;
        if let Some(verifier) = &self.vault.verifier {
            return verify_verifier(&key_bytes, verifier);
        }
        if self.vault.ciphertext.is_some() {
            let mut secrets = self.decrypt_payload(&key_bytes)?;
            zeroize_secrets(&mut secrets);
            return Ok(());
        }
        Err("vault master password is not set".into())
    }

    /// Initialize the master password verifier on first use, or verify an
    /// existing one. Existing legacy secrets must decrypt with `key`.
    pub fn set_vault_key(&mut self, key: &str) -> Result<(), String> {
        let key_bytes = decode_key(key)?;
        if self.vault.verifier.is_some() {
            return verify_verifier(
                &key_bytes,
                self.vault.verifier.as_deref().unwrap_or_default(),
            );
        }
        if self.vault.ciphertext.is_some() {
            let mut secrets = self.decrypt_payload(&key_bytes)?;
            zeroize_secrets(&mut secrets);
        }
        let verifier = encrypt_verifier(&key_bytes)?;
        let previous = self.vault.verifier.clone();
        self.vault.verifier = Some(verifier);
        if let Err(error) = self.save_vault() {
            self.vault.verifier = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn set_saved_password(
        &mut self,
        profile_id: &str,
        password: &SecretString,
        key: &str,
    ) -> Result<(), String> {
        let mut secrets = self.decrypt_secrets(key)?;
        secrets.insert(profile_id.to_owned(), password.expose().to_owned());
        let result = self.encrypt_and_save_secrets(&mut secrets, key);
        zeroize_secrets(&mut secrets);
        result
    }

    pub fn delete_saved_password(&mut self, profile_id: &str, key: &str) -> Result<(), String> {
        let mut secrets = self.decrypt_secrets(key)?;
        secrets.remove(profile_id);
        let result = self.encrypt_and_save_secrets(&mut secrets, key);
        zeroize_secrets(&mut secrets);
        result
    }

    /// Decrypt one stored password. Returns `None` when no password is saved
    /// for the profile.
    pub fn saved_password(
        &self,
        profile_id: &str,
        key: &str,
    ) -> Result<Option<SecretString>, String> {
        let mut secrets = self.decrypt_secrets(key)?;
        let password = secrets.remove(profile_id);
        zeroize_secrets(&mut secrets);
        Ok(password.map(SecretString::new))
    }

    fn decrypt_secrets(&self, key: &str) -> Result<BTreeMap<String, String>, String> {
        let key = decode_key(key)?;
        if let Some(verifier) = &self.vault.verifier {
            verify_verifier(&key, verifier)?;
        } else if self.vault.ciphertext.is_none() {
            return Err("vault master password is not set".into());
        }
        self.decrypt_payload(&key)
    }

    fn decrypt_payload(&self, key: &[u8]) -> Result<BTreeMap<String, String>, String> {
        let (Some(nonce), Some(ciphertext)) = (&self.vault.nonce, &self.vault.ciphertext) else {
            return Ok(BTreeMap::new());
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
        serde_json::from_slice(&plaintext)
            .map_err(|error| format!("corrupted vault payload: {error}"))
    }

    fn encrypt_and_save_secrets(
        &mut self,
        secrets: &mut BTreeMap<String, String>,
        key: &str,
    ) -> Result<(), String> {
        let key = decode_key(key)?;
        if let Some(verifier) = &self.vault.verifier {
            verify_verifier(&key, verifier)?;
        }
        let saved_profile_ids: Vec<String> = secrets.keys().cloned().collect();
        let (nonce, ciphertext) = if secrets.is_empty() {
            (None, None)
        } else {
            let plaintext = Zeroizing::new(
                serde_json::to_vec(&*secrets)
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
        let previous = VaultFile {
            schema_version: self.vault.schema_version,
            kdf: self.vault.kdf.clone(),
            salt: self.vault.salt.clone(),
            m_cost_kib: self.vault.m_cost_kib,
            t_cost: self.vault.t_cost,
            p_cost: self.vault.p_cost,
            nonce: self.vault.nonce.clone(),
            ciphertext: self.vault.ciphertext.clone(),
            verifier: self.vault.verifier.clone(),
            saved_profile_ids: self.vault.saved_profile_ids.clone(),
        };
        if self.vault.verifier.is_none() {
            self.vault.verifier = Some(encrypt_verifier(&key)?);
        }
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
    if vault.schema_version != VAULT_SCHEMA_VERSION {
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

fn zeroize_secrets(secrets: &mut BTreeMap<String, String>) {
    for (_, value) in secrets.iter_mut() {
        value.zeroize();
    }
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
        let profile = Profile {
            id: "p1".into(),
            name: "work".into(),
            server_url: "https://vpn.example.com".into(),
            username: "alice".into(),
            remember_password: true,
        };
        store.set_profiles(vec![profile.clone()]).unwrap();
        let rule = Rule {
            match_rule: splitun_protocol::RuleMatch::Domain {
                pattern: ".example.com".into(),
            },
            action: splitun_protocol::RuleAction::Vpn,
            priority: 10,
            enabled: true,
        };
        store.set_rules(vec![rule.clone()]).unwrap();
        drop(store);

        let reopened = Store::open(&dir).unwrap();
        assert_eq!(reopened.profiles(), vec![profile]);
        assert_eq!(reopened.rules(), vec![rule]);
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
}
