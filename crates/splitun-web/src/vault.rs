//! Argon2id key derivation and the Web-side unlock key cache.
//!
//! The derived key never touches disk. It is kept in memory for an absolute
//! five minutes from a successful unlock and zeroized on lock or expiry.

use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use splitun_protocol::VaultInfo;
use zeroize::Zeroizing;

/// Absolute lifetime of a cached unlock key, from successful unlock.
pub const UNLOCK_TTL: Duration = Duration::from_secs(300);
const KEY_LEN: usize = 32;

pub type VaultKey = Zeroizing<String>;

/// Derive the 32-byte AES key from the master password using the parameters
/// stored in the daemon's vault metadata. The returned base64 string is
/// wrapped in `Zeroizing`.
pub fn derive_key(password: &str, info: &VaultInfo) -> Result<VaultKey, String> {
    let salt = BASE64
        .decode(&info.salt)
        .map_err(|_| "vault salt is not valid base64".to_string())?;
    let params = Params::new(info.m_cost_kib, info.t_cost, info.p_cost, Some(KEY_LEN))
        .map_err(|error| format!("invalid vault KDF parameters: {error}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), &salt, &mut key[..])
        .map_err(|error| format!("failed to derive vault key: {error}"))?;
    Ok(Zeroizing::new(BASE64.encode(key.as_ref())))
}

#[derive(Default)]
pub struct VaultCache {
    key: Option<VaultKey>,
    expires_at: Option<Instant>,
    generation: u64,
}

impl VaultCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Copy the cached key if it has not expired. The caller must drop the
    /// returned value to zeroize it.
    pub fn key(&mut self) -> Option<VaultKey> {
        self.prune(Instant::now());
        self.key
            .as_ref()
            .map(|key| Zeroizing::new(key.as_str().to_owned()))
    }

    pub fn unlock(&mut self, key: VaultKey, now: Instant) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.key = Some(key);
        self.expires_at = Some(now + UNLOCK_TTL);
        self.generation
    }

    /// Current cache generation, bumped by every unlock, lock and expiry.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Cache `key` only if no lock, expiry or newer unlock changed the cache
    /// since `expected_generation` was captured. A concurrent explicit lock
    /// must win over an unlock that was already verifying its password.
    pub fn unlock_if_generation(
        &mut self,
        expected_generation: u64,
        key: VaultKey,
        now: Instant,
    ) -> Option<u64> {
        if self.generation != expected_generation {
            return None;
        }
        Some(self.unlock(key, now))
    }

    pub fn lock(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.key = None;
        self.expires_at = None;
    }

    pub fn is_locked(&mut self) -> bool {
        self.prune(Instant::now());
        self.key.is_none()
    }

    pub fn expires_in_seconds(&mut self) -> Option<u64> {
        let now = Instant::now();
        self.prune(now);
        self.expires_at
            .map(|expires_at| expires_at.saturating_duration_since(now).as_secs())
    }

    /// Clear the cached key only if it still belongs to `generation`; a timer
    /// scheduled for an earlier unlock must not clear a newer unlock.
    pub fn clear_if_generation(&mut self, generation: u64) {
        if self.generation == generation {
            self.generation = self.generation.wrapping_add(1);
            self.key = None;
            self.expires_at = None;
        }
    }

    fn prune(&mut self, now: Instant) {
        if self.expires_at.is_some_and(|expires_at| now >= expires_at) {
            self.key = None;
            self.expires_at = None;
            self.generation = self.generation.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> VaultInfo {
        VaultInfo {
            salt: BASE64.encode([1u8; 16]),
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
            initialized: true,
            has_secrets: false,
            saved_profile_ids: Vec::new(),
        }
    }

    #[test]
    fn derivation_is_deterministic_and_password_dependent() {
        let first = derive_key("master", &info()).unwrap();
        let again = derive_key("master", &info()).unwrap();
        let other = derive_key("other", &info()).unwrap();
        assert_eq!(first.as_str(), again.as_str());
        assert_ne!(first.as_str(), other.as_str());
        assert_eq!(BASE64.decode(first.as_str()).unwrap().len(), KEY_LEN);
    }

    #[test]
    fn key_is_cleared_on_lock_and_expiry() {
        let mut cache = VaultCache::new();
        assert!(cache.is_locked());
        let generation = cache.unlock(Zeroizing::new("key".into()), Instant::now());
        assert!(cache.key().is_some());
        cache.lock();
        assert!(cache.key().is_none());
        cache.clear_if_generation(generation);
        assert!(cache.is_locked());
    }

    #[test]
    fn explicit_lock_wins_over_an_in_flight_unlock() {
        let mut cache = VaultCache::new();
        cache.lock();
        let generation = cache.generation();
        // An unlock that started at `generation` finishes verifying only after
        // the user explicitly locked the vault; its key must not be cached.
        cache.lock();
        assert!(
            cache
                .unlock_if_generation(
                    generation,
                    Zeroizing::new("stale-key".into()),
                    Instant::now()
                )
                .is_none()
        );
        assert!(cache.is_locked());

        let generation = cache.generation();
        assert!(
            cache
                .unlock_if_generation(
                    generation,
                    Zeroizing::new("fresh-key".into()),
                    Instant::now()
                )
                .is_some()
        );
        assert!(!cache.is_locked());
    }

    #[test]
    fn stale_timer_does_not_clear_newer_unlock() {
        let mut cache = VaultCache::new();
        let old = cache.unlock(Zeroizing::new("old".into()), Instant::now());
        let new = cache.unlock(Zeroizing::new("new".into()), Instant::now());
        assert_ne!(old, new);
        cache.clear_if_generation(old);
        assert!(cache.key().is_some());
        cache.clear_if_generation(new);
        assert!(cache.key().is_none());
    }

    #[test]
    fn expiry_is_absolute_and_reported() {
        let mut cache = VaultCache::new();
        let past = Instant::now() - UNLOCK_TTL - Duration::from_secs(1);
        cache.unlock(Zeroizing::new("key".into()), past);
        assert!(cache.key().is_none());
        assert!(cache.is_locked());
    }
}
