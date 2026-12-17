//! System resolver takeover and restoration.
//!
//! The original `/etc/resolv.conf` (regular file, or a symlink such as the
//! systemd-resolved stub) is backed up together with metadata describing the
//! exact content we wrote. The backup and metadata live in `/var/lib/splitun`
//! so they survive a reboot or crash; `/run` is a tmpfs and losing the backup
//! there would leave `/etc/resolv.conf` pointing at a listener that no longer
//! exists. State left behind by older daemons in `/run/splitun` is still
//! consumed (or discarded as stale) when the daemon starts.
//!
//! Restore only replaces the file when it still contains our takeover
//! content; an external rewrite (NetworkManager, systemd-resolved, dnsmasq,
//! an administrator) is never intentionally overwritten. During a session
//! the takeover is re-checked periodically and after reconnects: an external
//! rewrite is backed up as the new original and the takeover is re-applied
//! with the new upstream servers.
//!
//! External writers cooperate with no lock, and replacing a file with
//! `rename` is not a compare-and-swap. Every replacement therefore verifies
//! the current content immediately before the rename and verifies the result
//! afterwards; a writer that slips into the small window between the check
//! and the rename can still be overwritten. Writers detected after the fact
//! are left in place and reported (`ExternalChange` on restore, an explicit
//! error on takeover).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
/// Persistent directory for the backup and metadata. It must stay private
/// (0700, owned by the daemon user); `/var/lib/splitun` is created this way by
/// the tmpfiles entry and by the store.
pub const RESOLV_BACKUP_PATH: &str = "/var/lib/splitun/resolv.conf.backup";
pub const RESOLV_META_PATH: &str = "/var/lib/splitun/resolv.conf.meta";
/// Pre-migration location on tmpfs, handled only for startup compatibility.
pub const LEGACY_RESOLV_BACKUP_PATH: &str = "/run/splitun/resolv.conf.backup";
pub const LEGACY_RESOLV_META_PATH: &str = "/run/splitun/resolv.conf.meta";
const META_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverKind {
    Plain,
    NetworkManager,
    SystemdResolved,
    Dnsmasq,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum OriginalKind {
    File,
    Symlink { target: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolverMeta {
    schema_version: u32,
    path: String,
    kind: ResolverKind,
    original: OriginalKind,
    expected_content: String,
    /// Original file mode for regular files. Absent in metadata written by
    /// older daemons, which fall back to the historical 0644 mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_mode: Option<u32>,
    /// Original owner (regular files and symlinks). Absent in older metadata,
    /// which leaves the daemon's own ids in place as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_gid: Option<u32>,
}

/// The resolver configuration read before a takeover, including the metadata
/// needed to restore it without losing its mode or ownership.
struct OriginalFile {
    kind: OriginalKind,
    content: String,
    mode: Option<u32>,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplaceOutcome {
    Replaced,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Takeover {
    pub kind: ResolverKind,
    pub upstreams: Vec<IpAddr>,
    pub listen_addr: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    Restored,
    NotNeeded,
    ExternalChange,
}

/// Parse `nameserver` entries from resolv.conf, ignoring our own listener.
pub fn parse_upstreams(content: &str, listen_addr: Ipv4Addr) -> Vec<IpAddr> {
    let own = IpAddr::V4(listen_addr);
    let mut upstreams = Vec::new();
    for line in content.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default();
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("nameserver") {
            continue;
        }
        let Some(value) = tokens.next() else {
            continue;
        };
        let Ok(address) = value.parse::<IpAddr>() else {
            continue;
        };
        if address == own || upstreams.contains(&address) {
            continue;
        }
        upstreams.push(address);
    }
    upstreams
}

/// Replace all `nameserver` lines with our local listener, keeping the other
/// resolv.conf directives (search domains, options, ...).
pub fn render_takeover(content: &str, listen_addr: Ipv4Addr) -> String {
    let mut lines = Vec::new();
    let mut replaced = false;
    for line in content.lines() {
        let first = line.split_whitespace().next();
        if first == Some("nameserver") {
            if !replaced {
                lines.push(format!("nameserver {listen_addr}"));
                replaced = true;
            }
        } else {
            lines.push(line.to_string());
        }
    }
    if !replaced {
        lines.insert(0, format!("nameserver {listen_addr}"));
    }
    let mut rendered = lines.join("\n");
    rendered.push('\n');
    rendered
}

fn detect_kind(original: &OriginalKind, content: &str, listen_addr: Ipv4Addr) -> ResolverKind {
    let is_resolved = match original {
        OriginalKind::Symlink { target } => {
            target.contains("systemd/resolve") || target.contains("systemd-resolved")
        }
        OriginalKind::File => false,
    };
    if is_resolved || content.contains("systemd-resolved") {
        return ResolverKind::SystemdResolved;
    }
    if content.contains("# Generated by NetworkManager") {
        return ResolverKind::NetworkManager;
    }
    let upstreams = parse_upstreams(content, listen_addr);
    if content.to_ascii_lowercase().contains("dnsmasq")
        || upstreams.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST))
    {
        return ResolverKind::Dnsmasq;
    }
    ResolverKind::Plain
}

pub fn take_over_system(listen_addr: Ipv4Addr) -> Result<Takeover, String> {
    // Reconcile any residual takeover state (persistent or legacy `/run`)
    // before starting a new takeover. `take_over` itself only knows the
    // persistent paths and must not overwrite a configuration written by
    // another program.
    restore_system_resolv_conf()?;
    take_over(
        Path::new(RESOLV_CONF_PATH),
        Path::new(RESOLV_BACKUP_PATH),
        Path::new(RESOLV_META_PATH),
        listen_addr,
    )
}

pub fn restore_system_resolv_conf() -> Result<RestoreOutcome, String> {
    restore_with_legacy(
        Path::new(RESOLV_CONF_PATH),
        Path::new(RESOLV_BACKUP_PATH),
        Path::new(RESOLV_META_PATH),
        Path::new(LEGACY_RESOLV_BACKUP_PATH),
        Path::new(LEGACY_RESOLV_META_PATH),
    )
}

/// Restore from the persistent state directory, falling back to state left in
/// the old tmpfs location by a previous daemon version. When the persistent
/// state exists it is authoritative: files in `/run` are older and must not be
/// restored afterwards, so they are discarded instead.
fn restore_with_legacy(
    path: &Path,
    backup: &Path,
    meta_path: &Path,
    legacy_backup: &Path,
    legacy_meta_path: &Path,
) -> Result<RestoreOutcome, String> {
    let outcome = restore(path, backup, meta_path)?;
    if outcome != RestoreOutcome::NotNeeded {
        discard_legacy_state(legacy_backup, legacy_meta_path);
        return Ok(outcome);
    }
    let legacy_outcome = restore(path, legacy_backup, legacy_meta_path)?;
    if legacy_outcome != RestoreOutcome::NotNeeded {
        tracing::info!(
            legacy_backup = %legacy_backup.display(),
            "migrated resolver takeover state from the legacy /run location"
        );
    }
    Ok(legacy_outcome)
}

fn discard_legacy_state(legacy_backup: &Path, legacy_meta_path: &Path) {
    let had_state = legacy_backup.exists() || legacy_meta_path.exists();
    if let Err(error) = remove_if_exists(legacy_backup) {
        tracing::warn!("failed to remove stale legacy resolver backup: {error}");
    }
    if let Err(error) = remove_if_exists(legacy_meta_path) {
        tracing::warn!("failed to remove stale legacy resolver metadata: {error}");
    }
    if had_state {
        tracing::warn!(
            backup = %legacy_backup.display(),
            "discarded stale resolver state from the legacy /run location"
        );
    }
}

pub fn recheck_system_resolv_conf(listen_addr: Ipv4Addr) -> Result<Option<Takeover>, String> {
    // Legacy `/run` state is reconciled at startup by
    // `restore_system_resolv_conf`; only the persistent state participates in
    // periodic re-checks.
    recheck(
        Path::new(RESOLV_CONF_PATH),
        Path::new(RESOLV_BACKUP_PATH),
        Path::new(RESOLV_META_PATH),
        listen_addr,
    )
}

/// Save the current resolver configuration and point it at our listener.
///
/// The backup and metadata are written before the configuration is replaced.
/// The current file must still equal the content we backed up immediately
/// before the rename, and the written takeover is verified afterwards.
pub fn take_over(
    path: &Path,
    backup: &Path,
    meta_path: &Path,
    listen_addr: Ipv4Addr,
) -> Result<Takeover, String> {
    if backup.exists() || meta_path.exists() {
        tracing::warn!(
            backup = %backup.display(),
            "restoring stale resolver backup before taking over DNS"
        );
        restore(path, backup, meta_path)?;
    }
    let original = read_original(path)?;
    let upstreams = parse_upstreams(&original.content, listen_addr);
    if upstreams.is_empty() {
        return Err(format!(
            "no usable upstream DNS server in {}; refusing to take over DNS",
            path.display()
        ));
    }
    let kind = detect_kind(&original.kind, &original.content, listen_addr);
    let expected_content = render_takeover(&original.content, listen_addr);
    let meta = ResolverMeta {
        schema_version: META_SCHEMA_VERSION,
        path: path.display().to_string(),
        kind,
        original: original.kind.clone(),
        expected_content: expected_content.clone(),
        original_mode: original.mode,
        original_uid: Some(original.uid),
        original_gid: Some(original.gid),
    };
    prepare_private_dir(backup)?;
    prepare_private_dir(meta_path)?;
    atomic_write(backup, original.content.as_bytes(), 0o600, None)?;
    let encoded_meta = serde_json::to_vec_pretty(&meta)
        .map_err(|error| format!("failed to encode resolver metadata: {error}"))?;
    if let Err(error) = atomic_write(meta_path, &encoded_meta, 0o600, None) {
        drop_state_files(backup, meta_path);
        return Err(error);
    }
    let takeover_mode = original.mode.unwrap_or(0o644);
    let owner = Some((original.uid, original.gid));
    match atomic_replace(
        path,
        expected_content.as_bytes(),
        takeover_mode,
        owner,
        Some(original.content.as_bytes()),
    ) {
        Ok(ReplaceOutcome::Replaced) => {}
        Ok(ReplaceOutcome::Conflict) => {
            drop_state_files(backup, meta_path);
            return Err(format!(
                "resolver configuration {} changed externally while taking over DNS; refusing to overwrite the new configuration",
                path.display()
            ));
        }
        Err(error) => {
            drop_state_files(backup, meta_path);
            return Err(format!(
                "failed to replace resolver configuration {}: {error}",
                path.display()
            ));
        }
    }
    // A writer that replaced our takeover right after the rename wins: keep
    // its configuration and drop the stale backup so it can never be restored
    // over the newer file.
    match fs::read(path) {
        Ok(current) if current == expected_content.as_bytes() => {}
        Ok(_) => {
            drop_state_files(backup, meta_path);
            return Err(format!(
                "resolver configuration {} was rewritten externally while taking over DNS; leaving the new configuration in place",
                path.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            drop_state_files(backup, meta_path);
            return Err(format!(
                "resolver configuration {} disappeared after takeover",
                path.display()
            ));
        }
        Err(error) => {
            let rollback = restore(path, backup, meta_path);
            return Err(format!(
                "failed to verify resolver configuration {} after takeover: {error}{}",
                path.display(),
                match rollback {
                    Ok(_) => String::new(),
                    Err(rollback_error) => format!(
                        "; restoring the backup also failed, so the stale backup was kept: {rollback_error}"
                    ),
                }
            ));
        }
    }
    tracing::info!(
        resolver_kind = ?kind,
        listen_addr = %listen_addr,
        "took over system resolver configuration"
    );
    if kind == ResolverKind::Dnsmasq {
        tracing::warn!(
            "dnsmasq detected as resolver; ensure it does not read /etc/resolv.conf as its upstream (for example with no-resolv), otherwise forwarding can loop"
        );
    }
    Ok(Takeover {
        kind,
        upstreams,
        listen_addr,
    })
}

/// Restore the original resolver configuration only when our takeover
/// content is still in place. Returns `ExternalChange` without overwriting
/// the file when another program rewrote it.
pub fn restore(path: &Path, backup: &Path, meta_path: &Path) -> Result<RestoreOutcome, String> {
    if !state_exists(backup)? && !state_exists(meta_path)? {
        return Ok(RestoreOutcome::NotNeeded);
    }
    validate_existing_private_dir(backup)?;
    validate_existing_private_dir(meta_path)?;
    let meta_content = read_optional(meta_path, "metadata")?;
    let backup_content = read_optional(backup, "backup")?;
    if backup_content.is_none() && meta_content.is_none() {
        return Ok(RestoreOutcome::NotNeeded);
    }

    if let Some(meta_content) = meta_content {
        let meta: ResolverMeta = serde_json::from_slice(&meta_content).map_err(|error| {
            format!(
                "failed to parse resolver metadata {}: {error}",
                meta_path.display()
            )
        })?;
        if meta.schema_version != META_SCHEMA_VERSION {
            return Err(format!(
                "unsupported resolver metadata schema_version {} in {}",
                meta.schema_version,
                meta_path.display()
            ));
        }
        let Some(original_content) = backup_content else {
            tracing::warn!(
                meta = %meta_path.display(),
                "resolver metadata exists without a backup; discarding stale metadata"
            );
            remove_if_exists(meta_path)?;
            return Ok(RestoreOutcome::ExternalChange);
        };
        let current = match fs::read_to_string(path) {
            Ok(content) => Some(content),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(format!(
                    "failed to read resolver configuration {}: {error}",
                    path.display()
                ));
            }
        };
        if let Some(current) = &current
            && current != &meta.expected_content
        {
            tracing::warn!(
                path = %path.display(),
                "resolver configuration was changed externally; leaving the new configuration in place"
            );
            remove_if_exists(meta_path)?;
            remove_if_exists(backup)?;
            return Ok(RestoreOutcome::ExternalChange);
        }
        let owner = meta.original_uid.zip(meta.original_gid);
        let expected_current = current.as_deref().map(str::as_bytes);
        match restore_original(
            path,
            &meta.original,
            &original_content,
            meta.original_mode,
            owner,
            expected_current,
        )? {
            ReplaceOutcome::Replaced => {}
            ReplaceOutcome::Conflict => {
                tracing::warn!(
                    path = %path.display(),
                    "resolver configuration was changed externally while restoring; leaving the new configuration in place"
                );
                remove_if_exists(meta_path)?;
                remove_if_exists(backup)?;
                return Ok(RestoreOutcome::ExternalChange);
            }
        }
        if !restored_matches(path, &meta.original, &original_content)? {
            tracing::warn!(
                path = %path.display(),
                "resolver configuration was rewritten externally after restoration; leaving the new configuration in place"
            );
            remove_if_exists(meta_path)?;
            remove_if_exists(backup)?;
            return Ok(RestoreOutcome::ExternalChange);
        }
        remove_if_exists(meta_path)?;
        remove_if_exists(backup)?;
        return Ok(RestoreOutcome::Restored);
    }

    // Legacy M1 backup without metadata cannot prove the current file is
    // still our takeover content, so never overwrite it.
    let original_content = backup_content.unwrap_or_default();
    let current = match fs::read(path) {
        Ok(content) => Some(content),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!(
                "failed to read resolver configuration {}: {error}",
                path.display()
            ));
        }
    };
    let unchanged = current.as_deref() == Some(original_content.as_slice());
    if !unchanged {
        tracing::warn!(
            path = %path.display(),
            "legacy resolver backup without metadata found while the configuration differs; leaving the current configuration in place"
        );
    }
    remove_if_exists(backup)?;
    Ok(if unchanged {
        RestoreOutcome::NotNeeded
    } else {
        RestoreOutcome::ExternalChange
    })
}

/// Check whether the takeover is still in place. When another program
/// rewrote the resolver configuration, save the new configuration as the
/// original and re-apply the takeover with its upstream servers.
pub fn recheck(
    path: &Path,
    backup: &Path,
    meta_path: &Path,
    listen_addr: Ipv4Addr,
) -> Result<Option<Takeover>, String> {
    validate_existing_private_dir(backup)?;
    validate_existing_private_dir(meta_path)?;
    let meta_content = match fs::read(meta_path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return take_over(path, backup, meta_path, listen_addr).map(Some);
        }
        Err(error) => {
            return Err(format!(
                "failed to read resolver metadata {}: {error}",
                meta_path.display()
            ));
        }
    };
    let meta: ResolverMeta = serde_json::from_slice(&meta_content).map_err(|error| {
        format!(
            "failed to parse resolver metadata {}: {error}",
            meta_path.display()
        )
    })?;
    let current = read_current(path)?;
    if current == meta.expected_content {
        return Ok(None);
    }
    tracing::warn!(
        path = %path.display(),
        "resolver configuration was rewritten externally; taking it over again"
    );
    // Drop the stale backup without restoring it: the external content is
    // the new original and must not be replaced by the old backup.
    remove_if_exists(meta_path)?;
    remove_if_exists(backup)?;
    take_over(path, backup, meta_path, listen_addr).map(Some)
}

fn read_original(path: &Path) -> Result<OriginalFile, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "failed to inspect resolver configuration {}: {error}",
            path.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(path).map_err(|error| {
            format!(
                "failed to read resolver symlink {}: {error}",
                path.display()
            )
        })?;
        let content = fs::read_to_string(path).map_err(|error| {
            format!(
                "failed to read resolver configuration {}: {error}",
                path.display()
            )
        })?;
        Ok(OriginalFile {
            kind: OriginalKind::Symlink {
                target: target.to_string_lossy().into_owned(),
            },
            content,
            mode: None,
            uid: metadata.uid(),
            gid: metadata.gid(),
        })
    } else if metadata.file_type().is_file() {
        let content = fs::read_to_string(path).map_err(|error| {
            format!(
                "failed to read resolver configuration {}: {error}",
                path.display()
            )
        })?;
        Ok(OriginalFile {
            kind: OriginalKind::File,
            content,
            mode: Some(metadata.permissions().mode() & 0o7777),
            uid: metadata.uid(),
            gid: metadata.gid(),
        })
    } else {
        Err(format!(
            "refusing to replace non-regular resolver configuration {}",
            path.display()
        ))
    }
}

fn read_current(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| {
        format!(
            "failed to read resolver configuration {}: {error}",
            path.display()
        )
    })
}

fn state_exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "failed to inspect resolver state file {}: {error}",
            path.display()
        )),
    }
}

fn read_optional(path: &Path, description: &str) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(content) => Ok(Some(content)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "failed to read resolver {description} {}: {error}",
            path.display()
        )),
    }
}

/// Refuse to trust state files stored in a directory another user could
/// replace them from. A missing directory is fine: nothing can exist there.
fn validate_existing_private_dir(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent directory", path.display()))?;
    match fs::symlink_metadata(parent) {
        Ok(_) => validate_private_dir(parent),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect resolver state directory {}: {error}",
            parent.display()
        )),
    }
}

fn prepare_private_dir(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent directory", path.display()))?;
    match fs::symlink_metadata(parent) {
        Ok(_) => validate_private_dir(parent),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
            // `mode` is still subject to the umask; set the final directory
            // mode explicitly so the backup is not exposed.
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|error| {
                format!(
                    "failed to set permissions on resolver state directory {}: {error}",
                    parent.display()
                )
            })?;
            validate_private_dir(parent)
        }
        Err(error) => Err(format!(
            "failed to inspect resolver state directory {}: {error}",
            parent.display()
        )),
    }
}

fn validate_private_dir(dir: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(dir).map_err(|error| {
        format!(
            "failed to inspect resolver state directory {}: {error}",
            dir.display()
        )
    })?;
    if !metadata.file_type().is_dir() {
        return Err(format!(
            "refusing to store resolver state in {}: not a directory",
            dir.display()
        ));
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(format!(
            "refusing to use resolver state directory {}: owner uid {} does not match the daemon effective uid {euid}",
            dir.display(),
            metadata.uid()
        ));
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "refusing to use resolver state directory {}: mode {mode:04o} is group/other writable",
            dir.display()
        ));
    }
    Ok(())
}

fn drop_state_files(backup: &Path, meta_path: &Path) {
    for path in [backup, meta_path] {
        if let Err(error) = remove_if_exists(path) {
            tracing::warn!("failed to remove resolver state file: {error}");
        }
    }
}

fn restore_original(
    path: &Path,
    original: &OriginalKind,
    content: &[u8],
    mode: Option<u32>,
    owner: Option<(u32, u32)>,
    expected_current: Option<&[u8]>,
) -> Result<ReplaceOutcome, String> {
    match original {
        OriginalKind::File => atomic_replace(
            path,
            content,
            mode.unwrap_or(0o644),
            owner,
            expected_current,
        ),
        OriginalKind::Symlink { target } => replace_symlink(path, target, owner, expected_current),
    }
}

fn restored_matches(path: &Path, original: &OriginalKind, content: &[u8]) -> Result<bool, String> {
    match original {
        OriginalKind::File => match fs::read(path) {
            Ok(actual) => Ok(actual == content),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!(
                "failed to verify resolver configuration {}: {error}",
                path.display()
            )),
        },
        OriginalKind::Symlink { target } => match fs::read_link(path) {
            Ok(actual) => Ok(actual.to_string_lossy() == target.as_str()),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(format!(
                "failed to verify resolver symlink {}: {error}",
                path.display()
            )),
        },
    }
}

/// Recreate the original symlink under a temporary name and rename it into
/// place. Never write through the path: before the restore it is our regular
/// takeover file and the original target may itself be managed externally.
fn replace_symlink(
    path: &Path,
    target: &str,
    owner: Option<(u32, u32)>,
    expected_current: Option<&[u8]>,
) -> Result<ReplaceOutcome, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent directory", path.display()))?;
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let temp = parent.join(format!(
        ".{}.{}.splitun-link",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("resolv.conf"),
        u64::from_le_bytes(suffix)
    ));
    let result = (|| -> Result<ReplaceOutcome, String> {
        std::os::unix::fs::symlink(target, &temp).map_err(|error| {
            format!(
                "failed to create resolver symlink {} -> {target}: {error}",
                temp.display()
            )
        })?;
        if let Some((uid, gid)) = owner {
            set_symlink_owner(&temp, uid, gid)?;
        }
        if let Some(expected) = expected_current {
            match fs::read(path) {
                Ok(current) if current == expected => {}
                Ok(_) => return Ok(ReplaceOutcome::Conflict),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "failed to re-check resolver configuration {}: {error}",
                        path.display()
                    ));
                }
            }
        }
        fs::rename(&temp, path).map_err(|error| {
            format!(
                "failed to restore resolver symlink {} -> {target}: {error}",
                path.display()
            )
        })?;
        sync_parent_dir(parent);
        Ok(ReplaceOutcome::Replaced)
    })();
    if !matches!(result, Ok(ReplaceOutcome::Replaced)) {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn set_symlink_owner(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "failed to inspect resolver symlink {}: {error}",
            path.display()
        )
    })?;
    if metadata.uid() == uid && metadata.gid() == gid {
        return Ok(());
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path {} contains a NUL byte", path.display()))?;
    // SAFETY: `c_path` is a valid NUL-terminated path that outlives the call;
    // `lchown` changes the symlink itself rather than its target.
    if unsafe { libc::lchown(c_path.as_ptr(), uid, gid) } != 0 {
        return Err(format!(
            "failed to set owner of resolver symlink {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn sync_parent_dir(parent: &Path) {
    if let Err(error) = fs::File::open(parent).and_then(|directory| directory.sync_all()) {
        tracing::warn!(
            directory = %parent.display(),
            "failed to sync directory after rename: {error}"
        );
    }
}

fn atomic_replace(
    path: &Path,
    contents: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
    expected_current: Option<&[u8]>,
) -> Result<ReplaceOutcome, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent directory", path.display()))?;
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let temp_name = format!(
        ".{}.{}.splitun-tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("resolv.conf"),
        u64::from_le_bytes(suffix)
    );
    let temp_path = parent.join(temp_name);
    let result = (|| -> Result<ReplaceOutcome, String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
            .map_err(|error| format!("failed to create {}: {error}", temp_path.display()))?;
        file.write_all(contents)
            .map_err(|error| format!("failed to write {}: {error}", temp_path.display()))?;
        // Change ownership before the final chmod: chown clears setuid/setgid
        // bits. Skip the syscall when the temporary file already has the
        // desired owner (for example when running as the file's owner).
        if let Some((uid, gid)) = owner {
            let metadata = file
                .metadata()
                .map_err(|error| format!("failed to inspect {}: {error}", temp_path.display()))?;
            if metadata.uid() != uid || metadata.gid() != gid {
                std::os::unix::fs::chown(&temp_path, Some(uid), Some(gid)).map_err(|error| {
                    format!("failed to set owner on {}: {error}", temp_path.display())
                })?;
            }
        }
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| {
                format!(
                    "failed to set permissions on {}: {error}",
                    temp_path.display()
                )
            })?;
        file.sync_all()
            .map_err(|error| format!("failed to sync {}: {error}", temp_path.display()))?;
        // Verify the destination as late as possible: immediately before the
        // rename. A writer that changed it while we were preparing the new
        // file is left in place. This narrows, but cannot close, the window
        // between the check and the rename because rename is not a
        // compare-and-swap.
        if let Some(expected) = expected_current {
            match fs::read(path) {
                Ok(current) if current == expected => {}
                Ok(_) => return Ok(ReplaceOutcome::Conflict),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "failed to re-check resolver configuration {}: {error}",
                        path.display()
                    ));
                }
            }
        }
        fs::rename(&temp_path, path)
            .map_err(|error| format!("failed to replace {}: {error}", path.display()))?;
        sync_parent_dir(parent);
        Ok(ReplaceOutcome::Replaced)
    })();
    if !matches!(result, Ok(ReplaceOutcome::Replaced)) {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn remove_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("failed to remove {}: {error}", path.display())),
    }
}

fn atomic_write(
    path: &Path,
    contents: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    match atomic_replace(path, contents, mode, owner, None)? {
        ReplaceOutcome::Replaced => Ok(()),
        ReplaceOutcome::Conflict => Err(format!(
            "resolver configuration {} changed concurrently",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "splitun-resolver-test-{}-{name}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn paths(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        (
            dir.join("resolv.conf"),
            dir.join("state").join("resolv.conf.backup"),
            dir.join("state").join("resolv.conf.meta"),
        )
    }

    fn legacy_paths(dir: &Path) -> (PathBuf, PathBuf) {
        (
            dir.join("run").join("resolv.conf.backup"),
            dir.join("run").join("resolv.conf.meta"),
        )
    }

    fn make_private_dir(dir: &Path) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// Write takeover state in the pre-migration format (no mode/owner fields)
    /// so legacy `/run` handling is exercised as well.
    fn write_state(
        backup: &Path,
        meta_path: &Path,
        original: &str,
        expected: &str,
        original_kind: OriginalKind,
    ) {
        make_private_dir(backup.parent().unwrap());
        fs::write(backup, original).unwrap();
        let meta = ResolverMeta {
            schema_version: META_SCHEMA_VERSION,
            path: "/etc/resolv.conf".to_string(),
            kind: ResolverKind::Plain,
            original: original_kind,
            expected_content: expected.to_string(),
            original_mode: None,
            original_uid: None,
            original_gid: None,
        };
        fs::write(meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();
    }

    const LISTEN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 54);

    #[test]
    fn regular_file_takeover_and_restore_round_trip() {
        let dir = temp_dir("roundtrip");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        let original = "nameserver 192.0.2.1\noptions edns0\n";
        fs::write(&path, original).unwrap();

        let takeover = take_over(&path, &backup, &meta, LISTEN).unwrap();
        assert_eq!(
            takeover.upstreams,
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(takeover.kind, ResolverKind::Plain);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 127.0.0.54\noptions edns0\n"
        );
        assert!(backup.exists());
        assert!(meta.exists());
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);

        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::Restored
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!backup.exists());
        assert!(!meta.exists());
        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::NotNeeded
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_rewrite_is_not_overwritten_on_restore() {
        let dir = temp_dir("external-restore");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        fs::write(&path, "nameserver 192.0.2.1\n").unwrap();
        take_over(&path, &backup, &meta, LISTEN).unwrap();

        let external = "nameserver 198.51.100.9\n";
        fs::write(&path, external).unwrap();
        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::ExternalChange
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), external);
        assert!(!backup.exists());
        assert!(!meta.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_rewrite_is_absorbed_by_recheck() {
        let dir = temp_dir("external-recheck");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        fs::write(&path, "nameserver 192.0.2.1\n").unwrap();
        take_over(&path, &backup, &meta, LISTEN).unwrap();
        assert!(recheck(&path, &backup, &meta, LISTEN).unwrap().is_none());

        let external = "nameserver 198.51.100.9\nsearch example.test\n";
        fs::write(&path, external).unwrap();
        let takeover = recheck(&path, &backup, &meta, LISTEN).unwrap().unwrap();
        assert_eq!(
            takeover.upstreams,
            vec!["198.51.100.9".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 127.0.0.54\nsearch example.test\n"
        );
        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::Restored
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), external);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn systemd_resolved_symlink_is_replaceable_and_restorable() {
        let dir = temp_dir("systemd-resolved");
        fs::create_dir_all(&dir).unwrap();
        let target_dir = dir.join("run").join("systemd").join("resolve");
        fs::create_dir_all(&target_dir).unwrap();
        let target = target_dir.join("stub-resolv.conf");
        let stub = "nameserver 127.0.0.53\n";
        fs::write(&target, stub).unwrap();
        let (path, backup, meta) = paths(&dir);
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let takeover = take_over(&path, &backup, &meta, LISTEN).unwrap();
        assert_eq!(takeover.kind, ResolverKind::SystemdResolved);
        // 127.0.0.53 is systemd-resolved (our direct upstream), not our own
        // fallback listener, so it must be kept as an upstream.
        assert_eq!(
            takeover.upstreams,
            vec!["127.0.0.53".parse::<IpAddr>().unwrap()]
        );
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(!metadata.file_type().is_symlink());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 127.0.0.54\n"
        );

        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::Restored
        );
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_symlink());
        assert_eq!(fs::read_link(&path).unwrap(), target);
        assert_eq!(fs::read_to_string(&target).unwrap(), stub);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_manager_and_dnsmasq_are_detected() {
        let dir = temp_dir("detect");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        fs::write(
            &path,
            "# Generated by NetworkManager\nnameserver 127.0.0.1\n",
        )
        .unwrap();
        let takeover = take_over(&path, &backup, &meta, LISTEN).unwrap();
        assert_eq!(takeover.kind, ResolverKind::NetworkManager);
        restore(&path, &backup, &meta).unwrap();

        fs::write(&path, "# dnsmasq\nnameserver 127.0.0.1\n").unwrap();
        let takeover = take_over(&path, &backup, &meta, LISTEN).unwrap();
        assert_eq!(takeover.kind, ResolverKind::Dnsmasq);
        assert_eq!(
            takeover.upstreams,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        restore(&path, &backup, &meta).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_upstream_and_self_only_configuration_are_rejected() {
        let dir = temp_dir("no-upstream");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        fs::write(&path, "options edns0\nnameserver 127.0.0.54\n").unwrap();
        let error = take_over(&path, &backup, &meta, LISTEN).unwrap_err();
        assert!(error.contains("no usable upstream"), "{error}");
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_recreates_a_deleted_resolv_conf_from_backup() {
        let dir = temp_dir("deleted-restore");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        let original = "nameserver 192.0.2.1\n";
        fs::write(&path, original).unwrap();
        take_over(&path, &backup, &meta, LISTEN).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::Restored
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_backup_does_not_overwrite_a_native_dot53_configuration() {
        let dir = temp_dir("legacy-dot53");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        make_private_dir(backup.parent().unwrap());
        fs::write(&path, "nameserver 127.0.0.53\n").unwrap();
        fs::write(&backup, "nameserver 192.0.2.1\n").unwrap();
        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::ExternalChange
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 127.0.0.53\n"
        );
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_replace_refuses_to_overwrite_changed_content() {
        let dir = temp_dir("replace-conflict");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");
        fs::write(&path, "nameserver 198.51.100.9\n").unwrap();

        let outcome = atomic_replace(
            &path,
            b"nameserver 127.0.0.54\n",
            0o644,
            None,
            Some(b"nameserver 192.0.2.1\n"),
        )
        .unwrap();
        assert_eq!(outcome, ReplaceOutcome::Conflict);
        // The content that won the race must survive.
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 198.51.100.9\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_state_directory_is_private_and_restores_after_restart() {
        let dir = temp_dir("persistent-state");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        let original = "nameserver 192.0.2.1\n";
        fs::write(&path, original).unwrap();

        take_over(&path, &backup, &meta, LISTEN).unwrap();
        let state_dir = backup.parent().unwrap();
        assert_eq!(
            fs::metadata(state_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&meta).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 127.0.0.54\n"
        );

        // A restarted daemon only has the persistent backup to work from.
        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::Restored
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!backup.exists());
        assert!(!meta.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_state_takes_precedence_over_legacy_run_state() {
        let dir = temp_dir("persistent-beats-legacy");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        let (legacy_backup, legacy_meta) = legacy_paths(&dir);
        let original = "nameserver 192.0.2.1\n";
        fs::write(&path, original).unwrap();
        take_over(&path, &backup, &meta, LISTEN).unwrap();

        // Old daemon's stale copy: applying it after the persistent backup would
        // restore an older configuration over the current one.
        write_state(
            &legacy_backup,
            &legacy_meta,
            "nameserver 203.0.113.1\n",
            "nameserver 127.0.0.54\n",
            OriginalKind::File,
        );

        let outcome =
            restore_with_legacy(&path, &backup, &meta, &legacy_backup, &legacy_meta).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!legacy_backup.exists());
        assert!(!legacy_meta.exists());
        assert!(!backup.exists());
        assert!(!meta.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_run_state_is_migrated_when_persistent_state_is_absent() {
        let dir = temp_dir("legacy-migration");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        let (legacy_backup, legacy_meta) = legacy_paths(&dir);
        // Simulate a cleared persistent state directory (for example after a
        // failed migration, or a fresh /var/lib/splitun).
        make_private_dir(backup.parent().unwrap());
        let original = "nameserver 192.0.2.1\n";
        fs::write(&path, "nameserver 127.0.0.54\n").unwrap();
        write_state(
            &legacy_backup,
            &legacy_meta,
            original,
            "nameserver 127.0.0.54\n",
            OriginalKind::File,
        );

        // The persistent directory is absent/empty, so the old /run copy is the
        // only evidence of the takeover and must be restored.
        let outcome =
            restore_with_legacy(&path, &backup, &meta, &legacy_backup, &legacy_meta).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!legacy_backup.exists());
        assert!(!legacy_meta.exists());
        assert!(!backup.exists());
        assert!(!meta.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn takeover_and_restore_preserve_mode_and_owner() {
        let dir = temp_dir("metadata");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        let original = "nameserver 192.0.2.1\n";
        fs::write(&path, original).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fs::symlink_metadata(&path).unwrap();

        take_over(&path, &backup, &meta, LISTEN).unwrap();
        let during = fs::symlink_metadata(&path).unwrap();
        assert_eq!(during.permissions().mode() & 0o7777, 0o640);
        assert_eq!(during.uid(), before.uid());
        assert_eq!(during.gid(), before.gid());

        assert_eq!(
            restore(&path, &backup, &meta).unwrap(),
            RestoreOutcome::Restored
        );
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!(after.permissions().mode() & 0o7777, 0o640);
        assert_eq!(after.uid(), before.uid());
        assert_eq!(after.gid(), before.gid());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn takeover_refuses_a_group_writable_state_directory() {
        let dir = temp_dir("insecure-state");
        fs::create_dir_all(&dir).unwrap();
        let (path, backup, meta) = paths(&dir);
        let state_dir = backup.parent().unwrap();
        fs::create_dir_all(state_dir).unwrap();
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o770)).unwrap();
        fs::write(&path, "nameserver 192.0.2.1\n").unwrap();

        let error = take_over(&path, &backup, &meta, LISTEN).unwrap_err();
        assert!(error.contains("group/other writable"), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "nameserver 192.0.2.1\n");
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
