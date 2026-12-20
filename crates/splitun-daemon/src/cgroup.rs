//! cgroup v2 management for launcher-assisted application routing.
//!
//! Every enabled app rule gets one leaf cgroup under `/sys/fs/cgroup/splitun`.
//! The nftables ruleset matches that leaf with `socket cgroupv2`; the daemon
//! moves launcher processes into the leaf selected by the app rule matching
//! the target executable.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const CGROUP_MOUNT_POINT: &str = "/sys/fs/cgroup";
/// Directory name of the SplitTun cgroup subtree below the cgroup v2 root.
pub const CGROUP_ROOT_NAME: &str = "splitun";
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup/splitun";

/// Result of attempting to remove a cgroup directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOutcome {
    /// The directory no longer exists (or did not exist before).
    Removed,
    /// The cgroup is still populated; callers should retry cleanup later.
    Busy,
}

pub struct CgroupManager {
    root: PathBuf,
}

impl CgroupManager {
    pub fn system() -> Self {
        Self::with_root(PathBuf::from(CGROUP_ROOT))
    }

    pub fn with_root(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Create the rule's leaf cgroup, including the `splitun` parent.
    pub fn create_rule_cgroup(&self, name: &str) -> Result<(), String> {
        fs::create_dir_all(&self.root).map_err(|error| {
            format!(
                "failed to create cgroup directory {}: {error}",
                self.root.display()
            )
        })?;
        let path = self.root.join(name);
        match fs::create_dir(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                match fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.file_type().is_dir() => Ok(()),
                    Ok(_) => Err(format!(
                        "cgroup path {} exists but is not a directory",
                        path.display()
                    )),
                    Err(error) => Err(format!(
                        "failed to inspect cgroup path {}: {error}",
                        path.display()
                    )),
                }
            }
            Err(error) => Err(format!(
                "failed to create cgroup directory {}: {error}",
                path.display()
            )),
        }
    }

    /// Move a process into the rule's cgroup.
    pub fn join(&self, name: &str, pid: u32) -> Result<(), String> {
        if pid == 0 {
            return Err("refusing to move pid 0 into a cgroup".into());
        }
        let path = self.root.join(name).join("cgroup.procs");
        fs::write(&path, format!("{pid}\n")).map_err(|error| {
            format!(
                "failed to move pid {pid} into cgroup {}: {error}",
                path.display()
            )
        })
    }

    /// Whether a rule leaf cgroup directory currently exists.
    pub fn rule_cgroup_exists(&self, name: &str) -> bool {
        fs::symlink_metadata(self.root.join(name))
            .is_ok_and(|metadata| metadata.file_type().is_dir())
    }

    /// Remove an empty rule cgroup. A cgroup that still contains processes is
    /// left in place and reported as [`RemoveOutcome::Busy`] so callers can
    /// defer and retry cleanup; the nftables ruleset no longer references it.
    pub fn remove(&self, name: &str) -> Result<RemoveOutcome, String> {
        remove_cgroup_dir(&self.root.join(name))
    }
}

fn remove_cgroup_dir(path: &Path) -> Result<RemoveOutcome, String> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(RemoveOutcome::Removed),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(RemoveOutcome::Removed),
        Err(error) if is_busy(&error) => {
            tracing::info!(
                cgroup = %path.display(),
                "leaving cgroup in place because it still contains processes"
            );
            Ok(RemoveOutcome::Busy)
        }
        Err(error) => Err(format!(
            "failed to remove cgroup directory {}: {error}",
            path.display()
        )),
    }
}

fn is_busy(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EBUSY) | Some(libc::ENOTEMPTY)
    )
}

/// Check that the expected cgroup v2 hierarchy is mounted at `/sys/fs/cgroup`.
pub fn check_cgroup_v2() -> Result<(), String> {
    if is_cgroup2_mount(Path::new(CGROUP_MOUNT_POINT)) {
        Ok(())
    } else {
        Err(format!(
            "{CGROUP_MOUNT_POINT} is not a cgroup v2 filesystem; \
             app rules require cgroup v2"
        ))
    }
}

fn is_cgroup2_mount(path: &Path) -> bool {
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid NUL-terminated path and `stat` is writable.
    let result = unsafe { libc::statfs(path.as_ptr(), &mut stat) };
    result == 0 && stat.f_type == libc::CGROUP2_SUPER_MAGIC
}

/// Idempotently remove empty rule cgroups left by an earlier daemon run. This
/// is skipped when cgroup v2 is not mounted; busy cgroups are left untouched.
/// The `splitun` root itself is never removed: `splitun.service` creates it
/// with privileges the daemon lacks, and later rule cgroups need it to exist.
pub fn cleanup_residual() -> Result<(), String> {
    if !is_cgroup2_mount(Path::new(CGROUP_MOUNT_POINT)) {
        return Ok(());
    }
    cleanup_root(Path::new(CGROUP_ROOT))
}

fn cleanup_root(root: &Path) -> Result<(), String> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "failed to read cgroup directory {}: {error}",
                root.display()
            ));
        }
    };
    let mut errors = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(format!(
                    "failed to read cgroup directory {}: {error}",
                    root.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if !is_dir {
            continue;
        }
        if let Err(error) = remove_cgroup_dir(&path) {
            errors.push(error);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "splitun-cgroup-test-{}-{name}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn creates_rule_cgroup_and_moves_pid_into_it() {
        let root = temp_root("join");
        let manager = CgroupManager::with_root(root.clone());
        manager.create_rule_cgroup("g1_p10").unwrap();
        // Creating twice is idempotent.
        manager.create_rule_cgroup("g1_p10").unwrap();

        manager.join("g1_p10", 4242).unwrap();
        let procs = root.join("g1_p10").join("cgroup.procs");
        assert_eq!(fs::read_to_string(&procs).unwrap(), "4242\n");

        // A real cgroup's cgroup.procs is virtual; remove the test file so the
        // directory can be removed like an empty cgroup.
        fs::remove_file(&procs).unwrap();
        manager.remove("g1_p10").unwrap();
        assert!(!root.join("g1_p10").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_non_directory_cgroup_path() {
        let root = temp_root("notdir");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("g1_p10"), "stale").unwrap();
        let manager = CgroupManager::with_root(root.clone());
        let error = manager.create_rule_cgroup("g1_p10").unwrap_err();
        assert!(error.contains("not a directory"), "{error}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn busy_cgroup_is_left_in_place() {
        let root = temp_root("busy");
        let manager = CgroupManager::with_root(root.clone());
        manager.create_rule_cgroup("g1_p10").unwrap();
        // Simulate a cgroup that still contains a process.
        let marker = root.join("g1_p10").join("marker");
        fs::write(&marker, "busy").unwrap();
        assert_eq!(manager.remove("g1_p10").unwrap(), RemoveOutcome::Busy);
        assert!(root.join("g1_p10").exists());
        fs::remove_file(&marker).unwrap();
        assert_eq!(manager.remove("g1_p10").unwrap(), RemoveOutcome::Removed);
        assert!(!root.join("g1_p10").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn residual_cleanup_removes_empty_rule_cgroups_but_keeps_root() {
        let root = temp_root("residual");
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::create_dir_all(root.join("busy")).unwrap();
        fs::write(root.join("busy").join("marker"), "busy").unwrap();
        cleanup_root(&root).unwrap();
        assert!(!root.join("empty").exists());
        assert!(root.join("busy").exists());
        // The root must survive cleanup because the daemon cannot recreate it
        // under the service's restricted capabilities; ExecStartPre owns it.
        assert!(root.exists());

        fs::remove_file(root.join("busy").join("marker")).unwrap();
        cleanup_root(&root).unwrap();
        assert!(!root.join("busy").exists());
        assert!(root.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
