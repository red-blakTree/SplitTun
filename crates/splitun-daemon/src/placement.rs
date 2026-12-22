//! Daemon-level placement of launcher processes into per-app-rule cgroups.
//! Unlike the network session, placement does not depend on a VPN connection:
//! cgroups are created when rules load, survive disconnects and daemon restarts,
//! and the nftables ruleset simply starts covering processes already inside
//! them once the tunnel comes up.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;

use splitun_protocol::RuleAction;

use crate::cgroup::{CgroupManager, RemoveOutcome, check_cgroup_v2};
use crate::policy::{AppPattern, CompiledMatch, Policy};

const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

/// Stable cgroup leaf name for an app rule matcher.
///
/// The name is derived only from the matcher: it carries no per-session
/// generation, so cgroups survive daemon restarts and changing a rule's
/// priority or action does not rename its cgroup. The hash is FNV-1a 64-bit
/// rather than `DefaultHasher`, whose output is not stable across Rust
/// versions. When the same matcher appears more than once in the policy,
/// `disambiguate` appends the rule priority so every rule keeps its own leaf.
pub fn rule_cgroup_name(matcher: &AppPattern, priority: u32, disambiguate: bool) -> String {
    let (kind, pattern) = match matcher {
        AppPattern::Name(name) => ("name", name),
        AppPattern::Path(path) => ("path", path),
        AppPattern::Flatpak(app_id) => ("flatpak", app_id),
    };
    let hash = fnv1a(kind.as_bytes(), pattern.as_bytes());
    if disambiguate {
        format!("app_{kind}_{hash:016x}_p{priority}")
    } else {
        format!("app_{kind}_{hash:016x}")
    }
}

/// FNV-1a 64-bit hash of `kind`, a NUL separator and `pattern`.
fn fnv1a(kind: &[u8], pattern: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET;
    for byte in kind.iter().chain(&[0u8]).chain(pattern) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Owns the mapping from app rule priority to its leaf cgroup and knows which
/// cgroups could not be removed yet because they still contain processes.
pub struct AppPlacement {
    cgroups: CgroupManager,
    /// rule priority -> leaf cgroup directory name
    dirs: BTreeMap<u32, String>,
    pending_cleanup: BTreeSet<String>,
}

impl AppPlacement {
    pub fn new(cgroups: CgroupManager) -> Self {
        Self {
            cgroups,
            dirs: BTreeMap::new(),
            pending_cleanup: BTreeSet::new(),
        }
    }

    /// Rule priority to leaf cgroup name for the rules last synchronized.
    pub fn dirs(&self) -> &BTreeMap<u32, String> {
        &self.dirs
    }

    /// Leaf cgroup names left over from removed or changed rules that are
    /// still busy and will be retried by later `sync`/`retry_pending_cleanup`.
    pub fn pending_cleanup(&self) -> Vec<String> {
        self.pending_cleanup.iter().cloned().collect()
    }

    /// Converge the cgroup set to `policy`: create (idempotently) one leaf per
    /// enabled app rule, record priority -> name, and remove leaves no longer
    /// referenced by any rule — but only when empty. Non-empty orphans are
    /// remembered in `pending_cleanup` and retried by later `sync` or
    /// `retry_pending_cleanup` calls.
    ///
    /// Returns `Ok` with warnings for cgroups that could not be created or
    /// remain busy, or `Err` only when the cgroup v2 hierarchy is unavailable.
    /// Policies without app rules never touch the cgroup hierarchy, so users
    /// without app rules do not need cgroup v2.
    pub fn sync(&mut self, policy: &Policy) -> Result<Vec<String>, String> {
        self.sync_with(policy, check_cgroup_v2)
    }

    fn sync_with(
        &mut self,
        policy: &Policy,
        check_v2: impl FnOnce() -> Result<(), String>,
    ) -> Result<Vec<String>, String> {
        let names = self.names_for(policy);
        let mut warnings = Vec::new();
        if names.is_empty() {
            let stale: Vec<String> = self.dirs.values().cloned().collect();
            self.dirs.clear();
            self.remove_stale(&stale, &mut warnings);
            self.retry_pending_cleanup();
            self.warn_pending(&mut warnings);
            return Ok(warnings);
        }
        // Fail before changing anything when the hierarchy is unavailable so
        // the previous mapping stays intact.
        check_v2()?;
        let mut new_dirs = BTreeMap::new();
        for (priority, name) in &names {
            if let Err(error) = self.cgroups.create_rule_cgroup(name) {
                tracing::warn!(cgroup = %name, "failed to create cgroup: {error}");
                warnings.push(error);
                continue;
            }
            new_dirs.insert(*priority, name.clone());
        }
        let stale: Vec<String> = self
            .dirs
            .values()
            .filter(|name| !new_dirs.values().any(|kept| kept == *name))
            .cloned()
            .collect();
        self.dirs = new_dirs;
        self.remove_stale(&stale, &mut warnings);
        self.retry_pending_cleanup();
        self.warn_pending(&mut warnings);
        Ok(warnings)
    }

    /// Put `pid` into the cgroup of the first app rule matching `exe_path` and
    /// `flatpak_id`. Returns `Ok(None)` when no app rule matches (the process
    /// stays on the direct path). Works regardless of VPN connection state.
    pub fn join(
        &mut self,
        policy: &Policy,
        pid: u32,
        exe_path: &str,
        flatpak_id: Option<&str>,
    ) -> Result<Option<RuleAction>, String> {
        if pid == 0 {
            return Err("refusing to move pid 0 into a cgroup".into());
        }
        let Some((priority, action)) = policy.match_app(exe_path, flatpak_id) else {
            return Ok(None);
        };
        let name = self
            .names_for(policy)
            .get(&priority)
            .cloned()
            .expect("a matched app rule has a cgroup name");
        if !self.cgroups.rule_cgroup_exists(&name) {
            check_cgroup_v2()?;
            self.cgroups.create_rule_cgroup(&name)?;
        }
        self.dirs.entry(priority).or_insert_with(|| name.clone());
        self.cgroups.join(&name, pid)?;
        Ok(Some(action))
    }

    /// Retry removing cgroups left behind by removed or changed rules.
    pub fn retry_pending_cleanup(&mut self) -> Vec<String> {
        let pending = std::mem::take(&mut self.pending_cleanup);
        for name in pending {
            match self.cgroups.remove(&name) {
                Ok(RemoveOutcome::Removed) => {}
                Ok(RemoveOutcome::Busy) => {
                    self.pending_cleanup.insert(name);
                }
                Err(error) => {
                    tracing::warn!(cgroup = %name, "failed to clean up cgroup; will retry: {error}");
                    self.pending_cleanup.insert(name);
                }
            }
        }
        self.pending_cleanup.iter().cloned().collect()
    }

    /// Remove leftover empty leaves under the cgroup root that are not in
    /// `keep`. `keep` holds the names the current policy still references;
    /// those are left alone even when empty. Non-empty directories are never
    /// removed.
    pub fn cleanup_residual(keep: &BTreeSet<String>) -> Result<(), String> {
        if check_cgroup_v2().is_err() {
            return Ok(());
        }
        Self::cleanup_residual_in(&CgroupManager::system(), keep)
    }

    /// Remove leftover empty leaves under `cgroups`' root that are not in
    /// `keep`. Callers check the cgroup v2 hierarchy; this only touches
    /// directories beneath the manager's root and never removes the root
    /// itself.
    pub fn cleanup_residual_in(
        cgroups: &CgroupManager,
        keep: &BTreeSet<String>,
    ) -> Result<(), String> {
        let root = cgroups.root();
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
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if keep.contains(&name) {
                continue;
            }
            match cgroups.remove(&name) {
                Ok(RemoveOutcome::Removed) => {}
                Ok(RemoveOutcome::Busy) => {
                    tracing::info!(cgroup = %name, "leaving residual cgroup in place");
                }
                Err(error) => errors.push(error),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Priority -> leaf cgroup name for every enabled app rule in `policy`.
    /// Shared by `sync` and `join` so both compute the same names.
    fn names_for(&self, policy: &Policy) -> BTreeMap<u32, String> {
        names_for_policy(policy)
    }

    /// Leaf cgroup names that `policy` currently references; used to keep
    /// them during residual cleanup.
    pub fn cgroup_names(policy: &Policy) -> BTreeSet<String> {
        names_for_policy(policy).into_values().collect()
    }

    fn warn_pending(&self, warnings: &mut Vec<String>) {
        for name in &self.pending_cleanup {
            warnings.push(format!(
                "cgroup {name} could not be removed yet; cleanup will be retried"
            ));
        }
    }

    fn remove_stale(&mut self, stale: &[String], warnings: &mut Vec<String>) {
        for name in stale {
            match self.cgroups.remove(name) {
                Ok(RemoveOutcome::Removed) => {
                    self.pending_cleanup.remove(name);
                }
                Ok(RemoveOutcome::Busy) => {
                    self.pending_cleanup.insert(name.clone());
                }
                Err(error) => {
                    tracing::warn!(cgroup = %name, "failed to remove unused cgroup: {error}");
                    warnings.push(error);
                    self.pending_cleanup.insert(name.clone());
                }
            }
        }
    }
}

/// Priority -> leaf cgroup name for every enabled app rule in `policy`.
/// Duplicate matchers are disambiguated by priority so each rule keeps its own
/// leaf. Shared by `sync`, `join`, and startup residual cleanup.
fn names_for_policy(policy: &Policy) -> BTreeMap<u32, String> {
    let mut counts: BTreeMap<(u8, &str), usize> = BTreeMap::new();
    for rule in policy.compiled_rules() {
        if let CompiledMatch::App(matcher) = &rule.matcher {
            *counts.entry(matcher_key(matcher)).or_insert(0) += 1;
        }
    }
    let mut names = BTreeMap::new();
    for rule in policy.compiled_rules() {
        if let CompiledMatch::App(matcher) = &rule.matcher {
            let count = counts.get(&matcher_key(matcher)).copied().unwrap_or(1);
            names.insert(
                rule.priority,
                rule_cgroup_name(matcher, rule.priority, count > 1),
            );
        }
    }
    names
}

/// Stable identity of an app matcher for duplicate detection. Uses the same
/// kind tags as [`rule_cgroup_name`].
fn matcher_key(matcher: &AppPattern) -> (u8, &str) {
    match matcher {
        AppPattern::Name(name) => (0, name),
        AppPattern::Path(path) => (1, path),
        AppPattern::Flatpak(app_id) => (2, app_id),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use splitun_protocol::{Rule, RuleMatch};

    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "splitun-placement-test-{}-{name}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    fn app_rule(pattern: &str, action: RuleAction, priority: u32) -> Rule {
        Rule {
            match_rule: RuleMatch::App {
                pattern: pattern.into(),
            },
            action,
            priority,
            enabled: true,
        }
    }

    fn flatpak_rule(pattern: &str, action: RuleAction, priority: u32) -> Rule {
        Rule {
            match_rule: RuleMatch::Flatpak {
                pattern: pattern.into(),
            },
            action,
            priority,
            enabled: true,
        }
    }

    #[test]
    fn cgroup_name_is_stable_across_calls_and_policy_instances() {
        let matcher = AppPattern::Name("curl".into());
        let first = rule_cgroup_name(&matcher, 10, false);
        let second = rule_cgroup_name(&AppPattern::Name("curl".into()), 10, false);
        assert_eq!(first, second);
        assert!(first.starts_with("app_name_"), "{first}");
        assert_eq!(first.len(), "app_name_".len() + 16, "{first}");
        assert!(!first.contains("_p"), "{first}");

        // Names must not embed a per-session generation like `g{millis}`; the
        // only non-prefix characters are the lowercase hex hash.
        assert!(!first.contains('g'), "{first}");
        assert!(
            rule_cgroup_name(&AppPattern::Path("/usr/bin/curl".into()), 10, false)
                .starts_with("app_path_")
        );
        assert!(
            rule_cgroup_name(
                &AppPattern::Flatpak("org.mozilla.firefox".into()),
                10,
                false
            )
            .starts_with("app_flatpak_")
        );
        // Disambiguation appends the priority only when requested.
        assert_eq!(rule_cgroup_name(&matcher, 20, true), format!("{first}_p20"));
        // The hash is FNV-1a rather than a per-version DefaultHasher.
        assert_eq!(
            rule_cgroup_name(&matcher, 10, false),
            "app_name_3d776f1f7150f514"
        );
    }

    #[test]
    fn changing_priority_or_action_keeps_the_cgroup_name() {
        let root = temp_root("stable");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));

        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        placement.sync(&policy).unwrap();
        let before = placement.dirs().get(&10).cloned().unwrap();

        let policy = Policy::new(&[app_rule("curl", RuleAction::Direct, 20)]).unwrap();
        placement.sync(&policy).unwrap();
        let after = placement.dirs().get(&20).cloned().unwrap();

        assert_eq!(before, after);
        assert!(root.join(&after).is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_matchers_get_disambiguated_names() {
        let root = temp_root("duplicate");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[
            app_rule("curl", RuleAction::Vpn, 10),
            app_rule("curl", RuleAction::Direct, 20),
        ])
        .unwrap();
        placement.sync(&policy).unwrap();

        let first = placement.dirs().get(&10).cloned().unwrap();
        let second = placement.dirs().get(&20).cloned().unwrap();
        assert_ne!(first, second);
        assert!(first.ends_with("_p10"), "{first}");
        assert!(second.ends_with("_p20"), "{second}");
        assert!(root.join(&first).is_dir());
        assert!(root.join(&second).is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_creates_cgroups_and_is_idempotent() {
        let root = temp_root("idempotent");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[
            app_rule("curl", RuleAction::Vpn, 10),
            app_rule("/usr/bin/wget", RuleAction::Direct, 20),
            flatpak_rule("org.mozilla.firefox", RuleAction::Vpn, 30),
        ])
        .unwrap();
        let first = placement.sync(&policy).unwrap();
        assert!(first.is_empty(), "{first:?}");
        let count_after_first = directory_count(&root);
        assert_eq!(count_after_first, 3);

        let second = placement.sync(&policy).unwrap();
        assert!(second.is_empty(), "{second:?}");
        assert_eq!(directory_count(&root), count_after_first);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_without_app_rules_removes_empty_leaves() {
        let root = temp_root("empty-policy");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        placement.sync(&policy).unwrap();
        let name = placement.dirs().get(&10).cloned().unwrap();
        assert!(root.join(&name).is_dir());

        let policy = Policy::default();
        placement.sync(&policy).unwrap();
        assert!(placement.dirs().is_empty());
        assert!(!root.join(&name).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_keeps_busy_orphans_pending() {
        let root = temp_root("busy-orphan");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        placement.sync(&policy).unwrap();
        let name = placement.dirs().get(&10).cloned().unwrap();

        // A marker file simulates a cgroup that still contains processes.
        let marker = root.join(&name).join("marker");
        fs::write(&marker, "busy").unwrap();

        placement.sync(&Policy::default()).unwrap();
        assert!(root.join(&name).is_dir());
        assert_eq!(placement.pending_cleanup(), vec![name.clone()]);

        fs::remove_file(&marker).unwrap();
        assert!(placement.retry_pending_cleanup().is_empty());
        assert!(!root.join(&name).exists());
        assert!(placement.pending_cleanup().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn join_places_pid_into_matching_rule_cgroup_without_a_session() {
        let root = temp_root("join");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();

        // No sync: placement must work without any VPN session.
        let action = placement
            .join(&policy, 4242, "/usr/bin/curl", None)
            .unwrap();
        assert_eq!(action, Some(RuleAction::Vpn));
        let name = placement.dirs().get(&10).cloned().unwrap();
        let procs = root.join(&name).join("cgroup.procs");
        assert_eq!(fs::read_to_string(&procs).unwrap(), "4242\n");

        assert_eq!(
            placement
                .join(&policy, 4242, "/usr/bin/wget", None)
                .unwrap(),
            None
        );
        let error = placement
            .join(&policy, 0, "/usr/bin/curl", None)
            .unwrap_err();
        assert!(error.contains("pid 0"), "{error}");

        // A real cgroup's cgroup.procs is virtual; remove the test file so the
        // directory can be cleaned up.
        fs::remove_file(&procs).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn join_creates_missing_cgroup_lazily() {
        let root = temp_root("lazy");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        placement.sync(&policy).unwrap();
        let name = placement.dirs().get(&10).cloned().unwrap();
        fs::remove_dir_all(root.join(&name)).unwrap();
        assert!(!root.join(&name).exists());

        placement
            .join(&policy, 4242, "/usr/bin/curl", None)
            .unwrap();
        assert!(root.join(&name).is_dir());
        assert_eq!(
            fs::read_to_string(root.join(&name).join("cgroup.procs")).unwrap(),
            "4242\n"
        );
        fs::remove_file(root.join(&name).join("cgroup.procs")).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_reports_cgroup_v2_missing_as_error() {
        let root = temp_root("no-v2");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        let error = placement
            .sync_with(&policy, || Err("cgroup v2 unavailable".into()))
            .unwrap_err();
        assert!(error.contains("cgroup v2"), "{error}");
        assert!(placement.dirs().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cleanup_residual_keeps_referenced_and_busy_leaves() {
        let root = temp_root("residual");
        fs::create_dir_all(root.join("keep_me")).unwrap();
        fs::create_dir_all(root.join("busy")).unwrap();
        fs::create_dir_all(root.join("stale")).unwrap();
        fs::write(root.join("busy").join("marker"), "busy").unwrap();

        let keep: BTreeSet<String> = ["keep_me".to_string()].into_iter().collect();
        let cgroups = CgroupManager::with_root(root.clone());
        AppPlacement::cleanup_residual_in(&cgroups, &keep).unwrap();

        assert!(!root.join("stale").exists());
        assert!(root.join("keep_me").is_dir());
        assert!(root.join("busy").is_dir());
        assert!(root.is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    fn directory_count(root: &Path) -> usize {
        match fs::read_dir(root) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .count(),
            Err(_) => 0,
        }
    }
}
