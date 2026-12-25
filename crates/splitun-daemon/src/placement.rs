//! Daemon-level placement of launcher processes into per-app-matcher cgroups.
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
/// priority or action does not rename its cgroup. Duplicate rules with the
/// same matcher intentionally share this leaf; the first matching rule's
/// action still decides their behavior. The hash is FNV-1a 64-bit rather than
/// `DefaultHasher`, whose output is not stable across Rust versions.
pub fn rule_cgroup_name(matcher: &AppPattern) -> String {
    let (kind, pattern) = match matcher {
        AppPattern::Name(name) => ("name", name),
        AppPattern::Path(path) => ("path", path),
        AppPattern::Flatpak(app_id) => ("flatpak", app_id),
    };
    let hash = fnv1a(kind.as_bytes(), pattern.as_bytes());
    format!("app_{kind}_{hash:016x}")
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

/// A pending app-cgroup placement prepared for one rule update. Its cgroups
/// exist on disk, but `AppPlacement::dirs()` still returns the committed set
/// until the stage is committed or rolled back.
#[derive(Debug)]
pub struct StagedPlacement {
    id: u64,
    dirs: BTreeMap<u32, String>,
}

impl StagedPlacement {
    pub fn dirs(&self) -> &BTreeMap<u32, String> {
        &self.dirs
    }
}

/// Owns the mapping from app rule priority to its leaf cgroup and knows which
/// cgroups could not be removed yet because they still contain processes.
pub struct AppPlacement {
    cgroups: CgroupManager,
    /// rule priority -> leaf cgroup directory name
    dirs: BTreeMap<u32, String>,
    staged: BTreeMap<u64, BTreeMap<u32, String>>,
    next_stage_id: u64,
    pending_cleanup: BTreeSet<String>,
}

impl AppPlacement {
    pub fn new(cgroups: CgroupManager) -> Self {
        Self {
            cgroups,
            dirs: BTreeMap::new(),
            staged: BTreeMap::new(),
            next_stage_id: 0,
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

    /// Stage the leaf cgroups for `policy` without changing the committed
    /// mapping. Created cgroups are tracked by this stage and stay on disk
    /// until [`commit`](Self::commit) or [`rollback`](Self::rollback).
    pub fn prepare(&mut self, policy: &Policy) -> Result<StagedPlacement, String> {
        self.prepare_with(policy, check_cgroup_v2)
    }

    fn prepare_with(
        &mut self,
        policy: &Policy,
        check_v2: impl FnOnce() -> Result<(), String>,
    ) -> Result<StagedPlacement, String> {
        let names = self.names_for(policy);
        if names.is_empty() {
            let id = self.next_stage_id;
            self.next_stage_id = self.next_stage_id.wrapping_add(1);
            let dirs = BTreeMap::new();
            self.staged.insert(id, dirs.clone());
            return Ok(StagedPlacement { id, dirs });
        }
        // Fail before creating anything when the hierarchy is unavailable so
        // the committed placement stays intact.
        check_v2()?;
        let mut dirs = BTreeMap::new();
        let mut created = Vec::new();
        for (priority, name) in &names {
            let existed = self.cgroups.rule_cgroup_exists(name);
            if let Err(error) = self.cgroups.create_rule_cgroup(name) {
                tracing::warn!(cgroup = %name, "failed to create cgroup: {error}");
                self.remove_unreferenced(created);
                return Err(error);
            }
            if !existed {
                created.push(name.clone());
            }
            dirs.insert(*priority, name.clone());
        }
        let id = self.next_stage_id;
        self.next_stage_id = self.next_stage_id.wrapping_add(1);
        self.staged.insert(id, dirs.clone());
        Ok(StagedPlacement { id, dirs })
    }

    /// Make `stage` the committed placement and remove replaced cgroups that
    /// no active stage references anymore.
    pub fn commit(&mut self, stage: StagedPlacement) {
        let Some(stored_dirs) = self.staged.remove(&stage.id) else {
            return;
        };
        let old = std::mem::replace(&mut self.dirs, stored_dirs);
        self.remove_unreferenced(old.into_values());
    }

    /// Discard a stage and remove cgroups created only for it and still
    /// unreferenced. Committed cgroups and other active stages are untouched.
    pub fn rollback(&mut self, stage: StagedPlacement) {
        let Some(stage_dirs) = self.staged.remove(&stage.id) else {
            return;
        };
        self.remove_unreferenced(stage_dirs.into_values());
    }

    /// Names referenced by the committed mapping or any active stage.
    fn referenced_names(&self) -> BTreeSet<String> {
        let mut keep: BTreeSet<String> = self.dirs.values().cloned().collect();
        for dirs in self.staged.values() {
            keep.extend(dirs.values().cloned());
        }
        keep
    }

    /// Remove cgroups no longer referenced by the committed mapping or any
    /// active stage. Busy or failing removals are remembered for retry.
    fn remove_unreferenced(&mut self, names: impl IntoIterator<Item = String>) {
        let keep = self.referenced_names();
        let stale: Vec<String> = names
            .into_iter()
            .filter(|name| !keep.contains(name))
            .collect();
        let mut warnings = Vec::new();
        self.remove_stale(&stale, &mut warnings);
        self.retry_pending_cleanup();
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
        let keep = self.referenced_names();
        let pending = std::mem::take(&mut self.pending_cleanup);
        for name in pending {
            if keep.contains(&name) {
                // A later policy or active stage re-created this name; leave
                // its directory alone and stop treating it as pending.
                continue;
            }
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
        // Duplicate matchers can map several priorities to one leaf; make each
        // removal, warning and pending entry happen exactly once.
        let stale: BTreeSet<String> = stale.iter().cloned().collect();
        for name in stale {
            match self.cgroups.remove(&name) {
                Ok(RemoveOutcome::Removed) => {
                    self.pending_cleanup.remove(&name);
                }
                Ok(RemoveOutcome::Busy) => {
                    tracing::warn!(
                        cgroup = %name,
                        "failed to remove unused cgroup because it is still busy; will retry"
                    );
                    self.pending_cleanup.insert(name);
                }
                Err(error) => {
                    tracing::warn!(cgroup = %name, "failed to remove unused cgroup: {error}");
                    warnings.push(error);
                    self.pending_cleanup.insert(name);
                }
            }
        }
    }
}

/// Priority -> leaf cgroup name for every enabled app rule in `policy`.
/// Rules with the same matcher share one stable leaf. Shared by `sync`,
/// `join`, and startup residual cleanup.
fn names_for_policy(policy: &Policy) -> BTreeMap<u32, String> {
    let mut names = BTreeMap::new();
    for rule in policy.compiled_rules() {
        if let CompiledMatch::App(matcher) = &rule.matcher {
            names.insert(rule.priority, rule_cgroup_name(matcher));
        }
    }
    names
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
        let first = rule_cgroup_name(&matcher);
        let second = rule_cgroup_name(&AppPattern::Name("curl".into()));
        assert_eq!(first, second);
        assert!(first.starts_with("app_name_"), "{first}");
        assert_eq!(first.len(), "app_name_".len() + 16, "{first}");
        assert!(!first.contains("_p"), "{first}");

        // Names must not embed a per-session generation like `g{millis}`; the
        // only non-prefix characters are the lowercase hex hash.
        assert!(!first.contains('g'), "{first}");
        assert!(
            rule_cgroup_name(&AppPattern::Path("/usr/bin/curl".into())).starts_with("app_path_")
        );
        assert!(
            rule_cgroup_name(&AppPattern::Flatpak("org.mozilla.firefox".into()))
                .starts_with("app_flatpak_")
        );
        // The hash is FNV-1a rather than a per-version DefaultHasher.
        assert_eq!(rule_cgroup_name(&matcher), "app_name_3d776f1f7150f514");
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
    fn duplicate_matchers_share_one_base_cgroup_name() {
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
        assert_eq!(first, second);
        assert_eq!(first, rule_cgroup_name(&AppPattern::Name("curl".into())));
        assert!(root.join(&first).is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_matcher_add_and_remove_keep_existing_cgroup() {
        let root = temp_root("duplicate-lifetime");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let initial = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        placement.sync(&initial).unwrap();
        let name = placement.dirs().get(&10).cloned().unwrap();

        // A marker file makes the leaf look busy; adding or removing duplicate
        // rules must not migrate an existing process to another cgroup.
        let marker = root.join(&name).join("marker");
        fs::write(&marker, "busy").unwrap();

        let duplicates = Policy::new(&[
            app_rule("curl", RuleAction::Direct, 5),
            app_rule("curl", RuleAction::Vpn, 10),
            app_rule("curl", RuleAction::Vpn, 20),
        ])
        .unwrap();
        placement.sync(&duplicates).unwrap();
        for priority in [5, 10, 20] {
            assert_eq!(placement.dirs().get(&priority), Some(&name));
        }
        assert!(root.join(&name).is_dir());
        assert!(!placement.pending_cleanup().contains(&name));

        let only_last = Policy::new(&[app_rule("curl", RuleAction::Vpn, 20)]).unwrap();
        placement.sync(&only_last).unwrap();
        assert_eq!(placement.dirs().get(&20), Some(&name));
        assert!(root.join(&name).is_dir());
        assert!(placement.pending_cleanup().is_empty());

        fs::remove_file(&marker).unwrap();
        let action = placement
            .join(&only_last, 4242, "/usr/bin/curl", None)
            .unwrap();
        assert_eq!(action, Some(RuleAction::Vpn));
        let procs = root.join(&name).join("cgroup.procs");
        assert_eq!(fs::read_to_string(&procs).unwrap(), "4242\n");
        fs::remove_file(&procs).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pending_referenced_by_committed_rule_survives_retry() {
        let root = temp_root("pending-committed");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        placement.sync(&policy).unwrap();
        let name = placement.dirs().get(&10).cloned().unwrap();

        let marker = root.join(&name).join("marker");
        fs::write(&marker, "busy").unwrap();
        placement.sync(&Policy::default()).unwrap();
        assert_eq!(placement.pending_cleanup(), vec![name.clone()]);

        fs::remove_file(&marker).unwrap();
        placement.sync(&policy).unwrap();
        assert!(placement.retry_pending_cleanup().is_empty());
        assert_eq!(placement.dirs().get(&10), Some(&name));
        assert!(root.join(&name).is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pending_referenced_by_staged_rule_survives_retry() {
        let root = temp_root("pending-staged");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        placement.sync(&policy).unwrap();
        let name = placement.dirs().get(&10).cloned().unwrap();

        let marker = root.join(&name).join("marker");
        fs::write(&marker, "busy").unwrap();
        placement.sync(&Policy::default()).unwrap();
        assert_eq!(placement.pending_cleanup(), vec![name.clone()]);
        fs::remove_file(&marker).unwrap();

        let stage = placement.prepare_with(&policy, || Ok(())).unwrap();
        assert_eq!(stage.dirs().get(&10), Some(&name));
        assert!(placement.retry_pending_cleanup().is_empty());
        assert!(root.join(&name).is_dir());

        placement.rollback(stage);
        assert!(!root.join(&name).exists());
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

    #[test]
    fn prepare_keeps_committed_dirs_and_creates_staged_cgroups() {
        let root = temp_root("prepare");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let old = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        let stage = placement.prepare_with(&old, || Ok(())).unwrap();
        placement.commit(stage);
        let committed = placement.dirs().clone();
        let old_name = committed.get(&10).unwrap().clone();

        let new = Policy::new(&[app_rule("wget", RuleAction::Vpn, 20)]).unwrap();
        let staged = placement.prepare_with(&new, || Ok(())).unwrap();
        assert_eq!(placement.dirs(), &committed);
        let new_name = staged.dirs().get(&20).unwrap().clone();
        assert_ne!(new_name, old_name);
        assert!(root.join(&old_name).is_dir());
        assert!(root.join(&new_name).is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_removes_only_the_staged_cgroups() {
        let root = temp_root("rollback");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let old = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        let stage = placement.prepare_with(&old, || Ok(())).unwrap();
        placement.commit(stage);
        let committed = placement.dirs().clone();
        let old_name = committed.get(&10).unwrap().clone();

        let first = placement
            .prepare_with(
                &Policy::new(&[app_rule("wget", RuleAction::Vpn, 20)]).unwrap(),
                || Ok(()),
            )
            .unwrap();
        let second = placement
            .prepare_with(
                &Policy::new(&[app_rule("firefox", RuleAction::Vpn, 30)]).unwrap(),
                || Ok(()),
            )
            .unwrap();
        let first_name = first.dirs().get(&20).unwrap().clone();
        let second_name = second.dirs().get(&30).unwrap().clone();

        placement.rollback(first);
        assert!(!root.join(&first_name).exists());
        assert!(root.join(&old_name).is_dir());
        assert!(root.join(&second_name).is_dir());
        assert_eq!(placement.dirs(), &committed);

        placement.rollback(second);
        assert!(!root.join(&second_name).exists());
        assert!(root.join(&old_name).is_dir());
        assert_eq!(placement.dirs(), &committed);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn commit_replaces_committed_dirs_and_removes_old_cgroups() {
        let root = temp_root("commit");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let old = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        let stage = placement.prepare_with(&old, || Ok(())).unwrap();
        placement.commit(stage);
        let old_name = placement.dirs().get(&10).unwrap().clone();

        let new = Policy::new(&[app_rule("wget", RuleAction::Vpn, 20)]).unwrap();
        let staged = placement.prepare_with(&new, || Ok(())).unwrap();
        let new_name = staged.dirs().get(&20).unwrap().clone();
        placement.commit(staged);
        assert_eq!(placement.dirs().get(&20), Some(&new_name));
        assert!(!placement.dirs().contains_key(&10));
        assert!(!root.join(&old_name).exists());
        assert!(root.join(&new_name).is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn overlapping_stages_keep_shared_cgroups_until_the_last_resolves() {
        let root = temp_root("overlap");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let old = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        let stage = placement.prepare_with(&old, || Ok(())).unwrap();
        placement.commit(stage);
        let committed = placement.dirs().clone();
        let old_name = committed.get(&10).unwrap().clone();

        let wget = Policy::new(&[app_rule("wget", RuleAction::Vpn, 20)]).unwrap();
        let wget_firefox = Policy::new(&[
            app_rule("wget", RuleAction::Vpn, 20),
            app_rule("firefox", RuleAction::Vpn, 30),
        ])
        .unwrap();
        let first = placement.prepare_with(&wget, || Ok(())).unwrap();
        let wget_name = first.dirs().get(&20).unwrap().clone();
        let second = placement.prepare_with(&wget_firefox, || Ok(())).unwrap();
        let firefox_name = second.dirs().get(&30).unwrap().clone();
        assert_eq!(second.dirs().get(&20), Some(&wget_name));

        placement.rollback(first);
        assert!(root.join(&wget_name).is_dir());
        assert!(root.join(&firefox_name).is_dir());
        assert!(root.join(&old_name).is_dir());

        placement.rollback(second);
        assert!(!root.join(&wget_name).exists());
        assert!(!root.join(&firefox_name).exists());
        assert!(root.join(&old_name).is_dir());
        assert_eq!(placement.dirs(), &committed);

        // The same overlap resolved by committing the later stage keeps the
        // shared cgroup as part of the new committed mapping.
        let first = placement.prepare_with(&wget, || Ok(())).unwrap();
        let second = placement.prepare_with(&wget_firefox, || Ok(())).unwrap();
        placement.rollback(first);
        assert!(root.join(&wget_name).is_dir());
        placement.commit(second);
        assert_eq!(placement.dirs().get(&20), Some(&wget_name));
        assert_eq!(placement.dirs().get(&30), Some(&firefox_name));
        assert!(root.join(&wget_name).is_dir());
        assert!(root.join(&firefox_name).is_dir());
        assert!(!root.join(&old_name).exists());

        let empty = placement
            .prepare_with(&Policy::default(), || Ok(()))
            .unwrap();
        placement.commit(empty);
        assert!(!root.join(&wget_name).exists());
        assert!(!root.join(&firefox_name).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prepare_without_cgroup_v2_leaves_committed_state_unchanged() {
        let root = temp_root("prepare-no-v2");
        let mut placement = AppPlacement::new(CgroupManager::with_root(root.clone()));
        let old = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10)]).unwrap();
        let stage = placement.prepare_with(&old, || Ok(())).unwrap();
        placement.commit(stage);
        let committed = placement.dirs().clone();
        let old_name = committed.get(&10).unwrap().clone();

        let new = Policy::new(&[app_rule("wget", RuleAction::Vpn, 20)]).unwrap();
        let new_name = names_for_policy(&new).get(&20).unwrap().clone();
        let error = placement
            .prepare_with(&new, || Err("cgroup v2 unavailable".into()))
            .unwrap_err();
        assert!(error.contains("cgroup v2"), "{error}");
        assert_eq!(placement.dirs(), &committed);
        assert!(root.join(&old_name).is_dir());
        assert!(!root.join(&new_name).exists());

        let stage = placement
            .prepare_with(&Policy::default(), || {
                panic!("a policy without app rules must not check cgroup v2")
            })
            .unwrap();
        assert!(stage.dirs().is_empty());
        assert_eq!(placement.dirs(), &committed);
        assert!(root.join(&old_name).is_dir());
        placement.rollback(stage);
        assert!(root.join(&old_name).is_dir());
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
