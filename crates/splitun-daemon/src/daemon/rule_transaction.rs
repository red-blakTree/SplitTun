//! Transaction boundary for rule updates: placement staging, store writes,
//! and committing the applied generation only after the session accepts it.

use std::sync::Arc;

use splitun_protocol::{Response, Rule};
use tokio::sync::oneshot;

use crate::placement::{AppPlacement, StagedPlacement};
use crate::policy::Policy;
use crate::store::Store;
use crate::vpn::VpnSession;

pub(super) struct RuleApplyJob {
    pub(super) session_id: u64,
    pub(super) version: u64,
    pub(super) session: Arc<dyn VpnSession>,
    pub(super) rules: Vec<Rule>,
    pub(super) policy: Policy,
    pub(super) stage: StagedPlacement,
    pub(super) reply: oneshot::Sender<Response>,
}

pub(super) struct PreparedRuleUpdate {
    pub(super) version: u64,
    pub(super) rules: Vec<Rule>,
    pub(super) policy: Policy,
    pub(super) stage: StagedPlacement,
}

pub(super) enum PrepareError {
    Placement(String),
    Store(String),
}

/// Tracks the rules/policy generation that is committed and applied, and
/// prepares updates without exposing them until they are accepted.
pub(super) struct RuleTransaction {
    rules: Vec<Rule>,
    policy: Policy,
    rule_version: u64,
    applied_rule_version: u64,
}

impl RuleTransaction {
    pub(super) fn new(rules: Vec<Rule>, policy: Policy) -> Self {
        Self {
            rules,
            policy,
            rule_version: 0,
            applied_rule_version: 0,
        }
    }

    pub(super) fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub(super) fn policy(&self) -> &Policy {
        &self.policy
    }

    pub(super) fn rule_version(&self) -> u64 {
        self.rule_version
    }

    /// Stage placement and persist the next rule generation without changing
    /// the committed transaction state.
    pub(super) fn prepare(
        &self,
        rules: Vec<Rule>,
        policy: Policy,
        store: &mut Store,
        placement: &mut AppPlacement,
    ) -> Result<PreparedRuleUpdate, PrepareError> {
        let stage = placement
            .prepare(&policy)
            .map_err(PrepareError::Placement)?;
        let version = self.rule_version.wrapping_add(1);
        if let Err(error) = store.set_rules(rules.clone()) {
            placement.rollback(stage);
            return Err(PrepareError::Store(error));
        }
        Ok(PreparedRuleUpdate {
            version,
            rules,
            policy,
            stage,
        })
    }

    /// Record that `version` is now the latest requested rule generation.
    pub(super) fn accept_queued(&mut self, version: u64) {
        self.rule_version = version;
    }

    /// Commit a prepared update immediately when no session is applying it.
    pub(super) fn commit_idle(
        &mut self,
        prepared: PreparedRuleUpdate,
        placement: &mut AppPlacement,
    ) {
        let PreparedRuleUpdate {
            version,
            rules,
            policy,
            stage,
        } = prepared;
        placement.commit(stage);
        self.rules = rules;
        self.policy = policy;
        self.rule_version = version;
        self.applied_rule_version = version;
    }

    /// Commit an update that the session applied successfully. Older
    /// generations than the last applied one are discarded.
    pub(super) fn commit_applied(
        &mut self,
        version: u64,
        rules: Vec<Rule>,
        policy: Policy,
        stage: StagedPlacement,
        store: &mut Store,
        placement: &mut AppPlacement,
    ) {
        if version < self.applied_rule_version {
            placement.rollback(stage);
            return;
        }
        placement.commit(stage);
        self.rules = rules;
        self.policy = policy;
        self.applied_rule_version = version;
        // The new rules were persisted before the apply started. Write them
        // back on success so a later snapshot cannot leave the store behind
        // the running state. Only the latest requested update may write; an
        // older success must not clobber a newer update that is still queued.
        if version == self.rule_version
            && let Err(error) = store.set_rules(self.rules.clone())
        {
            tracing::warn!("failed to persist rules after apply: {error}");
        }
    }

    /// Roll back a failed apply. The saved snapshot is restored only while
    /// this update is still the latest requested one; a newer update owns the
    /// store and must not be reverted by this older job's failure.
    pub(super) fn rollback_failed(
        &mut self,
        version: u64,
        stage: StagedPlacement,
        store: &mut Store,
        placement: &mut AppPlacement,
    ) {
        placement.rollback(stage);
        if version == self.rule_version
            && let Err(restore_error) = store.set_rules(self.rules.clone())
        {
            tracing::warn!("failed to restore saved rules after apply error: {restore_error}");
        }
    }

    /// Roll back an update that never reached the apply worker.
    pub(super) fn rollback_unsubmitted(
        &self,
        stage: StagedPlacement,
        store: &mut Store,
        placement: &mut AppPlacement,
    ) {
        placement.rollback(stage);
        if let Err(restore_error) = store.set_rules(self.rules.clone()) {
            tracing::warn!("failed to restore saved rules after queue error: {restore_error}");
        }
    }
}
