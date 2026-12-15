//! Real-time kill-switch coordinator bridging GuardPort `/v1/revocations`,
//! Mode 2 AIFM active Job/Pod execution, and Egress `connect-permits`.
//!
//! Every revocation is strictly scoped by `tenant_id` so one tenant can never
//! disrupt another tenant's workers, evaluations, or egress channels.

use crate::control::egress_decision::EgressBindingV1;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{Arc, RwLock},
};
use uuid::Uuid;

/// Revocation scope enforced by the live kill-switch coordinator.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KillSwitchScope {
    /// Revoke one mission (and any bound worker/pod/session egress permits).
    Mission { tenant_id: String, mission_id: Uuid },
    /// Revoke a GuardPort subject key globally within the tenant (e.g. `agent:...`, `principal:...`, `invocation:...`).
    Subject {
        tenant_id: String,
        subject_kind: String,
        subject_key: String,
    },
    /// Revoke a GuardPort subject key strictly within one `(tenant_id, project_id)` scope.
    /// Never escalates to tenant-wide or cross-project revocation.
    ProjectSubject {
        tenant_id: String,
        project_id: String,
        subject_kind: String,
        subject_key: String,
    },
    /// Revoke an entire tenant's active missions, evaluations, and egress permits.
    Tenant { tenant_id: String },
    /// Revoke all ephemeral runs, persistent workspaces, UI proxy sessions/WebSockets,
    /// and GuardPort actions bound to one `(tenant_id, data_workspace_id)` without
    /// disrupting sibling data workspaces of the same tenant (`ovpt.workspaces.v1`).
    DataWorkspace {
        tenant_id: String,
        data_workspace_id: Uuid,
    },
    /// Revoke a specific egress session/worker pair (e.g., on Pod 1 destruction).
    WorkerEgress {
        tenant_id: String,
        session_id: String,
        worker_id: String,
    },
}

impl KillSwitchScope {
    pub fn tenant_id(&self) -> &str {
        match self {
            Self::Mission { tenant_id, .. }
            | Self::Subject { tenant_id, .. }
            | Self::ProjectSubject { tenant_id, .. }
            | Self::Tenant { tenant_id }
            | Self::DataWorkspace { tenant_id, .. }
            | Self::WorkerEgress { tenant_id, .. } => tenant_id,
        }
    }

    pub fn data_workspace_id(&self) -> Option<Uuid> {
        match self {
            Self::DataWorkspace {
                data_workspace_id, ..
            } => Some(*data_workspace_id),
            _ => None,
        }
    }
}

/// Immutable kill-switch activation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillSwitchRecord {
    pub revocation_id: String,
    pub scope: KillSwitchScope,
    pub reason: String,
    pub actor_id: String,
    pub revoked_at_ms: i64,
}

/// Live egress connect-permit tracked for immediate revocation on kill-switch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedEgressPermit {
    pub tenant_id: String,
    pub permit_id: String,
    pub decision_id: String,
    pub session_id: String,
    pub worker_id: String,
    pub attempt_id: String,
    pub revoked: bool,
    pub revocation_id: Option<String>,
}

/// Summary returned when activating a kill-switch scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KillSwitchActivationSummary {
    pub revoked_permit_ids: Vec<String>,
    pub revoked_session_ids: Vec<String>,
    pub revoked_worker_ids: Vec<String>,
}

/// Optional callback invoked synchronously when a kill-switch revokes a scope
/// (e.g. to notify an egress proxy or broker channel to close active sockets).
pub type KillSwitchCallback = Arc<dyn Fn(&KillSwitchRecord, &[String]) + Send + Sync>;

#[derive(Default)]
struct KillSwitchState {
    revoked_tenants: HashMap<String, KillSwitchRecord>,
    revoked_data_workspaces: HashMap<(String, Uuid), KillSwitchRecord>,
    revoked_missions: HashMap<(String, Uuid), KillSwitchRecord>,
    revoked_subjects: HashMap<(String, String), KillSwitchRecord>,
    /// Project-scoped subject revocations keyed by `(tenant_id, project_id, subject_key)`.
    revoked_project_subjects: HashMap<(String, String, String), KillSwitchRecord>,
    revoked_egress_sessions: HashMap<(String, String), KillSwitchRecord>,
    revoked_egress_workers: HashMap<(String, String), KillSwitchRecord>,
    revoked_egress_attempts: HashMap<(String, String), KillSwitchRecord>,
    /// Correlations registered when an AIFM mission observes a Pod / starts egress.
    mission_bindings: HashMap<(String, Uuid), MissionEgressBindings>,
    /// Active connect-permits indexed by `(tenant_id, permit_id)`.
    active_permits: HashMap<(String, String), TrackedEgressPermit>,
    callbacks: Vec<KillSwitchCallback>,
}

#[derive(Clone, Debug, Default)]
struct MissionEgressBindings {
    session_ids: HashSet<String>,
    worker_ids: HashSet<String>,
    attempt_ids: HashSet<String>,
}

/// Thread-safe, tenant-isolated live kill-switch coordinator shared across
/// GuardPort `/v1/*`, AIFM Mode 2 `/api/v1/installations/*`, and Egress `/api/v1/egress/*`.
#[derive(Clone)]
pub struct KillSwitchCoordinator {
    inner: Arc<RwLock<KillSwitchState>>,
    events: tokio::sync::broadcast::Sender<(KillSwitchRecord, Vec<String>)>,
}

impl Default for KillSwitchCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for KillSwitchCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KillSwitchCoordinator")
            .finish_non_exhaustive()
    }
}

impl KillSwitchCoordinator {
    pub fn new() -> Self {
        let (events, _) = tokio::sync::broadcast::channel(256);
        Self {
            inner: Arc::new(RwLock::new(KillSwitchState::default())),
            events,
        }
    }

    /// Subscribe to real-time push notifications of every kill-switch activation
    /// `(record, revoked_permit_ids)` for live egress proxies and stream consumers.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<(KillSwitchRecord, Vec<String>)> {
        self.events.subscribe()
    }

    /// Register a callback invoked whenever a kill-switch fires (receives the
    /// revocation record and the list of immediately revoked permit IDs).
    pub fn register_callback(&self, callback: KillSwitchCallback) {
        if let Ok(mut state) = self.inner.write() {
            state.callbacks.push(callback);
        }
    }

    /// Associate a mission with its live session, worker/pod, or attempt identifiers
    /// so revoking by `mission_id` immediately revokes all related egress permits.
    pub fn bind_mission_egress(
        &self,
        tenant_id: &str,
        mission_id: Uuid,
        session_id: Option<&str>,
        worker_id: Option<&str>,
        attempt_id: Option<&str>,
    ) {
        let Ok(mut state) = self.inner.write() else {
            return;
        };
        let entry = state
            .mission_bindings
            .entry((tenant_id.to_owned(), mission_id))
            .or_default();
        // Always include the mission_id string itself as a correlated session/worker key.
        let mission_str = mission_id.to_string();
        entry.session_ids.insert(mission_str.clone());
        entry.worker_ids.insert(mission_str);
        if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
            entry.session_ids.insert(sid.to_owned());
        }
        if let Some(wid) = worker_id.filter(|s| !s.is_empty()) {
            entry.worker_ids.insert(wid.to_owned());
        }
        if let Some(aid) = attempt_id.filter(|s| !s.is_empty()) {
            entry.attempt_ids.insert(aid.to_owned());
        }

        // If the mission was ALREADY revoked before this binding arrived, propagate
        // immediately so late bindings can never escape revocation.
        if let Some(existing) = state
            .revoked_missions
            .get(&(tenant_id.to_owned(), mission_id))
            .cloned()
        {
            if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
                state
                    .revoked_egress_sessions
                    .entry((tenant_id.to_owned(), sid.to_owned()))
                    .or_insert_with(|| existing.clone());
            }
            if let Some(wid) = worker_id.filter(|s| !s.is_empty()) {
                state
                    .revoked_egress_workers
                    .entry((tenant_id.to_owned(), wid.to_owned()))
                    .or_insert_with(|| existing.clone());
            }
            if let Some(aid) = attempt_id.filter(|s| !s.is_empty()) {
                state
                    .revoked_egress_attempts
                    .entry((tenant_id.to_owned(), aid.to_owned()))
                    .or_insert(existing);
            }
        }
    }

    /// Track an active issued egress `connect-permit` so a subsequent kill-switch
    /// marks it revoked immediately and notifies callbacks.
    pub fn track_active_egress_permit(
        &self,
        tenant_id: &str,
        binding: &EgressBindingV1,
        permit_id: &str,
        decision_id: &str,
    ) {
        let _ = self.track_active_egress_permit_checked(tenant_id, binding, permit_id, decision_id);
    }

    /// Track an active issued egress `connect-permit` and return `true` if a
    /// revocation raced while the permit was being committed (in which case
    /// callbacks are immediately notified for this permit and the caller must
    /// refuse with `403 egress_revoked`).
    pub fn track_active_egress_permit_checked(
        &self,
        tenant_id: &str,
        binding: &EgressBindingV1,
        permit_id: &str,
        decision_id: &str,
    ) -> bool {
        let (raced_record, callbacks) = {
            let Ok(mut state) = self.inner.write() else {
                // Poisoned lock -> fail closed!
                return true;
            };
            let key = (tenant_id.to_owned(), permit_id.to_owned());
            let already_revoked = Self::lookup_egress_revocation_locked(
                &state,
                tenant_id,
                &binding.session_id,
                &binding.worker_id,
                Some(&binding.attempt_id),
            );
            state.active_permits.insert(
                key,
                TrackedEgressPermit {
                    tenant_id: tenant_id.to_owned(),
                    permit_id: permit_id.to_owned(),
                    decision_id: decision_id.to_owned(),
                    session_id: binding.session_id.clone(),
                    worker_id: binding.worker_id.clone(),
                    attempt_id: binding.attempt_id.clone(),
                    revoked: already_revoked.is_some(),
                    revocation_id: already_revoked.as_ref().map(|r| r.revocation_id.clone()),
                },
            );
            let cbs = if already_revoked.is_some() {
                state.callbacks.clone()
            } else {
                Vec::new()
            };
            (already_revoked, cbs)
        };
        if let Some(rec) = raced_record {
            let permit_list = [permit_id.to_owned()];
            for cb in callbacks {
                cb(&rec, &permit_list);
            }
            return true;
        }
        false
    }

    /// Activate the kill-switch for `record.scope`, immediately revoking any matching
    /// active egress `connect-permits` and invoking registered callbacks.
    pub fn activate(&self, record: KillSwitchRecord) -> KillSwitchActivationSummary {
        let (summary, callbacks) = {
            let Ok(mut state) = self.inner.write() else {
                return KillSwitchActivationSummary::default();
            };
            let mut summary = KillSwitchActivationSummary::default();
            let tenant = record.scope.tenant_id().to_owned();

            match &record.scope {
                KillSwitchScope::Tenant { tenant_id } => {
                    state
                        .revoked_tenants
                        .insert(tenant_id.clone(), record.clone());
                    state.revoked_subjects.insert(
                        (tenant_id.clone(), format!("tenant:{tenant_id}")),
                        record.clone(),
                    );
                }
                KillSwitchScope::DataWorkspace {
                    tenant_id,
                    data_workspace_id,
                } => {
                    state
                        .revoked_data_workspaces
                        .insert((tenant_id.clone(), *data_workspace_id), record.clone());
                    state.revoked_subjects.insert(
                        (
                            tenant_id.clone(),
                            format!("data_workspace:{data_workspace_id}"),
                        ),
                        record.clone(),
                    );
                }
                KillSwitchScope::Mission {
                    tenant_id,
                    mission_id,
                } => {
                    let mission_str = mission_id.to_string();
                    state
                        .revoked_missions
                        .insert((tenant_id.clone(), *mission_id), record.clone());
                    state.revoked_subjects.insert(
                        (tenant_id.clone(), format!("mission:{mission_str}")),
                        record.clone(),
                    );
                    state
                        .revoked_egress_sessions
                        .insert((tenant_id.clone(), mission_str.clone()), record.clone());
                    state
                        .revoked_egress_workers
                        .insert((tenant_id.clone(), mission_str.clone()), record.clone());
                    summary.revoked_session_ids.push(mission_str.clone());
                    summary.revoked_worker_ids.push(mission_str);

                    if let Some(bindings) = state
                        .mission_bindings
                        .get(&(tenant_id.clone(), *mission_id))
                        .cloned()
                    {
                        for sid in bindings.session_ids {
                            state
                                .revoked_egress_sessions
                                .insert((tenant_id.clone(), sid.clone()), record.clone());
                            summary.revoked_session_ids.push(sid);
                        }
                        for wid in bindings.worker_ids {
                            state
                                .revoked_egress_workers
                                .insert((tenant_id.clone(), wid.clone()), record.clone());
                            summary.revoked_worker_ids.push(wid);
                        }
                        for aid in bindings.attempt_ids {
                            state
                                .revoked_egress_attempts
                                .insert((tenant_id.clone(), aid), record.clone());
                        }
                    }
                }
                KillSwitchScope::Subject {
                    tenant_id,
                    subject_kind,
                    subject_key,
                } => {
                    state
                        .revoked_subjects
                        .insert((tenant_id.clone(), subject_key.clone()), record.clone());
                    if let Some((_, raw_id)) = subject_key.split_once(':')
                        && !raw_id.is_empty()
                    {
                        match subject_kind.as_str() {
                            "mission" => {
                                if let Ok(mid) = Uuid::parse_str(raw_id) {
                                    state
                                        .revoked_missions
                                        .insert((tenant_id.clone(), mid), record.clone());
                                    if let Some(bindings) = state
                                        .mission_bindings
                                        .get(&(tenant_id.clone(), mid))
                                        .cloned()
                                    {
                                        for sid in bindings.session_ids {
                                            state.revoked_egress_sessions.insert(
                                                (tenant_id.clone(), sid.clone()),
                                                record.clone(),
                                            );
                                            summary.revoked_session_ids.push(sid);
                                        }
                                        for wid in bindings.worker_ids {
                                            state.revoked_egress_workers.insert(
                                                (tenant_id.clone(), wid.clone()),
                                                record.clone(),
                                            );
                                            summary.revoked_worker_ids.push(wid);
                                        }
                                        for aid in bindings.attempt_ids {
                                            state
                                                .revoked_egress_attempts
                                                .insert((tenant_id.clone(), aid), record.clone());
                                        }
                                    }
                                }
                                state
                                    .revoked_egress_sessions
                                    .insert((tenant_id.clone(), raw_id.to_owned()), record.clone());
                                state
                                    .revoked_egress_workers
                                    .insert((tenant_id.clone(), raw_id.to_owned()), record.clone());
                                summary.revoked_session_ids.push(raw_id.to_owned());
                                summary.revoked_worker_ids.push(raw_id.to_owned());
                            }
                            "tenant" if raw_id == tenant_id => {
                                state
                                    .revoked_tenants
                                    .insert(tenant_id.clone(), record.clone());
                            }
                            "agent" | "invocation" | "replay_worker" => {
                                state
                                    .revoked_egress_sessions
                                    .insert((tenant_id.clone(), raw_id.to_owned()), record.clone());
                                state
                                    .revoked_egress_workers
                                    .insert((tenant_id.clone(), raw_id.to_owned()), record.clone());
                                summary.revoked_session_ids.push(raw_id.to_owned());
                                summary.revoked_worker_ids.push(raw_id.to_owned());
                            }
                            _ => {}
                        }
                    }
                }
                KillSwitchScope::ProjectSubject {
                    tenant_id,
                    project_id,
                    subject_key,
                    ..
                } => {
                    // Strictly project-scoped: never escalates to tenant-wide revocation
                    // or unrelated projects.
                    state.revoked_project_subjects.insert(
                        (tenant_id.clone(), project_id.clone(), subject_key.clone()),
                        record.clone(),
                    );
                }
                KillSwitchScope::WorkerEgress {
                    tenant_id,
                    session_id,
                    worker_id,
                } => {
                    if !session_id.is_empty() {
                        state
                            .revoked_egress_sessions
                            .insert((tenant_id.clone(), session_id.clone()), record.clone());
                        summary.revoked_session_ids.push(session_id.clone());
                    }
                    if !worker_id.is_empty() {
                        state
                            .revoked_egress_workers
                            .insert((tenant_id.clone(), worker_id.clone()), record.clone());
                        summary.revoked_worker_ids.push(worker_id.clone());
                    }
                }
            }

            // Immediately mark every matching tracked active egress permit as revoked.
            let matching_keys: Vec<(String, String)> = state
                .active_permits
                .iter()
                .filter(|((p_tenant, _), permit)| {
                    if p_tenant != &tenant || permit.revoked {
                        return false;
                    }
                    Self::lookup_egress_revocation_locked(
                        &state,
                        p_tenant,
                        &permit.session_id,
                        &permit.worker_id,
                        Some(&permit.attempt_id),
                    )
                    .is_some()
                })
                .map(|(k, _)| k.clone())
                .collect();

            for key in matching_keys {
                if let Some(permit) = state.active_permits.get_mut(&key) {
                    permit.revoked = true;
                    permit.revocation_id = Some(record.revocation_id.clone());
                    summary.revoked_permit_ids.push(permit.permit_id.clone());
                }
            }

            summary.revoked_session_ids.sort();
            summary.revoked_session_ids.dedup();
            summary.revoked_worker_ids.sort();
            summary.revoked_worker_ids.dedup();
            summary.revoked_permit_ids.sort();
            summary.revoked_permit_ids.dedup();

            (summary, state.callbacks.clone())
        };

        for cb in callbacks {
            cb(&record, &summary.revoked_permit_ids);
        }
        let _ = self
            .events
            .send((record, summary.revoked_permit_ids.clone()));
        summary
    }

    fn poisoned_lock_record(tenant_id: &str) -> KillSwitchRecord {
        KillSwitchRecord {
            revocation_id: "kill_switch_lock_poisoned".to_owned(),
            scope: KillSwitchScope::Tenant {
                tenant_id: tenant_id.to_owned(),
            },
            reason: "kill_switch_lock_poisoned_fail_closed".to_owned(),
            actor_id: "system".to_owned(),
            revoked_at_ms: 0,
        }
    }

    /// Check if an entire tenant is revoked in the live kill-switch.
    /// Fails closed if the internal lock is poisoned.
    pub fn is_tenant_revoked(&self, tenant_id: &str) -> Option<KillSwitchRecord> {
        let Ok(state) = self.inner.read() else {
            return Some(Self::poisoned_lock_record(tenant_id));
        };
        state.revoked_tenants.get(tenant_id).cloned()
    }

    /// Check if a specific business data workspace (or its parent tenant) is revoked.
    /// Fails closed if the internal lock is poisoned.
    pub fn is_data_workspace_revoked(
        &self,
        tenant_id: &str,
        data_workspace_id: Uuid,
    ) -> Option<KillSwitchRecord> {
        let Ok(state) = self.inner.read() else {
            return Some(Self::poisoned_lock_record(tenant_id));
        };
        if let Some(rec) = state.revoked_tenants.get(tenant_id) {
            return Some(rec.clone());
        }
        state
            .revoked_data_workspaces
            .get(&(tenant_id.to_owned(), data_workspace_id))
            .cloned()
    }

    /// Check if a mission is revoked in the live kill-switch for `tenant_id`.
    /// Fails closed if the internal lock is poisoned.
    pub fn is_mission_revoked(
        &self,
        tenant_id: &str,
        mission_id: Uuid,
    ) -> Option<KillSwitchRecord> {
        let Ok(state) = self.inner.read() else {
            return Some(Self::poisoned_lock_record(tenant_id));
        };
        if let Some(rec) = state.revoked_tenants.get(tenant_id) {
            return Some(rec.clone());
        }
        state
            .revoked_missions
            .get(&(tenant_id.to_owned(), mission_id))
            .cloned()
    }

    /// Check if any of the subject keys (or the tenant itself) is revoked globally.
    /// Fails closed if the internal lock is poisoned.
    pub fn is_subject_revoked(
        &self,
        tenant_id: &str,
        subject_keys: &[String],
    ) -> Option<KillSwitchRecord> {
        self.is_subject_revoked_in_project(tenant_id, subject_keys, None)
    }

    /// Check if any of the subject keys (or the tenant itself) is revoked globally
    /// OR within the optional `project_id` scope. Fails closed on poisoned lock.
    pub fn is_subject_revoked_in_project(
        &self,
        tenant_id: &str,
        subject_keys: &[String],
        project_id: Option<&str>,
    ) -> Option<KillSwitchRecord> {
        let Ok(state) = self.inner.read() else {
            return Some(Self::poisoned_lock_record(tenant_id));
        };
        if let Some(rec) = state.revoked_tenants.get(tenant_id) {
            return Some(rec.clone());
        }
        for key in subject_keys {
            if let Some(rec) = state
                .revoked_subjects
                .get(&(tenant_id.to_owned(), key.clone()))
            {
                return Some(rec.clone());
            }
            if let Some(pid) = project_id
                && let Some(rec) = state.revoked_project_subjects.get(&(
                    tenant_id.to_owned(),
                    pid.to_owned(),
                    key.clone(),
                ))
            {
                return Some(rec.clone());
            }
            if let Some(raw_mid) = key.strip_prefix("mission:")
                && let Ok(mid) = Uuid::parse_str(raw_mid)
                && let Some(rec) = state.revoked_missions.get(&(tenant_id.to_owned(), mid))
            {
                return Some(rec.clone());
            }
        }
        None
    }

    /// Fail-closed egress check invoked before issuing a connect-permit, deciding,
    /// or renewing an egress channel.
    pub fn is_egress_revoked(
        &self,
        tenant_id: &str,
        session_id: &str,
        worker_id: &str,
        attempt_id: Option<&str>,
    ) -> bool {
        let Ok(state) = self.inner.read() else {
            // Poisoned lock -> fail closed!
            return true;
        };
        Self::lookup_egress_revocation_locked(&state, tenant_id, session_id, worker_id, attempt_id)
            .is_some()
    }

    /// Inspect whether a tracked egress `connect-permit` has been revoked.
    pub fn is_permit_revoked(&self, tenant_id: &str, permit_id: &str) -> bool {
        let Ok(state) = self.inner.read() else {
            return true;
        };
        if state.revoked_tenants.contains_key(tenant_id) {
            return true;
        }
        state
            .active_permits
            .get(&(tenant_id.to_owned(), permit_id.to_owned()))
            .is_some_and(|p| p.revoked)
    }

    /// Return a snapshot of all tracked permits for a tenant (for diagnostics & tests).
    pub fn tracked_permits_for_tenant(&self, tenant_id: &str) -> Vec<TrackedEgressPermit> {
        let Ok(state) = self.inner.read() else {
            return Vec::new();
        };
        state
            .active_permits
            .values()
            .filter(|p| p.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Snapshot every active kill-switch record currently enforced in memory
    /// across all scopes (optionally filtered to a single tenant).
    pub fn active_records(&self, tenant_filter: Option<&str>) -> Vec<KillSwitchRecord> {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut by_id: HashMap<String, KillSwitchRecord> = HashMap::new();
        for rec in state
            .revoked_tenants
            .values()
            .chain(state.revoked_data_workspaces.values())
            .chain(state.revoked_missions.values())
            .chain(state.revoked_subjects.values())
            .chain(state.revoked_project_subjects.values())
            .chain(state.revoked_egress_sessions.values())
            .chain(state.revoked_egress_workers.values())
            .chain(state.revoked_egress_attempts.values())
        {
            if tenant_filter.is_none_or(|t| rec.scope.tenant_id() == t) {
                by_id
                    .entry(rec.revocation_id.clone())
                    .or_insert_with(|| rec.clone());
            }
        }
        let mut records: Vec<KillSwitchRecord> = by_id.into_values().collect();
        records.sort_by(|a, b| {
            b.revoked_at_ms
                .cmp(&a.revoked_at_ms)
                .then_with(|| a.revocation_id.cmp(&b.revocation_id))
        });
        records
    }

    fn lookup_egress_revocation_locked(
        state: &KillSwitchState,
        tenant_id: &str,
        session_id: &str,
        worker_id: &str,
        attempt_id: Option<&str>,
    ) -> Option<KillSwitchRecord> {
        if let Some(rec) = state.revoked_tenants.get(tenant_id) {
            return Some(rec.clone());
        }
        if let Some(rec) = state
            .revoked_egress_sessions
            .get(&(tenant_id.to_owned(), session_id.to_owned()))
        {
            return Some(rec.clone());
        }
        if let Some(rec) = state
            .revoked_egress_workers
            .get(&(tenant_id.to_owned(), worker_id.to_owned()))
        {
            return Some(rec.clone());
        }
        if let Some(aid) = attempt_id
            && let Some(rec) = state
                .revoked_egress_attempts
                .get(&(tenant_id.to_owned(), aid.to_owned()))
        {
            return Some(rec.clone());
        }
        if let Ok(mid) = Uuid::parse_str(session_id)
            && let Some(rec) = state.revoked_missions.get(&(tenant_id.to_owned(), mid))
        {
            return Some(rec.clone());
        }
        if let Ok(mid) = Uuid::parse_str(worker_id)
            && let Some(rec) = state.revoked_missions.get(&(tenant_id.to_owned(), mid))
        {
            return Some(rec.clone());
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::ids::IdV1;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn mission_revocation_immediately_revokes_bound_egress_permits_and_isolates_tenants() {
        let ks = KillSwitchCoordinator::new();
        let mission_id = Uuid::new_v4();
        let callback_hits = Arc::new(AtomicUsize::new(0));
        let cb_counter = Arc::clone(&callback_hits);
        ks.register_callback(Arc::new(move |_rec, permits| {
            cb_counter.fetch_add(permits.len(), Ordering::SeqCst);
        }));

        ks.bind_mission_egress(
            "tenant-a",
            mission_id,
            Some("sess-a1"),
            Some("pod-uid-a1"),
            Some("attempt-a1"),
        );
        let binding_a = EgressBindingV1 {
            session_id: "sess-a1".into(),
            worker_id: "pod-uid-a1".into(),
            attempt_id: "attempt-a1".into(),
            channel_id: IdV1::random(),
            epoch: 1,
            context_digest: crate::egress::ids::DigestV1::of(b"fixture-a"),
        };
        let binding_b = EgressBindingV1 {
            session_id: "sess-a1".into(),
            worker_id: "pod-uid-a1".into(),
            attempt_id: "attempt-a1".into(),
            channel_id: IdV1::random(),
            epoch: 1,
            context_digest: crate::egress::ids::DigestV1::of(b"fixture-b"),
        };
        ks.track_active_egress_permit("tenant-a", &binding_a, "permit-a1", "dec-a1");
        ks.track_active_egress_permit("tenant-b", &binding_b, "permit-b1", "dec-b1");

        assert!(!ks.is_egress_revoked("tenant-a", "sess-a1", "pod-uid-a1", Some("attempt-a1")));
        assert!(!ks.is_permit_revoked("tenant-a", "permit-a1"));

        let summary = ks.activate(KillSwitchRecord {
            revocation_id: "rev-m1".into(),
            scope: KillSwitchScope::Mission {
                tenant_id: "tenant-a".into(),
                mission_id,
            },
            reason: "operator_kill".into(),
            actor_id: "op-1".into(),
            revoked_at_ms: 1_700_000_000_000,
        });

        assert_eq!(summary.revoked_permit_ids, vec!["permit-a1".to_owned()]);
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);
        assert!(ks.is_mission_revoked("tenant-a", mission_id).is_some());
        assert!(ks.is_egress_revoked("tenant-a", "sess-a1", "pod-uid-a1", Some("attempt-a1")));
        assert!(ks.is_permit_revoked("tenant-a", "permit-a1"));

        // Tenant B is completely unaffected!
        assert!(ks.is_mission_revoked("tenant-b", mission_id).is_none());
        assert!(!ks.is_egress_revoked("tenant-b", "sess-a1", "pod-uid-a1", Some("attempt-a1")));
        assert!(!ks.is_permit_revoked("tenant-b", "permit-b1"));
    }
}
