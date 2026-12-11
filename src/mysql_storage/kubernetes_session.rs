//! Event-sourced Kubernetes V2 session reservation and effect ledger for MySQL
//! owned tenants (format 14 and 15).
//!
//! Every mutating transition appends a canonical, chained
//! `control.kubernetes.session.*` audit event inside `MysqlAuditStore`'s ACID
//! transaction (under `LOCK_STATE` and the dedicated `OwnedAuditLock`), requiring
//! zero runtime DDL and preserving full MySQL owned schema/audit-chain invariants.
use crate::{
    control::{
        QuotaPolicyV1,
        kubernetes_session::{
            KubernetesSessionEffectFenceV2, KubernetesSessionReservationCloseV2,
            KubernetesSessionReservationCurrentV2,
            KubernetesSessionReservationFailureV2 as Failure, KubernetesSessionReservationIntentV2,
            KubernetesSessionReservationMutationResponseV2,
            KubernetesSessionReservationOperationV2, KubernetesSessionReservationPolicyV2,
            KubernetesSessionReservationReceiptV2, KubernetesSessionReservationSnapshotV2,
            KubernetesSessionReservationStateDataV2, KubernetesSessionReservationStateV2,
            effects::{
                KubernetesSessionEffectActionV2 as Action, KubernetesSessionEffectClaimAckV2,
                KubernetesSessionEffectDispositionV2 as Disposition,
                KubernetesSessionEffectOutcomeV2 as Outcome, KubernetesSessionEffectPolicyV2,
                KubernetesSessionEffectReceiptV2, KubernetesSessionEffectRequestV2,
                KubernetesSessionEffectResultV2, KubernetesSessionEffectStateV2,
                KubernetesSessionEffectSubjectV2 as Subject, KubernetesSessionSettlementV2,
                KubernetesSessionTerminalV2, KubernetesSessionUncertainResolutionKindV2,
                KubernetesSessionUncertainResolutionV2,
            },
        },
    },
    model::{Event, StoredEvent},
};
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const EVENT_RESERVE: &str = "control.kubernetes.session.mysql.reserved";
pub const EVENT_CLOSE: &str = "control.kubernetes.session.mysql.closed_before_effect";
pub const EVENT_CLAIM: &str = "control.kubernetes.session.mysql.effect_claimed";
pub const EVENT_RESULT: &str = "control.kubernetes.session.mysql.effect_result";
pub const EVENT_RESOLVE_UNCERTAIN: &str = "control.kubernetes.session.mysql.uncertain_resolved";
pub const EVENT_TERMINAL: &str = "control.kubernetes.session.mysql.terminal_recorded";
pub const EVENT_SETTLE: &str = "control.kubernetes.session.mysql.settled";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReservedRecord {
    snapshot: KubernetesSessionReservationSnapshotV2,
    snapshot_hash: String,
    cpu_millis: u64,
    memory_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClosedRecord {
    close: KubernetesSessionReservationCloseV2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClaimedRecord {
    request: KubernetesSessionEffectRequestV2,
    issued_at: String,
    not_after: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StepEntry {
    request: KubernetesSessionEffectRequestV2,
    issued_at: String,
    not_after: String,
    claim_seq: i64,
    claim_hash: String,
    outcome: Option<Outcome>,
    result_operation_id: Option<String>,
    uncertain_resolved: bool,
}

#[derive(Clone)]
struct ReservationEntry {
    snapshot: KubernetesSessionReservationSnapshotV2,
    snapshot_hash: String,
    last_event_seq: i64,
    last_event_hash: String,
    cpu_millis: u64,
    memory_bytes: u64,
    steps: BTreeMap<u32, StepEntry>,
    effect_state: KubernetesSessionEffectStateV2,
    seen_operations: BTreeMap<String, String>,
}

/// Deterministic projection replayed from verified `control.kubernetes.session.mysql.*`
/// audit events of one tenant.
#[derive(Default)]
pub struct MysqlKubernetesSessionLedger {
    reservations: BTreeMap<String, ReservationEntry>,
    used_claim_uids: BTreeSet<String>,
    used_pod_uids: BTreeSet<String>,
    used_session_ids: BTreeSet<String>,
    used_attempt_ids: BTreeSet<String>,
    used_worker_ids: BTreeSet<String>,
}

impl MysqlKubernetesSessionLedger {
    pub fn replay(tenant_id: &str, events: &[StoredEvent]) -> Result<Self> {
        let mut ledger = Self::default();
        for stored in events {
            ledger.apply(tenant_id, stored)?;
        }
        Ok(ledger)
    }

    pub fn apply(&mut self, tenant_id: &str, stored: &StoredEvent) -> Result<()> {
        let kind = stored.event.kind.as_str();
        if !kind.starts_with("control.kubernetes.session.mysql.") {
            return Ok(());
        }
        match kind {
            EVENT_RESERVE => {
                let rec: ReservedRecord = serde_json::from_value(stored.event.data.clone())
                    .map_err(|_| Failure::Conflict)?;
                let id = rec.snapshot.intent.reservation_id().to_owned();
                let ids = rec.snapshot.intent.ids().map_err(|_| Failure::Conflict)?;
                self.used_session_ids.insert(ids.session_id.to_string());
                self.used_attempt_ids.insert(ids.attempt_id.to_string());
                self.used_worker_ids
                    .insert(rec.snapshot.intent.worker_id().to_owned());
                let effect_state = KubernetesSessionEffectStateV2 {
                    version: 1,
                    reservation_id: id.clone(),
                    last_step: 0,
                    workspace_claim_uid: None,
                    session_pod_uid: None,
                    export_pod_uid: None,
                    session_terminal: false,
                    export_terminal: false,
                    unresolved_uncertain_steps: 0,
                    settled: false,
                };
                self.reservations.insert(
                    id,
                    ReservationEntry {
                        snapshot: rec.snapshot,
                        snapshot_hash: rec.snapshot_hash,
                        last_event_seq: stored.seq,
                        last_event_hash: stored.hash.clone(),
                        cpu_millis: rec.cpu_millis,
                        memory_bytes: rec.memory_bytes,
                        steps: BTreeMap::new(),
                        effect_state,
                        seen_operations: BTreeMap::new(),
                    },
                );
            }
            EVENT_CLOSE => {
                let rec: ClosedRecord = serde_json::from_value(stored.event.data.clone())
                    .map_err(|_| Failure::Conflict)?;
                let entry = self
                    .reservations
                    .get_mut(&rec.close.reservation_id)
                    .ok_or(Failure::Conflict)?;
                entry.snapshot.state.state =
                    KubernetesSessionReservationStateV2::ClosedBeforeEffect;
                entry.snapshot.state.revision = 2;
                entry.snapshot.state.quota_held = false;
                entry.snapshot.state.last_close = Some(rec.close.clone());
                entry.snapshot_hash = entry.snapshot.snapshot_hash(tenant_id)?;
                entry.last_event_seq = stored.seq;
                entry.last_event_hash = stored.hash.clone();
                entry
                    .seen_operations
                    .insert(rec.close.operation_id.clone(), rec.close.input_hash()?);
            }
            EVENT_CLAIM => {
                let rec: ClaimedRecord = serde_json::from_value(stored.event.data.clone())
                    .map_err(|_| Failure::Conflict)?;
                let entry = self
                    .reservations
                    .get_mut(&rec.request.reservation_id)
                    .ok_or(Failure::Conflict)?;
                let step = rec.request.step;
                entry.effect_state.last_step = entry.effect_state.last_step.max(step);
                entry
                    .seen_operations
                    .insert(rec.request.operation_id.clone(), rec.request.input_hash()?);
                entry.steps.insert(
                    step,
                    StepEntry {
                        request: rec.request,
                        issued_at: rec.issued_at,
                        not_after: rec.not_after,
                        claim_seq: stored.seq,
                        claim_hash: stored.hash.clone(),
                        outcome: None,
                        result_operation_id: None,
                        uncertain_resolved: false,
                    },
                );
                entry.last_event_seq = stored.seq;
                entry.last_event_hash = stored.hash.clone();
            }
            EVENT_RESULT => {
                let res: KubernetesSessionEffectResultV2 =
                    serde_json::from_value(stored.event.data.clone())
                        .map_err(|_| Failure::Conflict)?;
                let entry = self
                    .reservations
                    .get_mut(&res.reservation_id)
                    .ok_or(Failure::Conflict)?;
                let step_entry = entry.steps.get_mut(&res.step).ok_or(Failure::Conflict)?;
                step_entry.outcome = Some(res.outcome.clone());
                step_entry.result_operation_id = Some(res.operation_id.clone());
                match &res.outcome {
                    Outcome::Applied { object_uid, .. }
                        if step_entry.request.action == Action::Create =>
                    {
                        match step_entry.request.subject {
                            Subject::WorkspaceClaim => {
                                self.used_claim_uids.insert(object_uid.clone());
                                entry.effect_state.workspace_claim_uid = Some(object_uid.clone());
                            }
                            Subject::SessionPod => {
                                self.used_pod_uids.insert(object_uid.clone());
                                entry.effect_state.session_pod_uid = Some(object_uid.clone());
                            }
                            Subject::ExportPod => {
                                self.used_pod_uids.insert(object_uid.clone());
                                entry.effect_state.export_pod_uid = Some(object_uid.clone());
                            }
                        }
                    }
                    Outcome::Uncertain { .. } => {
                        entry.effect_state.unresolved_uncertain_steps += 1;
                    }
                    _ => {}
                }
                entry
                    .seen_operations
                    .insert(res.operation_id.clone(), res.input_hash()?);
                entry.last_event_seq = stored.seq;
                entry.last_event_hash = stored.hash.clone();
            }
            EVENT_RESOLVE_UNCERTAIN => {
                let res: KubernetesSessionUncertainResolutionV2 =
                    serde_json::from_value(stored.event.data.clone())
                        .map_err(|_| Failure::Conflict)?;
                let entry = self
                    .reservations
                    .get_mut(&res.reservation_id)
                    .ok_or(Failure::Conflict)?;
                let step_entry = entry.steps.get_mut(&res.step).ok_or(Failure::Conflict)?;
                if !step_entry.uncertain_resolved {
                    step_entry.uncertain_resolved = true;
                    entry.effect_state.unresolved_uncertain_steps = entry
                        .effect_state
                        .unresolved_uncertain_steps
                        .saturating_sub(1);
                }
                if let KubernetesSessionUncertainResolutionKindV2::ObservedPresent { object_uid } =
                    &res.resolution
                {
                    match step_entry.request.subject {
                        Subject::WorkspaceClaim => {
                            self.used_claim_uids.insert(object_uid.clone());
                            entry.effect_state.workspace_claim_uid = Some(object_uid.clone());
                        }
                        Subject::SessionPod => {
                            self.used_pod_uids.insert(object_uid.clone());
                            entry.effect_state.session_pod_uid = Some(object_uid.clone());
                        }
                        Subject::ExportPod => {
                            self.used_pod_uids.insert(object_uid.clone());
                            entry.effect_state.export_pod_uid = Some(object_uid.clone());
                        }
                    }
                }
                entry
                    .seen_operations
                    .insert(res.operation_id.clone(), res.input_hash()?);
                entry.last_event_seq = stored.seq;
                entry.last_event_hash = stored.hash.clone();
            }
            EVENT_TERMINAL => {
                let term: KubernetesSessionTerminalV2 =
                    serde_json::from_value(stored.event.data.clone())
                        .map_err(|_| Failure::Conflict)?;
                let entry = self
                    .reservations
                    .get_mut(&term.reservation_id)
                    .ok_or(Failure::Conflict)?;
                match term.subject {
                    Subject::SessionPod => entry.effect_state.session_terminal = true,
                    Subject::ExportPod => entry.effect_state.export_terminal = true,
                    Subject::WorkspaceClaim => {}
                }
                entry
                    .seen_operations
                    .insert(term.operation_id.clone(), term.input_hash()?);
                entry.last_event_seq = stored.seq;
                entry.last_event_hash = stored.hash.clone();
            }
            EVENT_SETTLE => {
                let settle: KubernetesSessionSettlementV2 =
                    serde_json::from_value(stored.event.data.clone())
                        .map_err(|_| Failure::Conflict)?;
                let entry = self
                    .reservations
                    .get_mut(&settle.reservation_id)
                    .ok_or(Failure::Conflict)?;
                entry.effect_state.settled = true;
                entry.snapshot.state.quota_held = false;
                entry
                    .seen_operations
                    .insert(settle.operation_id.clone(), settle.input_hash()?);
                entry.last_event_seq = stored.seq;
                entry.last_event_hash = stored.hash.clone();
            }
            _ => {}
        }
        Ok(())
    }

    pub fn active_quota_usage(&self) -> (u32, u64, u64) {
        let mut workers = 0_u32;
        let mut cpu = 0_u64;
        let mut mem = 0_u64;
        for entry in self.reservations.values() {
            if entry.snapshot.state.quota_held && !entry.effect_state.settled {
                workers = workers.saturating_add(1);
                cpu = cpu.saturating_add(entry.cpu_millis);
                mem = mem.saturating_add(entry.memory_bytes);
            }
        }
        (workers, cpu, mem)
    }

    pub fn plan_reserve(
        &self,
        tenant_id: &str,
        namespace_id: Uuid,
        intent: &KubernetesSessionReservationIntentV2,
        policy: &KubernetesSessionReservationPolicyV2,
        quota: &QuotaPolicyV1,
    ) -> Result<ReservePlan> {
        intent.validate()?;
        policy.validate()?;
        if !policy.approves(intent)? {
            return Err(Failure::PermissionDenied.into());
        }
        let input_hash = intent.input_hash(tenant_id)?;
        let id = intent.reservation_id();
        if let Some(existing) = self.reservations.get(id) {
            if existing.snapshot.input_hash == input_hash {
                return Ok(ReservePlan::Replay(Box::new(
                    KubernetesSessionReservationMutationResponseV2 {
                        version: 2,
                        receipt: KubernetesSessionReservationReceiptV2 {
                            version: 2,
                            operation: KubernetesSessionReservationOperationV2::Reserve,
                            operation_id: id.to_owned(),
                            input_hash: existing.snapshot.input_hash.clone(),
                            control_namespace_uuid: namespace_id.to_string(),
                            audit_seq: existing.last_event_seq,
                            audit_hash: existing.last_event_hash.clone(),
                        },
                        snapshot: existing.snapshot.clone(),
                        replayed: true,
                    },
                )));
            }
            return Err(Failure::Conflict.into());
        }
        let ids = intent.ids()?;
        if self.used_session_ids.contains(&ids.session_id.to_string())
            || self.used_attempt_ids.contains(&ids.attempt_id.to_string())
            || self.used_worker_ids.contains(intent.worker_id())
        {
            return Err(Failure::Conflict.into());
        }
        let resources = intent.resources();
        let cpu_millis = u64::from(resources.cpu_millis);
        let memory_bytes = u64::from(resources.memory_mib) * 1024 * 1024;
        let (held_workers, held_cpu, held_mem) = self.active_quota_usage();
        if held_workers.saturating_add(1) > quota.max_active_workers
            || held_cpu.saturating_add(cpu_millis) > u64::from(quota.max_cpu_millis)
            || held_mem.saturating_add(memory_bytes) > quota.max_memory_bytes
        {
            return Err(Failure::QuotaExceeded.into());
        }
        let snapshot = KubernetesSessionReservationSnapshotV2 {
            version: 2,
            intent: intent.clone(),
            input_hash: input_hash.clone(),
            session_hash: intent.session_hash(tenant_id)?,
            attempt_hash: intent.attempt_hash(tenant_id)?,
            profile_hash: intent.profile_hash()?,
            state: KubernetesSessionReservationStateDataV2 {
                state: KubernetesSessionReservationStateV2::Reserved,
                revision: 1,
                quota_held: true,
                effect_fence: KubernetesSessionEffectFenceV2::NeverIssued { revision: 0 },
                last_close: None,
            },
        };
        let snapshot_hash = snapshot.snapshot_hash(tenant_id)?;
        let event = build_event(
            tenant_id,
            EVENT_RESERVE,
            json!(ReservedRecord {
                snapshot: snapshot.clone(),
                snapshot_hash,
                cpu_millis,
                memory_bytes,
            }),
        );
        Ok(ReservePlan::Append {
            event: Box::new(event),
            snapshot: Box::new(snapshot),
            input_hash,
        })
    }

    pub fn observe(&self, reservation_id: &str) -> Result<KubernetesSessionReservationCurrentV2> {
        let entry = self
            .reservations
            .get(reservation_id)
            .ok_or(Failure::NotFound)?;
        Ok(entry.current())
    }

    pub fn confirm(
        &self,
        reservation_id: &str,
        expected_input_hash: &str,
    ) -> Result<KubernetesSessionReservationCurrentV2> {
        let entry = self
            .reservations
            .get(reservation_id)
            .ok_or(Failure::NotFound)?;
        if entry.snapshot.input_hash != expected_input_hash
            || entry.snapshot.state.state != KubernetesSessionReservationStateV2::Reserved
        {
            return Err(Failure::Conflict.into());
        }
        Ok(entry.current())
    }

    pub fn plan_close(
        &self,
        tenant_id: &str,
        namespace_id: Uuid,
        close: &KubernetesSessionReservationCloseV2,
    ) -> Result<ClosePlan> {
        close.validate()?;
        let entry = self
            .reservations
            .get(&close.reservation_id)
            .ok_or(Failure::NotFound)?;
        let close_hash = close.input_hash()?;
        if let Some(prev_hash) = entry.seen_operations.get(&close.operation_id) {
            if *prev_hash == close_hash {
                return Ok(ClosePlan::Replay(Box::new(
                    KubernetesSessionReservationMutationResponseV2 {
                        version: 2,
                        receipt: KubernetesSessionReservationReceiptV2 {
                            version: 2,
                            operation: KubernetesSessionReservationOperationV2::CloseBeforeEffect,
                            operation_id: close.operation_id.clone(),
                            input_hash: close_hash,
                            control_namespace_uuid: namespace_id.to_string(),
                            audit_seq: entry.last_event_seq,
                            audit_hash: entry.last_event_hash.clone(),
                        },
                        snapshot: entry.snapshot.clone(),
                        replayed: true,
                    },
                )));
            }
            return Err(Failure::Conflict.into());
        }
        if entry.snapshot.input_hash != close.reservation_input_hash
            || entry.snapshot.state.state != KubernetesSessionReservationStateV2::Reserved
            || entry.effect_state.last_step != 0
        {
            return Err(Failure::Conflict.into());
        }
        let mut next = entry.snapshot.clone();
        next.state.state = KubernetesSessionReservationStateV2::ClosedBeforeEffect;
        next.state.revision = 2;
        next.state.quota_held = false;
        next.state.last_close = Some(close.clone());
        let event = build_event(
            tenant_id,
            EVENT_CLOSE,
            json!(ClosedRecord {
                close: close.clone(),
            }),
        );
        Ok(ClosePlan::Append {
            event: Box::new(event),
            snapshot: Box::new(next),
            input_hash: close_hash,
        })
    }

    pub fn effect_state(&self, reservation_id: &str) -> Result<KubernetesSessionEffectStateV2> {
        let entry = self
            .reservations
            .get(reservation_id)
            .ok_or(Failure::NotFound)?;
        Ok(entry.effect_state.clone())
    }

    pub fn plan_claim_effect(
        &self,
        tenant_id: &str,
        namespace_id: Uuid,
        request: &KubernetesSessionEffectRequestV2,
        policy: Option<&KubernetesSessionEffectPolicyV2>,
        now: DateTime<Utc>,
    ) -> Result<ClaimPlan> {
        request.validate()?;
        let policy = policy.ok_or(Failure::PermissionDenied)?;
        policy.validate()?;
        let entry = self
            .reservations
            .get(&request.reservation_id)
            .ok_or(Failure::NotFound)?;
        if entry.snapshot.input_hash != request.reservation_input_hash {
            return Err(Failure::Conflict.into());
        }
        if !policy.activates(entry.snapshot.intent.authority()) {
            return Err(Failure::PermissionDenied.into());
        }
        if let Some(existing) = entry.steps.get(&request.step) {
            if existing.request == *request {
                return Ok(ClaimPlan::Replay(Box::new(
                    KubernetesSessionEffectClaimAckV2 {
                        version: 1,
                        request: existing.request.clone(),
                        disposition: Disposition::ObserveOnly,
                        issued_at: existing.issued_at.clone(),
                        not_after: existing.not_after.clone(),
                        receipt: KubernetesSessionEffectReceiptV2 {
                            version: 1,
                            operation_id: existing.request.operation_id.clone(),
                            input_hash: existing.request.input_hash()?,
                            control_namespace_uuid: namespace_id.to_string(),
                            audit_seq: existing.claim_seq,
                            audit_hash: existing.claim_hash.clone(),
                        },
                        replayed: true,
                    },
                )));
            }
            return Err(Failure::Conflict.into());
        }
        if entry.snapshot.state.state != KubernetesSessionReservationStateV2::Reserved
            || entry.effect_state.settled
            || request.step != entry.effect_state.last_step + 1
            || entry.seen_operations.contains_key(&request.operation_id)
        {
            return Err(Failure::Conflict.into());
        }
        if let Some(storage) = &request.storage
            && (!policy
                .storage
                .allowed_storage_classes
                .iter()
                .any(|c| c == &storage.storage_class_name)
                || storage.capacity_mib > policy.storage.max_capacity_mib)
        {
            return Err(Failure::PermissionDenied.into());
        }
        let issued_at = now.to_rfc3339_opts(SecondsFormat::Millis, true);
        let not_after = (now + chrono::Duration::seconds(i64::from(policy.claim_window_seconds)))
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        let event = build_event(
            tenant_id,
            EVENT_CLAIM,
            json!(ClaimedRecord {
                request: request.clone(),
                issued_at: issued_at.clone(),
                not_after: not_after.clone(),
            }),
        );
        Ok(ClaimPlan::Append {
            event: Box::new(event),
            issued_at,
            not_after,
            input_hash: request.input_hash()?,
        })
    }

    pub fn plan_effect_result(
        &self,
        tenant_id: &str,
        result: &KubernetesSessionEffectResultV2,
    ) -> Result<EffectStatePlan> {
        result.validate()?;
        let entry = self
            .reservations
            .get(&result.reservation_id)
            .ok_or(Failure::NotFound)?;
        if let Some(prev_hash) = entry.seen_operations.get(&result.operation_id) {
            if *prev_hash == result.input_hash()? {
                return Ok(EffectStatePlan::Replay(entry.effect_state.clone()));
            }
            return Err(Failure::Conflict.into());
        }
        let step = entry.steps.get(&result.step).ok_or(Failure::NotFound)?;
        if step.outcome.is_some()
            || step.request.operation_id != result.claim_operation_id
            || step.request.request_sha256 != result.request_sha256
        {
            return Err(Failure::Conflict.into());
        }
        if let Outcome::Applied { object_uid, .. } = &result.outcome
            && step.request.action == Action::Create
        {
            let reuse = match step.request.subject {
                Subject::WorkspaceClaim => self.used_claim_uids.contains(object_uid),
                Subject::SessionPod | Subject::ExportPod => self.used_pod_uids.contains(object_uid),
            };
            if reuse {
                return Err(Failure::Conflict.into());
            }
        }
        let event = build_event(tenant_id, EVENT_RESULT, json!(result));
        Ok(EffectStatePlan::Append {
            event: Box::new(event),
        })
    }

    pub fn plan_resolve_uncertain(
        &self,
        tenant_id: &str,
        resolution: &KubernetesSessionUncertainResolutionV2,
    ) -> Result<EffectStatePlan> {
        resolution.validate()?;
        let entry = self
            .reservations
            .get(&resolution.reservation_id)
            .ok_or(Failure::NotFound)?;
        if let Some(prev_hash) = entry.seen_operations.get(&resolution.operation_id) {
            if *prev_hash == resolution.input_hash()? {
                return Ok(EffectStatePlan::Replay(entry.effect_state.clone()));
            }
            return Err(Failure::Conflict.into());
        }
        let step = entry.steps.get(&resolution.step).ok_or(Failure::NotFound)?;
        if !matches!(step.outcome, Some(Outcome::Uncertain { .. }))
            || step.uncertain_resolved
            || step.result_operation_id.as_deref()
                != Some(resolution.uncertain_result_operation_id.as_str())
        {
            return Err(Failure::Conflict.into());
        }
        if let KubernetesSessionUncertainResolutionKindV2::ObservedPresent { object_uid } =
            &resolution.resolution
        {
            let reuse = match step.request.subject {
                Subject::WorkspaceClaim => self.used_claim_uids.contains(object_uid),
                Subject::SessionPod | Subject::ExportPod => self.used_pod_uids.contains(object_uid),
            };
            if reuse {
                return Err(Failure::Conflict.into());
            }
        }
        let event = build_event(tenant_id, EVENT_RESOLVE_UNCERTAIN, json!(resolution));
        Ok(EffectStatePlan::Append {
            event: Box::new(event),
        })
    }

    pub fn plan_terminal(
        &self,
        tenant_id: &str,
        terminal: &KubernetesSessionTerminalV2,
    ) -> Result<EffectStatePlan> {
        terminal.validate()?;
        let entry = self
            .reservations
            .get(&terminal.reservation_id)
            .ok_or(Failure::NotFound)?;
        if let Some(prev_hash) = entry.seen_operations.get(&terminal.operation_id) {
            if *prev_hash == terminal.input_hash()? {
                return Ok(EffectStatePlan::Replay(entry.effect_state.clone()));
            }
            return Err(Failure::Conflict.into());
        }
        let expected_uid = match terminal.subject {
            Subject::SessionPod => entry.effect_state.session_pod_uid.as_deref(),
            Subject::ExportPod => entry.effect_state.export_pod_uid.as_deref(),
            Subject::WorkspaceClaim => None,
        };
        if expected_uid != Some(terminal.pod_uid.as_str()) {
            return Err(Failure::Conflict.into());
        }
        let event = build_event(tenant_id, EVENT_TERMINAL, json!(terminal));
        Ok(EffectStatePlan::Append {
            event: Box::new(event),
        })
    }

    pub fn plan_settle(
        &self,
        tenant_id: &str,
        settlement: &KubernetesSessionSettlementV2,
    ) -> Result<EffectStatePlan> {
        settlement.validate()?;
        let entry = self
            .reservations
            .get(&settlement.reservation_id)
            .ok_or(Failure::NotFound)?;
        if let Some(prev_hash) = entry.seen_operations.get(&settlement.operation_id) {
            if *prev_hash == settlement.input_hash()? {
                return Ok(EffectStatePlan::Replay(entry.effect_state.clone()));
            }
            return Err(Failure::Conflict.into());
        }
        if entry.snapshot.input_hash != settlement.reservation_input_hash
            || entry.effect_state.settled
            || entry.effect_state.last_step != settlement.expected_last_step
            || entry.effect_state.unresolved_uncertain_steps != 0
            || (entry.effect_state.session_pod_uid.is_some()
                && !entry.effect_state.session_terminal)
            || (entry.effect_state.export_pod_uid.is_some() && !entry.effect_state.export_terminal)
        {
            return Err(Failure::Conflict.into());
        }
        let event = build_event(tenant_id, EVENT_SETTLE, json!(settlement));
        Ok(EffectStatePlan::Append {
            event: Box::new(event),
        })
    }
}

impl ReservationEntry {
    fn current(&self) -> KubernetesSessionReservationCurrentV2 {
        KubernetesSessionReservationCurrentV2 {
            version: 2,
            snapshot: self.snapshot.clone(),
            last_event_seq: self.last_event_seq,
            last_event_hash: self.last_event_hash.clone(),
        }
    }
}

pub enum ReservePlan {
    Replay(Box<KubernetesSessionReservationMutationResponseV2>),
    Append {
        event: Box<Event>,
        snapshot: Box<KubernetesSessionReservationSnapshotV2>,
        input_hash: String,
    },
}

pub enum ClosePlan {
    Replay(Box<KubernetesSessionReservationMutationResponseV2>),
    Append {
        event: Box<Event>,
        snapshot: Box<KubernetesSessionReservationSnapshotV2>,
        input_hash: String,
    },
}

pub enum ClaimPlan {
    Replay(Box<KubernetesSessionEffectClaimAckV2>),
    Append {
        event: Box<Event>,
        issued_at: String,
        not_after: String,
        input_hash: String,
    },
}

pub enum EffectStatePlan {
    Replay(KubernetesSessionEffectStateV2),
    Append { event: Box<Event> },
}

fn build_event(tenant_id: &str, kind: &str, data: Value) -> Event {
    Event {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        kind: kind.to_owned(),
        source: format!("mysql-owned:{tenant_id}"),
        provenance: "observed".into(),
        coverage: "native".into(),
        session_id: None,
        project_id: None,
        sandbox_id: None,
        agent_id: None,
        parent_agent_id: None,
        correlation_id: None,
        trace_id: None,
        command: None,
        decision: None,
        result: None,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::kubernetes_session::{
        KubernetesSessionReservationApprovalV2,
        effects::{KubernetesSessionPodEndV2, KubernetesSessionStoragePolicyV2},
    };
    use crate::runtime::kubernetes::{
        session::tests::fixture_at, session_claim::KubernetesSessionStorageRequestV2,
    };

    fn stored(seq: i64, event: Event) -> StoredEvent {
        StoredEvent {
            seq,
            event,
            received_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            prev_hash: "0".repeat(64),
            hash: format!("{seq:064x}"),
        }
    }

    #[test]
    fn mysql_kubernetes_session_ledger_completes_full_lifecycle_and_enforces_quota() {
        let tenant = "tenant-mysql";
        let ns_id = Uuid::new_v4();
        let (_fixture, intent, _) = fixture_at("https://127.0.0.1:6443", &"a".repeat(64));
        let provider = intent.profile().retained_provider().unwrap();
        let policy = KubernetesSessionReservationPolicyV2 {
            version: 2,
            decision_ttl_seconds: 30,
            approvals: vec![KubernetesSessionReservationApprovalV2 {
                authority_id: intent.authority().authority_id().to_string(),
                authority_fingerprint: intent.authority().fingerprint(),
                image: intent.profile().retained_image().to_owned(),
                client: provider.client,
                auth_mode: provider.auth_mode,
                transport: provider.transport,
                profile_id: provider.profile_id.clone(),
                profile_revision: provider.profile_revision,
            }],
        };
        let effect_policy = KubernetesSessionEffectPolicyV2 {
            version: 1,
            claim_window_seconds: 30,
            storage: KubernetesSessionStoragePolicyV2 {
                version: 1,
                allowed_storage_classes: vec!["ai-guard-rwop".into()],
                max_capacity_mib: 1024,
            },
            authorities: vec![intent.authority().clone()],
        };
        let quota = QuotaPolicyV1 {
            max_active_workers: 1,
            ..QuotaPolicyV1::default()
        };

        let mut ledger = MysqlKubernetesSessionLedger::default();
        let mut seq = 1_i64;

        // 1. Reserve holds 1 quota slot and is replay-idempotent.
        let ReservePlan::Append { event, .. } = ledger
            .plan_reserve(tenant, ns_id, &intent, &policy, &quota)
            .unwrap()
        else {
            panic!("expected new reservation");
        };
        ledger.apply(tenant, &stored(seq, *event)).unwrap();
        seq += 1;
        assert_eq!(ledger.active_quota_usage().0, 1);
        assert!(matches!(
            ledger.plan_reserve(tenant, ns_id, &intent, &policy, &quota).unwrap(),
            ReservePlan::Replay(r) if r.replayed
        ));

        // 2. Claim WorkspaceClaim CREATE + Applied binds claim UID.
        let claim_req = KubernetesSessionEffectRequestV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(tenant).unwrap(),
            step: 1,
            subject: Subject::WorkspaceClaim,
            action: Action::Create,
            request_sha256: "b".repeat(64),
            object_uid: None,
            object_resource_version: None,
            storage: Some(KubernetesSessionStorageRequestV2 {
                version: 1,
                storage_class_name: "ai-guard-rwop".into(),
                capacity_mib: 128,
            }),
            deadline: None,
        };
        let ClaimPlan::Append { event, .. } = ledger
            .plan_claim_effect(tenant, ns_id, &claim_req, Some(&effect_policy), Utc::now())
            .unwrap()
        else {
            panic!("expected EmitOnce claim");
        };
        ledger.apply(tenant, &stored(seq, *event)).unwrap();
        seq += 1;

        // Replaying step 1 returns ObserveOnly, never EmitOnce.
        assert!(matches!(
            ledger
                .plan_claim_effect(tenant, ns_id, &claim_req, Some(&effect_policy), Utc::now())
                .unwrap(),
            ClaimPlan::Replay(ack) if ack.replayed && ack.disposition == Disposition::ObserveOnly
        ));

        let claim_uid = Uuid::new_v4().to_string();
        let claim_res = KubernetesSessionEffectResultV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            step: 1,
            claim_operation_id: claim_req.operation_id.clone(),
            request_sha256: claim_req.request_sha256.clone(),
            outcome: Outcome::Applied {
                object_uid: claim_uid.clone(),
                resource_version: Some("10".into()),
            },
            observed_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        };
        let EffectStatePlan::Append { event } =
            ledger.plan_effect_result(tenant, &claim_res).unwrap()
        else {
            panic!("expected result append");
        };
        ledger.apply(tenant, &stored(seq, *event)).unwrap();
        seq += 1;

        // 3. Claim SessionPod CREATE + Applied binds pod UID.
        let pod_req = KubernetesSessionEffectRequestV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(tenant).unwrap(),
            step: 2,
            subject: Subject::SessionPod,
            action: Action::Create,
            request_sha256: "c".repeat(64),
            object_uid: None,
            object_resource_version: None,
            storage: None,
            deadline: None,
        };
        let ClaimPlan::Append { event, .. } = ledger
            .plan_claim_effect(tenant, ns_id, &pod_req, Some(&effect_policy), Utc::now())
            .unwrap()
        else {
            panic!("expected pod claim");
        };
        ledger.apply(tenant, &stored(seq, *event)).unwrap();
        seq += 1;
        let pod_uid = Uuid::new_v4().to_string();
        let pod_res = KubernetesSessionEffectResultV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            step: 2,
            claim_operation_id: pod_req.operation_id.clone(),
            request_sha256: pod_req.request_sha256.clone(),
            outcome: Outcome::Applied {
                object_uid: pod_uid.clone(),
                resource_version: Some("11".into()),
            },
            observed_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        };
        let EffectStatePlan::Append { event } =
            ledger.plan_effect_result(tenant, &pod_res).unwrap()
        else {
            panic!("expected pod result append");
        };
        ledger.apply(tenant, &stored(seq, *event)).unwrap();
        seq += 1;

        // 4. Settlement BEFORE terminal observation is refused fail-closed!
        let settle_req = KubernetesSessionSettlementV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(tenant).unwrap(),
            expected_last_step: 2,
        };
        assert!(ledger.plan_settle(tenant, &settle_req).is_err());

        // 5. Record observed terminal by exact UID -> settle releases quota!
        let term = KubernetesSessionTerminalV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            subject: Subject::SessionPod,
            pod_uid: pod_uid.clone(),
            end: KubernetesSessionPodEndV2::Terminated {
                container_id: "containerd://abc123".into(),
                exit_code: Some(0),
                oom_killed: Some(false),
                started_at: None,
                finished_at: None,
            },
            observed_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            declared_exit_code: Some(0),
        };
        let EffectStatePlan::Append { event } = ledger.plan_terminal(tenant, &term).unwrap() else {
            panic!("expected terminal append");
        };
        ledger.apply(tenant, &stored(seq, *event)).unwrap();
        seq += 1;

        let EffectStatePlan::Append { event } = ledger.plan_settle(tenant, &settle_req).unwrap()
        else {
            panic!("expected settle append");
        };
        ledger.apply(tenant, &stored(seq, *event)).unwrap();
        assert_eq!(ledger.active_quota_usage().0, 0);
        assert!(
            ledger
                .effect_state(intent.reservation_id())
                .unwrap()
                .settled
        );
    }
}
