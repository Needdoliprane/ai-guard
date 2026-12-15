//! Owned supervised reservation Store entry (`broker_reservation_owned_v1`).
//!
//! Decision of 29 November 2026 (G05/E3 in owned mode): one Store operation,
//! under the epoch of the retained source, revalidates the broker subject and
//! its grant, applies the execution decision and commits quota and
//! attribution atomically. It runs in one checked `Business` transaction of
//! the shared owned body: the discovery generation is compared before and
//! after the work, the same bearer is authenticated again and must still be
//! the gate's broker proof, and the engaged identity is rebuilt from the
//! Store's own retained source before any replay or mutation.
//!
//! Inside that transaction, in this order, every refusal before any write:
//! 1. the requested subject equals the engaged subject (tenant, namespace,
//!    source, format, installation, closure, broker, incarnation, credential,
//!    grant revision); a grant names one incarnation, so a rotated binding of
//!    that incarnation keeps the subject and a later grant is another
//!    incarnation;
//! 2. an existing operation is replayed only for the same request hash and
//!    returns its original receipt (sequence and hash); other content under
//!    the same operation is a conflict;
//! 3. a new operation requires the live execution authority (`lease.active`),
//!    a current grant whose authority is exactly the launch authority with
//!    the launch runtime kind (Docker or Podman), an active nominative
//!    Session grant and its initiator's current `LaunchSession` membership;
//! 4. the existing admission body verifies the durable `security.decision`
//!    receipt and re-evaluates the deterministic policy, then applies the
//!    tenant quota; the reservation event (record v3) carries the
//!    attribution. No external evaluator is called here: the paid decision
//!    is the separate durable initial decision (decision D5).
//!
//! A durable policy or quota refusal is a receipt too, attributed without a
//! worker. Nothing here starts a runtime, arms an execution or opens a channel.
//! For an OIDC initiator the admitted OIDC session and its launch ceiling are
//! verified live in memory via `OidcInitiatorAdmits` (fail-closed on logout,
//! revocation, expiry, rotation, or gateway restart).
use super::*;
use crate::{
    audit::{
        broker_registry::{
            owned_execution::{OWNED_INITIAL_DECISION_ORIGIN, launch_operation_for_session},
            owned_supervision::{
                OwnedBrokerWindow, OwnedCurrent, OwnedProof, OwnedRetainedSourceFacts, classify,
                owned_check,
            },
        },
        control::supervision::{
            self, Input, Record,
            owned_admission::{self, OidcInitiatorAdmits},
        },
        egress_decisions::EgressJournalError,
        supervision_admission as admission_codec,
    },
    broker_registry::{
        owned_execution::OwnedExecutionErrorCodeV1 as ExecutionCode,
        owned_reservation::{
            OWNED_RESERVATION_PROFILE_V1, OWNED_RESERVATION_VERSION_V1,
            OWNED_SETTLEMENT_VERSION_V1, OwnedReservationAttributionV1,
            OwnedReservationRefusalV1 as Refusal, OwnedReservationSubjectV1,
            OwnedSettlementEvidenceV1, OwnedSettlementPresenterV1, OwnedSettlementProvenanceV1,
            OwnedSettlementRequestV1, OwnedSettlementV1, OwnedSupervisedReservationRequestV1,
            OwnedSupervisedReservationResultV1, admits_sqlite_reservation,
        },
        owned_supervision::{
            OwnedChecked, OwnedSourceFormatV2, OwnedSupervisionErrorCodeV2 as Code,
        },
    },
    control::{
        ArmResultV1, ArmV1, ArmedStartClaimV1, ControlFailure, ExportRequestV1,
        HelperClaimResultV1, HelperCleanupV1, HelperObservationV1, HelperStartClaimV1,
        MutationReceiptV1, MutationResultV1, QuotaPolicyV1, WorkerMutationV1, WorkerStateV1,
        egress_decision::{
            EgressChannelOpeningReceiptV1, EgressChannelOpeningRequestV1,
            EgressConnectPermitReceiptV1, EgressConnectPermitRequestV1, EgressDecideRequestV1,
            EgressDecisionV1, EgressObserveRequestV1, EgressReceiptV1, EgressRenewRequestV1,
            EgressRenewResponseV1,
        },
        session_execution::{OwnedExecutionEventRequestV1, OwnedExecutionEventResultV1},
    },
    policy,
    relay::{
        RelayFailure, RelayGrantV1, RelayPruneV1, RelayReceiptV1, RelayRetentionStatusV1,
        RelayRevokeV1,
    },
};

/// Result of one reservation job: the shared owned proof codes outside, the
/// closed reservation refusals inside.
pub(crate) type OwnedReservationOutcome =
    OwnedChecked<Result<OwnedSupervisedReservationResultV1, Refusal>>;

/// Request and live OIDC initiator check for an owned E3 channel opening.
pub(crate) struct OwnedEgressChannelOpen<'a> {
    pub(crate) worker_id: &'a str,
    pub(crate) request: &'a EgressChannelOpeningRequestV1,
    pub(crate) oidc: Option<OidcInitiatorAdmits<'a>>,
}

/// Request and live OIDC initiator check for an owned E2 egress decision.
pub(crate) struct OwnedEgressDecide<'a> {
    pub(crate) worker_id: &'a str,
    pub(crate) request: &'a EgressDecideRequestV1,
    pub(crate) oidc: Option<OidcInitiatorAdmits<'a>>,
}

/// Request and live OIDC initiator check for an owned E3 numeric connect permit.
pub(crate) struct OwnedEgressConnectPermit<'a> {
    pub(crate) worker_id: &'a str,
    pub(crate) request: &'a EgressConnectPermitRequestV1,
    pub(crate) oidc: Option<OidcInitiatorAdmits<'a>>,
}

/// Request for an owned E3 egress observation.
pub(crate) struct OwnedEgressObserve<'a> {
    pub(crate) worker_id: &'a str,
    pub(crate) request: &'a EgressObserveRequestV1,
}

/// Request and live OIDC initiator check for an owned E3 read-only renewal.
pub(crate) struct OwnedEgressRenew<'a> {
    pub(crate) worker_id: &'a str,
    pub(crate) request: &'a EgressRenewRequestV1,
    pub(crate) oidc: Option<OidcInitiatorAdmits<'a>>,
}

/// A refusal of the shared admission body as a closed reservation refusal,
/// or an owned code when it is not one. A decision receipt that names other
/// content or an ambiguous decision history is an invalid request (L1).
// The owned reservation route is pending (native-session lot).
#[allow(dead_code)]
fn admission_refusal(store: &Store, error: &anyhow::Error) -> OwnedChecked<Refusal> {
    if let Some(
        crate::audit::decision_codec::DecisionFailure::Conflict
        | crate::audit::decision_codec::DecisionFailure::AmbiguousHistory,
    ) = error.downcast_ref::<crate::audit::decision_codec::DecisionFailure>()
    {
        return Ok(Refusal::InvalidRequest);
    }
    match error.downcast_ref::<ControlFailure>() {
        Some(ControlFailure::InvalidRequest | ControlFailure::NotFound) => {
            Ok(Refusal::InvalidRequest)
        }
        Some(ControlFailure::Conflict) => Ok(Refusal::StateConflict),
        Some(ControlFailure::MigrationRequired) => Ok(Refusal::FormatNotAdmitted),
        Some(ControlFailure::SupervisionInactive) => Ok(Refusal::SupervisionInactive),
        None => Err(classify(store, error)),
    }
}

enum OperatorSettlementAuthority<'a> {
    Scoped(&'a crate::identity::AuthorizedScopeV1),
    #[cfg(test)]
    LegacyPrincipal(&'a crate::identity::PrincipalRefV1),
}

impl<'a> OperatorSettlementAuthority<'a> {
    fn principal(&self) -> &'a crate::identity::PrincipalRefV1 {
        match self {
            Self::Scoped(scope) => scope.principal(),
            #[cfg(test)]
            Self::LegacyPrincipal(principal) => principal,
        }
    }
}

/// Failure of an owned worker step inside its transaction: the shared owned
/// proof code, or a closed refusal. Both roll the transaction back, so a
/// refusal raised after a write never commits it.
enum Step {
    Code(Code),
    Refused(Refusal),
}

impl From<Code> for Step {
    fn from(code: Code) -> Self {
        Self::Code(code)
    }
}

fn step_outcome<T>(outcome: Result<T, Step>) -> OwnedChecked<Result<T, Refusal>> {
    match outcome {
        Ok(result) => Ok(Ok(result)),
        Err(Step::Refused(refusal)) => Ok(Err(refusal)),
        Err(Step::Code(code)) => Err(code),
    }
}

/// Map a launch-material lookup refusal into the closed reservation refusal set.
fn launch_material_refusal(code: ExecutionCode) -> Refusal {
    match code {
        ExecutionCode::FormatNotAdmitted => Refusal::FormatNotAdmitted,
        ExecutionCode::Forbidden => Refusal::Forbidden,
        ExecutionCode::LaunchClosed | ExecutionCode::NotFound => Refusal::LaunchClosed,
        ExecutionCode::IdentityMismatch => Refusal::IdentityMismatch,
        ExecutionCode::OperationConflict => Refusal::OperationConflict,
        ExecutionCode::StateConflict => Refusal::StateConflict,
        ExecutionCode::SupervisionInactive => Refusal::SupervisionInactive,
        ExecutionCode::OperationNotAvailable => Refusal::CapabilityUnavailable,
        _ => Refusal::InvalidRequest,
    }
}

/// Closed broker-observed worker execution event kinds admitted by the owned
/// `ExecutionEvents` member. Never opens general ingestion or control/audit
/// namespaces.
const OWNED_EXECUTION_EVENT_KINDS: &[&str] = &[
    "broker.batch.result",
    "broker.batch.scan",
    "broker.batch.export",
    "workspace.export.policy",
    "broker.batch.failure",
    "observer.coverage",
];

fn owned_execution_event_kind_allowed(kind: &str) -> bool {
    OWNED_EXECUTION_EVENT_KINDS.contains(&kind)
        || crate::audit::D5_CONTROL_EVENT_KINDS.contains(&kind)
}

/// Derive a server-owned, domain-separated audit `event.id` for an owned
/// broker execution event bound to `(broker_id, worker_id, attempt_id,
/// client_event_id)`. Preserves exact idempotent replay for the same broker
/// worker attempt while making collisions with `owned-initial-decision` or
/// sibling brokers' event IDs impossible.
fn owned_execution_event_id(
    broker_id: &str,
    worker_id: &str,
    attempt_id: &str,
    client_event_id: &str,
) -> anyhow::Result<String> {
    let digest = crate::control::content_hash(
        "ai-guard:owned-execution-event:v1",
        &(broker_id, worker_id, attempt_id, client_event_id),
    )?;
    let bytes: [u8; 16] = hex::decode(&digest[..32])?
        .try_into()
        .map_err(|_| ControlFailure::InvalidRequest)?;
    Ok(uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string())
}

/// Load the worker's admitted `security.decision` event from its receipt in the
/// same transaction so broker execution events inherit verified session and
/// correlation attributes instead of trusting client-supplied spoofs.
fn admitted_worker_decision_event(
    db: &Connection,
    worker: &crate::control::WorkerV1,
    session_id: &str,
) -> anyhow::Result<Event> {
    let (hash, payload): (String, String) = db
        .query_row(
            "SELECT hash,payload FROM events WHERE seq=?1",
            [worker.receipt.audit_seq],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(ControlFailure::Conflict)?;
    let decision: Event = serde_json::from_str(&payload)?;
    if hash != worker.receipt.audit_hash
        || decision.kind != crate::audit::decision_codec::KIND
        || decision.data.get("request_id").and_then(Value::as_str)
            != Some(worker.request_id.as_str())
        || decision.session_id.as_deref() != Some(session_id)
    {
        return Err(ControlFailure::Conflict.into());
    }
    Ok(decision)
}

/// When the cited durable `security.decision` event carries owned D5/H5 origin
/// metadata, verify that it belongs to the exact launch operation, material
/// hash, broker, and incarnation. Prevents cross-launch or replayed mismatched
/// decisions from authorizing a reservation.
fn verify_decision_owned_origin(
    tx: &Connection,
    decision_seq: i64,
    launch_operation_id: Option<uuid::Uuid>,
    material_hash: Option<&str>,
    broker_id: &str,
    incarnation_id: &str,
) -> anyhow::Result<bool> {
    let payload: Option<String> = tx
        .query_row(
            "SELECT payload FROM events WHERE seq=?1",
            [decision_seq],
            |row| row.get(0),
        )
        .optional()?;
    let Some(payload) = payload else {
        return Ok(false);
    };
    let event: Event = serde_json::from_str(&payload)?;
    let Some(origin) = event.data.get(OWNED_INITIAL_DECISION_ORIGIN) else {
        // Any launch-bound reservation MUST cite a decision produced by the
        // owned D5/H5 producer carrying explicit origin metadata; never fall
        // back to admitting an unattributed decision when `launch_operation_id`
        // or `material_hash` is present.
        return Ok(launch_operation_id.is_none() && material_hash.is_none());
    };
    let (Some(launch_op), Some(expected_hash)) = (launch_operation_id, material_hash) else {
        return Ok(false);
    };
    Ok(origin["version"].as_u64() == Some(1)
        && origin["launch_operation_id"].as_str() == Some(launch_op.to_string().as_str())
        && origin["material_hash"].as_str() == Some(expected_hash)
        && origin["broker_id"].as_str() == Some(broker_id)
        && origin["incarnation_id"].as_str() == Some(incarnation_id))
}

/// A refusal of an owned worker step: another broker or incarnation of the
/// tenant is forbidden, the shared body's refusals keep their closed mapping,
/// and any error of a latched Store is its owned code.
fn step_failure(store: &Store, error: &anyhow::Error) -> Step {
    if !store.healthy() {
        return Step::Code(classify(store, error));
    }
    if error.downcast_ref::<BrokerRegistryFailureV1>()
        == Some(&BrokerRegistryFailureV1::PermissionDenied)
    {
        return Step::Refused(Refusal::Forbidden);
    }
    match admission_refusal(store, error) {
        Ok(refusal) => Step::Refused(refusal),
        Err(code) => Step::Code(code),
    }
}

/// The operation identity already holds another input (another payload, or
/// another rail's record): an operation conflict, never a state refusal.
fn operation_taken(store: &Store, tx: &Connection, input: &Input) -> Result<(), Step> {
    let input_hash = input.hash().map_err(|error| step_failure(store, &error))?;
    match supervision::load_record(tx, input.operation_id()) {
        Ok(None) => Ok(()),
        Ok(Some((_, record))) => {
            let same = record.input.action() == input.action()
                && record
                    .input
                    .hash()
                    .map_err(|error| step_failure(store, &error))?
                    == input_hash;
            if same {
                Ok(())
            } else {
                Err(Step::Refused(Refusal::OperationConflict))
            }
        }
        Err(error) if error.downcast_ref::<ControlFailure>() == Some(&ControlFailure::Conflict) => {
            Err(Step::Refused(Refusal::OperationConflict))
        }
        Err(error) => Err(step_failure(store, &error)),
    }
}

/// The engaged source format admits the owned rail of this lot (SQLite 15;
/// SQLite 14 is refused fail-closed).
fn admitted_format(current: &OwnedCurrent) -> bool {
    OwnedSourceFormatV2::from_verified(current.identity.subject.source_format)
        .is_some_and(admits_sqlite_reservation)
}

/// Outcome of a revocation followed by the settlement of its reserved
/// workers: the committed revocation and the settlement's own outcome.
pub(crate) struct OwnedRevocationOutcome {
    pub(crate) revocation: crate::broker_registry::BrokerMutationResultV1,
    pub(crate) settlement: Result<usize, OwnedSettlementDiagnosticV1>,
}

/// The settlement of a revoked broker's reserved workers did not commit:
/// those workers stay held until the next startup catch-up settles them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnedSettlementDiagnosticV1 {
    pub(crate) code: Code,
}

#[cfg(test)]
thread_local! {
    /// Test-only: fail the settlement of revoked reservations before any
    /// read or write, after the revocation committed.
    pub(in crate::audit) static FAIL_REVOKED_SETTLEMENT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Whether a settlement transaction wrote and must commit.
trait SettlementWork {
    fn wrote(&self) -> bool;
}

impl SettlementWork for Vec<String> {
    fn wrote(&self) -> bool {
        false
    }
}

impl SettlementWork for bool {
    fn wrote(&self) -> bool {
        *self
    }
}

/// Any durable execution step of `worker_id` beyond its reservation: an
/// execution arm, a helper claim (export or final scan included) or a
/// Kubernetes effect step. A worker with one is never settled by a
/// revocation.
fn execution_started(db: &Connection, worker_id: &str) -> anyhow::Result<bool> {
    let armed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_arms WHERE worker_id=?1)
             OR EXISTS(SELECT 1 FROM helper_claims h JOIN execution_arms a ON a.arm_id=h.arm_id
                       WHERE a.worker_id=?1)",
        [worker_id],
        |row| row.get(0),
    )?;
    if armed || !crate::audit::kubernetes_session::effects::enabled(db)? {
        return Ok(armed);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM kubernetes_session_effects e
             JOIN kubernetes_session_reservations r ON r.reservation_id=e.reservation_id
             WHERE r.worker_id=?1)",
        [worker_id],
        |row| row.get(0),
    )?)
}

/// The revocation that began the broker's current revoked span: its
/// operation, event and time, or `None` when the broker is not revoked.
fn revocation_of(
    db: &Connection,
    broker_id: &str,
) -> anyhow::Result<Option<(String, i64, String)>> {
    let mut statement = db.prepare(
        "SELECT o.operation_id,o.event_seq,o.result_json,e.received_at
         FROM broker_registry_operations o JOIN events e ON e.seq=o.event_seq
         WHERE o.broker_id=?1 ORDER BY o.event_seq",
    )?;
    let rows = statement
        .query_map([broker_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut revocation = None;
    for (operation_id, event_seq, result, received_at) in rows {
        let broker: BrokerV1 = serde_json::from_str(&result)?;
        if !broker.revoked {
            revocation = None;
        } else if revocation.is_none() {
            revocation = Some((operation_id, event_seq, received_at));
        }
    }
    Ok(revocation)
}

/// The settlement operation identity of `worker_id` under one revocation,
/// derived from both: a repeated catch-up names the same operation.
fn revocation_settlement_id(revocation: &str, worker_id: &str) -> anyhow::Result<String> {
    let digest = crate::control::content_hash(
        "ai-guard:broker-reservation-owned:v1:revocation-settlement",
        &(revocation, worker_id),
    )?;
    let bytes: [u8; 16] = hex::decode(&digest[..32])?
        .try_into()
        .map_err(|_| ControlFailure::InvalidRequest)?;
    Ok(uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string())
}

fn published(
    stored: &StoredEvent,
    record: &Record,
    replayed: bool,
) -> OwnedChecked<OwnedSupervisedReservationResultV1> {
    let admission = admission_codec::result(stored, record, replayed)
        .map_err(|_| Code::ResponseUnpublishable)?;
    let (_, _, attribution) = record
        .owned_admission()
        .map_err(|_| Code::ResponseUnpublishable)?;
    Ok(OwnedSupervisedReservationResultV1 {
        version: OWNED_RESERVATION_VERSION_V1,
        profile: OWNED_RESERVATION_PROFILE_V1.into(),
        admission,
        attribution: attribution.clone(),
    })
}

impl Store {
    /// The owned reservation job. `screen` is the caller's dictionary (the
    /// gateway secrets and the presented bearer): an input it would mask is
    /// refused before the transaction, so no secret reaches the event.
    ///
    /// Enforces:
    /// - `Format15 | Format16` admission (`admits_sqlite_reservation`)
    /// - live `owned_session_stop::session_stopped` recheck
    /// - live initiator admission (`HumanLocal` or `HumanOidc` with `oidc`)
    /// - `owned_launch_material_in` + `SessionLaunchTemplateV1::admits(launch)` +
    ///   `material_hash` + `decision_request` whenever a launch operation is
    ///   named or present in `session_launches`
    /// - `LaunchSpecV1.egress` vs active E1 egress policy (`current_egress_policy_admits`),
    ///   binding committed policy digests into the durable reservation attribution
    /// - owned D5/H5 decision origin verification
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_supervised_reservation(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &OwnedSupervisedReservationRequestV1,
        screen: &crate::redaction::Redactor,
        policy: &policy::Policy,
        quota: &QuotaPolicyV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedReservationOutcome {
        let input_hash = request.input_hash()?;
        quota.validate().map_err(|_| Code::InvalidRequest)?;
        let input = Input::OwnedAdmission(Box::new(request.clone()));
        let screened = admission_codec::validate_input(&input, &self.redactor)
            .map_err(|_| Code::InvalidRequest)?;
        owned_check(screened == input_hash, Code::InvalidRequest)?;
        let value = serde_json::to_value(&input).map_err(|_| Code::InvalidRequest)?;
        owned_check(screen.value(&value) == value, Code::InvalidRequest)?;
        let proof = OwnedProof::Windowed(window, identity);
        self.owned_business(access, &proof, true, |tx, clock| {
            let current = self.owned_current(tx, clock, facts, identity)?;
            if !admitted_format(&current) {
                return Ok(Err(Refusal::FormatNotAdmitted));
            }
            let subject = OwnedReservationSubjectV1::from_engaged(&current.identity.subject);
            // A grant names one incarnation (the registry refuses a reused
            // incarnation), so the exact subject is also the incarnation.
            if subject != request.subject {
                return Ok(Err(Refusal::IdentityMismatch));
            }
            // Another rail's record under this operation identity is a conflict.
            let existing = match supervision::load_record(tx, request.operation_id()) {
                Ok(existing) => existing,
                Err(error)
                    if error.downcast_ref::<ControlFailure>()
                        == Some(&ControlFailure::Conflict) =>
                {
                    return Ok(Err(Refusal::OperationConflict));
                }
                Err(error) => return Err(classify(self, &error)),
            };
            if let Some((stored, record)) = existing {
                let Input::OwnedAdmission(saved) = &record.input else {
                    return Ok(Err(Refusal::OperationConflict));
                };
                if saved.input_hash()? != input_hash {
                    return Ok(Err(Refusal::OperationConflict));
                }
                let value = published(&stored, &record, true)?;
                owned_check(
                    value.attribution.subject() == subject,
                    Code::ResponseUnpublishable,
                )?;
                self.owned_public(&value)?;
                return Ok(Ok(value));
            }
            if !tx.lease.active {
                return Ok(Err(Refusal::SupervisionInactive));
            }
            let launch = &request.admission.admission.launch;
            let runtime = BrokerRuntimeKindV1::for_launch(launch.runtime_kind);
            let Some(authority) = current.broker.authorities.iter().find(|authority| {
                authority.authority_id == launch.authority_id && authority.runtime_kind == runtime
            }) else {
                return Ok(Err(Refusal::Forbidden));
            };
            let fail = |error: anyhow::Error| classify(self, &error);
            // A durable human STOP closes any new reservation immediately.
            if owned_admission::require_unstopped(tx, &launch.session_id).is_err() {
                return Ok(Err(Refusal::LaunchClosed));
            }
            let Some(session) =
                owned_admission::current_session_grant(tx, &self.tenant_id, &launch.session_id)
                    .map_err(fail)?
            else {
                return Ok(Err(Refusal::LaunchClosed));
            };
            // Broker-driven effect: the initiator is revalidated first (including
            // live OIDC session admission when the owner is `HumanOidc`).
            if let Err(error) =
                owned_admission::require_initiator(tx, &self.tenant_id, &session, oidc)
            {
                return match error.downcast_ref::<BrokerRegistryFailureV1>() {
                    Some(BrokerRegistryFailureV1::PermissionDenied) => {
                        Ok(Err(Refusal::LaunchClosed))
                    }
                    _ => Err(fail(error)),
                };
            }
            // Bind `owned_launch_material_in` and `template.admits(launch)` whenever
            // the request names a launch operation OR a committed launch exists for
            // this session in `session_launches`.
            let resolved_launch_op = match request.launch_operation_id {
                Some(op_id) => Some(op_id),
                None => launch_operation_for_session(tx, &launch.session_id).map_err(fail)?,
            };
            let (bound_launch_op, bound_material_hash) = if let Some(op_id) = resolved_launch_op {
                let material =
                    match self.owned_launch_material_in(tx, clock, facts, identity, op_id, oidc)? {
                        Ok(material) => material,
                        Err(code) => return Ok(Err(launch_material_refusal(code))),
                    };
                if material.session_id.to_string() != launch.session_id {
                    return Ok(Err(Refusal::InvalidRequest));
                }
                let material_hash = material.material_hash().map_err(fail)?;
                if let Some(expected_hash) = &request.launch_material_hash
                    && expected_hash != &material_hash
                {
                    return Ok(Err(Refusal::InvalidRequest));
                }
                // Enforce `SessionLaunchTemplateV1::admits(launch)` (including
                // exact `LaunchSpecV1.egress` matching).
                match material.execution.template.admits(launch) {
                    Ok(true) => {}
                    Ok(false) | Err(_) => return Ok(Err(Refusal::InvalidRequest)),
                }
                // Enforce that the decision request matches the material-derived
                // policy input (no broker-substituted command/profile/session).
                let derived = material.decision_request().map_err(fail)?;
                if serde_json::to_value(&derived).map_err(|e| fail(e.into()))?
                    != serde_json::to_value(&request.admission.admission.decision_request)
                        .map_err(|e| fail(e.into()))?
                {
                    return Ok(Err(Refusal::InvalidRequest));
                }
                (Some(op_id), Some(material_hash))
            } else {
                (None, None)
            };
            // Verify owned D5/H5 decision origin metadata when present on the
            // cited `security.decision` event.
            let engaged = &current.identity.subject;
            let receipt = &request.admission.admission.receipt;
            if !verify_decision_owned_origin(
                tx,
                receipt.audit_seq,
                bound_launch_op,
                bound_material_hash.as_deref(),
                &engaged.broker_id,
                &engaged.incarnation_id,
            )
            .map_err(fail)?
            {
                return Ok(Err(Refusal::InvalidRequest));
            }
            // Enforce active E1 egress policy when `LaunchSpecV1.egress` is
            // requested, and bind the active tenant & session policy digests
            // into the reservation attribution so policy drift fails closed.
            let (egress_tenant_policy_digest, egress_session_policy_digest) =
                if launch.egress.is_some() {
                    let Some((tenant_digest, session_digest)) =
                        crate::audit::egress::current_egress_policy_admits(
                            tx,
                            &launch.session_id,
                            clock.at(),
                        )
                        .map_err(fail)?
                    else {
                        return Ok(Err(Refusal::LaunchClosed));
                    };
                    (Some(tenant_digest), Some(session_digest))
                } else {
                    (None, None)
                };
            // Deterministic re-evaluation only: the receipt below is the
            // durable initial decision, and the paid evaluation happened there.
            let decision_request = &request.admission.admission.decision_request;
            let deterministic = policy::evaluate(policy, decision_request);
            let worker_record = match self.build_admission_record(
                tx,
                &request.admission.admission,
                policy,
                deterministic,
                Value::Null,
                quota,
            ) {
                Ok(record) => record,
                Err(error) => return admission_refusal(self, &error).map(Err),
            };
            let worker = worker_record.worker.as_ref();
            let attribution = OwnedReservationAttributionV1 {
                version: OWNED_RESERVATION_VERSION_V1,
                profile: OWNED_RESERVATION_PROFILE_V1.into(),
                installation_id: engaged.installation_id.clone(),
                closure_id: engaged.closure_id.clone(),
                tenant_id: engaged.tenant_id.clone(),
                control_namespace_uuid: engaged.control_namespace_uuid.clone(),
                source_id: engaged.source_id.clone(),
                source_format: engaged.source_format,
                broker_id: engaged.broker_id.clone(),
                incarnation_id: engaged.incarnation_id.clone(),
                credential_id: engaged.credential_id.clone(),
                binding_revision: engaged.binding_revision,
                grant_revision: engaged.grant_revision,
                authority_id: authority.authority_id.clone(),
                runtime_kind: authority.runtime_kind,
                operation_id: request.operation_id().to_owned(),
                session_id: launch.session_id.clone(),
                decision_receipt_seq: receipt.audit_seq,
                decision_receipt_hash: receipt.audit_hash.clone(),
                session_grant_revision: session.revision,
                worker_id: worker.map(|worker| worker.worker_id.clone()),
                attempt_id: worker.map(|worker| worker.attempt.attempt_id.clone()),
                request_hash: input_hash.clone(),
                verified_at: current.evaluated_at.clone(),
                launch_operation_id: bound_launch_op.map(|id| id.to_string()),
                launch_material_hash: bound_material_hash,
                egress_tenant_policy_digest: worker.and(egress_tenant_policy_digest),
                egress_session_policy_digest: worker.and(egress_session_policy_digest),
            };
            attribution
                .validate()
                .map_err(|_| Code::ResponseUnpublishable)?;
            let record = Record::owned(request.clone(), worker_record, attribution);
            let stored = self.persist_supervision_record(tx, &record).map_err(fail)?;
            let value = published(&stored, &record, false)?;
            self.owned_public(&value)?;
            Ok(Ok(value))
        })
    }

    /// The first-start claim of an owned worker (M2), presented by its
    /// attributed broker. In one checked `Business` transaction of the shared
    /// owned body: the presented bearer is authenticated again and engaged,
    /// the worker's attribution must name the engaged broker and incarnation
    /// (another broker of the tenant is `Forbidden`, a worker of another rail
    /// a `StateConflict`), then the attribution must still be current and the
    /// shared claim body consumes the arm. A closed attribution is a
    /// `StateConflict`. Every refusal rolls back.
    pub(crate) fn owned_claim_armed_start(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &ArmedStartClaimV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<MutationResultV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                owned_admission::presented_attribution(
                    tx,
                    &request.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                operation_taken(self, tx, &Input::WorkerClaim(Box::new(request.clone())))?;
                let result = self
                    .claim_armed_start_in(tx, access, request, clock.at(), oidc)
                    .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// One worker transition of an owned worker (M2), presented by its
    /// attributed broker, in the same transaction shape as the claim: the
    /// engaged broker and incarnation must be the attribution's, then the
    /// owned step body applies (`Store::mutate_owned_worker_in`).
    pub(crate) fn owned_mutate_worker(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        mutation: &WorkerMutationV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<MutationResultV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let result = owned_admission::presented_attribution(
                    tx,
                    &mutation.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .and_then(|attribution| {
                    self.mutate_owned_worker_in(tx, mutation, &attribution, clock.at(), oidc)
                })
                .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Arm an owned worker for start/helper execution.
    pub(crate) fn owned_arm_execution(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &ArmV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedChecked<Result<ArmResultV1, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<ArmResultV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let attribution = owned_admission::presented_attribution(
                    tx,
                    &request.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                operation_taken(self, tx, &Input::Arm(Box::new(request.clone())))?;
                let result = self
                    .arm_execution_in(tx, access, request, &attribution, clock.at(), oidc)
                    .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Read one execution arm of an owned worker.
    pub(crate) fn owned_execution_arm(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        worker_id: &str,
        arm_id: &str,
    ) -> OwnedChecked<Result<Option<ArmResultV1>, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<Option<ArmResultV1>, Step>(
            access,
            &proof,
            false,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                owned_admission::presented_attribution(
                    tx,
                    worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                let result = self
                    .execution_arm_in(tx, access, worker_id, arm_id)
                    .map_err(|error| step_failure(self, &error))?;
                if let Some(arm) = &result {
                    self.owned_public(arm)?;
                }
                Ok(result)
            },
        ))
    }

    /// Claim an owned helper start (import, verification, final scan, export).
    pub(crate) fn owned_claim_helper_start(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &HelperStartClaimV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedChecked<Result<HelperClaimResultV1, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<HelperClaimResultV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let attribution = owned_admission::presented_attribution(
                    tx,
                    &request.arm_receipt.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                operation_taken(self, tx, &Input::HelperClaim(Box::new(request.clone())))?;
                let result = self
                    .claim_helper_start_in(tx, access, request, &attribution, clock.at(), oidc)
                    .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Record an owned helper observation.
    pub(crate) fn owned_observe_helper(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &HelperObservationV1,
    ) -> OwnedChecked<Result<MutationReceiptV1, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<MutationReceiptV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                owned_admission::presented_attribution(
                    tx,
                    &request.arm_receipt.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                operation_taken(
                    self,
                    tx,
                    &Input::HelperObservation(Box::new(request.clone())),
                )?;
                let result = self
                    .observe_helper_in(tx, access, request)
                    .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Record an owned helper cleanup.
    pub(crate) fn owned_record_helper_cleanup(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &HelperCleanupV1,
    ) -> OwnedChecked<Result<MutationReceiptV1, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<MutationReceiptV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                owned_admission::presented_attribution(
                    tx,
                    &request.arm_receipt.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                operation_taken(self, tx, &Input::HelperCleanup(Box::new(request.clone())))?;
                let result = self
                    .record_helper_cleanup_in(tx, access, request)
                    .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Request an owned export on an attributed worker.
    pub(crate) fn owned_request_export(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &ExportRequestV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedChecked<Result<MutationReceiptV1, Refusal>> {
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<MutationReceiptV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let attribution = owned_admission::presented_attribution(
                    tx,
                    &request.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                operation_taken(self, tx, &Input::Export(Box::new(request.clone())))?;
                let result = self
                    .request_export_in(tx, access, request, &attribution, clock.at(), oidc)
                    .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Record one closed broker-observed execution event bound to an owned
    /// worker (`ExecutionEvents` member). Enforces closed kind set, exact
    /// worker/attempt/session attribution, broker delivery stamping, redaction
    /// invariance on trusted fields, and idempotent replay/conflict semantics.
    pub(crate) fn owned_execution_event(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        worker_id: &str,
        request: &OwnedExecutionEventRequestV1,
    ) -> OwnedChecked<Result<OwnedExecutionEventResultV1, Refusal>> {
        if request.validate(worker_id).is_err()
            || !owned_execution_event_kind_allowed(&request.event.kind)
            || (request.event.command.is_some() && request.event.kind != "broker.batch.result")
            || request.event.decision.is_some()
        {
            return Ok(Err(Refusal::InvalidRequest));
        }
        if request.event.kind == crate::audit::RETIREMENT_RESUME_EVENT_KIND
            && crate::audit::retirement_resume_record(&request.event).is_err()
        {
            return Ok(Err(Refusal::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(
            self.owned_business_with::<OwnedExecutionEventResultV1, Step>(
                access,
                &proof,
                true,
                |tx, clock| {
                    let current = self.owned_current(tx, clock, facts, identity)?;
                    if !admitted_format(&current) {
                        return Err(Step::Refused(Refusal::FormatNotAdmitted));
                    }
                    let engaged = &current.identity.subject;
                    let attribution = owned_admission::presented_attribution(
                        tx,
                        worker_id,
                        (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                    )
                    .map_err(|error| step_failure(self, &error))?;
                    if attribution.attempt_id.as_deref() != Some(request.attempt_id.as_str()) {
                        return Err(Step::Refused(Refusal::StateConflict));
                    }
                    if request.event.session_id.as_deref() != Some(attribution.session_id.as_str())
                    {
                        return Err(Step::Refused(Refusal::InvalidRequest));
                    }
                    let worker = crate::audit::control::load_worker(tx, worker_id)
                        .and_then(|worker| worker.ok_or_else(|| ControlFailure::NotFound.into()))
                        .map_err(|error| step_failure(self, &error))?;
                    let decision =
                        admitted_worker_decision_event(tx, &worker, &attribution.session_id)
                            .map_err(|error| step_failure(self, &error))?;
                    let optional_matches =
                        |incoming: &Option<String>, expected: &Option<String>| {
                            incoming.is_none() || incoming == expected
                        };
                    let sandbox_matches = request.event.sandbox_id.is_none()
                        || request.event.sandbox_id == decision.sandbox_id
                        || request.event.sandbox_id.as_deref() == Some(worker_id);
                    let command_matches = match &request.event.command {
                        None => true,
                        Some(cmd) => {
                            request.event.kind == "broker.batch.result"
                                && decision.command.as_ref() == Some(cmd)
                                && &worker.launch.command == cmd
                        }
                    };
                    if !optional_matches(&request.event.agent_id, &decision.agent_id)
                        || !optional_matches(
                            &request.event.parent_agent_id,
                            &decision.parent_agent_id,
                        )
                        || !optional_matches(&request.event.project_id, &decision.project_id)
                        || !optional_matches(
                            &request.event.correlation_id,
                            &decision.correlation_id,
                        )
                        || !optional_matches(&request.event.trace_id, &decision.trace_id)
                        || !sandbox_matches
                        || !command_matches
                    {
                        return Err(Step::Refused(Refusal::InvalidRequest));
                    }
                    let derived_id = owned_execution_event_id(
                        &engaged.broker_id,
                        worker_id,
                        &request.attempt_id,
                        &request.event.id,
                    )
                    .map_err(|error| step_failure(self, &error))?;
                    let mut event = request.event.clone();
                    event.id = derived_id;
                    event.source = "broker".into();
                    event.provenance = "declared".into();
                    event.session_id = Some(attribution.session_id.clone());
                    event.agent_id = decision.agent_id;
                    event.parent_agent_id = decision.parent_agent_id;
                    event.project_id = decision.project_id;
                    event.correlation_id = decision.correlation_id;
                    event.trace_id = decision.trace_id;
                    event.sandbox_id = decision.sandbox_id.or_else(|| Some(worker_id.to_owned()));
                    if let Some(obj) = event.data.as_object_mut() {
                        if obj.contains_key("owned_delivery") {
                            return Err(Step::Refused(Refusal::InvalidRequest));
                        }
                        obj.insert(
                            "owned_delivery".into(),
                            serde_json::json!({
                                "broker_id": engaged.broker_id,
                                "incarnation_id": engaged.incarnation_id,
                                "worker_id": worker_id,
                                "attempt_id": request.attempt_id,
                                "client_event_id": request.event.id,
                            }),
                        );
                    } else {
                        return Err(Step::Refused(Refusal::InvalidRequest));
                    }
                    let before_id = event.id.clone();
                    let before_kind = event.kind.clone();
                    let before_source = event.source.clone();
                    let before_provenance = event.provenance.clone();
                    let before_session = event.session_id.clone();
                    let before_agent = event.agent_id.clone();
                    let before_parent_agent = event.parent_agent_id.clone();
                    let before_project = event.project_id.clone();
                    let before_sandbox = event.sandbox_id.clone();
                    let before_correlation = event.correlation_id.clone();
                    let before_trace = event.trace_id.clone();
                    let before_delivery = event.data.get("owned_delivery").cloned();
                    let (prepared, payload) = self
                        .prepare_event(event)
                        .map_err(|error| step_failure(self, &error))?;
                    if prepared.id != before_id
                        || prepared.kind != before_kind
                        || prepared.source != before_source
                        || prepared.provenance != before_provenance
                        || prepared.session_id != before_session
                        || prepared.agent_id != before_agent
                        || prepared.parent_agent_id != before_parent_agent
                        || prepared.project_id != before_project
                        || prepared.sandbox_id != before_sandbox
                        || prepared.correlation_id != before_correlation
                        || prepared.trace_id != before_trace
                        || prepared.data.get("owned_delivery") != before_delivery.as_ref()
                    {
                        return Err(Step::Refused(Refusal::InvalidRequest));
                    }
                    if prepared.kind == crate::audit::RETIREMENT_RESUME_EVENT_KIND
                        && crate::audit::retirement_resume_record(&prepared).is_err()
                    {
                        return Err(Step::Refused(Refusal::InvalidRequest));
                    }
                    let existing: Option<(i64, String, String)> = tx
                        .query_row(
                            "SELECT seq,hash,payload FROM events WHERE id=?1",
                            [&prepared.id],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        )
                        .optional()
                        .map_err(|error| step_failure(self, &error.into()))?;
                    let (seq, hash, replayed) = if let Some((seq, hash, stored_payload)) = existing
                    {
                        if stored_payload != payload {
                            return Err(Step::Refused(Refusal::OperationConflict));
                        }
                        (seq, hash, true)
                    } else {
                        let stored = self
                            .append_authorized_ordinary_in_transaction(tx, prepared, payload, clock)
                            .map_err(|error| {
                                if error.is::<EventIdConflict>() {
                                    Step::Refused(Refusal::OperationConflict)
                                } else {
                                    step_failure(self, &error)
                                }
                            })?;
                        (stored.seq, stored.hash, false)
                    };
                    let result = OwnedExecutionEventResultV1 {
                        version: 1,
                        worker_id: worker_id.to_owned(),
                        attempt_id: request.attempt_id.clone(),
                        event_id: before_id,
                        audit_seq: seq,
                        audit_hash: hash,
                        replayed,
                    };
                    self.owned_public(&result)?;
                    Ok(result)
                },
            ),
        )
    }

    /// Native owned E3 channel opening (`control16` / Store15 & Store16):
    /// authenticates broker & format, verifies live `require_opening_authority`
    /// (consumed `start_operation_id`, broker/incarnation match, `session_stopped`,
    /// live OIDC initiator admission, launch target & E1 egress policy non-drift),
    /// verifies `worker.state == Running` with `launch.egress.is_some()`, and
    /// durably records (or replays) `egress.channel.opened` atomically.
    pub(crate) fn owned_open_egress_channel(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        open: OwnedEgressChannelOpen<'_>,
    ) -> OwnedChecked<Result<EgressChannelOpeningReceiptV1, Refusal>> {
        let OwnedEgressChannelOpen {
            worker_id,
            request,
            oidc,
        } = open;
        if request.version != 1 || request.binding.worker_id != worker_id {
            return Ok(Err(Refusal::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(
            self.owned_business_with::<EgressChannelOpeningReceiptV1, Step>(
                access,
                &proof,
                true,
                |tx, clock| {
                    let current = self.owned_current(tx, clock, facts, identity)?;
                    if !admitted_format(&current) {
                        return Err(Step::Refused(Refusal::FormatNotAdmitted));
                    }
                    let engaged = &current.identity.subject;
                    let broker = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                    // Verify broker owns this worker even on replay.
                    owned_admission::presented_attribution(tx, worker_id, broker)
                        .map_err(|error| step_failure(self, &error))?;
                    // Check exact replay before requiring live lease/authority.
                    let existing_id = tx
                        .query_row(
                            "SELECT seq FROM events WHERE id=?1 AND kind LIKE 'egress.%'",
                            [request.observation_id.as_str()],
                            |row| row.get::<_, i64>(0),
                        )
                        .optional()
                        .map_err(|error| step_failure(self, &error.into()))?;
                    if existing_id.is_none() {
                        if !tx.lease.active {
                            return Err(Step::Refused(Refusal::SupervisionInactive));
                        }
                        let execution = owned_admission::require_opening_authority(
                            tx,
                            &self.tenant_id,
                            worker_id,
                            &request.binding.attempt_id,
                            broker,
                            clock.at(),
                            oidc,
                        )
                        .map_err(|error| step_failure(self, &error))?;
                        if execution.worker.launch.session_id != request.binding.session_id
                            || execution.worker.launch.egress.is_none()
                            || execution.worker.state != WorkerStateV1::Running
                        {
                            return Err(Step::Refused(Refusal::StateConflict));
                        }
                        // Require active E1 egress policy at opening time too.
                        let active_policy = crate::audit::egress::current_egress_policy_admits(
                            tx,
                            &request.binding.session_id,
                            clock.at(),
                        )
                        .map_err(|error| step_failure(self, &error))?;
                        if active_policy.is_none() {
                            return Err(Step::Refused(Refusal::LaunchClosed));
                        }
                    }
                    let receipt = self
                        .record_egress_channel_open_in(tx, clock, request)
                        .map_err(|error| match error.downcast_ref::<EgressJournalError>() {
                            Some(EgressJournalError::Conflict) => {
                                Step::Refused(Refusal::OperationConflict)
                            }
                            Some(EgressJournalError::Invalid) => {
                                Step::Refused(Refusal::InvalidRequest)
                            }
                            None => step_failure(self, &error),
                        })?;
                    self.owned_public(&receipt)?;
                    Ok(receipt)
                },
            ),
        )
    }

    /// Native owned E2 egress destination decision against the tenant's active
    /// Store15/Store16 E1 policy. Fresh decisions verify live execution authority
    /// (`require_opening_authority`) before writing; exact replays return the
    /// recorded receipt for the attributed broker.
    pub(crate) fn owned_egress_decide(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        decide: OwnedEgressDecide<'_>,
    ) -> OwnedChecked<Result<EgressDecisionV1, Refusal>> {
        let OwnedEgressDecide {
            worker_id,
            request,
            oidc,
        } = decide;
        if request.version != 1 || request.binding.worker_id != worker_id {
            return Ok(Err(Refusal::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<EgressDecisionV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let broker = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                owned_admission::presented_attribution(tx, worker_id, broker)
                    .map_err(|error| step_failure(self, &error))?;
                let existing_id = tx
                    .query_row(
                        "SELECT seq FROM events WHERE id=?1 AND kind LIKE 'egress.%'",
                        [request.decision_id.as_str()],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(|error| step_failure(self, &error.into()))?;
                let policy_state = if existing_id.is_none() {
                    if !tx.lease.active {
                        return Err(Step::Refused(Refusal::SupervisionInactive));
                    }
                    let execution = owned_admission::require_opening_authority(
                        tx,
                        &self.tenant_id,
                        worker_id,
                        &request.binding.attempt_id,
                        broker,
                        clock.at(),
                        oidc,
                    )
                    .map_err(|error| step_failure(self, &error))?;
                    if execution.worker.launch.session_id != request.binding.session_id
                        || execution.worker.launch.egress.is_none()
                        || execution.worker.state != WorkerStateV1::Running
                    {
                        return Err(Step::Refused(Refusal::StateConflict));
                    }
                    crate::audit::egress::evaluate_current_egress_policy(
                        tx,
                        &request.binding.session_id,
                        clock.at(),
                    )
                    .map_err(|error| step_failure(self, &error))?
                } else {
                    crate::audit::egress::EgressPolicyEvalStateV1::Inactive
                };
                let decision = self
                    .record_egress_decide_in(tx, clock, request, &policy_state)
                    .map_err(|error| match error.downcast_ref::<EgressJournalError>() {
                        Some(EgressJournalError::Conflict) => {
                            Step::Refused(Refusal::OperationConflict)
                        }
                        Some(EgressJournalError::Invalid) => Step::Refused(Refusal::InvalidRequest),
                        None => step_failure(self, &error),
                    })?;
                self.owned_public(&decision)?;
                Ok(decision)
            },
        ))
    }

    /// Native owned E3 post-resolution numeric connect permit against the
    /// active Store15/Store16 E1 policy and live execution authority.
    pub(crate) fn owned_egress_issue_connect_permit(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        permit: OwnedEgressConnectPermit<'_>,
    ) -> OwnedChecked<Result<EgressConnectPermitReceiptV1, Refusal>> {
        let OwnedEgressConnectPermit {
            worker_id,
            request,
            oidc,
        } = permit;
        if request.version != 1
            || request.flow_id == 0
            || request.binding.epoch == 0
            || request.binding.worker_id != worker_id
            || request.ip != request.ip.to_canonical()
        {
            return Ok(Err(Refusal::InvalidRequest));
        }
        let Ok(permit_id) = request.permit_id() else {
            return Ok(Err(Refusal::InvalidRequest));
        };
        let proof = OwnedProof::Windowed(window, identity);
        let committed = step_outcome(
            self.owned_business_with::<(EgressConnectPermitReceiptV1, Option<(i64, i64)>), Step>(
                access,
                &proof,
                true,
                |tx, clock| {
                    let current = self.owned_current(tx, clock, facts, identity)?;
                    if !admitted_format(&current) {
                        return Err(Step::Refused(Refusal::FormatNotAdmitted));
                    }
                    let engaged = &current.identity.subject;
                    let broker = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                    owned_admission::presented_attribution(tx, worker_id, broker)
                        .map_err(|error| step_failure(self, &error))?;
                    let existing_id = tx
                        .query_row(
                            "SELECT seq FROM events WHERE id=?1 AND kind LIKE 'egress.%'",
                            [permit_id.as_str()],
                            |row| row.get::<_, i64>(0),
                        )
                        .optional()
                        .map_err(|error| step_failure(self, &error.into()))?;
                    let policy_state = if existing_id.is_none() {
                        if !tx.lease.active {
                            return Err(Step::Refused(Refusal::SupervisionInactive));
                        }
                        let execution = owned_admission::require_opening_authority(
                            tx,
                            &self.tenant_id,
                            worker_id,
                            &request.binding.attempt_id,
                            broker,
                            clock.at(),
                            oidc,
                        )
                        .map_err(|error| step_failure(self, &error))?;
                        if execution.worker.launch.session_id != request.binding.session_id
                            || execution.worker.launch.egress.is_none()
                            || execution.worker.state != WorkerStateV1::Running
                        {
                            return Err(Step::Refused(Refusal::StateConflict));
                        }
                        crate::audit::egress::evaluate_current_egress_policy(
                            tx,
                            &request.binding.session_id,
                            clock.at(),
                        )
                        .map_err(|error| step_failure(self, &error))?
                    } else {
                        crate::audit::egress::EgressPolicyEvalStateV1::Inactive
                    };
                    let (receipt, fresh_window) = self
                        .record_egress_connect_permit_in(tx, clock, request, &policy_state)
                        .map_err(|error| match error.downcast_ref::<EgressJournalError>() {
                            Some(EgressJournalError::Conflict) => {
                                Step::Refused(Refusal::OperationConflict)
                            }
                            Some(EgressJournalError::Invalid) => {
                                Step::Refused(Refusal::InvalidRequest)
                            }
                            None => step_failure(self, &error),
                        })?;
                    self.owned_public(&receipt)?;
                    Ok((receipt, fresh_window))
                },
            ),
        )?;
        match committed {
            Ok((receipt, Some((issued_at_ms, expires_at_ms)))) => {
                // A commit may outlast its window. Keep its history without granting a dial.
                if !(issued_at_ms..expires_at_ms).contains(&Utc::now().timestamp_millis()) {
                    return Ok(Err(Refusal::StateConflict));
                }
                Ok(Ok(receipt))
            }
            Ok((receipt, None)) => Ok(Ok(receipt)),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Native owned E3 broker egress observation (flow connection/close,
    /// channel close, direct attempts). Accepted for the attributed broker
    /// incarnation even after the worker stops so terminal audit closure
    /// completes durably.
    pub(crate) fn owned_egress_observe(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        observe: OwnedEgressObserve<'_>,
    ) -> OwnedChecked<Result<EgressReceiptV1, Refusal>> {
        let OwnedEgressObserve { worker_id, request } = observe;
        if request.version != 1 || request.observation.binding().worker_id != worker_id {
            return Ok(Err(Refusal::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<EgressReceiptV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let broker = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                owned_admission::presented_attribution(tx, worker_id, broker)
                    .map_err(|error| step_failure(self, &error))?;
                let receipt =
                    self.record_egress_observe_in(tx, clock, request)
                        .map_err(|error| match error.downcast_ref::<EgressJournalError>() {
                            Some(EgressJournalError::Conflict) => {
                                Step::Refused(Refusal::OperationConflict)
                            }
                            Some(EgressJournalError::Invalid) => {
                                Step::Refused(Refusal::InvalidRequest)
                            }
                            None => step_failure(self, &error),
                        })?;
                self.owned_public(&receipt)?;
                Ok(receipt)
            },
        ))
    }

    /// Native owned E3 read-only live egress decision renewal check. Any loss
    /// of live opening authority (human STOP, OIDC revocation, worker exit,
    /// lease loss) or E1 policy revocation/drift revokes all listed decisions
    /// so the broker closes upstream sockets immediately.
    pub(crate) fn owned_egress_renew(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        renew: OwnedEgressRenew<'_>,
    ) -> OwnedChecked<Result<EgressRenewResponseV1, Refusal>> {
        let OwnedEgressRenew {
            worker_id,
            request,
            oidc,
        } = renew;
        if request.version != 1
            || request.decisions.len() > 16
            || request.binding.worker_id != worker_id
        {
            return Ok(Err(Refusal::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<EgressRenewResponseV1, Step>(
            access,
            &proof,
            false,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let broker = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                owned_admission::presented_attribution(tx, worker_id, broker)
                    .map_err(|error| step_failure(self, &error))?;
                let authority_ok = tx.lease.active
                    && owned_admission::require_opening_authority(
                        tx,
                        &self.tenant_id,
                        worker_id,
                        &request.binding.attempt_id,
                        broker,
                        clock.at(),
                        oidc,
                    )
                    .is_ok_and(|execution| {
                        execution.worker.launch.session_id == request.binding.session_id
                            && execution.worker.launch.egress.is_some()
                            && execution.worker.state == WorkerStateV1::Running
                    });
                let response = if !authority_ok {
                    EgressRenewResponseV1 {
                        version: 1,
                        revoked: request.decisions.clone(),
                        expired: Vec::new(),
                    }
                } else {
                    let policy_state = crate::audit::egress::evaluate_current_egress_policy(
                        tx,
                        &request.binding.session_id,
                        clock.at(),
                    )
                    .map_err(|error| step_failure(self, &error))?;
                    self.read_egress_renew_in(tx, clock, request, &policy_state)
                        .map_err(|error| match error.downcast_ref::<EgressJournalError>() {
                            Some(EgressJournalError::Conflict) => {
                                Step::Refused(Refusal::OperationConflict)
                            }
                            Some(EgressJournalError::Invalid) => {
                                Step::Refused(Refusal::InvalidRequest)
                            }
                            None => step_failure(self, &error),
                        })?
                };
                self.owned_public(&response)?;
                Ok(response)
            },
        ))
    }

    /// Settlement of a never-claimed owned worker (H2), presented by its
    /// attributed broker incarnation, authenticated in this transaction. It
    /// needs neither the live execution authority nor a grant that still
    /// covers the reservation: it creates nothing and releases the quota of a
    /// worker whose start was never claimed. The presenter is recorded with
    /// the request; a claimed, settled or terminal worker is a
    /// `StateConflict`. Every refusal rolls back.
    // The owned settlement route is pending (native-session lot).
    #[allow(dead_code)]
    pub(crate) fn owned_settle_unclaimed(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &OwnedSettlementRequestV1,
    ) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
        request.validate()?;
        let proof = OwnedProof::Windowed(window, identity);
        step_outcome(self.owned_business_with::<MutationResultV1, Step>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let settlement = OwnedSettlementV1 {
                    request: request.clone(),
                    presenter: OwnedSettlementPresenterV1::Broker {
                        broker_id: engaged.broker_id.clone(),
                        incarnation_id: engaged.incarnation_id.clone(),
                    },
                };
                owned_admission::presented_attribution(
                    tx,
                    &request.worker_id,
                    (engaged.broker_id.as_str(), engaged.incarnation_id.as_str()),
                )
                .map_err(|error| step_failure(self, &error))?;
                operation_taken(
                    self,
                    tx,
                    &Input::OwnedSettlement(Box::new(settlement.clone())),
                )?;
                let result = self
                    .settle_unclaimed_in(tx, access, &settlement)
                    .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Settlement of a never-claimed owned worker by a nominative operator
    /// (H2, 1c), for a worker whose attributed incarnation can no longer
    /// present: its broker is revoked or a later grant names another
    /// incarnation. In one checked `Business` transaction of the retained
    /// source, without broker proof: the operator is revalidated (an active
    /// local account whose active tenant membership holds `SettleExecution`;
    /// an OIDC operator is refused fail-closed; any refusal is `Forbidden`),
    /// the incarnation must be retired (otherwise a `StateConflict`: the
    /// broker settles its own workers), and the shared settlement body records
    /// the operator with `declared` evidence. A worker whose start exists, or
    /// a `removed` evidence without a durable CreateIssued, is refused. Every
    /// refusal rolls back. `capability` must be `SettleExecution`.
    /// When `expected_generation` or `credential_id` are supplied (HTTP
    /// operator route), both are re-verified inside the committing SQLite
    /// `Business` transaction before commit so a concurrent credential
    /// revocation or discovery generation advance fails closed without TOCTOU.
    /// Settlement of an owned worker by a nominative operator whose selected
    /// `AuthorizedScopeV1` is revalidated inside the committing SQLite
    /// `Business` transaction: enforces `HumanLocal`, `Administration` mode,
    /// active membership holding `SettleExecution`, matching
    /// `authorization_revision`, and exact `organization_scope` match against
    /// the target worker's session `ResourceGrantV1` before committing
    /// settlement. Also admits post-`StartClaim` `InDoubt` workers whose
    /// broker incarnation is retired or whose allocation history latched
    /// `allocation_inconsistent`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_operator_settle_scoped(
        &self,
        access: &HumanSourceAccess<'_>,
        facts: &OwnedRetainedSourceFacts,
        scope: &crate::identity::AuthorizedScopeV1,
        capability: crate::identity::HumanCapabilityV1,
        request: &OwnedSettlementRequestV1,
        expected_generation: Option<crate::audit::HumanDiscoveryGeneration>,
        credential_id: Option<&str>,
    ) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
        self.owned_operator_settle_body(
            access,
            facts,
            OperatorSettlementAuthority::Scoped(scope),
            capability,
            request,
            expected_generation,
            credential_id,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_operator_settle(
        &self,
        access: &HumanSourceAccess<'_>,
        facts: &OwnedRetainedSourceFacts,
        operator: &crate::identity::PrincipalRefV1,
        capability: crate::identity::HumanCapabilityV1,
        request: &OwnedSettlementRequestV1,
        expected_generation: Option<crate::audit::HumanDiscoveryGeneration>,
        credential_id: Option<&str>,
    ) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
        self.owned_operator_settle_body(
            access,
            facts,
            OperatorSettlementAuthority::LegacyPrincipal(operator),
            capability,
            request,
            expected_generation,
            credential_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn owned_operator_settle_body(
        &self,
        access: &HumanSourceAccess<'_>,
        facts: &OwnedRetainedSourceFacts,
        authority: OperatorSettlementAuthority<'_>,
        capability: crate::identity::HumanCapabilityV1,
        request: &OwnedSettlementRequestV1,
        expected_generation: Option<crate::audit::HumanDiscoveryGeneration>,
        credential_id: Option<&str>,
    ) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
        request.validate()?;
        let operator = authority.principal();
        operator.validate().map_err(|_| Code::InvalidRequest)?;
        owned_check(
            capability == crate::identity::HumanCapabilityV1::SettleExecution
                && request.provenance == OwnedSettlementProvenanceV1::Declared,
            Code::InvalidRequest,
        )?;
        // No broker proof: the operator's principal/selected scope is the
        // authority, revalidated again in this transaction.
        step_outcome(self.owned_business_with::<MutationResultV1, Step>(
            access,
            &OwnedProof::Offline,
            true,
            |tx, clock| {
                self.owned_source(tx, facts)?;
                let fail = |error: anyhow::Error| step_failure(self, &error);
                let version: i64 = tx
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .map_err(|_| Code::SupervisionUnavailable)?;
                if !owned_admission::admits_owned_rail(version) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                if let Some(expected) = expected_generation {
                    let current_generation = crate::audit::human_modern::discovery_generation(tx)
                        .map_err(|_| Code::SupervisionUnavailable)?;
                    if current_generation != expected {
                        return Err(Step::Code(Code::SourceRebuildRequired));
                    }
                }
                if let Some(cred_id) = credential_id {
                    let row: Option<(i64, String)> = tx
                        .query_row(
                            "SELECT active,payload_json FROM identity_credentials WHERE credential_id=?1",
                            [cred_id],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .optional()
                        .map_err(|error| fail(error.into()))?;
                    let Some((active, payload)) = row else {
                        return Err(Step::Code(Code::AuthenticationRequired));
                    };
                    let binding: crate::identity::LocalCredentialV1 =
                        serde_json::from_str(&payload).map_err(|error| fail(error.into()))?;
                    let unexpired = match &binding.expires_at {
                        Some(expires_at) => chrono::DateTime::parse_from_rfc3339(expires_at)
                            .map(|at| at.with_timezone(&chrono::Utc) > clock.at())
                            .unwrap_or(false),
                        None => true,
                    };
                    if active != 1 || !binding.active || binding.principal != *operator || !unexpired
                    {
                        return Err(Step::Code(Code::AuthenticationRequired));
                    }
                }
                let scoped_org = match authority {
                    OperatorSettlementAuthority::Scoped(scope) => {
                        let rechecked =
                            owned_admission::require_operator_scope(tx, &self.tenant_id, scope)
                                .map_err(fail)?;
                        Some(rechecked.organization_scope().to_owned())
                    }
                    #[cfg(test)]
                    OperatorSettlementAuthority::LegacyPrincipal(principal) => {
                        owned_admission::require_operator(tx, &self.tenant_id, principal)
                            .map_err(fail)?;
                        None
                    }
                };
                let worker = crate::audit::control::load_worker(tx, &request.worker_id)
                    .and_then(|worker| worker.ok_or_else(|| ControlFailure::NotFound.into()))
                    .map_err(fail)?;
                if let Some(organization_scope) = scoped_org.as_deref() {
                    owned_admission::require_worker_organization_scope(
                        tx,
                        &self.tenant_id,
                        &worker.launch.session_id,
                        organization_scope,
                    )
                    .map_err(fail)?;
                }
                let (_, record) = owned_admission::worker_attribution(tx, &worker)
                    .map_err(fail)?
                    .ok_or(Step::Refused(Refusal::StateConflict))?;
                let (_, _, attribution) = record.owned_admission().map_err(fail)?;
                let retired = owned_admission::incarnation_retired(tx, attribution, i64::MAX)
                    .map_err(fail)?;
                let stranded_in_doubt = worker.state == WorkerStateV1::InDoubt
                    && worker.attempt.start_operation_id.is_some()
                    && worker.allocation_inconsistent;
                if !retired && !stranded_in_doubt {
                    return Err(Step::Refused(Refusal::StateConflict));
                }
                let settlement = OwnedSettlementV1 {
                    request: request.clone(),
                    presenter: OwnedSettlementPresenterV1::Operator {
                        principal: operator.clone(),
                        capability,
                    },
                };
                operation_taken(
                    self,
                    tx,
                    &Input::OwnedSettlement(Box::new(settlement.clone())),
                )?;
                let result = self
                    .settle_unclaimed_in(tx, access, &settlement)
                    .map_err(fail)?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// G05/E3 (d): settle every never-started reserved worker whose
    /// attributed broker is durably revoked, each in its own `Business`
    /// transaction of the retained source under `epoch`. Run right after a
    /// revocation and as the startup catch-up before the native activation.
    /// Only a worker whose durable state proves that no start was issued is
    /// settled: reserved (never StartIssued or InDoubt), holding quota, no
    /// CreateIssued, no start claim or emitter, no execution arm, no helper
    /// claim and no Kubernetes effect step; its broker's revocation must
    /// already be durable. A reserved worker has no runtime object, so its
    /// `absent` evidence follows from its state; the revocation (the
    /// operation that began the broker's current revoked span, and its
    /// event) declares the settlement. Each request is derived from durable
    /// facts only, so a repeated run settles nothing more. With nothing to
    /// settle nothing is written. Each settlement commits or rolls back
    /// whole; the first failure stops the run, is returned as a diagnostic
    /// and leaves the remaining workers held. The revocation is unaffected.
    pub(crate) fn owned_settle_revoked_reservations(
        &self,
        epoch: &crate::human_authority::HumanSourcesWriteEpoch,
        source: &crate::human_authority::OwnedSourceToken,
    ) -> Result<usize, OwnedSettlementDiagnosticV1> {
        let diagnostic = |error: anyhow::Error| OwnedSettlementDiagnosticV1 {
            code: classify(self, &error),
        };
        #[cfg(test)]
        if FAIL_REVOKED_SETTLEMENT.with(std::cell::Cell::get) {
            return Err(diagnostic(anyhow::anyhow!("injected settlement failure")));
        }
        let facts = OwnedRetainedSourceFacts::from_token(source)
            .map_err(|code| OwnedSettlementDiagnosticV1 { code })?;
        let access = HumanSourceAccess::write(epoch, source).map_err(diagnostic)?;
        // Candidates are read without a write; each one is checked again in
        // its own settling transaction.
        let candidates = self
            .settlement_transaction(&access, &facts, |tx, _| self.revoked_candidates(tx))
            .map_err(diagnostic)?;
        let mut settled = 0;
        for worker_id in candidates {
            if self
                .settlement_transaction(&access, &facts, |tx, _| {
                    self.settle_revoked_in(tx, &access, &worker_id)
                })
                .map_err(diagnostic)?
            {
                settled += 1;
            }
        }
        let k8s_candidates = self
            .settlement_transaction(&access, &facts, |tx, _| {
                self.revoked_kubernetes_session_candidates(tx)
            })
            .map_err(diagnostic)?;
        for reservation_id in k8s_candidates {
            if self
                .settlement_transaction(&access, &facts, |tx, clock| {
                    self.settle_revoked_kubernetes_session_in(tx, clock, &reservation_id)
                })
                .map_err(diagnostic)?
            {
                settled += 1;
            }
        }
        Ok(settled)
    }

    /// One checked `Business` transaction of the retained source. It commits
    /// only when `work` returned a value that wrote (`Commit`), so a read or a
    /// no-op leaves the head unchanged.
    fn settlement_transaction<T: SettlementWork>(
        &self,
        access: &HumanSourceAccess<'_>,
        facts: &OwnedRetainedSourceFacts,
        work: impl FnOnce(
            &CheckedTransaction<'_>,
            &crate::audit::workload::AuthorizedControlTimeV1,
        ) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        // Never wait on the control mutex while retaining a write epoch.
        let mut db = self
            .db
            .try_lock()
            .map_err(|_| crate::human_authority::HumanAuthorityFailure::StorageUnavailable)?;
        let tx = self.begin_checked_scoped(&mut db, access, StoreOperationClass::Business)?;
        self.owned_source(&tx, facts)?;
        let clock = crate::audit::workload::capture_control_time(&tx)?;
        let value = work(&tx, &clock)?;
        if value.wrote() {
            self.commit_authorized(tx, &clock)?;
        }
        Ok(value)
    }

    /// The workers the catch-up may settle, in identifier order.
    fn revoked_candidates(&self, tx: &CheckedTransaction<'_>) -> anyhow::Result<Vec<String>> {
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !owned_admission::admits_owned_rail(version) {
            return Ok(Vec::new());
        }
        let mut statement =
            tx.prepare("SELECT worker_id FROM workers WHERE quota_held=1 ORDER BY worker_id")?;
        let workers = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        let mut candidates = Vec::new();
        for worker_id in workers {
            if self.revoked_settlement(tx, &worker_id)?.is_some() {
                candidates.push(worker_id);
            }
        }
        Ok(candidates)
    }

    /// The settlement of `worker_id` by its broker's durable revocation, when
    /// its durable state proves that no start was issued.
    fn revoked_settlement(
        &self,
        tx: &CheckedTransaction<'_>,
        worker_id: &str,
    ) -> anyhow::Result<Option<OwnedSettlementV1>> {
        let worker =
            crate::audit::control::load_worker(tx, worker_id)?.ok_or(ControlFailure::NotFound)?;
        if worker.state != crate::control::WorkerStateV1::Reserved
            || !worker.quota_held
            || worker.attempt.create_operation_id.is_some()
            || worker.attempt.start_operation_id.is_some()
            || worker.attempt.start_emitter_id.is_some()
            || execution_started(tx, worker_id)?
        {
            return Ok(None);
        }
        let Some((_, record)) = owned_admission::worker_attribution(tx, &worker)? else {
            return Ok(None);
        };
        let (_, _, attribution) = record.owned_admission()?;
        let Some((operation_id, event_seq, revoked_at)) =
            revocation_of(tx, &attribution.broker_id)?
        else {
            return Ok(None);
        };
        Ok(Some(OwnedSettlementV1 {
            request: OwnedSettlementRequestV1 {
                version: OWNED_SETTLEMENT_VERSION_V1,
                operation_id: revocation_settlement_id(&operation_id, &worker.worker_id)?,
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                evidence: OwnedSettlementEvidenceV1::Absent,
                provenance: OwnedSettlementProvenanceV1::Declared,
                observed_at: revoked_at,
            },
            presenter: OwnedSettlementPresenterV1::Revocation {
                operation_id,
                event_seq,
            },
        }))
    }

    /// One worker's settlement in its own transaction; `false` when the
    /// worker no longer qualifies (nothing is written).
    fn settle_revoked_in(
        &self,
        tx: &CheckedTransaction<'_>,
        access: &HumanSourceAccess<'_>,
        worker_id: &str,
    ) -> anyhow::Result<bool> {
        let Some(settlement) = self.revoked_settlement(tx, worker_id)? else {
            return Ok(false);
        };
        self.settle_unclaimed_in(tx, access, &settlement)?;
        Ok(true)
    }

    /// Reopen an owned execution by the `start_operation_id` of its consumed
    /// claim and return the exact reservation result retained for it, under
    /// the caller's scoped access. Reading it authorizes nothing.
    // The owned E3 opening is the production consumer; its route is pending.
    #[allow(dead_code)]
    pub(crate) fn owned_reservation_by_start_operation(
        &self,
        access: &HumanSourceAccess<'_>,
        facts: &OwnedRetainedSourceFacts,
        start_operation_id: &str,
    ) -> OwnedChecked<Option<OwnedSupervisedReservationResultV1>> {
        self.owned_business(access, &OwnedProof::Offline, false, |tx, _| {
            self.owned_source(tx, facts)?;
            let fail = |error: anyhow::Error| classify(self, &error);
            let Some(execution) =
                owned_admission::execution_by_start_operation(tx, start_operation_id)
                    .map_err(fail)?
            else {
                return Ok(None);
            };
            let (stored, record) = &execution.reservation;
            let value = published(stored, record, true)?;
            self.owned_public(&value)?;
            Ok(Some(value))
        })
    }
}

fn relay_step_failure(store: &Store, error: &anyhow::Error) -> RelayStep {
    if !store.healthy() {
        return RelayStep::Code(classify(store, error));
    }
    if error.downcast_ref::<BrokerRegistryFailureV1>()
        == Some(&BrokerRegistryFailureV1::PermissionDenied)
    {
        return RelayStep::Refused(ExecutionCode::Forbidden);
    }
    if let Some(relay) = error.downcast_ref::<RelayFailure>() {
        return RelayStep::Refused(match relay {
            RelayFailure::InvalidRequest => ExecutionCode::InvalidRequest,
            RelayFailure::Forbidden => ExecutionCode::Forbidden,
            RelayFailure::NotFound => ExecutionCode::NotFound,
            RelayFailure::Conflict => ExecutionCode::OperationConflict,
            RelayFailure::Expired => ExecutionCode::StateConflict,
            RelayFailure::RateLimited | RelayFailure::Capacity => {
                ExecutionCode::ExecutionUnavailable
            }
        });
    }
    match admission_refusal(store, error) {
        Ok(Refusal::Forbidden) => RelayStep::Refused(ExecutionCode::Forbidden),
        Ok(Refusal::StateConflict) => RelayStep::Refused(ExecutionCode::StateConflict),
        Ok(Refusal::FormatNotAdmitted) => RelayStep::Refused(ExecutionCode::FormatNotAdmitted),
        Ok(Refusal::SupervisionInactive) => RelayStep::Refused(ExecutionCode::SupervisionInactive),
        Ok(Refusal::CapabilityUnavailable) => {
            RelayStep::Refused(ExecutionCode::OperationNotAvailable)
        }
        Ok(Refusal::InvalidRequest) => RelayStep::Refused(ExecutionCode::InvalidRequest),
        Ok(Refusal::IdentityMismatch) => RelayStep::Refused(ExecutionCode::IdentityMismatch),
        Ok(Refusal::OperationConflict) => RelayStep::Refused(ExecutionCode::OperationConflict),
        Ok(Refusal::LaunchClosed) => RelayStep::Refused(ExecutionCode::LaunchClosed),
        Err(code) => RelayStep::Code(code),
    }
}

enum RelayStep {
    Code(Code),
    Refused(ExecutionCode),
}

impl From<Code> for RelayStep {
    fn from(code: Code) -> Self {
        Self::Code(code)
    }
}

fn relay_step_outcome<T>(outcome: Result<T, RelayStep>) -> OwnedChecked<Result<T, ExecutionCode>> {
    match outcome {
        Ok(result) => Ok(Ok(result)),
        Err(RelayStep::Refused(code)) => Ok(Err(code)),
        Err(RelayStep::Code(code)) => Err(code),
    }
}

impl Store {
    /// Grant one directed worker relay channel between two workers owned by the
    /// authenticated broker incarnation (`RelayGrant` member, native R5).
    /// Revalidates both workers' current session attribution (broker, binding,
    /// active initiator with `LaunchSession`, live OIDC admission, egress policy)
    /// and enforces a common session owner and matching egress policy (OPUS-193).
    pub(crate) fn owned_relay_grant(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        input: &RelayGrantV1,
        oidc: Option<owned_admission::OidcInitiatorAdmits<'_>>,
    ) -> OwnedChecked<Result<RelayReceiptV1, ExecutionCode>> {
        let proof = OwnedProof::Windowed(window, identity);
        relay_step_outcome(self.owned_business_with::<RelayReceiptV1, RelayStep>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(RelayStep::Refused(ExecutionCode::FormatNotAdmitted));
                }
                if !tx.lease.active {
                    return Err(RelayStep::Refused(ExecutionCode::SupervisionInactive));
                }
                let engaged = &current.identity.subject;
                let pair = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                let src = owned_admission::presented_attribution(tx, &input.source.worker_id, pair)
                    .map_err(|error| relay_step_failure(self, &error))?;
                let dst =
                    owned_admission::presented_attribution(tx, &input.destination.worker_id, pair)
                        .map_err(|error| relay_step_failure(self, &error))?;
                let src_session = uuid::Uuid::parse_str(&src.session_id)
                    .map_err(|_| RelayStep::Refused(ExecutionCode::InvalidRequest))?;
                let dst_session = uuid::Uuid::parse_str(&dst.session_id)
                    .map_err(|_| RelayStep::Refused(ExecutionCode::InvalidRequest))?;
                let src_stopped =
                    crate::audit::owned_session_stop::session_stopped(tx, src_session)
                        .map_err(|error| relay_step_failure(self, &error))?;
                let dst_stopped =
                    crate::audit::owned_session_stop::session_stopped(tx, dst_session)
                        .map_err(|error| relay_step_failure(self, &error))?;
                if src_stopped || dst_stopped {
                    return Err(RelayStep::Refused(ExecutionCode::StateConflict));
                }
                // OPUS-193: revalidate both sessions' initiators (active account/membership,
                // LaunchSession, live OIDC, target, egress) and require common owner & egress.
                owned_admission::require_current(tx, &engaged.tenant_id, &src, clock.at(), oidc)
                    .map_err(|error| relay_step_failure(self, &error))?;
                owned_admission::require_current(tx, &engaged.tenant_id, &dst, clock.at(), oidc)
                    .map_err(|error| relay_step_failure(self, &error))?;
                let src_grant =
                    owned_admission::current_session_grant(tx, &engaged.tenant_id, &src.session_id)
                        .map_err(|error| relay_step_failure(self, &error))?
                        .ok_or(RelayStep::Refused(ExecutionCode::Forbidden))?;
                let dst_grant =
                    owned_admission::current_session_grant(tx, &engaged.tenant_id, &dst.session_id)
                        .map_err(|error| relay_step_failure(self, &error))?
                        .ok_or(RelayStep::Refused(ExecutionCode::Forbidden))?;
                if src_grant.owner != dst_grant.owner
                    || src.egress_tenant_policy_digest != dst.egress_tenant_policy_digest
                    || src.egress_session_policy_digest != dst.egress_session_policy_digest
                {
                    return Err(RelayStep::Refused(ExecutionCode::Forbidden));
                }
                let result = self
                    .relay_grant_in(tx, clock, input, crate::audit::relay::Origin::OwnedBroker)
                    .map_err(|error| relay_step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Revoke one directed worker relay grant owned by the authenticated broker
    /// incarnation (`RelayRevoke` member, native R5).
    pub(crate) fn owned_relay_revoke(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        input: &RelayRevokeV1,
    ) -> OwnedChecked<Result<RelayReceiptV1, ExecutionCode>> {
        let proof = OwnedProof::Windowed(window, identity);
        relay_step_outcome(self.owned_business_with::<RelayReceiptV1, RelayStep>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(RelayStep::Refused(ExecutionCode::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let pair = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                if let Some((src_worker, dst_worker)) =
                    crate::audit::relay::relay_grant_endpoints(tx, &input.grant_id)
                        .map_err(|error| relay_step_failure(self, &error))?
                {
                    owned_admission::presented_attribution(tx, &src_worker, pair)
                        .map_err(|error| relay_step_failure(self, &error))?;
                    owned_admission::presented_attribution(tx, &dst_worker, pair)
                        .map_err(|error| relay_step_failure(self, &error))?;
                }
                let result = self
                    .relay_revoke_in(tx, clock, input, crate::audit::relay::Origin::OwnedBroker)
                    .map_err(|error| relay_step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Prune one expired relay message body belonging to workers owned by the
    /// authenticated broker incarnation (`RelayPrune` member, native R5).
    pub(crate) fn owned_relay_prune(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        input: &RelayPruneV1,
    ) -> OwnedChecked<Result<RelayReceiptV1, ExecutionCode>> {
        let proof = OwnedProof::Windowed(window, identity);
        relay_step_outcome(self.owned_business_with::<RelayReceiptV1, RelayStep>(
            access,
            &proof,
            true,
            |tx, clock| {
                let current = self.owned_current(tx, clock, facts, identity)?;
                if !admitted_format(&current) {
                    return Err(RelayStep::Refused(ExecutionCode::FormatNotAdmitted));
                }
                let engaged = &current.identity.subject;
                let pair = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                if let Some((src_worker, dst_worker)) =
                    crate::audit::relay::relay_message_endpoints(tx, &input.message_id)
                        .map_err(|error| relay_step_failure(self, &error))?
                {
                    owned_admission::presented_attribution(tx, &src_worker, pair)
                        .map_err(|error| relay_step_failure(self, &error))?;
                    owned_admission::presented_attribution(tx, &dst_worker, pair)
                        .map_err(|error| relay_step_failure(self, &error))?;
                }
                let result = self
                    .relay_prune_in(tx, clock, input, crate::audit::relay::Origin::OwnedBroker)
                    .map_err(|error| relay_step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
            },
        ))
    }

    /// Read metadata-only relay retention diagnostics on an owned tenant
    /// (`RelayRetention` member, native R5). `tenant` aggregates, `senders`,
    /// `grants`, and `prunable` are strictly scoped to workers attributed to
    /// the authenticated `(broker_id, incarnation_id)` so one broker can never
    /// observe another intra-tenant broker's worker IDs, grant IDs, channel
    /// names, message IDs, volumes, or expiry instants. `tenant.limit` stays
    /// the tenant policy ceiling.
    pub(crate) fn owned_relay_retention(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        limit: u32,
    ) -> OwnedChecked<Result<RelayRetentionStatusV1, ExecutionCode>> {
        let proof = OwnedProof::Windowed(window, identity);
        relay_step_outcome(
            self.owned_business_with::<RelayRetentionStatusV1, RelayStep>(
                access,
                &proof,
                false,
                |tx, clock| {
                    let current = self.owned_current(tx, clock, facts, identity)?;
                    if !admitted_format(&current) {
                        return Err(RelayStep::Refused(ExecutionCode::FormatNotAdmitted));
                    }
                    let engaged = &current.identity.subject;
                    let pair = (engaged.broker_id.as_str(), engaged.incarnation_id.as_str());
                    let mut owned_workers = std::collections::BTreeMap::<String, bool>::new();
                    let mut worker_owned = |worker_id: &str| -> anyhow::Result<bool> {
                        if let Some(&cached) = owned_workers.get(worker_id) {
                            return Ok(cached);
                        }
                        let admitted =
                            match owned_admission::presented_attribution(tx, worker_id, pair) {
                                Ok(_) => true,
                                Err(error)
                                    if error.downcast_ref::<BrokerRegistryFailureV1>()
                                        == Some(&BrokerRegistryFailureV1::PermissionDenied)
                                        || matches!(
                                            error.downcast_ref::<ControlFailure>(),
                                            Some(
                                                ControlFailure::NotFound | ControlFailure::Conflict
                                            )
                                        ) =>
                                {
                                    false
                                }
                                Err(error) => return Err(error),
                            };
                        owned_workers.insert(worker_id.to_owned(), admitted);
                        Ok(admitted)
                    };
                    let result = self
                        .relay_retention_status_filtered_in(tx, clock, limit, |message| {
                            Ok(worker_owned(&message.source.worker_id)?
                                && worker_owned(&message.destination.worker_id)?)
                        })
                        .map_err(|error| relay_step_failure(self, &error))?;
                    self.owned_public(&result)?;
                    Ok(result)
                },
            ),
        )
    }
}

#[cfg(all(test, unix))]
#[path = "owned_reservation_tests.rs"]
pub(in crate::audit) mod tests;
