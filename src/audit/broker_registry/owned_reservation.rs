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
//! not checked yet (identity lot); such a reservation is `NOT_RUN`.
use super::*;
use crate::{
    audit::{
        broker_registry::owned_supervision::{
            OwnedBrokerWindow, OwnedCurrent, OwnedProof, OwnedRetainedSourceFacts, classify,
            owned_check,
        },
        control::supervision::{self, Input, Record, owned_admission},
        supervision_admission as admission_codec,
    },
    broker_registry::{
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
        ArmedStartClaimV1, ControlFailure, MutationResultV1, QuotaPolicyV1, WorkerMutationV1,
    },
    policy,
};

/// Result of one reservation job: the shared owned proof codes outside, the
/// closed reservation refusals inside.
pub(crate) type OwnedReservationOutcome =
    OwnedChecked<Result<OwnedSupervisedReservationResultV1, Refusal>>;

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

fn step_outcome(
    outcome: Result<MutationResultV1, Step>,
) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
    match outcome {
        Ok(result) => Ok(Ok(result)),
        Err(Step::Refused(refusal)) => Ok(Err(refusal)),
        Err(Step::Code(code)) => Err(code),
    }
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

/// The worker a settlement names; an absent worker is `NotFound`.
fn load_worker_for_settlement(
    db: &Connection,
    worker_id: &str,
) -> anyhow::Result<crate::control::WorkerV1> {
    let snapshot: Option<String> = db
        .query_row(
            "SELECT snapshot_json FROM workers WHERE worker_id=?1",
            [worker_id],
            |row| row.get(0),
        )
        .optional()?;
    let snapshot = snapshot.ok_or(ControlFailure::NotFound)?;
    Ok(serde_json::from_str(&snapshot)?)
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
    // The owned reservation route is pending (native-session lot).
    #[allow(clippy::too_many_arguments, dead_code)]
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
            let Some(session) =
                owned_admission::current_session_grant(tx, &self.tenant_id, &launch.session_id)
                    .map_err(fail)?
            else {
                return Ok(Err(Refusal::LaunchClosed));
            };
            // Broker-driven effect: the initiator is revalidated first.
            if let Err(error) = owned_admission::require_initiator(tx, &self.tenant_id, &session) {
                return match error.downcast_ref::<BrokerRegistryFailureV1>() {
                    Some(BrokerRegistryFailureV1::PermissionDenied) => {
                        Ok(Err(Refusal::LaunchClosed))
                    }
                    _ => Err(fail(error)),
                };
            }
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
            let engaged = &current.identity.subject;
            let receipt = &request.admission.admission.receipt;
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
            };
            attribution
                .validate()
                .map_err(|_| Code::ResponseUnpublishable)?;
            let record = Record::owned(request.clone(), worker_record, attribution);
            let stored = self.persist_supervision_record(tx, &record).map_err(fail)?;
            self.validate_supervision_write(tx).map_err(fail)?;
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
    // The owned claim route is pending (native-session lot).
    #[allow(dead_code)]
    pub(crate) fn owned_claim_armed_start(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &ArmedStartClaimV1,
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
                    .claim_armed_start_in(tx, access, request, clock.at())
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
    // The owned transition route is pending (native-session lot).
    #[allow(dead_code)]
    pub(crate) fn owned_mutate_worker(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        mutation: &WorkerMutationV1,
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
                    self.mutate_owned_worker_in(tx, mutation, &attribution, clock.at())
                })
                .map_err(|error| step_failure(self, &error))?;
                self.owned_public(&result)?;
                Ok(result)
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
    // The operator settlement route is pending (downstream lane).
    #[allow(dead_code)]
    pub(crate) fn owned_operator_settle(
        &self,
        access: &HumanSourceAccess<'_>,
        facts: &OwnedRetainedSourceFacts,
        operator: &crate::identity::PrincipalRefV1,
        capability: crate::identity::HumanCapabilityV1,
        request: &OwnedSettlementRequestV1,
    ) -> OwnedChecked<Result<MutationResultV1, Refusal>> {
        request.validate()?;
        operator.validate().map_err(|_| Code::InvalidRequest)?;
        owned_check(
            capability == crate::identity::HumanCapabilityV1::SettleExecution
                && request.provenance == OwnedSettlementProvenanceV1::Declared,
            Code::InvalidRequest,
        )?;
        // No broker proof: the operator's principal is the authority, read
        // again in this transaction.
        step_outcome(self.owned_business_with::<MutationResultV1, Step>(
            access,
            &OwnedProof::Offline,
            true,
            |tx, _| {
                self.owned_source(tx, facts)?;
                let fail = |error: anyhow::Error| step_failure(self, &error);
                let version: i64 = tx
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .map_err(|_| Code::SupervisionUnavailable)?;
                if !owned_admission::admits_owned_rail(version) {
                    return Err(Step::Refused(Refusal::FormatNotAdmitted));
                }
                owned_admission::require_operator(tx, &self.tenant_id, operator).map_err(fail)?;
                let worker = load_worker_for_settlement(tx, &request.worker_id).map_err(fail)?;
                let (_, record) = owned_admission::worker_attribution(tx, &worker)
                    .map_err(fail)?
                    .ok_or(Step::Refused(Refusal::StateConflict))?;
                let (_, _, attribution) = record.owned_admission().map_err(fail)?;
                if !owned_admission::incarnation_retired(tx, attribution, i64::MAX).map_err(fail)? {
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
            .settlement_transaction(&access, &facts, |tx| self.revoked_candidates(tx))
            .map_err(diagnostic)?;
        let mut settled = 0;
        for worker_id in candidates {
            if self
                .settlement_transaction(&access, &facts, |tx| {
                    self.settle_revoked_in(tx, &access, &worker_id)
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
        work: impl FnOnce(&CheckedTransaction<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        // Never wait on the control mutex while retaining a write epoch.
        let mut db = self
            .db
            .try_lock()
            .map_err(|_| crate::human_authority::HumanAuthorityFailure::StorageUnavailable)?;
        let tx = self.begin_checked_scoped(&mut db, access, StoreOperationClass::Business)?;
        self.owned_source(&tx, facts)?;
        let clock = crate::audit::workload::capture_control_time(&tx)?;
        let value = work(&tx)?;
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
        let worker = load_worker_for_settlement(tx, worker_id)?;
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

#[cfg(all(test, unix))]
#[path = "owned_reservation_tests.rs"]
pub(in crate::audit) mod tests;
