//! Owned provider-activity batches, the Store side of the `ProviderActivity`
//! member of the owned broker-execution profile, on the retained 14/15
//! source only.
//!
//! One checked `Business` transaction re-authenticates the same broker bearer
//! inside its discovery window and rebuilds the engaged identity. The worker
//! named by the route must exist, carry the attempt named by the request, and
//! run under an execution authority that belongs to this broker both in the
//! registry and in its current grant. The session is read from the worker's
//! durable admission. Every event must carry it, and its id must be the spool
//! identity of that session and of the submitted position, so that no broker
//! can pre-claim another session's ids. The correlation fields must equal the
//! admitted decision's. The events are masked by the Store dictionary, stamped
//! with the delivering broker and appended with the ordinary tenant capacity
//! in the same transaction: an identical replay returns the stored rows, and a
//! different payload for a stored id rolls the whole batch back as
//! `OperationConflict`. Every refusal precedes the commit, so a refused batch
//! leaves no event. Nothing here changes a worker, a quota, a grant or an
//! authority.
//!
//! Refusals use the presence codes of `broker_supervision_owned_v2`; the
//! execution profile publishes them through its own closed envelope. The
//! deterministic audit refusals are distinct from a temporary unavailability:
//! an exhausted audit is `AuditUnavailable` (wait for the operator) and an
//! event dated at or before the archive horizon is `SequenceConflict` (stop).
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the execution route that calls this entry belongs to the native-session lot"
    )
)]
use super::*;
use crate::{
    audit::broker_registry::owned_supervision::{
        OwnedBrokerWindow, OwnedProof, OwnedRetainedSourceFacts, classify, owned_check,
    },
    broker_registry::owned_supervision::{OwnedChecked, OwnedSupervisionErrorCodeV2 as Code},
    control::WorkerV1,
    provider_activity::{
        spool::event_id,
        wire::{
            DELIVERY_KEY, OWNED_PROVIDER_ACTIVITY_VERSION_V1, OwnedProviderActivityRequestV1,
            OwnedProviderActivityResultV1, OwnedProviderActivityStoredV1,
        },
    },
};

/// Untyped physical capacity refusals of the shared ordinary appender.
const CAPACITY_EXHAUSTED: [&str; 2] = [
    "audit capacity exhausted; preserve audit and contact operator",
    "audit byte capacity exhausted",
];

/// The trusted fields of one event, which masking must leave unchanged.
type Binding<'a> = (
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    [Option<&'a str>; 7],
    bool,
    Option<&'a Value>,
);
fn binding(event: &Event) -> Binding<'_> {
    (
        event.id.as_str(),
        event.kind.as_str(),
        event.source.as_str(),
        event.provenance.as_str(),
        event.coverage.as_str(),
        [
            event.session_id.as_deref(),
            event.project_id.as_deref(),
            event.sandbox_id.as_deref(),
            event.agent_id.as_deref(),
            event.parent_agent_id.as_deref(),
            event.correlation_id.as_deref(),
            event.trace_id.as_deref(),
        ],
        event.command.is_none() && event.decision.is_none(),
        event.data.get("activity"),
    )
}

/// Closed classification of an append refusal inside the batch transaction.
fn append_failure(store: &Store, error: anyhow::Error) -> Code {
    if error.is::<EventIdConflict>() {
        return Code::OperationConflict;
    }
    if error.is::<crate::audit::retention::RetentionFailure>() {
        return Code::SequenceConflict;
    }
    if error.downcast_ref::<crate::audit::egress::EgressStoreFailure>()
        == Some(&crate::audit::egress::EgressStoreFailure::AuditReservationExhausted)
        || CAPACITY_EXHAUSTED.contains(&error.to_string().as_str())
    {
        return Code::AuditUnavailable;
    }
    classify(store, &error)
}

/// Correlation fields of the admitted decision, the only values an event of
/// this execution may carry.
struct Admitted {
    session: uuid::Uuid,
    session_id: String,
    fields: [Option<String>; 5],
}
impl Admitted {
    fn matches(&self, event: &Event) -> bool {
        event.session_id.as_deref() == Some(self.session_id.as_str())
            && [
                &event.project_id,
                &event.sandbox_id,
                &event.agent_id,
                &event.correlation_id,
                &event.trace_id,
            ]
            .iter()
            .zip(&self.fields)
            .all(|(field, admitted)| *field == admitted)
    }
}

/// The admitted decision of this worker, read from its receipt in the same
/// transaction. A missing or divergent decision record is audit evidence
/// that cannot bind the batch: the batch is refused, never accepted.
fn admitted(db: &Connection, worker: &WorkerV1) -> OwnedChecked<Admitted> {
    let unavailable = Code::AuditUnavailable;
    let (hash, payload) = db
        .query_row(
            "SELECT hash,payload FROM events WHERE seq=?1",
            [worker.receipt.audit_seq],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|_| unavailable)?
        .ok_or(unavailable)?;
    let decision: Event = serde_json::from_str(&payload).map_err(|_| unavailable)?;
    owned_check(
        hash == worker.receipt.audit_hash
            && decision.kind == crate::audit::decision_codec::KIND
            && decision.data.get("request_id").and_then(Value::as_str)
                == Some(worker.request_id.as_str())
            && decision.session_id.as_deref() == Some(worker.launch.session_id.as_str()),
        unavailable,
    )?;
    let session = uuid::Uuid::parse_str(&worker.launch.session_id).map_err(|_| Code::Forbidden)?;
    Ok(Admitted {
        session,
        session_id: worker.launch.session_id.clone(),
        fields: [
            decision.project_id,
            decision.sandbox_id,
            decision.agent_id,
            decision.correlation_id,
            decision.trace_id,
        ],
    })
}

impl Store {
    /// One owned provider-activity batch for the worker named by the route.
    pub(crate) fn owned_provider_activity(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        worker_id: &str,
        request: &OwnedProviderActivityRequestV1,
    ) -> OwnedChecked<OwnedProviderActivityResultV1> {
        request
            .validate(worker_id)
            .map_err(|_| Code::InvalidRequest)?;
        // Mask before the lock with the Store dictionary, refuse a dictionary
        // collision that would change a trusted field, then record the
        // delivering broker, which is not secret and never masked.
        let mut prepared = Vec::with_capacity(request.events.len());
        for entry in &request.events {
            super::event_codec::require_ordinary_kind(&entry.event.kind)
                .map_err(|_| Code::InvalidRequest)?;
            let (mut masked, _) = self
                .prepare_event(entry.event.clone())
                .map_err(|error| classify(self, &error))?;
            owned_check(
                binding(&masked) == binding(&entry.event),
                Code::InvalidRequest,
            )?;
            masked.data[DELIVERY_KEY] = serde_json::json!({
                "version": 1,
                "broker_id": identity.broker_id(),
            });
            let payload = serde_json::to_string(&masked).map_err(|_| Code::InvalidRequest)?;
            owned_check(payload.len() <= 131_072, Code::InvalidRequest)?;
            prepared.push((entry.seq, masked, payload));
        }
        let proof = OwnedProof::Windowed(window, identity);
        self.owned_business(access, &proof, true, |tx, clock| {
            let fail = |error: anyhow::Error| classify(self, &error);
            let current = self.owned_current(tx, clock, facts, identity)?;
            // An absent worker, another attempt or another broker's authority
            // is the same refusal: nothing outside the grant is described.
            let worker: WorkerV1 = tx
                .query_row(
                    "SELECT snapshot_json FROM workers WHERE worker_id=?1",
                    [worker_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| fail(error.into()))?
                .map(|json| serde_json::from_str(&json))
                .transpose()
                .map_err(|error| fail(error.into()))?
                .ok_or(Code::Forbidden)?;
            let authority = tx
                .query_row(
                    "SELECT authority_id FROM worker_attempts WHERE attempt_id=?1 AND worker_id=?2",
                    [request.attempt_id.as_str(), worker_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| fail(error.into()))?
                .ok_or(Code::Forbidden)?;
            let owner = tx
                .query_row(
                    "SELECT broker_id FROM broker_registry_authorities WHERE authority_id=?1",
                    [&authority],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| fail(error.into()))?;
            owned_check(
                worker.worker_id == worker_id
                    && worker.attempt.attempt_id == request.attempt_id
                    && worker.launch.authority_id == authority
                    && owner.as_deref() == Some(current.broker.broker_id.as_str())
                    && current
                        .broker
                        .authorities
                        .iter()
                        .any(|entry| entry.authority_id == authority),
                Code::Forbidden,
            )?;
            let admitted = admitted(tx, &worker)?;
            // Session and correlation come from the admission; ids from the
            // spool identity of that session. Both precede any id lookup.
            owned_check(
                prepared.iter().all(|(_, event, _)| admitted.matches(event)),
                Code::Forbidden,
            )?;
            owned_check(
                prepared
                    .iter()
                    .all(|(seq, event, _)| event.id == event_id(admitted.session, *seq)),
                Code::InvalidRequest,
            )?;
            let mut stored = Vec::with_capacity(prepared.len());
            for (seq, event, payload) in prepared {
                let row = self
                    .append_with_authorized_capacity_class_at(
                        tx,
                        event,
                        payload,
                        capacity::Class::OrdinaryWrite,
                        clock,
                        chrono::Utc::now(),
                    )
                    .map_err(|error| append_failure(self, error))?;
                stored.push(OwnedProviderActivityStoredV1 {
                    seq,
                    id: row.event.id,
                    audit_seq: row.seq,
                });
            }
            let value = OwnedProviderActivityResultV1 {
                version: OWNED_PROVIDER_ACTIVITY_VERSION_V1,
                worker_id: worker_id.to_owned(),
                attempt_id: request.attempt_id.clone(),
                session_id: admitted.session_id,
                broker_id: current.broker.broker_id.clone(),
                stored,
            };
            value.validate().map_err(|_| Code::ResponseUnpublishable)?;
            self.owned_public(&value)?;
            Ok(value)
        })
    }
}

#[cfg(test)]
impl Store {
    /// Test-only: the integrity latch a storage failure sets in production.
    pub(crate) fn latch_integrity_failure_for_test(&self) {
        self.unhealthy
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(all(test, unix))]
#[path = "owned_provider_activity_tests.rs"]
mod tests;
