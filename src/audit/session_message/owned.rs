//! Durable facts of an explicitly authorized worker conversation. The business
//! projection and its existing V1 audit coordinates are retained. The owned
//! operation journal records the link, idempotency key and protocol evidence
//! in the very same transaction. An exact replay only returns its receipt.
use super::*;
use crate::{
    audit::{
        control::supervision::owned_admission::{self, OidcInitiatorAdmits},
        workload::AuthorizedControlTimeV1 as Clock,
    },
    broker_registry::{
        BrokerRegistryFailureV1, owned_execution::OwnedExecutionErrorCodeV1 as Refusal,
        owned_reservation::OwnedReservationAttributionV1,
    },
    control::{
        WorkerStateV1, WorkerV1,
        owned_conversation::*,
        session_stop::{STOP_EVENT_KIND, stop_event_id},
    },
};

pub(in crate::audit) struct ConversationActor<'a> {
    pub(in crate::audit) worker: &'a WorkerV1,
    pub(in crate::audit) attribution: &'a OwnedReservationAttributionV1,
    pub(in crate::audit) oidc: Option<OidcInitiatorAdmits<'a>>,
    pub(in crate::audit) grant_not_after: &'a str,
}

pub(super) const OPERATION_KIND: &str = "control.session_message.owned_operation";
pub(super) const REFERENCE_KIND: &str = "control.session_message.owned_observation";
const OPERATION_DOMAIN: &[u8] = b"ai-guard:owned-conversation-operation:v2";
const UNCERTAIN_DOMAIN: &[u8] = b"ai-guard:owned-conversation-uncertain:v2";
const RESULT_DOMAIN: &[u8] = b"ai-guard:owned-conversation-result:v2";
const CLOSED_DOMAIN: &[u8] = b"ai-guard:owned-conversation-close:v2";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) request: OwnedConversationRequestV2,
    pub(super) worker_id: String,
    broker_id: String,
    incarnation_id: String,
    pub(super) link: ConversationLinkV2,
    expires_at: String,
    pub(super) closed: Option<ConversationCloseReasonV2>,
    pub(super) message_operation_id: Option<Uuid>,
    intent_id: Option<Uuid>,
    predecessor: Option<Uuid>,
}

impl Record {
    fn receipt(&self, stored: &StoredEvent) -> ConversationReceiptV2 {
        ConversationReceiptV2 {
            operation_id: self.request.operation_id(),
            link: self.link.clone(),
            expires_at: self.expires_at.clone(),
            closed: self.closed,
            message_operation_id: self.message_operation_id,
            intent_id: self.intent_id,
            audit_seq: stored.seq,
            audit_hash: stored.hash.clone(),
            last_observation: None,
        }
    }

    pub(super) fn granted_deadline_at(
        &self,
        db: &Connection,
        before_seq: i64,
    ) -> anyhow::Result<String> {
        let broker = crate::audit::broker_registry::broker_at(db, &self.broker_id, before_seq)?
            .ok_or(Refusal::StateConflict)?;
        anyhow::ensure!(
            broker.incarnation_id == self.incarnation_id,
            Refusal::StateConflict
        );
        Ok(super::timeline::earlier_deadline(&self.expires_at, &broker.not_after)?.to_owned())
    }

    fn same_actor(&self, actor: &ConversationActor<'_>) -> bool {
        self.worker_id == actor.worker.worker_id
            && self.broker_id == actor.attribution.broker_id
            && self.incarnation_id == actor.attribution.incarnation_id
    }

    fn is_open(&self) -> bool {
        matches!(self.request, OwnedConversationRequestV2::Open(_))
    }
}

pub(super) fn stored_record(
    db: &Connection,
    operation: Uuid,
) -> anyhow::Result<Option<(StoredEvent, Record)>> {
    let Some(stored) = event_by_id(db, &message_event_id(OPERATION_DOMAIN, operation))? else {
        return Ok(None);
    };
    anyhow::ensure!(
        stored.event.kind == OPERATION_KIND,
        Refusal::OperationConflict
    );
    let record: Record = serde_json::from_value(stored.event.data.clone())?;
    anyhow::ensure!(
        record.request.operation_id() == operation,
        Refusal::OperationConflict
    );
    Ok(Some((stored, record)))
}

fn recorded(db: &Connection, operation: Uuid) -> anyhow::Result<(StoredEvent, Record)> {
    stored_record(db, operation)?.ok_or(Refusal::StateConflict.into())
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReferenceKind {
    Uncertain,
    Result,
    Closed,
}

impl ReferenceKind {
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Uncertain => UNCERTAIN_DOMAIN,
            Self::Result => RESULT_DOMAIN,
            Self::Closed => CLOSED_DOMAIN,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    kind: ReferenceKind,
    subject: Uuid,
    owned_operation_id: Uuid,
}

fn request_link(request: &OwnedConversationRequestV2) -> Option<&ConversationLinkV2> {
    match request {
        OwnedConversationRequestV2::Open(_) => None,
        OwnedConversationRequestV2::Reserve(request) => Some(&request.link),
        OwnedConversationRequestV2::Observe(request) => Some(&request.link),
        OwnedConversationRequestV2::State(request) => Some(&request.link),
    }
}

/// A direct id lookup per stage, independent of the number of tenant events.
pub(super) fn stage(
    db: &Connection,
    id: Uuid,
    domain: &[u8],
) -> anyhow::Result<Option<(StoredEvent, Record)>> {
    let Some(anchor) = event_by_id(db, &message_event_id(domain, id))? else {
        return Ok(None);
    };
    let Some(operation) = anchor.event.data.get("owned_operation_id") else {
        return Ok(None);
    };
    let (stored, record) = recorded(db, serde_json::from_value(operation.clone())?)?;
    anyhow::ensure!(
        anchor.seq > stored.seq && anchor.event.session_id == stored.event.session_id,
        Refusal::StateConflict
    );
    Ok(Some((stored, record)))
}

pub(super) fn closure(
    db: &Connection,
    binding_id: Uuid,
) -> anyhow::Result<Option<(StoredEvent, Record)>> {
    stage(db, binding_id, CLOSED_DOMAIN)
}

pub(super) fn uncertain(
    db: &Connection,
    message: Uuid,
) -> anyhow::Result<Option<(StoredEvent, Record)>> {
    stage(db, message, UNCERTAIN_DOMAIN)
}

pub(super) fn result(
    db: &Connection,
    message: Uuid,
) -> anyhow::Result<Option<(StoredEvent, Record)>> {
    stage(db, message, RESULT_DOMAIN)
}

pub(super) fn stop(db: &Connection, session_id: Uuid) -> anyhow::Result<Option<StoredEvent>> {
    let stop = event_by_id(db, &stop_event_id(session_id))?;
    anyhow::ensure!(
        stop.as_ref()
            .is_none_or(|s| s.event.kind == STOP_EVENT_KIND),
        Refusal::StateConflict
    );
    Ok(stop)
}

pub(super) fn worker_fence(
    worker: &WorkerV1,
    attempt: Option<&str>,
    instance: Option<&str>,
) -> Option<ConversationCloseReasonV2> {
    if matches!(
        worker.state,
        WorkerStateV1::Terminal | WorkerStateV1::Cancelled
    ) {
        return Some(ConversationCloseReasonV2::AttemptEnded);
    }
    (worker.state != WorkerStateV1::Running
        || Some(worker.attempt.attempt_id.as_str()) != attempt
        || worker.attempt.container_id.as_deref() != instance)
        .then_some(ConversationCloseReasonV2::ChannelLost)
}

fn predecessor_matches(
    request: &ConversationObservationV2,
    previous: &OwnedConversationRequestV2,
) -> bool {
    use ConversationObservationV2 as O;
    use OwnedConversationRequestV2 as R;
    match (request, previous) {
        (O::FrameWritten { .. } | O::DeliveryUncertain, R::Reserve(_)) => true,
        (
            O::Acknowledged { rpc_id, .. },
            R::Observe(ConversationObserveV2 {
                observation: O::FrameWritten { rpc_id: sent, .. },
                ..
            }),
        ) => rpc_id == sent,
        (
            O::TurnResult { turn_id, .. },
            R::Observe(ConversationObserveV2 {
                observation: O::Acknowledged { turn_id: acked, .. },
                ..
            }),
        ) => turn_id == acked,
        (
            O::DeliveryUncertain,
            R::Observe(ConversationObserveV2 {
                observation: O::FrameWritten { .. },
                ..
            }),
        ) => true,
        _ => false,
    }
}

fn frame_matches(body: &str, observed: &ConversationObserveV2) -> anyhow::Result<()> {
    use sha2::{Digest, Sha256};
    if let ConversationObservationV2::FrameWritten { rpc_id, frame_hash } = &observed.observation {
        let wire = crate::control::session_message::peer::turn(
            observed.message_operation_id,
            observed.intent_id,
            *rpc_id,
            body,
        )?;
        anyhow::ensure!(
            hex::encode(Sha256::digest(wire.as_bytes())) == *frame_hash,
            Refusal::StateConflict
        );
    }
    Ok(())
}

pub(super) fn validate_projection(db: &Connection, stored: &StoredEvent) -> anyhow::Result<()> {
    let Some(operation) = stored.event.data.get("owned_operation_id") else {
        return Ok(());
    };
    let id: Uuid = serde_json::from_value(operation.clone())?;
    let message: Uuid = serde_json::from_value(stored.event.data["operation_id"].clone())?;
    let (prior, record) = recorded(db, id)?;
    let domain = match (stored.event.kind.as_str(), &record.request) {
        (EMISSION_ISSUED_KIND, OwnedConversationRequestV2::Reserve(_)) => EMISSION_ID_DOMAIN,
        (
            TRANSMITTED_KIND,
            OwnedConversationRequestV2::Observe(ConversationObserveV2 {
                observation: ConversationObservationV2::FrameWritten { .. },
                ..
            }),
        ) => TRANSMITTED_ID_DOMAIN,
        (
            ACKNOWLEDGED_KIND,
            OwnedConversationRequestV2::Observe(ConversationObserveV2 {
                observation: ConversationObservationV2::Acknowledged { rpc_id, turn_id },
                ..
            }),
        ) => {
            let ack: SessionMessageAckV1 =
                serde_json::from_value(stored.event.data["ack"].clone())?;
            anyhow::ensure!(
                ack.rpc_id == *rpc_id && ack.turn_id == *turn_id,
                Refusal::StateConflict
            );
            ACKNOWLEDGED_ID_DOMAIN
        }
        _ => return Err(Refusal::StateConflict.into()),
    };
    anyhow::ensure!(
        record.message_operation_id == Some(message)
            && prior.seq < stored.seq
            && stored.event.session_id == prior.event.session_id
            && stored.event.id == message_event_id(domain, message),
        Refusal::StateConflict
    );
    Ok(())
}

/// Typed audit replay. The named binding, enqueue, intent and predecessor
/// must precede the observation under the same authenticated destination.
pub(super) fn validate_record(db: &Connection, stored: &StoredEvent) -> anyhow::Result<()> {
    let record: Record = serde_json::from_value(stored.event.data.clone())?;
    let request = &record.request;
    request.validate()?;
    let id = request.operation_id();
    let session = record.link.session_id.to_string();
    anyhow::ensure!(
        stored.event.id == message_event_id(OPERATION_DOMAIN, id)
            && stored.event.session_id.as_deref() == Some(session.as_str())
            && [&record.worker_id, &record.broker_id, &record.incarnation_id]
                .into_iter()
                .all(|id| crate::control::session_control::canonical_uuid(id).is_ok())
            && chrono::DateTime::parse_from_rfc3339(&record.expires_at).is_ok(),
        Refusal::StateConflict
    );
    if let OwnedConversationRequestV2::Open(open) = request {
        anyhow::ensure!(
            record.link.binding_id == id
                && record.link.input_epoch > 0
                && record.link.session_id == open.session_id
                && open.incarnation_id.to_string() == record.incarnation_id
                && record.predecessor.is_none()
                && record.message_operation_id.is_none()
                && record.intent_id.is_none()
                && record.closed.is_none(),
            Refusal::StateConflict
        );
        return Ok(());
    }
    let (opening, opened) = recorded(db, record.link.binding_id)?;
    anyhow::ensure!(
        opened.is_open()
            && opening.seq < stored.seq
            && request_link(request) == Some(&record.link)
            && opened.link == record.link
            && opened.worker_id == record.worker_id
            && opened.broker_id == record.broker_id
            && opened.incarnation_id == record.incarnation_id,
        Refusal::StateConflict
    );
    if opened.expires_at != record.expires_at {
        // An older opening kept the session deadline. Subsequent operations
        // may narrow it only to the same incarnation's audited grant.
        anyhow::ensure!(
            opened.granted_deadline_at(db, stored.seq)? == record.expires_at,
            Refusal::StateConflict
        );
    }
    match request {
        OwnedConversationRequestV2::Open(_) => unreachable!(),
        OwnedConversationRequestV2::Reserve(_) => {
            anyhow::ensure!(
                record.predecessor == Some(opened.request.operation_id())
                    && record.closed.is_none()
                    && record.intent_id == record.message_operation_id.map(|_| id),
                Refusal::StateConflict
            );
            if let Some(message) = record.message_operation_id {
                let enqueue = event_by_id(db, &message_event_id(ENQUEUED_ID_DOMAIN, message))?
                    .ok_or(Refusal::StateConflict)?;
                anyhow::ensure!(
                    enqueue.event.kind == ENQUEUED_KIND
                        && enqueue.seq < stored.seq
                        && enqueue.event.session_id == stored.event.session_id
                        && enqueue.event.data["owned_binding_id"]
                            == serde_json::to_value(record.link.binding_id)?
                        && enqueue.event.data["input_epoch"].as_u64()
                            == Some(record.link.input_epoch),
                    Refusal::StateConflict
                );
            }
        }
        OwnedConversationRequestV2::Observe(observation) => {
            if matches!(
                observation.observation,
                ConversationObservationV2::FrameWritten { .. }
            ) {
                let body: String = db.query_row(
                    "SELECT content FROM session_messages WHERE operation_id=?1",
                    [observation.message_operation_id.to_string()],
                    |row| row.get(0),
                )?;
                frame_matches(&body, observation)?;
            }
            let (intent, issued) = recorded(db, observation.intent_id)?;
            let (prior, previous) =
                recorded(db, record.predecessor.ok_or(Refusal::StateConflict)?)?;
            anyhow::ensure!(
                record.message_operation_id == Some(observation.message_operation_id)
                    && record.intent_id == Some(observation.intent_id)
                    && issued.intent_id == record.intent_id
                    && issued.message_operation_id == record.message_operation_id
                    && issued.link == record.link
                    && matches!(issued.request, OwnedConversationRequestV2::Reserve(_))
                    && intent.seq <= prior.seq
                    && prior.seq < stored.seq
                    && previous.link == record.link
                    && previous.message_operation_id == record.message_operation_id
                    && previous.intent_id == record.intent_id
                    && predecessor_matches(&observation.observation, &previous.request),
                Refusal::StateConflict
            );
        }
        OwnedConversationRequestV2::State(state) => {
            anyhow::ensure!(
                state.close.is_some()
                    && state.close == record.closed
                    && record.predecessor == Some(record.link.binding_id)
                    && record.message_operation_id.is_none()
                    && record.intent_id.is_none(),
                Refusal::StateConflict
            );
        }
    }
    Ok(())
}

pub(super) fn validate_committed_projection(
    db: &Connection,
    stored: &StoredEvent,
) -> anyhow::Result<()> {
    use ConversationObservationV2 as O;
    use OwnedConversationRequestV2 as R;
    let record: Record = serde_json::from_value(stored.event.data.clone())?;
    let id = record.request.operation_id();
    match &record.request {
        R::Open(open) => {
            let bound = event_by_id(db, &message_event_id(CONVERSATION_BIND_ID_DOMAIN, id))?
                .ok_or(Refusal::StateConflict)?;
            let changed: ConversationChanged = serde_json::from_value(bound.event.data)?;
            let binding = changed.binding;
            anyhow::ensure!(
                bound.seq > stored.seq
                    && bound.event.kind == CONVERSATION_BOUND_KIND
                    && changed.operation_id == id.to_string()
                    && changed.session_id == binding.session_id
                    && changed.input_hash
                        == crate::control::content_hash(
                            "ai-guard:owned-conversation:v2",
                            &record.request
                        )?
                    && binding.input_epoch == record.link.input_epoch
                    && binding.session_id == record.link.session_id.to_string()
                    && binding.status == SessionConversationStatusV1::Active
                    && binding.broker_id.as_ref() == Some(&record.broker_id)
                    && binding.broker_incarnation.as_ref() == Some(&record.incarnation_id)
                    && binding.worker_id.as_ref() == Some(&record.worker_id)
                    && binding.attempt_id.as_deref() == Some(&open.attempt_id.to_string())
                    && binding.runtime_instance.as_ref() == Some(&open.runtime_instance)
                    && binding.protocol.as_deref() == Some(open.selection.protocol.as_str())
                    && binding.expires_at == record.expires_at,
                Refusal::StateConflict
            );
        }
        R::State(_) => {
            if record.closed == Some(ConversationCloseReasonV2::Expired)
                && expiry::committed(db, record.link.binding_id)?
                    .is_some_and(|seq| seq < stored.seq)
            {
                return Ok(());
            }
            let (_, closed) = closure(db, record.link.binding_id)?.ok_or(Refusal::StateConflict)?;
            anyhow::ensure!(
                closed.link == record.link && closed.closed == record.closed,
                Refusal::StateConflict
            );
        }
        R::Reserve(_) | R::Observe(_) => {
            let Some(message) = record.message_operation_id else {
                return Ok(());
            };
            let domain = match &record.request {
                R::Reserve(_) => EMISSION_ID_DOMAIN,
                R::Observe(obs) => match obs.observation {
                    O::FrameWritten { .. } => TRANSMITTED_ID_DOMAIN,
                    O::Acknowledged { .. } => ACKNOWLEDGED_ID_DOMAIN,
                    O::TurnResult { .. } => RESULT_DOMAIN,
                    O::DeliveryUncertain => UNCERTAIN_DOMAIN,
                },
                _ => unreachable!(),
            };
            let (origin, _) = stage(db, message, domain)?.ok_or(Refusal::StateConflict)?;
            anyhow::ensure!(
                origin.seq == stored.seq && origin.hash == stored.hash,
                Refusal::StateConflict
            );
        }
    }
    Ok(())
}

pub(super) fn validate_reference(db: &Connection, stored: &StoredEvent) -> anyhow::Result<()> {
    let reference: Reference = serde_json::from_value(stored.event.data.clone())?;
    let (prior, record) = recorded(db, reference.owned_operation_id)?;
    let expect = match &record.request {
        OwnedConversationRequestV2::State(state) if state.close.is_some() => {
            Some((ReferenceKind::Closed, state.link.binding_id))
        }
        OwnedConversationRequestV2::Observe(observation) => match &observation.observation {
            ConversationObservationV2::TurnResult { .. } => {
                Some((ReferenceKind::Result, observation.message_operation_id))
            }
            ConversationObservationV2::DeliveryUncertain => {
                Some((ReferenceKind::Uncertain, observation.message_operation_id))
            }
            _ => None,
        },
        _ => None,
    };
    anyhow::ensure!(
        expect == Some((reference.kind, reference.subject))
            && prior.seq < stored.seq
            && prior.event.session_id == stored.event.session_id
            && stored.event.id == message_event_id(reference.kind.domain(), reference.subject),
        Refusal::StateConflict
    );
    Ok(())
}

struct Channel<'a, 'db> {
    store: &'a Store,
    tx: &'a CheckedTransaction<'db>,
    clock: &'a Clock,
    actor: &'a ConversationActor<'a>,
}

impl Store {
    /// Only a Reserve refused by an already durable or newly sealed expiry
    /// returns None. That fence commits, while ordinary protocol refusals
    /// roll back the entire transaction.
    pub(in crate::audit) fn apply_conversation_in(
        &self,
        tx: &CheckedTransaction<'_>,
        clock: &Clock,
        actor: &ConversationActor<'_>,
        request: &OwnedConversationRequestV2,
    ) -> anyhow::Result<Option<OwnedConversationReplyV2>> {
        let channel = Channel {
            store: self,
            tx,
            clock,
            actor,
        };
        // Any previously committed id is private to the original broker and
        // worker. The application body is handed off only on first commit.
        if let Some((stored, prior)) = stored_record(tx, request.operation_id())? {
            anyhow::ensure!(prior.same_actor(actor), Refusal::Forbidden);
            anyhow::ensure!(prior.request == *request, Refusal::OperationConflict);
            validate_record(tx, &stored)?;
            return Ok(Some(OwnedConversationReplyV2 {
                receipt: prior.receipt(&stored),
                content: None,
            }));
        }
        let Some(link) = request_link(request) else {
            let OwnedConversationRequestV2::Open(open) = request else {
                unreachable!()
            };
            return channel.open(open).map(Some);
        };
        let (open_event, opened) = recorded(tx, link.binding_id)?;
        anyhow::ensure!(
            opened.is_open() && opened.same_actor(actor),
            Refusal::Forbidden
        );
        let recover_open = link.input_epoch == 0
            && matches!(request, OwnedConversationRequestV2::State(state) if state.close.is_none());
        anyhow::ensure!(
            opened.link.session_id == link.session_id && (opened.link == *link || recover_open),
            Refusal::StateConflict
        );
        validate_record(tx, &open_event)?;
        let reason = channel.close_reason(&opened)?;
        let reply = match request {
            OwnedConversationRequestV2::Reserve(_)
                if reason == Some(ConversationCloseReasonV2::Expired) =>
            {
                return Ok(None);
            }
            OwnedConversationRequestV2::Reserve(_) => {
                anyhow::ensure!(reason.is_none(), Refusal::LaunchClosed);
                channel.reserve(request, &opened)
            }
            OwnedConversationRequestV2::Observe(obs) => channel.observe(obs, &opened, reason),
            OwnedConversationRequestV2::State(state) => channel.state(state, &opened, reason),
            OwnedConversationRequestV2::Open(_) => unreachable!(),
        }?;
        Ok(Some(reply))
    }
}

impl Channel<'_, '_> {
    fn append(
        &self,
        kind: &str,
        id: String,
        session: Uuid,
        data: impl Serialize,
    ) -> anyhow::Result<StoredEvent> {
        let mut event = Event::new(kind);
        event.id = id;
        event.timestamp = crate::broker_registry::format_time(self.clock.at());
        event.coverage = "native".into();
        event.session_id = Some(session.to_string());
        event.data = serde_json::to_value(data)?;
        let original = serde_json::to_value(&event)?;
        let (event, payload) = self.store.prepare_event(event)?;
        anyhow::ensure!(
            serde_json::to_value(&event)? == original,
            Refusal::ResponseUnpublishable
        );
        // Conversation writes never consume the control capacity reserved for a STOP.
        self.store
            .append_authorized_ordinary_in_transaction(self.tx, event, payload, self.clock)
    }

    fn commit_fact(&self, record: &Record) -> anyhow::Result<ConversationReceiptV2> {
        let id = message_event_id(OPERATION_DOMAIN, record.request.operation_id());
        let stored = self.append(OPERATION_KIND, id, record.link.session_id, record)?;
        validate_record(self.tx, &stored)?;
        Ok(record.receipt(&stored))
    }

    fn reference(
        &self,
        kind: ReferenceKind,
        subject: Uuid,
        receipt: &ConversationReceiptV2,
    ) -> anyhow::Result<()> {
        let id = message_event_id(kind.domain(), subject);
        let reference = Reference {
            kind,
            subject,
            owned_operation_id: receipt.operation_id,
        };
        let stored = self.append(REFERENCE_KIND, id, receipt.link.session_id, reference)?;
        validate_reference(self.tx, &stored)
    }

    fn check_rights(&self) -> anyhow::Result<()> {
        owned_admission::require_current_with_capabilities(
            self.tx,
            &self.store.tenant_id,
            self.actor.attribution,
            self.clock.at(),
            self.actor.oidc,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::SendSessionMessage,
            ],
        )
    }

    fn sender_admitted(&self, message: Uuid) -> anyhow::Result<bool> {
        let event = event_by_id(self.tx, &message_event_id(ENQUEUED_ID_DOMAIN, message))?
            .ok_or(Refusal::StateConflict)?;
        let enqueue: Enqueued = serde_json::from_value(event.event.data)?;
        let account: crate::identity::HumanAccountV1 = identity::json_row(
            self.tx,
            "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
            &enqueue.principal_key,
        )?
        .ok_or(Refusal::StateConflict)?;
        Ok(account.active
            && match (&account.principal, &enqueue.sender_session) {
                (PrincipalRefV1::HumanLocal { .. }, None) => true,
                (principal @ PrincipalRefV1::HumanOidc { .. }, Some(session)) => {
                    self.actor.oidc.is_some_and(|admits| {
                        admits(principal, session, HumanCapabilityV1::SendSessionMessage)
                    })
                }
                _ => false,
            })
    }

    fn close_reason(&self, opened: &Record) -> anyhow::Result<Option<ConversationCloseReasonV2>> {
        use ConversationCloseReasonV2 as Reason;
        if expiry::committed(self.tx, opened.link.binding_id)?.is_some() {
            return Ok(Some(Reason::Expired));
        }
        if let Some((_, closed)) = closure(self.tx, opened.link.binding_id)? {
            return Ok(closed.closed);
        }
        if stop(self.tx, opened.link.session_id)?.is_some() {
            return Ok(Some(Reason::Stop));
        }
        let worker = self.actor.worker;
        let OwnedConversationRequestV2::Open(open) = &opened.request else {
            return Err(Refusal::StateConflict.into());
        };
        let active = self.retained_binding(opened.link.session_id)?;
        if active.input_epoch != opened.link.input_epoch
            || active.status != SessionConversationStatusV1::Active
        {
            return Ok(Some(Reason::ChannelLost));
        }
        let now = self.clock.at().max(self.store.control_now());
        let deadline = timeline::earlier_deadline(&opened.expires_at, self.actor.grant_not_after)?;
        if crate::broker_registry::parse_time(deadline)? <= now {
            let bound = event_by_id(
                self.tx,
                &message_event_id(CONVERSATION_BIND_ID_DOMAIN, opened.link.binding_id),
            )?
            .ok_or(Refusal::StateConflict)?;
            let fence = timeline::observed_fence(self.tx, &active, &bound, now)?;
            if let Some(observed) = expiry::elapsed(self.tx, &active, &bound, &fence, now)?
                && self
                    .store
                    .record_input_expiry_in(self.tx, self.clock, &observed)?
            {
                return Ok(Some(Reason::Expired));
            }
        }
        if let Some(reason) = worker_fence(
            worker,
            Some(&open.attempt_id.to_string()),
            Some(&open.runtime_instance),
        ) {
            return Ok(Some(reason));
        }
        if rights::withdrawal(
            self.tx,
            opened.link.session_id,
            recorded(self.tx, opened.link.binding_id)?.0.seq,
        )?
        .is_some()
        {
            return Ok(Some(Reason::RightsWithdrawn));
        }
        if let Err(error) = self.check_rights() {
            if error.downcast_ref::<BrokerRegistryFailureV1>()
                == Some(&BrokerRegistryFailureV1::PermissionDenied)
            {
                return Ok(Some(Reason::RightsWithdrawn));
            }
            return Err(error);
        }
        if let (Some(message), _) = self.pending(opened)?
            && !self.sender_admitted(message)?
        {
            return Ok(Some(Reason::RightsWithdrawn));
        }
        // A non-quiescent gateway restart cannot authorize further input.
        // Previously authenticated observations on this exact link can still
        // be settled. The closed read also fences a broker's pending write.
        Ok((!self.tx.lease.active).then_some(Reason::ChannelLost))
    }

    fn retained_binding(&self, session: Uuid) -> anyhow::Result<SessionConversationBindingV1> {
        let binding = conversation_row(self.tx, &session.to_string())?.ok_or(Refusal::NotFound)?;
        anyhow::ensure!(
            binding.tenant_id == self.store.tenant_id && binding.session_id == session.to_string(),
            Refusal::Forbidden
        );
        Ok(binding)
    }

    fn project_binding(
        &self,
        record: &Record,
        binding: &SessionConversationBindingV1,
    ) -> anyhow::Result<()> {
        let operation = record.request.operation_id();
        let kind = if record.is_open() {
            CONVERSATION_BOUND_KIND
        } else {
            CONVERSATION_CLOSED_KIND
        };
        let domain: &[u8] = if record.is_open() {
            CONVERSATION_BIND_ID_DOMAIN
        } else {
            b"ai-guard:session-conversation-close:v1"
        };
        let stored = self.append(
            kind,
            message_event_id(domain, operation),
            record.link.session_id,
            ConversationChanged {
                version: 1,
                operation_id: operation.to_string(),
                session_id: binding.session_id.clone(),
                input_hash: crate::control::content_hash(
                    "ai-guard:owned-conversation:v2",
                    &record.request,
                )?,
                binding: binding.clone(),
                expiry: None,
            },
        )?;
        let count=self.tx.execute("UPDATE session_conversations SET binding_json=?1,event_seq=?2,event_hash=?3 WHERE session_id=?4",
            params![serde_json::to_string(binding)?,stored.seq,stored.hash,binding.session_id])?;
        anyhow::ensure!(count == 1, Refusal::StateConflict);
        Ok(())
    }

    fn open(&self, input: &ConversationOpenV2) -> anyhow::Result<OwnedConversationReplyV2> {
        let session = input.session_id.to_string();
        let attempt = input.attempt_id.to_string();
        let worker = self.actor.worker;
        let attribution = self.actor.attribution;
        anyhow::ensure!(self.tx.lease.active, Refusal::SupervisionInactive);
        anyhow::ensure!(
            attribution.incarnation_id == input.incarnation_id.to_string()
                && attribution.launch_operation_id.as_deref()
                    == Some(&input.launch_operation_id.to_string())
                && worker.launch.session_id == session
                && attribution.session_id == session,
            Refusal::IdentityMismatch
        );
        let broker = (
            attribution.broker_id.as_str(),
            attribution.incarnation_id.as_str(),
        );
        anyhow::ensure!(
            worker.launch.conversation.as_ref() == Some(&input.selection),
            Refusal::ProtocolMismatch
        );
        // Require the consumed start claim and its prior attributed reservation.
        owned_admission::require_opening_authority(
            self.tx,
            &self.store.tenant_id,
            &worker.worker_id,
            &attempt,
            broker,
            self.clock.at(),
            self.actor.oidc,
        )?;
        self.check_rights()?;
        anyhow::ensure!(
            worker.state == WorkerStateV1::Running
                && worker.attempt.container_id.as_deref() == Some(&input.runtime_instance)
                && worker
                    .last_observation
                    .as_ref()
                    .is_some_and(|o| o.running == Some(true)
                        && o.inspection.container_id == input.runtime_instance),
            Refusal::StateConflict
        );
        let mut binding = self.retained_binding(input.session_id)?;
        binding.expires_at =
            super::timeline::earlier_deadline(&binding.expires_at, self.actor.grant_not_after)?
                .to_owned();
        anyhow::ensure!(
            stop(self.tx, input.session_id)?.is_none()
                && !super::expiry::has_committed_expiry(self.tx, input.session_id)?
                && chrono::DateTime::parse_from_rfc3339(&binding.expires_at)? > self.clock.at(),
            Refusal::LaunchClosed
        );
        // A broker can start from zero for a fresh attempt. An active epoch
        // cannot be stolen; a retry of the same attempt reuses its opening id.
        let first =
            binding.input_epoch == 0 && binding.status == SessionConversationStatusV1::Prepared;
        let successor = binding.status == SessionConversationStatusV1::Closed
            && binding
                .attempt_id
                .as_deref()
                .is_some_and(|prior| prior != attempt);
        anyhow::ensure!(
            (first || successor)
                && (input.expected_input_epoch == binding.input_epoch
                    || (successor && input.expected_input_epoch == 0)),
            Refusal::StateConflict
        );
        binding.input_epoch = binding
            .input_epoch
            .checked_add(1)
            .ok_or(Refusal::StateConflict)?;
        binding.broker_id = Some(attribution.broker_id.clone());
        binding.broker_incarnation = Some(attribution.incarnation_id.clone());
        binding.worker_id = Some(worker.worker_id.clone());
        binding.attempt_id = Some(attempt);
        binding.runtime_instance = Some(input.runtime_instance.clone());
        binding.provider = Some(worker.launch.provider.clone());
        binding.protocol = Some(input.selection.protocol.as_str().into());
        binding.status = SessionConversationStatusV1::Active;
        let record = Record {
            request: OwnedConversationRequestV2::Open(input.clone()),
            worker_id: worker.worker_id.clone(),
            broker_id: attribution.broker_id.clone(),
            incarnation_id: attribution.incarnation_id.clone(),
            link: ConversationLinkV2 {
                session_id: input.session_id,
                binding_id: input.operation_id,
                input_epoch: binding.input_epoch,
            },
            expires_at: binding.expires_at.clone(),
            closed: None,
            message_operation_id: None,
            intent_id: None,
            predecessor: None,
        };
        let receipt = self.commit_fact(&record)?;
        self.project_binding(&record, &binding)?;
        Ok(OwnedConversationReplyV2 {
            receipt,
            content: None,
        })
    }

    fn next_record(
        &self,
        opened: &Record,
        request: OwnedConversationRequestV2,
    ) -> anyhow::Result<Record> {
        Ok(Record {
            request,
            worker_id: opened.worker_id.clone(),
            broker_id: opened.broker_id.clone(),
            incarnation_id: opened.incarnation_id.clone(),
            link: opened.link.clone(),
            expires_at: super::timeline::earlier_deadline(
                &opened.expires_at,
                self.actor.grant_not_after,
            )?
            .to_owned(),
            closed: None,
            message_operation_id: None,
            intent_id: None,
            predecessor: Some(opened.link.binding_id),
        })
    }

    fn pending(&self, opened: &Record) -> anyhow::Result<(Option<Uuid>, Option<Uuid>)> {
        // Only the most recent nonempty reservation can remain in flight.
        let issued: Option<String>=self.tx.query_row(
            "SELECT json_extract(payload,'$.data.message_operation_id') FROM events INDEXED BY owned_conversation_reservations
             WHERE kind='control.session_message.owned_operation' AND json_extract(payload,'$.data.link.binding_id')=?1
             AND json_type(payload,'$.data.request.Reserve')='object' AND json_type(payload,'$.data.message_operation_id')='text'
             ORDER BY seq DESC LIMIT 1",
             [opened.link.binding_id.to_string()],|r|r.get(0)).optional()?;
        if let Some(message) = issued {
            let message = Uuid::parse_str(&message)?;
            if result(self.tx, message)?.is_none() && uncertain(self.tx, message)?.is_none() {
                let (_, issued) =
                    stage(self.tx, message, EMISSION_ID_DOMAIN)?.ok_or(Refusal::StateConflict)?;
                return Ok((Some(message), issued.intent_id));
            }
        }
        let id:Option<String>=self.tx.query_row(
            "SELECT operation_id FROM session_messages WHERE session_id=?1 AND input_epoch=?2 AND status='queued' ORDER BY event_seq LIMIT 1",
            params![opened.link.session_id.to_string(),i64::try_from(opened.link.input_epoch)?],|row|row.get(0)).optional()?;
        Ok((id.map(|id| Uuid::parse_str(&id)).transpose()?, None))
    }

    fn reserve(
        &self,
        request: &OwnedConversationRequestV2,
        opened: &Record,
    ) -> anyhow::Result<OwnedConversationReplyV2> {
        let (message, in_flight) = self.pending(opened)?;
        anyhow::ensure!(in_flight.is_none(), Refusal::StateConflict);
        let mut record = self.next_record(opened, request.clone())?;
        record.message_operation_id = message;
        record.intent_id = message.map(|_| request.operation_id());
        let receipt = self.commit_fact(&record)?;
        let Some(message) = message else {
            return Ok(OwnedConversationReplyV2 {
                receipt,
                content: None,
            });
        };
        let row = message_row(self.tx, &message.to_string())?.ok_or(Refusal::StateConflict)?;
        let binding = self.retained_binding(opened.link.session_id)?;
        let audited = read_message_receipt(self.tx, message, &row)?;
        anyhow::ensure!(
            audited.status == SessionMessageStatusV1::Queued
                && audited.input_epoch == opened.link.input_epoch
                && audited.session_id == opened.link.session_id
                && audited.binding_fingerprint == binding.fingerprint()?
                && crate::control::content_hash(
                    "ai-guard:session-message-content:v1",
                    &row.content
                )? == audited.content_hash,
            Refusal::StateConflict
        );
        let membership: MembershipV1 = identity::json_row(
            self.tx,
            "SELECT payload_json FROM identity_memberships WHERE membership_id=?1",
            &row.membership_id,
        )?
        .ok_or(Refusal::Forbidden)?;
        let resource = ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: row.session_id.clone(),
        };
        let grant: ResourceGrantV1 = identity::json_row(
            self.tx,
            "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
            &resource.key()?,
        )?
        .ok_or(Refusal::Forbidden)?;
        anyhow::ensure!(
            grant.active
                && grant.resource == resource
                && grant.tenant_id == self.store.tenant_id
                && membership.active
                && membership.membership_id == row.membership_id
                && membership.tenant_id == self.store.tenant_id
                && membership.organization_scope == row.organization_scope
                && grant.organization_scope == row.organization_scope
                && membership.principal == grant.owner
                && membership.principal.key()? == row.principal_key
                && membership
                    .capabilities
                    .contains(&HumanCapabilityV1::SendSessionMessage),
            Refusal::Forbidden
        );
        self.append(
            EMISSION_ISSUED_KIND,
            message_event_id(EMISSION_ID_DOMAIN, message),
            opened.link.session_id,
            EmissionIssued {
                version: 1,
                owned_operation_id: Some(request.operation_id()),
                operation_id: message.to_string(),
                session_id: row.session_id.clone(),
                principal_key: row.principal_key.clone(),
                binding_fingerprint: row.binding_fingerprint.clone(),
                input_epoch: opened.link.input_epoch,
                content_hash: row.content_hash.clone(),
            },
        )?;
        update_status(
            self.tx,
            &message.to_string(),
            &row,
            SessionMessageStatusV1::Unknown,
            None,
        )?;
        Ok(OwnedConversationReplyV2 {
            receipt,
            content: Some(row.content),
        })
    }
}

impl Channel<'_, '_> {
    fn observe(
        &self,
        input: &ConversationObserveV2,
        opened: &Record,
        closed: Option<ConversationCloseReasonV2>,
    ) -> anyhow::Result<OwnedConversationReplyV2> {
        use ConversationObservationV2 as O;
        let message = input.message_operation_id;
        let row = message_row(self.tx, &message.to_string())?.ok_or(Refusal::StateConflict)?;
        let (_, issued) =
            stage(self.tx, message, EMISSION_ID_DOMAIN)?.ok_or(Refusal::StateConflict)?;
        anyhow::ensure!(
            issued.link == input.link
                && issued.intent_id == Some(input.intent_id)
                && issued.message_operation_id == Some(message)
                && issued.same_actor(self.actor)
                && row.session_id == input.link.session_id.to_string()
                && row.input_epoch == i64::try_from(input.link.input_epoch)?,
            Refusal::StateConflict
        );
        // Observations after a fence keep their original link. They may
        // repair missing facts, but never mint a second intent or a body.
        let previous = match &input.observation {
            O::FrameWritten { .. } => {
                anyhow::ensure!(
                    stage(self.tx, message, TRANSMITTED_ID_DOMAIN)?.is_none()
                        && row.status == "unknown",
                    Refusal::StateConflict
                );
                issued
            }
            O::Acknowledged { .. } => {
                anyhow::ensure!(
                    stage(self.tx, message, ACKNOWLEDGED_ID_DOMAIN)?.is_none()
                        && row.status == "transmitted",
                    Refusal::StateConflict
                );
                stage(self.tx, message, TRANSMITTED_ID_DOMAIN)?
                    .ok_or(Refusal::StateConflict)?
                    .1
            }
            O::TurnResult { .. } => {
                anyhow::ensure!(
                    result(self.tx, message)?.is_none() && row.status == "acknowledged",
                    Refusal::StateConflict
                );
                stage(self.tx, message, ACKNOWLEDGED_ID_DOMAIN)?
                    .ok_or(Refusal::StateConflict)?
                    .1
            }
            O::DeliveryUncertain => {
                anyhow::ensure!(
                    uncertain(self.tx, message)?.is_none()
                        && matches!(row.status.as_str(), "unknown" | "transmitted"),
                    Refusal::StateConflict
                );
                stage(self.tx, message, TRANSMITTED_ID_DOMAIN)?
                    .map(|(_, record)| record)
                    .unwrap_or(issued)
            }
        };
        anyhow::ensure!(
            predecessor_matches(&input.observation, &previous.request),
            Refusal::StateConflict
        );
        let mut record =
            self.next_record(opened, OwnedConversationRequestV2::Observe(input.clone()))?;
        record.message_operation_id = Some(message);
        record.intent_id = Some(input.intent_id);
        record.closed = closed;
        record.predecessor = Some(previous.request.operation_id());
        let receipt = self.commit_fact(&record)?;
        match &input.observation {
            O::FrameWritten { .. } => {
                self.append(
                    TRANSMITTED_KIND,
                    message_event_id(TRANSMITTED_ID_DOMAIN, message),
                    opened.link.session_id,
                    Transmitted {
                        version: 1,
                        owned_operation_id: Some(input.operation_id),
                        operation_id: message.to_string(),
                        session_id: row.session_id.clone(),
                    },
                )?;
                update_status(
                    self.tx,
                    &message.to_string(),
                    &row,
                    SessionMessageStatusV1::Transmitted,
                    None,
                )?;
            }
            O::Acknowledged { rpc_id, turn_id } => {
                let ack = SessionMessageAckV1 {
                    rpc_id: *rpc_id,
                    turn_id: turn_id.clone(),
                };
                self.append(
                    ACKNOWLEDGED_KIND,
                    message_event_id(ACKNOWLEDGED_ID_DOMAIN, message),
                    opened.link.session_id,
                    Acknowledged {
                        version: 1,
                        owned_operation_id: Some(input.operation_id),
                        operation_id: message.to_string(),
                        session_id: row.session_id.clone(),
                        ack: ack.clone(),
                    },
                )?;
                update_status(
                    self.tx,
                    &message.to_string(),
                    &row,
                    SessionMessageStatusV1::Acknowledged,
                    Some(ack),
                )?;
            }
            O::TurnResult { .. } => self.reference(ReferenceKind::Result, message, &receipt)?,
            O::DeliveryUncertain => {
                self.reference(ReferenceKind::Uncertain, message, &receipt)?;
                pending::uncertain(self.tx, message)?;
            }
        }
        Ok(OwnedConversationReplyV2 {
            receipt,
            content: None,
        })
    }

    fn state(
        &self,
        input: &ConversationStateV2,
        opened: &Record,
        reason: Option<ConversationCloseReasonV2>,
    ) -> anyhow::Result<OwnedConversationReplyV2> {
        if let Some(close) = input.close {
            anyhow::ensure!(
                reason == Some(close)
                    || (reason.is_none() && close == ConversationCloseReasonV2::ChannelLost),
                Refusal::StateConflict
            );
            let mut record =
                self.next_record(opened, OwnedConversationRequestV2::State(input.clone()))?;
            record.closed = Some(close);
            let receipt = self.commit_fact(&record)?;
            if closure(self.tx, opened.link.binding_id)?.is_some()
                || expiry::committed(self.tx, opened.link.binding_id)?.is_some()
            {
                return Ok(OwnedConversationReplyV2 {
                    receipt,
                    content: None,
                });
            }
            self.reference(ReferenceKind::Closed, opened.link.binding_id, &receipt)?;
            pending::close(self.tx, &opened.link)?;
            let mut current = self.retained_binding(opened.link.session_id)?;
            if current.input_epoch == opened.link.input_epoch
                && current.status != SessionConversationStatusV1::Closed
            {
                current.status = SessionConversationStatusV1::Closed;
                current.expires_at.clone_from(&record.expires_at);
                self.project_binding(&record, &current)?;
            }
            return Ok(OwnedConversationReplyV2 {
                receipt,
                content: None,
            });
        }
        // A read returns the latest durable receipt and latest protocol
        // observation separately from the next application message.
        let binding = opened.link.binding_id.to_string();
        let latest=self.tx.query_row(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events INDEXED BY owned_conversation_operations WHERE kind='control.session_message.owned_operation' AND json_extract(payload,'$.data.link.binding_id')=?1 ORDER BY seq DESC LIMIT 1",
            [&binding],row_event)?;
        let last: Record = serde_json::from_value(latest.event.data.clone())?;
        let mut receipt = last.receipt(&latest);
        receipt.expires_at =
            super::timeline::earlier_deadline(&opened.expires_at, self.actor.grant_not_after)?
                .to_owned();
        receipt.message_operation_id = None;
        receipt.intent_id = None;
        receipt.closed = reason;
        if let Some(obs)=self.tx.query_row(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events INDEXED BY owned_conversation_latest_observation WHERE kind='control.session_message.owned_operation' AND json_extract(payload,'$.data.link.binding_id')=?1 AND json_type(payload,'$.data.request.Observe')='object' ORDER BY seq DESC LIMIT 1",
            [&binding],row_event).optional()? {
            let item:Record=serde_json::from_value(obs.event.data.clone())?;
            let OwnedConversationRequestV2::Observe(observation)=item.request else { return Err(Refusal::StateConflict.into()) };
            receipt.last_observation=Some(ConversationObservedV2 {
                operation_id:observation.operation_id, message_operation_id:observation.message_operation_id, intent_id:observation.intent_id,
                observation:observation.observation, audit_seq:obs.seq, audit_hash:obs.hash,
            });
        }
        if reason == Some(ConversationCloseReasonV2::Expired)
            && let Some(seq) = expiry::committed(self.tx, opened.link.binding_id)?
            && seq > receipt.audit_seq
        {
            let fence = stored_event(self.tx, seq)?;
            receipt.audit_seq = fence.seq;
            receipt.audit_hash = fence.hash;
        }
        if reason == Some(ConversationCloseReasonV2::Stop)
            && let Some(stop) = stop(self.tx, opened.link.session_id)?
            && stop.seq > receipt.audit_seq
        {
            receipt.audit_seq = stop.seq;
            receipt.audit_hash = stop.hash;
        }
        // A read used to reconcile a lost reservation must still expose the
        // identifiers after STOP; no body and no queued work is then returned.
        let (message, intent) = self.pending(opened)?;
        if intent.is_some() || reason.is_none() {
            receipt.message_operation_id = message;
            receipt.intent_id = intent;
            if let Some(intent) = intent {
                let (stored, _) = recorded(self.tx, intent)?;
                if stored.seq > receipt.audit_seq {
                    receipt.audit_seq = stored.seq;
                    receipt.audit_hash = stored.hash;
                }
            } else if let Some(message) = message {
                let queued = event_by_id(self.tx, &message_event_id(ENQUEUED_ID_DOMAIN, message))?
                    .ok_or(Refusal::StateConflict)?;
                if queued.seq > receipt.audit_seq {
                    receipt.operation_id = message;
                    receipt.audit_seq = queued.seq;
                    receipt.audit_hash = queued.hash;
                }
            }
        }
        Ok(OwnedConversationReplyV2 {
            receipt,
            content: None,
        })
    }
}
