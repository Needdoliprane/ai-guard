//! Bounded, metadata-only historical delivery facts in a nominative read.
use super::*;
use crate::control::{
    owned_conversation::{ConversationCloseReasonV2 as Reason, ConversationSelectionV2},
    session_control::{
        SessionConversationClosureV2 as Closure, SessionMessageFactV2 as Fact,
        SessionMessageStepV2 as Step, SessionMessageTimelineV2 as Timeline,
    },
};

pub(super) fn selection(
    db: &Connection,
    session_id: &str,
) -> anyhow::Result<Option<ConversationSelectionV2>> {
    if !super::indexes::present(db)? {
        return Ok(None);
    }
    let (seq,expected_hash):(i64,String)=db.query_row(
        "SELECT p.event_seq,p.event_hash FROM session_launches l JOIN session_preparations p ON p.operation_id=l.preparation_operation_id WHERE l.session_id=?1",
        [session_id], |r|Ok((r.get(0)?,r.get(1)?)))?;
    let prepared = stored_event(db, seq)?;
    anyhow::ensure!(
        prepared.hash == expected_hash
            && prepared.event.kind == super::super::session_prepare::PREPARED_KIND,
        IdentityFailureV1::Conflict
    );
    prepared
        .event
        .data
        .get("conversation")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(Into::into)
}

fn human_reason(reason: Reason) -> Closure {
    match reason {
        Reason::Stop => Closure::Stop,
        Reason::Expired => Closure::Expired,
        Reason::RightsWithdrawn => Closure::RightsRevoked,
        Reason::BrokerRotated => Closure::BrokerRotated,
        Reason::AttemptEnded => Closure::AttemptEnded,
        Reason::ChannelLost => Closure::ChannelLost,
    }
}

pub(super) struct EpochFence {
    pub(super) closed: Option<(Closure, Option<i64>)>,
    pub(super) expires_at: String,
}

pub(super) fn earlier_deadline<'a>(session: &'a str, grant: &'a str) -> anyhow::Result<&'a str> {
    Ok(
        if crate::broker_registry::parse_time(grant)? < crate::broker_registry::parse_time(session)?
        {
            grant
        } else {
            session
        },
    )
}

pub(super) fn observed_fence(
    db: &Connection,
    binding: &SessionConversationBindingV1,
    source_event: &StoredEvent,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<EpochFence> {
    if source_event.event.kind == CONVERSATION_CLOSED_KIND
        && source_event.event.data.get("expiry").is_some()
    {
        let changed: ConversationChanged = serde_json::from_value(source_event.event.data.clone())?;
        let fact = changed.expiry.as_ref().ok_or(IdentityFailureV1::Conflict)?;
        expiry::validate(db, source_event, &changed, fact)?;
        return Ok(EpochFence {
            closed: Some((Closure::Expired, Some(source_event.seq))),
            expires_at: changed.binding.expires_at,
        });
    }
    if source_event.event.kind == CONVERSATION_BOUND_KIND {
        let id = serde_json::from_value(source_event.event.data["operation_id"].clone())?;
        if let Some(seq) = expiry::committed(db, id)? {
            let committed = stored_event(db, seq)?;
            let changed: ConversationChanged = serde_json::from_value(committed.event.data)?;
            return Ok(EpochFence {
                closed: Some((Closure::Expired, Some(seq))),
                expires_at: changed.binding.expires_at,
            });
        }
    }
    if binding.status == SessionConversationStatusV1::Closed {
        let operation = serde_json::from_value(source_event.event.data["operation_id"].clone())?;
        if let Some((stored, record)) = owned::stored_record(db, operation)?
            && let Some(reason) = record.closed
        {
            // The first broker closure fixes both the reason and the maximum
            // deadline of this epoch, including when a later incarnation exists.
            let seq = if reason == Reason::Stop {
                owned::stop(db, record.link.session_id)?.map_or(stored.seq, |stop| stop.seq)
            } else {
                stored.seq
            };
            return Ok(EpochFence {
                closed: Some((human_reason(reason), Some(seq))),
                expires_at: record.granted_deadline_at(db, stored.seq)?,
            });
        }
    }
    let broker = if binding.status == SessionConversationStatusV1::Active
        && let Some(id) = &binding.broker_id
    {
        crate::audit::broker_registry::broker_at(db, id, i64::MAX)?
    } else {
        None
    };
    // A previous opening can carry the longer session deadline. A replacement
    // broker proves rotation, while the original grant fixes the epoch's date.
    let historical;
    let applicable = match &broker {
        Some(latest) if Some(&latest.incarnation_id) != binding.broker_incarnation.as_ref() => {
            historical =
                crate::audit::broker_registry::broker_at(db, &latest.broker_id, source_event.seq)?
                    .filter(|grant| {
                        Some(&grant.incarnation_id) == binding.broker_incarnation.as_ref()
                    })
                    .ok_or(IdentityFailureV1::Conflict)?;
            Some(&historical)
        }
        current => current.as_ref(),
    };
    let expires_at = match applicable {
        Some(grant) => earlier_deadline(&binding.expires_at, &grant.not_after)?,
        None => &binding.expires_at,
    };
    let closed = closure_reason(db, binding, source_event, now, expires_at, broker.as_ref())?;
    Ok(EpochFence {
        closed,
        expires_at: expires_at.to_owned(),
    })
}

fn closure_reason(
    db: &Connection,
    binding: &SessionConversationBindingV1,
    source_event: &StoredEvent,
    now: chrono::DateTime<chrono::Utc>,
    expires_at: &str,
    broker: Option<&crate::broker_registry::BrokerV1>,
) -> anyhow::Result<Option<(Closure, Option<i64>)>> {
    let session = Uuid::parse_str(&binding.session_id)?;
    if let Some(stop) = owned::stop(db, session)? {
        return Ok(Some((Closure::Stop, Some(stop.seq))));
    }
    if binding.status == SessionConversationStatusV1::Active
        && let Some(id) = source_event.event.data.get("operation_id")
        && let Some((opening, record)) =
            owned::stored_record(db, serde_json::from_value(id.clone())?)?
        && let Some(seq) = super::rights::withdrawal(db, record.link.session_id, opening.seq)?
    {
        return Ok(Some((Closure::RightsRevoked, Some(seq))));
    }
    if let Some(broker) = broker
        && (broker.revoked || Some(&broker.incarnation_id) != binding.broker_incarnation.as_ref())
    {
        return Ok(Some((Closure::BrokerRotated, None)));
    }
    if chrono::DateTime::parse_from_rfc3339(expires_at)? <= now {
        return Ok(Some((Closure::Expired, None)));
    }
    if binding.status == SessionConversationStatusV1::Active
        && let Some(worker_id) = &binding.worker_id
    {
        let worker = crate::audit::control::load_worker(db, worker_id)?
            .ok_or(IdentityFailureV1::Conflict)?;
        if let Some(reason) = owned::worker_fence(
            &worker,
            binding.attempt_id.as_deref(),
            binding.runtime_instance.as_deref(),
        ) {
            return Ok(Some((human_reason(reason), None)));
        }
    }
    Ok(None)
}

pub(super) fn admitted_fence(
    tx: &CheckedTransaction<'_>,
    binding: &SessionConversationBindingV1,
    source: &StoredEvent,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<EpochFence> {
    let mut fence = observed_fence(tx, binding, source, now)?;
    if fence.closed.is_none()
        && binding.status == SessionConversationStatusV1::Active
        && !tx.lease.active
    {
        fence.closed = Some((Closure::ChannelLost, None));
    }
    Ok(fence)
}

pub(super) fn messages(
    db: &Connection,
    binding: &SessionConversationBindingV1,
    current: Option<(Closure, Option<i64>)>,
) -> anyhow::Result<(Vec<Timeline>, bool)> {
    let mut statement=db.prepare("SELECT operation_id FROM session_messages WHERE session_id=?1 ORDER BY event_seq DESC LIMIT 33")?;
    let mut ids = statement
        .query_map([&binding.session_id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let more = ids.len() > 32;
    ids.truncate(32);
    let mut messages = Vec::with_capacity(ids.len());
    for id in ids.into_iter().rev() {
        let id = Uuid::parse_str(&id)?;
        let row = message_row(db, &id.to_string())?.ok_or(IdentityFailureV1::Conflict)?;
        let receipt = read_message_receipt(db, id, &row)?;
        let mut closed = if receipt.input_epoch == binding.input_epoch {
            current
        } else {
            None
        };
        let mut steps = vec![Step {
            state: Fact::Queued,
            audit_seq: receipt.audit_seq,
        }];
        let mut add = |state, audit_seq| steps.push(Step { state, audit_seq });
        let enqueue: Enqueued =
            serde_json::from_value(stored_event(db, row.event_seq)?.event.data)?;
        if closed.is_none()
            && let Some(binding_id) = enqueue.owned_binding_id
            && let Some(seq) = expiry::committed(db, binding_id)?
        {
            closed = Some((Closure::Expired, Some(seq)));
        }
        if let Some(binding_id) = enqueue.owned_binding_id
            && let Some((stored, record)) = owned::closure(db, binding_id)?
            && let Some(reason) = record.closed
            && closed.is_none()
        {
            closed = Some((human_reason(reason), Some(stored.seq)));
        }
        let issue = event_by_id(db, &message_event_id(EMISSION_ID_DOMAIN, id))?;
        let sent = event_by_id(db, &message_event_id(TRANSMITTED_ID_DOMAIN, id))?;
        let ack = event_by_id(db, &message_event_id(ACKNOWLEDGED_ID_DOMAIN, id))?;
        if let Some(issue) = &issue {
            add(Fact::EmissionAuthorized, issue.seq)
        }
        if let Some(sent) = &sent {
            add(Fact::Transmitted, sent.seq)
        }
        let uncertainty = owned::uncertain(db, id)?;
        if let Some((stored, _)) = &uncertainty {
            add(Fact::DeliveryUncertain, stored.seq)
        }
        if let Some(ack) = &ack {
            let committed = owned::stage(db, id, ACKNOWLEDGED_ID_DOMAIN)?;
            let late = committed.as_ref().is_some_and(|(_, r)| r.closed.is_some());
            add(
                if late {
                    Fact::LateAcknowledgement
                } else {
                    Fact::Acknowledged
                },
                ack.seq,
            );
        }
        if let Some((stored, _)) = owned::result(db, id)? {
            add(Fact::TurnResult, stored.seq)
        }
        if let Some((reason, fence)) = closed {
            if let Some(seq) = fence
                && issue.is_none()
                && reason == Closure::Stop
            {
                add(Fact::InterruptedByStop, seq);
            } else if let Some(issue) = &issue
                && ack
                    .as_ref()
                    .is_none_or(|ack| fence.is_some_and(|seq| ack.seq > seq))
                && uncertainty.is_none()
            {
                // A durable fence owns its audit sequence. A derived
                // rotation or worker exit uses the last observed emission.
                let origin = sent.as_ref().map_or(issue.seq, |sent| sent.seq);
                add(Fact::DeliveryUncertain, fence.unwrap_or(origin));
            }
        }
        steps.sort_by_key(|step| step.audit_seq);
        messages.push(Timeline {
            operation_id: id,
            input_epoch: receipt.input_epoch,
            steps,
            closed_reason: closed.map(|s| s.0),
        });
    }
    Ok((messages, more))
}
