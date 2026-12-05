//! Private projection for the bounded queue. STOP, close and a reported
//! loss release queue capacity in their own transaction without rewriting
//! any historical receipt or fabricating an acknowledgement.
use super::*;

pub(super) enum Availability {
    Open(Uuid),
    Elapsed(expiry::Observed),
}

pub(super) fn opened(
    db: &CheckedTransaction<'_>,
    binding: &SessionConversationBindingV1,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<Availability> {
    let seq: i64 = db.query_row(
        "SELECT event_seq FROM session_conversations WHERE session_id=?1",
        [&binding.session_id],
        |r| r.get(0),
    )?;
    let projection = stored_event(db, seq)?;
    let id: Uuid = serde_json::from_value(projection.event.data["operation_id"].clone())?;
    let (opening, record) = owned::stored_record(db, id)?.ok_or(IdentityFailureV1::Conflict)?;
    anyhow::ensure!(
        opening.seq < seq
            && record.link.binding_id == id
            && record.link.input_epoch == binding.input_epoch
            && record.link.session_id.to_string() == binding.session_id,
        IdentityFailureV1::Conflict
    );
    let fence = timeline::admitted_fence(db, binding, &projection, now)?;
    if let Some(observed) = expiry::elapsed(db, binding, &projection, &fence, now)? {
        return Ok(Availability::Elapsed(observed));
    }
    anyhow::ensure!(
        fence.closed.is_none(),
        SessionMessageFailureV1::SessionClosed
    );
    Ok(Availability::Open(id))
}

pub(in crate::audit) fn stop(db: &Connection, session: &str) -> anyhow::Result<()> {
    if indexes::present(db)? {
        db.execute("UPDATE session_messages SET receipt_json=json_set(receipt_json,'$.owned_pending',0)
            WHERE session_id=?1 AND status!='acknowledged' AND coalesce(json_extract(receipt_json,'$.owned_pending'),1)=1
            AND json_type(receipt_json,'$.owned_binding_id')='text'",[session])?;
    }
    Ok(())
}

pub(super) fn close(
    db: &Connection,
    link: &crate::control::owned_conversation::ConversationLinkV2,
) -> anyhow::Result<()> {
    db.execute("UPDATE session_messages SET receipt_json=json_set(receipt_json,'$.owned_pending',0)
        WHERE session_id=?1 AND status!='acknowledged' AND coalesce(json_extract(receipt_json,'$.owned_pending'),1)=1
        AND json_extract(receipt_json,'$.owned_binding_id')=?2",
        params![link.session_id.to_string(),link.binding_id.to_string()])?;
    Ok(())
}

pub(super) fn uncertain(db: &Connection, message: Uuid) -> anyhow::Result<()> {
    db.execute("UPDATE session_messages SET receipt_json=json_set(receipt_json,'$.owned_pending',0) WHERE operation_id=?1",
        [message.to_string()])?;
    Ok(())
}

fn centrally_closed(
    db: &Connection,
    binding_id: Uuid,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<bool> {
    let opened = event_by_id(
        db,
        &message_event_id(CONVERSATION_BIND_ID_DOMAIN, binding_id),
    )?
    .ok_or(IdentityFailureV1::Conflict)?;
    let changed: ConversationChanged = serde_json::from_value(opened.event.data.clone())?;
    anyhow::ensure!(
        opened.event.kind == CONVERSATION_BOUND_KIND
            && changed.operation_id == binding_id.to_string(),
        IdentityFailureV1::Conflict
    );
    use crate::control::session_control::SessionConversationClosureV2::Expired;
    Ok(!matches!(
        timeline::observed_fence(db, &changed.binding, &opened, now)?.closed,
        None | Some((Expired, None))
    ))
}

fn has_room(db: &Connection, session: &str, principal: &str) -> anyhow::Result<bool> {
    let session_count:i64=db.query_row(
        "SELECT count(*) FROM session_messages WHERE session_id=?1 AND status!='acknowledged' AND coalesce(json_extract(receipt_json,'$.owned_pending'),1)=1",
        [session],|r|r.get(0))?;
    let principal_count:i64=db.query_row(
        "SELECT count(*) FROM session_messages WHERE principal_key=?1 AND status!='acknowledged' AND coalesce(json_extract(receipt_json,'$.owned_pending'),1)=1",
        [principal],|r|r.get(0))?;
    Ok(
        session_count < MAX_UNRESOLVED_PER_SESSION
            && principal_count < MAX_UNRESOLVED_PER_PRINCIPAL,
    )
}

/// An offline broker cannot release its own tickets after rotation or expiry.
/// On saturation, inspect at most this sender's 128 outstanding tickets.
/// Only independently closed epochs release capacity in the same enqueue. A
/// clock reading alone cannot retire tickets belonging to another epoch.
pub(super) fn require_room(
    db: &Connection,
    session: &str,
    principal: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<()> {
    if has_room(db, session, principal)? {
        return Ok(());
    }
    if indexes::present(db)? {
        let bindings = {
            let mut select=db.prepare(
                "SELECT json_extract(receipt_json,'$.owned_binding_id') FROM session_messages
                 WHERE principal_key=?1 AND status!='acknowledged' AND coalesce(json_extract(receipt_json,'$.owned_pending'),1)=1
                 AND json_type(receipt_json,'$.owned_binding_id')='text' LIMIT ?2")?;
            select
                .query_map(params![principal, MAX_UNRESOLVED_PER_PRINCIPAL], |r| {
                    r.get::<_, String>(0)
                })?
                .collect::<Result<std::collections::BTreeSet<_>, _>>()?
        };
        for binding in bindings {
            let id = Uuid::parse_str(&binding)?;
            if centrally_closed(db, id, now)? {
                let (_, record) =
                    owned::stored_record(db, id)?.ok_or(IdentityFailureV1::Conflict)?;
                close(db, &record.link)?;
            }
        }
        if has_room(db, session, principal)? {
            return Ok(());
        }
    }
    Err(SessionMessageFailureV1::CapacityExhausted.into())
}

pub(super) fn validate(db: &Connection, row: &MessageRow, record: &Enqueued) -> anyhow::Result<()> {
    let json: serde_json::Value = serde_json::from_str(&row.receipt_json)?;
    let projected = json
        .get("owned_binding_id")
        .cloned()
        .map(serde_json::from_value::<Uuid>)
        .transpose()?;
    anyhow::ensure!(
        projected == record.owned_binding_id,
        IdentityFailureV1::Conflict
    );
    if let Some(binding) = projected {
        let id = Uuid::parse_str(&record.operation_id)?;
        let should_hold = row.status != "acknowledged"
            && owned::closure(db, binding)?.is_none()
            && expiry::committed(db, binding)?.is_none()
            && owned::uncertain(db, id)?.is_none()
            && owned::stop(db, Uuid::parse_str(&row.session_id)?)?.is_none();
        let held = json["owned_pending"].as_i64();
        // Expiry, rotation or worker termination can be observed while the
        // broker is offline. The cached ticket can then have been released
        // by another enqueue under this owner's quota.
        let retired = should_hold
            && held == Some(0)
            && centrally_closed(db, binding, workload::capture_control_time(db)?.at())?;
        anyhow::ensure!(
            held == Some(i64::from(should_hold)) || retired,
            IdentityFailureV1::Conflict
        );
    }
    Ok(())
}
