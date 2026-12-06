//! A gateway clock observation closes one already authorized input epoch.
//! The reader can only produce an opaque witness. Only the retained source
//! writer can turn it into a durable closure and release pending capacity.
use super::*;
use crate::control::owned_conversation::ConversationLinkV2;
use crate::control::session_control::SessionConversationClosureV2;
use crate::human_authority::{HumanSourcesWriteEpoch, OwnedSourceToken};

const DOMAIN: &[u8] = b"ai-guard:owned-conversation-expiry:v2";

pub(crate) enum Inspection {
    Ready(SessionConversationViewV1),
    Elapsed(Observed),
}

impl Inspection {
    pub(crate) fn resolve<E>(
        self,
        record: impl FnOnce(&Observed) -> Result<(), E>,
        reread: impl FnOnce() -> Result<SessionConversationViewV1, E>,
    ) -> Result<SessionConversationViewV1, E> {
        match self {
            Self::Ready(view) => Ok(view),
            Self::Elapsed(observed) => {
                record(&observed)?;
                reread()
            }
        }
    }
}

pub(crate) fn has_committed_expiry(db: &Connection, session_id: Uuid) -> anyhow::Result<bool> {
    let session = session_id.to_string();
    let Some(seq): Option<i64> = db
        .query_row(
            "SELECT event_seq FROM session_conversations WHERE session_id=?1",
            [&session],
            |row| row.get(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    let event = stored_event(db, seq)?;
    if event.event.kind != CONVERSATION_CLOSED_KIND || event.event.data.get("expiry").is_none() {
        return Ok(false);
    }
    let changed: ConversationChanged = serde_json::from_value(event.event.data.clone())?;
    validate(
        db,
        &event,
        &changed,
        changed.expiry.as_ref().ok_or(IdentityFailureV1::Conflict)?,
    )?;
    Ok(true)
}

pub(super) fn latest_projection_is_expired(db: &Connection, session: &str) -> anyhow::Result<bool> {
    let seq: i64 = db.query_row(
        "SELECT event_seq FROM session_conversations WHERE session_id=?1",
        [session],
        |row| row.get(0),
    )?;
    let event = stored_event(db, seq)?;
    if event.event.kind != CONVERSATION_CLOSED_KIND || event.event.data.get("expiry").is_none() {
        return Ok(false);
    }
    let changed: ConversationChanged = serde_json::from_value(event.event.data.clone())?;
    validate(
        db,
        &event,
        &changed,
        changed.expiry.as_ref().ok_or(IdentityFailureV1::Conflict)?,
    )?;
    Ok(true)
}

/// No public constructor or deserializer. A caller cannot supply a deadline,
/// clock reading, session or opening to the retained writer.
pub(crate) struct Observed {
    fact: Fact,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fact {
    link: ConversationLinkV2,
    opening_hash: String,
    deadline: String,
    observed_at: String,
}

fn operation(binding: Uuid) -> anyhow::Result<Uuid> {
    Ok(Uuid::parse_str(&message_event_id(DOMAIN, binding))?)
}

fn stored(db: &Connection, binding: Uuid) -> anyhow::Result<Option<StoredEvent>> {
    event_by_id(db, &message_event_id(DOMAIN, binding))
}

pub(super) fn committed(db: &Connection, binding: Uuid) -> anyhow::Result<Option<i64>> {
    let Some(event) = stored(db, binding)? else {
        return Ok(None);
    };
    let changed: ConversationChanged = serde_json::from_value(event.event.data.clone())?;
    let fact = changed.expiry.as_ref().ok_or(IdentityFailureV1::Conflict)?;
    anyhow::ensure!(fact.link.binding_id == binding, IdentityFailureV1::Conflict);
    validate(db, &event, &changed, fact)?;
    Ok(Some(event.seq))
}

pub(super) fn validate(
    db: &Connection,
    event: &StoredEvent,
    changed: &ConversationChanged,
    fact: &Fact,
) -> anyhow::Result<()> {
    let id = fact.link.binding_id;
    let (opening, record) = owned::stored_record(db, id)?.ok_or(IdentityFailureV1::Conflict)?;
    let bound = event_by_id(db, &message_event_id(CONVERSATION_BIND_ID_DOMAIN, id))?
        .ok_or(IdentityFailureV1::Conflict)?;
    let material: ConversationChanged = serde_json::from_value(bound.event.data)?;
    let deadline = record.granted_deadline_at(db, opening.seq)?;
    let mut expected = material.binding;
    expected.status = SessionConversationStatusV1::Closed;
    expected.expires_at.clone_from(&deadline);
    anyhow::ensure!(
        event.event.kind == CONVERSATION_CLOSED_KIND
            && event.event.id == message_event_id(DOMAIN, id)
            && changed.operation_id == operation(id)?.to_string()
            && event.event.session_id.as_deref() == Some(changed.session_id.as_str())
            && fact.link == record.link
            && fact.link.session_id.to_string() == changed.session_id
            && opening.hash == fact.opening_hash
            && opening.seq < bound.seq
            && bound.seq < event.seq
            && bound.event.kind == CONVERSATION_BOUND_KIND
            && material.operation_id == id.to_string()
            && changed.binding == expected
            && deadline == fact.deadline
            && crate::broker_registry::parse_time(&fact.observed_at)?
                >= crate::broker_registry::parse_time(&deadline)?
            && changed.input_hash
                == crate::control::content_hash("ai-guard:owned-conversation-expiry:v2", fact)?,
        IdentityFailureV1::Conflict
    );
    Ok(())
}

pub(super) fn elapsed(
    db: &Connection,
    binding: &SessionConversationBindingV1,
    projection: &StoredEvent,
    fence: &timeline::EpochFence,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<Option<Observed>> {
    if binding.status != SessionConversationStatusV1::Active
        || fence.closed != Some((SessionConversationClosureV2::Expired, None))
    {
        return Ok(None);
    }
    anyhow::ensure!(
        projection.event.kind == CONVERSATION_BOUND_KIND,
        IdentityFailureV1::Conflict
    );
    let deadline = &fence.expires_at;
    let id = serde_json::from_value(projection.event.data["operation_id"].clone())?;
    let (opened, record) = owned::stored_record(db, id)?.ok_or(IdentityFailureV1::Conflict)?;
    anyhow::ensure!(
        record.link.session_id.to_string() == binding.session_id
            && record.link.input_epoch == binding.input_epoch
            && &record.granted_deadline_at(db, opened.seq)? == deadline
            && now >= crate::broker_registry::parse_time(deadline)?,
        IdentityFailureV1::Conflict
    );
    Ok(Some(Observed {
        fact: Fact {
            link: record.link,
            opening_hash: opened.hash,
            deadline: deadline.clone(),
            observed_at: crate::broker_registry::format_time(now),
        },
    }))
}

impl Store {
    pub(crate) fn record_observed_conversation_expiry(
        &self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
        expected: HumanDiscoveryGeneration,
        observed: &Observed,
    ) -> anyhow::Result<()> {
        let access = HumanSourceAccess::write(epoch, source)?;
        let mut db = self
            .db
            .try_lock()
            .map_err(|_| crate::human_authority::HumanAuthorityFailure::StorageUnavailable)?;
        let tx = self.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
        tx.require_business_access()?;
        anyhow::ensure!(
            human_modern::discovery_generation(&tx)? == expected,
            HumanDiscoveryStale
        );
        let clock = workload::capture_control_time(&tx)?;
        self.record_input_expiry_in(&tx, &clock, observed)?;
        self.commit_authorized(tx, &clock)
    }

    /// The caller must already hold the checked Store writer transaction for
    /// the authenticated source. HTTP receives a closure only after COMMIT.
    pub(super) fn record_input_expiry_in(
        &self,
        tx: &CheckedTransaction<'_>,
        clock: &workload::AuthorizedControlTimeV1,
        observed: &Observed,
    ) -> anyhow::Result<bool> {
        let fact = &observed.fact;
        let id = fact.link.binding_id;
        let (opening, record) = owned::stored_record(tx, id)?.ok_or(IdentityFailureV1::Conflict)?;
        anyhow::ensure!(
            record.link == fact.link
                && opening.hash == fact.opening_hash
                && record.granted_deadline_at(tx, opening.seq)? == fact.deadline,
            IdentityFailureV1::Conflict
        );
        if committed(tx, id)?.is_some() {
            return Ok(true);
        }
        let sid = fact.link.session_id.to_string();
        let mut binding = conversation_row(tx, &sid)?.ok_or(IdentityFailureV1::Conflict)?;
        // An intervening close/STOP or different epoch keeps its first reason.
        if binding.status != SessionConversationStatusV1::Active
            || binding.input_epoch != fact.link.input_epoch
            || owned::stop(tx, fact.link.session_id)?.is_some()
            || owned::closure(tx, id)?.is_some()
        {
            return Ok(false);
        }
        // Even when the wall clock has recovered since the read, preserve
        // its original observation as epoch-local evidence. The audit uses
        // the actual authorized commit clock for this transaction.
        let bound = event_by_id(tx, &message_event_id(CONVERSATION_BIND_ID_DOMAIN, id))?
            .ok_or(IdentityFailureV1::Conflict)?;
        let seen = crate::broker_registry::parse_time(&fact.observed_at)?;
        let fence = timeline::observed_fence(tx, &binding, &bound, seen)?;
        if fence.closed != Some((SessionConversationClosureV2::Expired, None)) {
            return Ok(false);
        }
        anyhow::ensure!(
            fence.expires_at == fact.deadline,
            IdentityFailureV1::Conflict
        );
        anyhow::ensure!(
            tx.lease.active,
            crate::human_authority::HumanAuthorityFailure::StorageUnavailable
        );
        binding.status = SessionConversationStatusV1::Closed;
        binding.expires_at.clone_from(&fact.deadline);
        let op = operation(id)?;
        let mut event = Event::new(CONVERSATION_CLOSED_KIND);
        event.id = message_event_id(DOMAIN, id);
        event.timestamp = crate::broker_registry::format_time(clock.at());
        event.coverage = "native".into();
        event.session_id = Some(sid.clone());
        event.data = serde_json::to_value(ConversationChanged {
            version: 1,
            operation_id: op.to_string(),
            session_id: sid.clone(),
            input_hash: crate::control::content_hash(
                "ai-guard:owned-conversation-expiry:v2",
                fact,
            )?,
            binding: binding.clone(),
            expiry: Some(fact.clone()),
        })?;
        let original = serde_json::to_value(&event)?;
        let (event, payload) = self.prepare_event(event)?;
        anyhow::ensure!(
            serde_json::to_value(&event)? == original,
            IdentityFailureV1::Conflict
        );
        let stored = self.append_authorized_ordinary_in_transaction(tx, event, payload, clock)?;
        let updated=tx.execute("UPDATE session_conversations SET binding_json=?1,event_seq=?2,event_hash=?3 WHERE session_id=?4 AND event_seq=?5",
            params![serde_json::to_string(&binding)?,stored.seq,stored.hash,sid,bound.seq])?;
        anyhow::ensure!(updated == 1, IdentityFailureV1::Conflict);
        pending::close(tx, &fact.link)?;
        Ok(true)
    }
}
