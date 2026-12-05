//! Optional native catalog installed by the first explicit V2 target
//! provision. Every index and the audit marker commit together. Historical
//! Store15 and Store16 files retain their original catalog until opt-in.
use super::*;

pub(in crate::audit) const KIND: &str = "control.session_message.owned_catalog";
pub(in crate::audit) const INDEXES: &[(&str, &str, &str)] = &[
    (
        "index",
        "owned_conversation_queue",
        "CREATE INDEX owned_conversation_queue ON session_messages(session_id,input_epoch,status,event_seq)",
    ),
    (
        "index",
        "owned_conversation_timeline",
        "CREATE INDEX owned_conversation_timeline ON session_messages(session_id,event_seq)",
    ),
    (
        "index",
        "owned_conversation_principal_pending",
        "CREATE INDEX owned_conversation_principal_pending ON session_messages(principal_key) WHERE status!='acknowledged' AND coalesce(json_extract(receipt_json,'$.owned_pending'),1)=1",
    ),
    (
        "index",
        "owned_conversation_session_pending",
        "CREATE INDEX owned_conversation_session_pending ON session_messages(session_id) WHERE status!='acknowledged' AND coalesce(json_extract(receipt_json,'$.owned_pending'),1)=1",
    ),
    (
        "index",
        "owned_conversation_launch",
        "CREATE INDEX owned_conversation_launch ON session_launches(session_id)",
    ),
    (
        "index",
        "owned_conversation_operations",
        "CREATE INDEX owned_conversation_operations ON events(json_extract(payload,'$.data.link.binding_id'),seq) WHERE kind='control.session_message.owned_operation'",
    ),
    (
        "index",
        "owned_conversation_latest_observation",
        "CREATE INDEX owned_conversation_latest_observation ON events(json_extract(payload,'$.data.link.binding_id'),seq) WHERE kind='control.session_message.owned_operation' AND json_type(payload,'$.data.request.Observe')='object'",
    ),
    (
        "index",
        "owned_conversation_rights",
        "CREATE INDEX owned_conversation_rights ON events(coalesce(json_extract(payload,'$.data.mutation.change.membership.membership_id'),json_extract(payload,'$.data.mutation.change.grant.resource.resource_id'),json_extract(payload,'$.data.mutation.change.account.principal.account_id'),json_extract(payload,'$.data.mutation.change.account.principal.subject')),seq) WHERE kind='control.identity.mutation'",
    ),
    (
        "index",
        "owned_conversation_reservations",
        "CREATE INDEX owned_conversation_reservations ON events(json_extract(payload,'$.data.link.binding_id'),seq) WHERE kind='control.session_message.owned_operation' AND json_type(payload,'$.data.request.Reserve')='object' AND json_type(payload,'$.data.message_operation_id')='text'",
    ),
];

pub(in crate::audit) fn present(db: &Connection) -> anyhow::Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE kind=?1)",
        [KIND],
        |row| row.get(0),
    )?)
}

fn marker_id(db: &Connection) -> anyhow::Result<String> {
    let namespace = crate::audit::control::supervision::namespace(db)?;
    Ok(message_event_id(
        b"ai-guard:owned-conversation-catalog:v2",
        Uuid::parse_str(&namespace)?,
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u32,
    target_event_seq: i64,
    target_event_hash: String,
}

pub(super) fn validate(db: &Connection, stored: &StoredEvent) -> anyhow::Result<()> {
    let marker: Marker = serde_json::from_value(stored.event.data.clone())?;
    anyhow::ensure!(
        stored.event.id == marker_id(db)?
            && stored.event.session_id.is_none()
            && marker.version == 2
            && marker.target_event_seq.checked_add(1) == Some(stored.seq)
            && marker.target_event_hash == stored.prev_hash,
        "unbound conversation catalog"
    );
    let target = stored_event(db, marker.target_event_seq)?;
    anyhow::ensure!(
        target.event.kind == crate::audit::session_prepare::TARGET_PROVISION_KIND
            && target.hash == marker.target_event_hash,
        "conversation catalog requires its provision"
    );
    let selection: crate::control::owned_conversation::ConversationSelectionV2 =
        serde_json::from_value(
            target
                .event
                .data
                .pointer("/target/execution/template/conversation")
                .cloned()
                .context("missing conversation selection")?,
        )?;
    selection.validate()
}

impl Store {
    pub(in crate::audit) fn install_conversation_indexes(
        &self,
        tx: &CheckedTransaction<'_>,
        clock: &workload::AuthorizedControlTimeV1,
        target: &StoredEvent,
    ) -> anyhow::Result<()> {
        if present(tx)? {
            return Ok(());
        }
        anyhow::ensure!(
            matches!(
                tx.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
                15 | 16
            ),
            IdentityFailureV1::MigrationRequired
        );
        for (_, _, sql) in INDEXES {
            tx.execute_batch(sql)?;
        }
        let mut event = Event::new(KIND);
        event.id = marker_id(tx)?;
        event.timestamp = crate::broker_registry::format_time(clock.at());
        event.coverage = "native".into();
        event.data = serde_json::to_value(Marker {
            version: 2,
            target_event_seq: target.seq,
            target_event_hash: target.hash.clone(),
        })?;
        let original = serde_json::to_value(&event)?;
        let (event, payload) = self.prepare_event(event)?;
        anyhow::ensure!(
            serde_json::to_value(&event)? == original,
            "conversation catalog requires redaction"
        );
        let stored = self.append_authorized_ordinary_in_transaction(tx, event, payload, clock)?;
        validate(tx, &stored)
    }
}
