//! Store entries of the human STOP of a native session (H1/T7, decisions of
//! 29 November 2026). One audited event per session carries the STOP; its
//! identifier is bound to the session, so the events table itself keeps the
//! single STOP without a new table. The control replay validates it.
//!
//! Authorization is revalidated inside the write transaction: a personal
//! human context of the session grant's tenant and organization, whose
//! principal owns the grant (the initiator) or holds `stop_session` with a
//! `metadata` share on it. Anything else, including an absent session, is the
//! same `not_found`, so the route reveals no session to an unauthorized
//! caller. The STOP's effect channel is its audit event: when the audit
//! cannot be appended, nothing is requested.
use super::*;
use crate::{
    control::session_stop::{
        STOP_EVENT_KIND, SessionStopBasisV1, SessionStopReceiptV1, SessionStopRequestV1,
        stop_event_id,
    },
    identity::{
        AuthorizedScopeV1, ContextModeV1, HumanCapabilityV1, IdentityFailureV1, ResourceGrantV1,
        ResourceKindV1, ResourcePermissionV1, ResourceRefV1,
    },
};
use uuid::Uuid;

/// Audit payload of the one STOP of a session.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopRequested {
    version: u32,
    operation_id: String,
    session_id: String,
    launch_operation_id: String,
    principal_key: String,
    membership_id: String,
    organization_scope: String,
    basis: SessionStopBasisV1,
}

fn stored_by_id(db: &Connection, id: &str) -> anyhow::Result<Option<StoredEvent>> {
    Ok(db
        .query_row(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE id=?1",
            [id],
            row_event,
        )
        .optional()?)
}

/// The committed launch of a session, by its retained launch row.
fn launch_of(db: &Connection, session_id: &str) -> anyhow::Result<Option<Uuid>> {
    let operation: Option<String> = db
        .query_row(
            "SELECT operation_id FROM session_launches WHERE session_id=?1",
            [session_id],
            |row| row.get(0),
        )
        .optional()?;
    operation
        .map(|operation| Ok(Uuid::parse_str(&operation)?))
        .transpose()
}

/// The right of `current` to stop this session, or none. A missing,
/// inactive or foreign grant and an unauthorized caller are the same none.
fn stop_basis(
    db: &Connection,
    current: &AuthorizedScopeV1,
    session_id: &str,
) -> anyhow::Result<Option<SessionStopBasisV1>> {
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: session_id.into(),
    };
    let grant: Option<ResourceGrantV1> = identity::json_row(
        db,
        "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
        &resource.key()?,
    )?;
    let Some(grant) = grant else {
        return Ok(None);
    };
    if !grant.active
        || grant.resource != resource
        || grant.tenant_id != current.tenant_id()
        || grant.organization_scope != current.organization_scope()
    {
        return Ok(None);
    }
    if grant.owner == *current.principal() {
        return Ok(Some(SessionStopBasisV1::Owner));
    }
    let shared = grant.shares.iter().any(|share| {
        share.principal == *current.principal()
            && share.permissions.contains(&ResourcePermissionV1::Metadata)
    });
    Ok(
        (shared && current.has_capability(HumanCapabilityV1::StopSession))
            .then_some(SessionStopBasisV1::StopSession),
    )
}

fn receipt_of(stored: &StoredEvent) -> anyhow::Result<SessionStopReceiptV1> {
    anyhow::ensure!(
        stored.event.kind == STOP_EVENT_KIND,
        "session stop identifier names another event"
    );
    let data: StopRequested = serde_json::from_value(stored.event.data.clone())?;
    let receipt = SessionStopReceiptV1 {
        version: 1,
        operation_id: Uuid::parse_str(&data.operation_id)?,
        stop_id: stored.event.id.clone(),
        session_id: Uuid::parse_str(&data.session_id)?,
        launch_operation_id: Uuid::parse_str(&data.launch_operation_id)?,
        basis: data.basis,
        audit_seq: stored.seq,
        audit_hash: stored.hash.clone(),
        replayed: false,
    };
    receipt.validate()?;
    Ok(receipt)
}

/// Whether the session has its committed STOP.
pub(crate) fn session_stopped(db: &Connection, session_id: Uuid) -> anyhow::Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE id=?1 AND kind=?2)",
        params![stop_event_id(session_id), STOP_EVENT_KIND],
        |row| row.get(0),
    )?)
}

/// One committed STOP as the broker StopInbox reads it.
pub(crate) struct CommittedStop {
    pub(crate) receipt: SessionStopReceiptV1,
}

/// Committed STOPs after an audit sequence, in sequence order, bounded.
pub(crate) fn stops_after(
    db: &Connection,
    after_seq: i64,
    limit: u32,
) -> anyhow::Result<Vec<CommittedStop>> {
    let mut statement = db.prepare(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events
         WHERE kind=?1 AND seq>?2 ORDER BY seq LIMIT ?3",
    )?;
    let stops = statement
        .query_map(
            params![STOP_EVENT_KIND, after_seq, i64::from(limit)],
            row_event,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    stops
        .iter()
        .map(|stored| {
            Ok(CommittedStop {
                receipt: receipt_of(stored)?,
            })
        })
        .collect()
}

/// Closed control replay of one STOP event: provenance, payload, the
/// identifier bound to its session and the session's committed launch.
pub(crate) fn validate_replay_event(db: &Connection, stored: &StoredEvent) -> anyhow::Result<()> {
    anyhow::ensure!(
        stored.event.source == "gateway"
            && stored.event.provenance == "observed"
            && stored.event.coverage == "native"
            && stored.event.kind == STOP_EVENT_KIND,
        "unexpected session stop event provenance"
    );
    let data: StopRequested = serde_json::from_value(stored.event.data.clone())?;
    let session = Uuid::parse_str(&data.session_id)?;
    anyhow::ensure!(
        data.version == 1
            && session.to_string() == data.session_id
            && stored.event.id == stop_event_id(session)
            && stored.event.session_id.as_deref() == Some(data.session_id.as_str()),
        "session stop event is not bound to its session"
    );
    anyhow::ensure!(
        launch_of(db, &data.session_id)?.map(|launch| launch.to_string())
            == Some(data.launch_operation_id.clone()),
        "session stop event names no committed launch of its session"
    );
    receipt_of(stored).map(|_| ())
}

impl Store {
    /// Durably request the one STOP of a session for a still-authorized human
    /// under the source write epoch. A later request, under any operation
    /// identifier, returns the committed STOP to a still-authorized caller;
    /// the first initiator stays recorded. `still_authorized` runs inside the
    /// transaction right before its commit, so a context closed meanwhile
    /// refuses with no effect.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_session_stop(
        &self,
        epoch: &crate::human_authority::HumanSourcesWriteEpoch,
        source: &crate::human_authority::OwnedSourceToken,
        scope: &AuthorizedScopeV1,
        session_id: Uuid,
        request: &SessionStopRequestV1,
        expected: HumanDiscoveryGeneration,
        still_authorized: impl FnOnce(&CheckedTransaction<'_>) -> anyhow::Result<()>,
    ) -> anyhow::Result<(SessionStopReceiptV1, Option<HumanDiscoveryGeneration>)> {
        request
            .validate()
            .map_err(|_| anyhow::Error::from(IdentityFailureV1::InvalidRequest))?;
        anyhow::ensure!(!session_id.is_nil(), IdentityFailureV1::InvalidRequest);
        let access = HumanSourceAccess::write(epoch, source)?;
        let mut db = self
            .db
            .try_lock()
            .map_err(|_| crate::human_authority::HumanAuthorityFailure::StorageUnavailable)?;
        let tx = self.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
        tx.require_business_access()?;
        if !super::session_prepare::installed(&tx)? {
            return Err(IdentityFailureV1::MigrationRequired.into());
        }
        if human_modern::discovery_generation(&tx)? != expected {
            return Err(HumanDiscoveryStale.into());
        }
        // Authorization precedes every session read and any replay.
        let current = identity::revalidate_scope_checked(&tx, scope, &self.tenant_id)?;
        anyhow::ensure!(
            current.mode() == ContextModeV1::Personal && current.principal().is_human(),
            IdentityFailureV1::PermissionDenied
        );
        let session = session_id.to_string();
        let basis = stop_basis(&tx, &current, &session)?.ok_or(IdentityFailureV1::NotFound)?;
        let launch = launch_of(&tx, &session)?.ok_or(IdentityFailureV1::NotFound)?;
        let stop_id = stop_event_id(session_id);
        if let Some(stored) = stored_by_id(&tx, &stop_id)? {
            let mut receipt = receipt_of(&stored)?;
            anyhow::ensure!(
                receipt.session_id == session_id && receipt.launch_operation_id == launch,
                "retained session stop differs from its session"
            );
            still_authorized(&tx)?;
            receipt.replayed = true;
            return Ok((receipt, None));
        }
        let clock = workload::capture_control_time(&tx)?;
        let mut event = Event::new(STOP_EVENT_KIND);
        event.id = stop_id;
        event.timestamp = crate::broker_registry::format_time(clock.at());
        event.coverage = "native".into();
        event.session_id = Some(session.clone());
        event.data = serde_json::to_value(StopRequested {
            version: 1,
            operation_id: request.operation_id.to_string(),
            session_id: session,
            launch_operation_id: launch.to_string(),
            principal_key: current.principal().key()?,
            membership_id: current.membership_id().to_string(),
            organization_scope: current.organization_scope().to_string(),
            basis,
        })?;
        let original = serde_json::to_value(&event)?;
        let (event, payload) = self.prepare_event(event)?;
        anyhow::ensure!(
            serde_json::to_value(&event)? == original,
            "session stop requires redaction"
        );
        let stored = self.append_authorized_in_transaction(&tx, event, payload, &clock)?;
        super::session_message::pending::stop(&tx, &session_id.to_string())?;
        let receipt = receipt_of(&stored)?;
        still_authorized(&tx)?;
        // The STOP changes no identity authorization revision.
        self.commit_authorized(tx, &clock)?;
        Ok((receipt, None))
    }
}
