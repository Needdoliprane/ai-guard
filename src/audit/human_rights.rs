//! Explicit human rights capability marker (`human_rights_v2`).
//!
//! The marker is an identity-chain event, not a store format number: identity
//! replay refuses every unknown `control.identity.*` kind, so a binary that
//! predates the marker fails closed on a store that carries it. Native
//! initialization and backed-up maintenance append the marker after verifying
//! the worker-access marker. It admits the capabilities of
//! `HumanCapabilityV1::requires_human_rights_marker`
//! and the human read actions of `read_action_requires_marker`; it grants no
//! permission, context, read or mutation by itself.
use super::*;
use crate::identity::*;

#[cfg(all(test, unix))]
#[path = "human_rights_tests.rs"]
mod tests;

pub(super) const GENESIS_KIND: &str = "control.identity.human_rights.genesis";
/// The only versioned constant of this fence. It never changes `user_version`.
pub(crate) const MARKER_VERSION: u32 = 2;
const PROTOCOL: &str = "human_rights_v2";

/// Store formats on which the worker-access marker, hence this one, may exist.
pub(super) fn format_admits_marker(version: i64) -> bool {
    matches!(version, 10..=15)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    version: u32,
    protocol: String,
    control_namespace_uuid: String,
    identity_genesis_seq: i64,
    identity_genesis_hash: String,
    workers_access_seq: i64,
    authorization_revision: u64,
    previous_seq: i64,
    previous_hash: String,
}

/// Human read actions recorded under `control.identity.access` that may exist
/// only after the marker. The existing actions keep their historical meaning.
pub(crate) fn read_action_requires_marker(action: &str) -> bool {
    MARKER_READ_ACTIONS.contains(&action)
}

/// Every marker-fenced read action: the administration views and the
/// session-control reads, with the exact strings their lots record.
pub(crate) const MARKER_READ_ACTIONS: [&str; 15] = [
    "summary",
    "memberships",
    "grants",
    "quota",
    "usage",
    "configuration",
    "integrity",
    "session_launch_options",
    "session_preparation",
    "session_launch_receipt",
    "session_reviews",
    "session_review",
    "session_messages",
    "session_message_receipt",
    "session_attribution",
];

/// The mode and capability each administration read action is bound to, the
/// same in the live append and in replay. Actions owned by other lots (the
/// session-control reads) are bound by those lots and pass here.
pub(super) fn read_action_permitted(action: &str, scope: &AuthorizedScopeV1) -> bool {
    use HumanCapabilityV1 as C;
    let administration = scope.mode() == ContextModeV1::Administration;
    match action {
        "summary" => {
            if administration {
                HumanCapabilityV1::ALL.iter().any(|capability| {
                    capability.is_administration() && scope.has_capability(*capability)
                })
            } else {
                scope.has_capability(C::ReadMetadata)
            }
        }
        "memberships" => administration && scope.has_capability(C::ReadMemberships),
        "grants" => {
            administration
                && scope.has_capability(C::ManageGrants)
                && scope.has_capability(C::ReadMemberships)
        }
        "session_launch_options" => !administration && scope.has_capability(C::LaunchSession),
        "quota" | "usage" => administration && scope.has_capability(C::ReadWorkerRegistry),
        "configuration" => administration && scope.has_capability(C::ReadConfiguration),
        "integrity" => administration && scope.has_capability(C::ReadTenantMetadata),
        _ => true,
    }
}

/// The validated marker, or `None` when the chain does not carry it. More than
/// one marker, or one that differs from its durable prefix, is invalid.
pub(super) fn genesis(db: &Connection) -> anyhow::Result<Option<(StoredEvent, u64)>> {
    let records = {
        let mut statement = db.prepare(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE kind=?1 ORDER BY seq LIMIT 2",
        )?;
        statement
            .query_map([GENESIS_KIND], row_event)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    anyhow::ensure!(records.len() <= 1, "invalid human rights marker count");
    let Some(stored) = records.into_iter().next() else {
        return Ok(None);
    };
    let marker: Genesis = serde_json::from_value(stored.event.data.clone())?;
    let (identity_seq, identity_hash): (i64, String) = db.query_row(
        "SELECT genesis_seq,genesis_hash FROM identity_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let namespace: String = db.query_row(
        "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let workers: Option<i64> = db.query_row(
        "SELECT MAX(seq) FROM events WHERE kind=?1",
        [super::human_workers::GENESIS_KIND],
        |r| r.get(0),
    )?;
    anyhow::ensure!(
        marker.version == MARKER_VERSION
            && marker.protocol == PROTOCOL
            && marker.control_namespace_uuid == namespace
            && marker.identity_genesis_seq == identity_seq
            && marker.identity_genesis_hash == identity_hash
            && workers == Some(marker.workers_access_seq)
            && stored.seq > marker.workers_access_seq
            && marker.previous_seq == stored.seq - 1
            && marker.previous_hash == stored.prev_hash
            && i64::try_from(marker.authorization_revision).is_ok()
            && stored.event.source == "gateway"
            && stored.event.provenance == "observed"
            && stored.event.coverage == "observed",
        "invalid human rights marker"
    );
    Ok(Some((stored, marker.authorization_revision)))
}

/// Schema validation: the marker may only exist on a format that carries the
/// worker-access marker, and it must match its durable prefix there.
pub(super) fn validate_capability(db: &Connection, version: i64) -> anyhow::Result<()> {
    let present: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE kind=?1)",
        [GENESIS_KIND],
        |r| r.get(0),
    )?;
    if present {
        anyhow::ensure!(
            format_admits_marker(version),
            "human rights marker requires the worker access marker"
        );
        genesis(db)?;
    }
    Ok(())
}

/// Whether the explicit human rights maintenance still has a step to install.
/// A later step joins this list with its own installed check.
pub(super) fn maintenance_pending(db: &Connection) -> anyhow::Result<bool> {
    Ok(!installed(db)?)
}

pub(super) fn installed(db: &Connection) -> anyhow::Result<bool> {
    // A native Store16 carries the Store15 marker family (G11 C1).
    let version = super::fresh_tenant::inherited_format(db)?;
    Ok(format_admits_marker(version) && genesis(db)?.is_some())
}

/// Format fence for a membership mutation; never an authorization decision.
pub(super) fn require_mutation_capability(
    input: &IdentityMutationV1,
    installed: bool,
) -> anyhow::Result<()> {
    if !installed
        && matches!(&input.change, IdentityChangeV1::Membership { membership, .. }
            if membership.capabilities.iter().any(|c| c.requires_human_rights_marker()))
    {
        return Err(IdentityFailureV1::MigrationRequired.into());
    }
    Ok(())
}

impl Store {
    /// Whether this store's identity chain carries the validated marker.
    /// Advisory, for offline maintenance and diagnostics: it skips the checked
    /// transaction's health latch, and every write re-checks the marker inside
    /// its own checked transaction.
    pub fn human_rights_installed(&self) -> anyhow::Result<bool> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        installed(&db)
    }
    pub(super) fn initialize_human_rights(&self, tx: &Transaction<'_>) -> anyhow::Result<()> {
        self.append_human_rights_marker(tx, marker_event(tx)?)
    }

    pub(super) fn initialize_fresh_human_rights(
        &self,
        tx: &Transaction<'_>,
        origin: &fresh_tenant::FreshTenantOrigin,
    ) -> anyhow::Result<()> {
        fresh_tenant::verify_first_receipt(tx, origin.first_receipt())?;
        let event = marker_for_format(tx, fresh_tenant::inherited_format(tx)?)?;
        self.append_human_rights_marker(tx, event)
    }

    fn append_human_rights_marker(&self, tx: &Transaction<'_>, event: Event) -> anyhow::Result<()> {
        let original = serde_json::to_value(&event)?;
        let (event, payload) = self.prepare_event(event)?;
        anyhow::ensure!(
            serde_json::to_value(&event)? == original,
            "human rights marker requires redaction"
        );
        self.append_identity_in_transaction(tx, event, payload)?;
        Ok(())
    }
}

/// The marker event, bound to its durable prefix, shared by the legacy and the
/// owned in-place maintenance. Refuses a second marker or a missing worker
/// access marker; the caller chooses the event id and the appender.
pub(super) fn marker_event(tx: &Transaction<'_>) -> anyhow::Result<Event> {
    let physical = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    marker_for_format(tx, physical)
}

fn marker_for_format(tx: &Transaction<'_>, version: i64) -> anyhow::Result<Event> {
    anyhow::ensure!(
        format_admits_marker(version),
        "human rights marker requires the worker access marker"
    );
    crate::control::invalid(genesis(tx)?.is_none())?;
    let (identity_genesis_seq, identity_genesis_hash): (i64, String) = tx.query_row(
        "SELECT genesis_seq,genesis_hash FROM identity_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let control_namespace_uuid = tx.query_row(
        "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let workers_access_seq: Option<i64> = tx.query_row(
        "SELECT MAX(seq) FROM events WHERE kind=?1",
        [super::human_workers::GENESIS_KIND],
        |r| r.get(0),
    )?;
    let workers_access_seq = workers_access_seq
        .ok_or_else(|| anyhow::anyhow!("human rights marker requires the worker access marker"))?;
    let (previous_seq, previous_hash) = audit_head(tx)?;
    let mut event = Event::new(GENESIS_KIND);
    event.data = serde_json::to_value(Genesis {
        version: MARKER_VERSION,
        protocol: PROTOCOL.into(),
        control_namespace_uuid,
        identity_genesis_seq,
        identity_genesis_hash,
        workers_access_seq,
        authorization_revision: identity::authorization_revision(tx)?,
        previous_seq,
        previous_hash,
    })?;
    Ok(event)
}
