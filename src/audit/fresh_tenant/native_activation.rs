//! Native activation of the execution authority (G11 F, maintainer decision
//! of 29 November 2026).
//!
//! The supervision lease is an in-memory capability of one live Store origin;
//! opening a database never recreates it. On a native tenant Store the owned
//! startup may activate it only after proving, in one scoped transaction of
//! the retained source under the write epoch and the exclusive owner lock,
//! that no execution of an earlier gateway life can still be outstanding: no
//! worker outside a terminal state, no retained quota (workers, held CREATEs
//! and unsettled Kubernetes session reservations), no claimed Kubernetes
//! effect step without its result and no helper claim (export or final scan
//! included) without its terminal observation or cleanup. Quiescence is
//! proven against this Store only: a runtime object outside its records is
//! not observed here. The same transaction appends one audited
//! activation record bound to the startup incarnation receipt and asks the
//! commit to publish the lease. A source that is not quiescent stays inactive
//! (observation, cleanup, terminal and settlement do not need the lease) and
//! is activated by a later startup once reconciled. Nothing activates on a
//! mere open, from a DTO or through a Legacy migration.
use super::*;
use crate::human_authority::{HumanAuthorityFailure, HumanSourcesWriteEpoch, OwnedSourceToken};

pub(in crate::audit) const ACTIVATION_KIND: &str = "control.execution_authority.native_activation";
const PROTOCOL: &str = "native_execution_authority_v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationV1 {
    version: u32,
    protocol: String,
    tenant_id: String,
    control_namespace_uuid: String,
    /// The startup incarnation of the retained source that proved quiescence.
    incarnation: AuthorityReceiptV1,
    previous_seq: i64,
    previous_hash: String,
}

/// Result of one activation attempt. Only `Activated` and `AlreadyActive`
/// leave the lease active; neither is a permission by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NativeActivationOutcomeV1 {
    /// One activation record was committed for this startup incarnation.
    Activated { seq: i64 },
    /// This live origin already holds the lease; nothing was written.
    AlreadyActive,
    /// An execution of an earlier life may be outstanding; the lease stays
    /// inactive and nothing was written.
    NotQuiescent,
    /// A migrated source has no native origin; nothing was written.
    NotNative,
}

/// Exact checks of one stored activation record against its own chain and
/// the source it was written in. Used by the control history validator.
pub(in crate::audit) fn validate_marker(
    db: &Connection,
    stored: &StoredEvent,
    incarnations: &mut std::collections::BTreeSet<i64>,
) -> anyhow::Result<()> {
    let event = &stored.event;
    let record: ActivationV1 = serde_json::from_value(event.data.clone())?;
    let (tenant, namespace): (String, String) = db.query_row(
        "SELECT tenant_binding.tenant_id,control_meta.namespace_uuid FROM tenant_binding,control_meta
         WHERE tenant_binding.singleton=1 AND control_meta.singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    // The record binds the latest startup incarnation before it.
    let later_incarnations: i64 = db.query_row(
        "SELECT COUNT(*) FROM events WHERE kind=?1 AND seq>?2 AND seq<?3",
        params![
            review_authority::INCARNATION_KIND,
            record.incarnation.seq,
            stored.seq
        ],
        |row| row.get(0),
    )?;
    let incarnation: Option<(String, String)> = db
        .query_row(
            "SELECT kind,hash FROM events WHERE seq=?1",
            [record.incarnation.seq],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    anyhow::ensure!(
        record.version == 1
            && record.protocol == PROTOCOL
            && record.tenant_id == tenant
            && record.control_namespace_uuid == namespace
            && record.previous_seq.checked_add(1) == Some(stored.seq)
            && record.previous_hash == stored.prev_hash
            && record.incarnation.seq < stored.seq
            && incarnation
                == Some((
                    review_authority::INCARNATION_KIND.to_owned(),
                    record.incarnation.hash.clone(),
                ))
            && event.source == "gateway"
            && event.provenance == "observed"
            && event.coverage == "observed"
            && event.session_id.is_none()
            && event.project_id.is_none()
            && event.sandbox_id.is_none()
            && event.agent_id.is_none()
            && event.parent_agent_id.is_none()
            && event.correlation_id.is_none()
            && event.trace_id.is_none()
            && event.command.is_none()
            && event.decision.is_none()
            && event.result.is_none()
            && later_incarnations == 0
            && super::native_origin(db)?
            && incarnations.insert(record.incarnation.seq),
        "invalid native execution authority activation"
    );
    Ok(())
}

/// Every execution an earlier gateway life could have left outstanding.
fn quiescent(tx: &CheckedTransaction<'_>) -> anyhow::Result<bool> {
    let usage = control::quota_usage(tx, &crate::control::QuotaPolicyV1::default())?;
    let open_workers: i64 = tx.query_row(
        "SELECT COUNT(*) FROM workers WHERE quota_held=1 OR state NOT IN ('terminal','cancelled')",
        [],
        |row| row.get(0),
    )?;
    let open_steps: i64 = if kubernetes_session::effects::enabled(tx)? {
        tx.query_row(
            "SELECT COUNT(*) FROM kubernetes_session_effects WHERE result_seq IS NULL",
            [],
            |row| row.get(0),
        )?
    } else {
        0
    };
    let open_helpers = control::supervision::open_helper_claims(tx)?;
    Ok(usage.held_workers == 0
        && usage.held_cpu_millis == 0
        && usage.held_memory_bytes == 0
        && open_workers == 0
        && open_steps == 0
        && open_helpers == 0)
}

/// Sequence of the activation record already committed for this startup
/// incarnation, if any.
fn recorded_for(
    tx: &CheckedTransaction<'_>,
    incarnation: &AuthorityReceiptV1,
) -> anyhow::Result<Option<i64>> {
    let mut statement = tx.prepare("SELECT seq,payload FROM events WHERE kind=?1 ORDER BY seq")?;
    let rows = statement
        .query_map([ACTIVATION_KIND], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (seq, payload) in rows {
        let event: Event = serde_json::from_str(&payload)?;
        let record: ActivationV1 = serde_json::from_value(event.data)?;
        if record.incarnation == *incarnation {
            return Ok(Some(seq));
        }
    }
    Ok(None)
}

#[cfg(test)]
thread_local! {
    /// Test-only: make the activation's own audit append fail with a real
    /// SQLite write refusal (`query_only`) on its transaction.
    pub(in crate::audit) static FAIL_ACTIVATION_WRITE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

impl Store {
    /// One activation attempt of this retained native source, in its own
    /// scoped identity-authority transaction under `epoch`.
    pub(crate) fn activate_native_execution(
        &self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
    ) -> anyhow::Result<NativeActivationOutcomeV1> {
        let access = HumanSourceAccess::write(epoch, source)?;
        // Never wait on the control mutex while retaining a write epoch.
        let mut db = self
            .db
            .try_lock()
            .map_err(|_| HumanAuthorityFailure::StorageUnavailable)?;
        let mut tx =
            self.begin_checked_scoped(&mut db, &access, StoreOperationClass::IdentityAuthority)?;
        tx.require_identity_authority()?;
        let clock = workload::capture_control_time(&tx)?;
        if read_creation(&tx)?.is_none() {
            self.commit_checked(tx)?;
            return Ok(NativeActivationOutcomeV1::NotNative);
        }
        if tx.lease.active {
            self.commit_checked(tx)?;
            return Ok(NativeActivationOutcomeV1::AlreadyActive);
        }
        if !quiescent(&tx)? {
            self.commit_checked(tx)?;
            return Ok(NativeActivationOutcomeV1::NotQuiescent);
        }
        let incarnation = review_authority::replay(&tx)?
            .incarnation_receipt()
            .cloned()
            .context("native activation requires the startup incarnation")?;
        let seq = if let Some(seq) = recorded_for(&tx, &incarnation)? {
            // A commit whose publication failed: the record stands, only the
            // lease is published again from a new committed transaction.
            seq
        } else {
            let (previous_seq, previous_hash) = audit_head(&tx)?;
            let control_namespace_uuid = tx.query_row(
                "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
                [],
                |row| row.get(0),
            )?;
            let mut event = Event::new(ACTIVATION_KIND);
            event.data = serde_json::to_value(ActivationV1 {
                version: 1,
                protocol: PROTOCOL.into(),
                tenant_id: self.tenant_id.clone(),
                control_namespace_uuid,
                incarnation,
                previous_seq,
                previous_hash,
            })?;
            let original = serde_json::to_value(&event)?;
            let (event, payload) = self.prepare_event(event)?;
            anyhow::ensure!(
                serde_json::to_value(&event)? == original,
                "native activation record changed by redaction"
            );
            #[cfg(test)]
            let _guard = FAIL_ACTIVATION_WRITE
                .with(|fail| fail.replace(false))
                .then(|| QueryOnly::set(&tx))
                .transpose()?;
            let stored =
                self.append_authorized_identity_in_transaction(&tx, event, payload, &clock)?;
            validate_marker(&tx, &stored, &mut Default::default())?;
            stored.seq
        };
        tx.activate_supervision = true;
        self.commit_authorized(tx, &clock)?;
        Ok(NativeActivationOutcomeV1::Activated { seq })
    }
}

/// Test-only write refusal of one transaction's connection, restored on drop.
#[cfg(test)]
struct QueryOnly<'a>(&'a Connection);
#[cfg(test)]
impl<'a> QueryOnly<'a> {
    fn set(tx: &'a CheckedTransaction<'_>) -> anyhow::Result<Self> {
        let connection: &Connection = tx;
        connection.execute_batch("PRAGMA query_only=ON")?;
        Ok(Self(connection))
    }
}
#[cfg(test)]
impl Drop for QueryOnly<'_> {
    fn drop(&mut self) {
        let _ = self.0.execute_batch("PRAGMA query_only=OFF");
    }
}

#[cfg(test)]
#[path = "native_activation_tests.rs"]
mod tests;
