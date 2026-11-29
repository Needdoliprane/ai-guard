//! Read-only E2 coverage on a single SQLite snapshot. Allocation links can be
//! checked without using a broker credential. An active history also requires
//! the attributed flow, channel, refusal and native clock replays.
use crate::audit::{
    AuthorityReceiptV1, EVENTS_SCHEMA, Store, control, egress, fresh_tenant,
    normalized_native16_inherited_schema, validate_native16_catalog,
};
use crate::control::egress_flow::Source16EgressLimitsV1;
use rusqlite::{Connection, Transaction, params};

mod clock;
mod runner_reduction;
#[cfg(test)]
pub(in crate::audit) mod tests;

// The historical native floor replay includes the genesis. Pre-context
// refusals have their own bounded ledger and do not advance a native floor.
const MAX_HISTORY: usize = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::audit) enum SuffixFailure {
    ProjectionMismatch,
    UnknownEvent,
    IncompleteHistory,
    FlowHistoryMismatch,
    AttributedReplayRequired,
}

impl std::fmt::Display for SuffixFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ProjectionMismatch => "native E2 projection differs from its audit",
            Self::UnknownEvent => "unrecognized native E2 audit event",
            Self::IncompleteHistory => "native E2 suffix needs a complete bounded audit history",
            Self::FlowHistoryMismatch => {
                "native E2 flow report differs from its historical evidence"
            }
            Self::AttributedReplayRequired => "native E2 activity requires attributed replay",
        })
    }
}

impl std::error::Error for SuffixFailure {}

fn exact(matches: bool) -> anyhow::Result<()> {
    anyhow::ensure!(matches, SuffixFailure::ProjectionMismatch);
    Ok(())
}

#[derive(Clone, Copy)]
enum Allocation {
    Flow(Option<u8>),
    Channel(Option<u8>),
    FlowRefusal,
    ContextRefusal,
}

impl Allocation {
    fn for_kind(kind: &str) -> anyhow::Result<Self> {
        Ok(match kind {
            "control.egress_flow.admitted" => Self::Flow(None),
            "control.egress_flow.resolution_result" => Self::Flow(Some(1)),
            "control.egress_flow.connection_decision" => Self::Flow(Some(2)),
            "control.egress_flow.connect_claimed" => Self::Flow(Some(3)),
            "control.egress_flow.connection_observed" => Self::Flow(Some(4)),
            "control.egress_flow.closed" => Self::Flow(Some(5)),
            "control.egress_channel.claimed" => Self::Channel(None),
            "control.egress_channel.observed" => Self::Channel(Some(1)),
            "control.egress_channel.closed" => Self::Channel(Some(2)),
            "control.egress_flow.admission_refused" => Self::FlowRefusal,
            "control.egress_context.refused" => Self::ContextRefusal,
            _ => return Err(SuffixFailure::UnknownEvent.into()),
        })
    }
}

#[derive(Default)]
struct Counts {
    operations: i64,
    slots: i64,
}

impl Counts {
    fn record(&mut self, slot: Option<u8>) {
        self.operations += 1;
        if slot.is_some() {
            self.slots += 1;
        }
    }
}

#[cfg(test)]
fn verify_inactive_suffix(
    tx: &Transaction<'_>,
    first: &AuthorityReceiptV1,
    limits: Source16EgressLimitsV1,
) -> anyhow::Result<()> {
    verify_owned_inactive_suffix(tx, limits, |_| Ok(first.clone()))
}

/// The only complete case on this profile today is an E2 ledger with no
/// post-genesis activity. Other audit families may legitimately have advanced.
/// An inactive E2 suffix also requires an exact replay of the inherited control
/// projections. The caller verifies its retained source binding on this snapshot.
pub(in crate::audit) fn verify_owned_inactive_suffix(
    tx: &Transaction<'_>,
    limits: Source16EgressLimitsV1,
    source_first: impl FnOnce(&Transaction<'_>) -> anyhow::Result<AuthorityReceiptV1>,
) -> anyhow::Result<()> {
    verify_inactive_with(
        tx,
        limits,
        source_first,
        control::verify_native16_inherited_projections,
    )
}

fn verify_inactive_with(
    tx: &Transaction<'_>,
    limits: Source16EgressLimitsV1,
    source_first: impl FnOnce(&Transaction<'_>) -> anyhow::Result<AuthorityReceiptV1>,
    inherited: impl FnOnce(&Transaction<'_>, &AuthorityReceiptV1) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let genesis = verified_audit_prefix_with(tx, limits, source_first)?;
    verify_inactive_activity(tx, &genesis, limits)?;
    // The inherited replay includes E1. The catalogue and chain were verified above.
    inherited(tx, &genesis)
}

/// Require an inactive E2 suffix on the same open snapshot that verified
/// `genesis`: reject any post-genesis E2 event (preserving E1 refusal
/// precedence and allocation/reduction diagnostics before
/// `AttributedReplayRequired`) and any row in the nine non-meta E2 tables.
pub(in crate::audit) fn verify_inactive_activity(
    tx: &Connection,
    genesis: &AuthorityReceiptV1,
    limits: Source16EgressLimitsV1,
) -> anyhow::Result<()> {
    exact(!tx.is_autocommit())?;
    if let Err(refusal) = verify_activity(tx, genesis, limits) {
        // Keep the E1 validation and its refusal precedence for rejected E2 histories.
        egress::validate(tx)?;
        return Err(refusal);
    }
    Ok(())
}

/// Establish the native E2 origin and its complete audit on this snapshot.
/// Descriptive readers must still validate the projections they consume.
/// The caller holds the snapshot: an open read or write transaction.
pub(in crate::audit) fn verified_audit_prefix(
    tx: &Connection,
    first: &AuthorityReceiptV1,
    limits: Source16EgressLimitsV1,
) -> anyhow::Result<AuthorityReceiptV1> {
    checked_audit_prefix(tx, limits, true, || Ok(first.clone()))
}

/// The same prefix, for a caller whose open transaction has just verified the
/// complete chain (`Store::check_integrity`) on this snapshot: it is not
/// hashed a second time.
pub(in crate::audit) fn verified_audit_prefix_on_checked_chain(
    tx: &Connection,
    first: &AuthorityReceiptV1,
    limits: Source16EgressLimitsV1,
) -> anyhow::Result<AuthorityReceiptV1> {
    checked_audit_prefix(tx, limits, false, || Ok(first.clone()))
}

fn verified_audit_prefix_with(
    tx: &Transaction<'_>,
    limits: Source16EgressLimitsV1,
    source_first: impl FnOnce(&Transaction<'_>) -> anyhow::Result<AuthorityReceiptV1>,
) -> anyhow::Result<AuthorityReceiptV1> {
    checked_audit_prefix(tx, limits, true, || source_first(tx))
}

fn checked_audit_prefix(
    tx: &Connection,
    limits: Source16EgressLimitsV1,
    check_chain: bool,
    source_first: impl FnOnce() -> anyhow::Result<AuthorityReceiptV1>,
) -> anyhow::Result<AuthorityReceiptV1> {
    exact(!tx.is_autocommit())?;
    // Both the catalogue and the Owner read the inherited genesis. Admit its
    // ordinary tables before applying byte guards to physical columns.
    let (_, _, control_meta_sql) = control::SCHEMA
        .into_iter()
        .find(|(_, name, _)| *name == "control_meta")
        .ok_or(SuffixFailure::ProjectionMismatch)?;
    for (table, expected) in [
        ("events", EVENTS_SCHEMA),
        ("control_meta", control_meta_sql),
    ] {
        let sql: String = tx.query_row(
            "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1 AND tbl_name=?1",
            [table],
            |row| row.get(0),
        )?;
        exact(
            normalized_native16_inherited_schema(&sql)
                == normalized_native16_inherited_schema(expected),
        )?;
    }
    let encoding: String = tx.query_row("PRAGMA main.encoding", [], |row| row.get(0))?;
    exact(encoding == "UTF-8")?;
    let bounded_genesis: bool = tx.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM main.control_meta NOT INDEXED LIMIT 1 OFFSET 1)
            AND EXISTS(SELECT 1 FROM main.control_meta NOT INDEXED WHERE singleton=1
                AND typeof(namespace_uuid)='text' AND octet_length(namespace_uuid)=36
                AND typeof(genesis_seq)='integer'
                AND typeof(genesis_hash)='text' AND octet_length(genesis_hash)=64)",
        [],
        |row| row.get(0),
    )?;
    anyhow::ensure!(
        bounded_genesis,
        "native E2 control genesis projection has invalid storage bounds"
    );
    // A retained chain may verify cryptographically with archived gaps. Until
    // archived records are replayed, such a chain cannot establish inactivity.
    // SQLite can count the bytes of a direct column without loading its text.
    let complete: bool = tx.query_row(
        "SELECT COUNT(*)=MAX(seq) AND MIN(seq) IS 1 AND
            NOT EXISTS(SELECT 1 FROM main.events NOT INDEXED WHERE octet_length(payload)>131072)
         FROM main.events NOT INDEXED",
        [],
        |r| r.get(0),
    )?;
    anyhow::ensure!(complete, SuffixFailure::IncompleteHistory);
    validate_native16_catalog(tx)?;
    let first = source_first()?;
    let genesis = fresh_tenant::flow_genesis::verify_prefix(tx, &first, limits)?;
    if check_chain {
        exact(Store::check_integrity(tx)?.valid)?;
    }
    Ok(genesis)
}

/// E2 records belong to their own ledger during inherited worker replay.
pub(in crate::audit) fn check_separate_event(
    event: &crate::model::StoredEvent,
    genesis: &AuthorityReceiptV1,
) -> anyhow::Result<()> {
    if event.seq == genesis.seq {
        return exact(
            event.event.kind == "control.egress_flow.genesis" && event.hash == genesis.hash,
        );
    }
    exact(event.seq > genesis.seq)?;
    Allocation::for_kind(&event.event.kind).map(drop)
}

fn verify_activity(
    tx: &Connection,
    genesis: &AuthorityReceiptV1,
    limits: Source16EgressLimitsV1,
) -> anyhow::Result<()> {
    let mut query = tx.prepare(
        "SELECT e.kind, f.event_seq IS NOT NULL, fs.slot, c.event_seq IS NOT NULL, cs.slot
         FROM events e
         LEFT JOIN egress_flow_operations f ON f.event_seq=e.seq AND f.operation_id=e.id
         LEFT JOIN egress_flow_slots fs ON fs.event_seq=f.event_seq AND fs.operation_id=f.operation_id
            AND fs.flow_operation_id=f.flow_operation_id AND fs.input_hash=f.input_hash
         LEFT JOIN egress_channel_operations c ON c.event_seq=e.seq AND c.operation_id=e.id
         LEFT JOIN egress_channel_slots cs ON cs.event_seq=c.event_seq AND cs.operation_id=c.operation_id
            AND cs.claim_operation_id=c.claim_operation_id AND cs.input_hash=c.input_hash
         WHERE e.seq>?1 AND (lower(e.kind) GLOB 'control.egress_flow.*'
            OR lower(e.kind) GLOB 'control.egress_channel.*' OR lower(e.kind) GLOB 'control.egress_context.*'
            OR lower(e.kind) IN ('control.egress_flow','control.egress_channel','control.egress_context'))
         ORDER BY e.seq",
    )?;
    let mut rows = query.query([genesis.seq])?;
    let mut flow = Counts::default();
    let mut channel = Counts::default();
    let mut ledger_events = 1usize;
    let mut context_refusals = 0usize;
    while let Some(row) = rows.next()? {
        let allocation = Allocation::for_kind(row.get_ref(0)?.as_str()?)?;
        let count = match allocation {
            Allocation::ContextRefusal => &mut context_refusals,
            _ => &mut ledger_events,
        };
        *count += 1;
        anyhow::ensure!(*count <= MAX_HISTORY, SuffixFailure::IncompleteHistory);
        let (flow_slot, channel_slot) =
            (row.get::<_, Option<u8>>(2)?, row.get::<_, Option<u8>>(4)?);
        let (has_flow, has_channel) = (row.get::<_, bool>(1)?, row.get::<_, bool>(3)?);
        match allocation {
            Allocation::Flow(slot) => {
                exact(has_flow && flow_slot == slot && !has_channel && channel_slot.is_none())?;
                flow.record(slot);
            }
            Allocation::Channel(slot) => {
                exact(has_channel && channel_slot == slot && !has_flow && flow_slot.is_none())?;
                channel.record(slot);
            }
            Allocation::FlowRefusal | Allocation::ContextRefusal => {
                exact(!has_flow && !has_channel && flow_slot.is_none() && channel_slot.is_none())?
            }
        }
    }
    if ledger_events == 1 && context_refusals == 0 {
        return exact(!super::has_projected_activity(tx)?);
    }
    verify_allocation_rows(
        tx,
        "egress_flow",
        "flow_operation_id",
        "$.flow.flow_operation_id",
        "$.phase_operation_id",
        &flow,
    )?;
    verify_allocation_rows(
        tx,
        "egress_channel",
        "claim_operation_id",
        "$.binding.binding_id",
        "$.operation_id",
        &channel,
    )?;
    clock::verify_projected_samples(tx, genesis)?;
    runner_reduction::verify(tx, genesis)?;
    let within_limits: bool = tx.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM egress_flow_heads LIMIT 1 OFFSET ?1)
          AND NOT EXISTS(SELECT 1 FROM egress_flow_heads h JOIN events e ON e.seq=h.event_seq
                         WHERE e.kind<>'control.egress_flow.closed' LIMIT 1 OFFSET ?2)",
        params![limits.max_retained_flows, limits.max_open_flows],
        |row| row.get(0),
    )?;
    exact(within_limits)?;
    Err(SuffixFailure::AttributedReplayRequired.into())
}

/// Names come only from the two closed SQL catalog constants at the call sites.
/// The event scan checks the forward links. Counts and joins check the reverse
/// links, the latest revision, and the owner and cost of each unspent slot.
fn verify_allocation_rows(
    db: &Connection,
    ledger: &str,
    head_key: &str,
    receipt_head: &str,
    receipt_operation: &str,
    expected: &Counts,
) -> anyhow::Result<()> {
    let sql = format!(
        "WITH revisions AS (
           SELECT {head_key} AS id, MAX(event_seq) AS latest, COUNT(*) AS revision
           FROM {ledger}_operations GROUP BY {head_key}
         )
         SELECT (SELECT COUNT(*) FROM {ledger}_operations)=?1
            AND (SELECT COUNT(*) FROM {ledger}_slots)=?2
            AND (SELECT COUNT(*) FROM {ledger}_heads)=(SELECT COUNT(*) FROM revisions)
            AND NOT EXISTS(SELECT 1 FROM {ledger}_operations o JOIN events e ON e.seq=o.event_seq
                WHERE CASE WHEN length(CAST(o.receipt_json AS BLOB)) BETWEEN 2 AND 16384
                    AND json_valid(o.receipt_json) THEN
                      json_extract(o.receipt_json,'$.version') IS NOT 1
                      OR json_extract(o.receipt_json,?3) IS NOT o.{head_key}
                      OR json_extract(o.receipt_json,?4) IS NOT e.id
                      OR json_extract(o.receipt_json,'$.event.seq') IS NOT e.seq
                      OR json_extract(o.receipt_json,'$.event.hash') IS NOT e.hash
                      OR json_extract(o.receipt_json,'$.event.event_id') IS NOT e.id
                      OR json_extract(o.receipt_json,'$.input_hash') IS NOT o.input_hash
                      OR json_extract(e.payload,'$.data.input_hash') IS NOT o.input_hash
                    ELSE 1 END)
            AND NOT EXISTS(SELECT 1 FROM revisions r LEFT JOIN {ledger}_heads h ON h.{head_key}=r.id
                           WHERE h.{head_key} IS NULL OR h.event_seq IS NOT r.latest OR h.phase_revision IS NOT r.revision)
            AND NOT EXISTS(SELECT 1 FROM {ledger}_reservations r
                LEFT JOIN {ledger}_heads h ON h.{head_key}=r.{head_key}
                LEFT JOIN {ledger}_slots s ON s.{head_key}=r.{head_key} AND s.slot=r.slot
                WHERE h.{head_key} IS NULL OR r.broker_id IS NOT h.broker_id OR s.slot IS NOT NULL
                   OR typeof(r.events)<>'integer' OR r.events<>1
                   OR typeof(r.bytes)<>'integer' OR r.bytes<>16384)"
    );
    exact(db.query_row(
        &sql,
        params![
            expected.operations,
            expected.slots,
            receipt_head,
            receipt_operation
        ],
        |row| row.get(0),
    )?)
}
