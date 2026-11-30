//! Known predecessors of the complete Store14/15 session-prepare projection.
//! Their shared genesis is kept intact; this module validates historical
//! upgrade receipts during replay.
use super::*;

pub(in crate::audit) const UPGRADED_KIND: &str = "control.session_prepare.catalog_upgraded";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::audit) enum HistoricalCatalog {
    /// Installer at 9ba8b9b6.
    PrepareOnly,
    /// Installer at e3c9f82f.
    WithLaunches,
}

/// Control events are structural and remain live even after retention. A
/// missing projection with later effects in the chain is a loss of data.
fn validate_historical_audit(
    db: &Connection,
    historical: HistoricalCatalog,
    before: Option<i64>,
) -> anyhow::Result<()> {
    let incompatible: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE (?1 IS NULL OR seq < ?1) AND \
            (kind GLOB 'control.session_message.*' OR kind=?2 OR (?3 AND kind=?4)))",
        params![
            before,
            UPGRADED_KIND,
            historical == HistoricalCatalog::PrepareOnly,
            LAUNCHED_KIND,
        ],
        |row| row.get(0),
    )?;
    anyhow::ensure!(
        !incompatible,
        "session audit requires projections absent from its catalog"
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Upgrade {
    version: u32,
    previous_catalog: HistoricalCatalog,
    prepare_genesis_seq: i64,
    prepare_genesis_hash: String,
    previous_seq: i64,
    previous_hash: String,
}

pub(in crate::audit) fn upgraded_from(
    db: &Connection,
) -> anyhow::Result<Option<HistoricalCatalog>> {
    let mut query = db.prepare(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE kind=?1 ORDER BY seq LIMIT 2",
    )?;
    let mut records = query.query_map([UPGRADED_KIND], row_event)?;
    let Some(stored) = records.next().transpose()? else {
        return Ok(None);
    };
    anyhow::ensure!(
        records.next().is_none(),
        "duplicate session catalog upgrade"
    );
    let original = genesis(db)?.context("session prepare genesis required by catalog upgrade")?;
    let upgrade: Upgrade = serde_json::from_value(stored.event.data)?;
    anyhow::ensure!(
        upgrade.version == 1
            && upgrade.prepare_genesis_seq == original.seq
            && upgrade.prepare_genesis_hash == original.hash
            && original.seq < stored.seq
            && upgrade.previous_seq == stored.seq - 1
            && upgrade.previous_hash == stored.prev_hash
            && stored.event.source == "gateway"
            && stored.event.provenance == "observed"
            && stored.event.coverage == "native"
            && stored.event.session_id.is_none(),
        "invalid session catalog upgrade"
    );
    validate_historical_audit(db, upgrade.previous_catalog, Some(stored.seq))?;
    Ok(Some(upgrade.previous_catalog))
}
