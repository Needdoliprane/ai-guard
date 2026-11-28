//! Audited origin of the broker checkpoint record kind.
use super::*;
use crate::audit::fresh_tenant::{
    FreshTenantOrigin,
    catalog_origin::{CatalogOrigin, read_markers},
};
use crate::broker_registry::{format_time, parse_time};
use crate::control::{hash, uuid};

pub(super) const GENESIS_KIND: &str = "control.broker_checkpoints.genesis";
type Origin = CatalogOrigin<11>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    version: u32,
    protocol: String,
    tenant_id: String,
    control_namespace_uuid: String,
    previous_seq: i64,
    previous_hash: String,
}

pub(super) fn marker(event: &Event) -> anyhow::Result<()> {
    checked_marker(event).map(|_| ())
}

fn checked_marker(event: &Event) -> anyhow::Result<(Genesis, Origin)> {
    let (value, origin) = Origin::decode::<Genesis>(&event.data)
        .context("invalid broker checkpoint migration marker")?;
    validate_tenant_id(&value.tenant_id)?;
    uuid(&value.control_namespace_uuid)?;
    uuid(&event.id)?;
    hash(&value.previous_hash)?;
    anyhow::ensure!(
        value.version == 12
            && value.protocol == "broker_checkpoints_v1"
            && value.previous_seq > 0
            && event.kind == GENESIS_KIND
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
            && format_time(parse_time(&event.timestamp)?) == event.timestamp,
        "invalid broker checkpoint migration marker"
    );
    Ok((value, origin))
}

pub(super) fn validate(db: &Connection) -> anyhow::Result<()> {
    let schema: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let rows = read_markers(db, GENESIS_KIND)?;
    if schema < 12 {
        anyhow::ensure!(
            rows.is_empty(),
            "broker checkpoint marker requires schema12"
        );
        return Ok(());
    }
    anyhow::ensure!(
        matches!(schema, 12..=15) && rows.len() == 1,
        "invalid schema12 genesis count"
    );
    let stored = &rows[0];
    let (value, origin) = checked_marker(&stored.event)?;
    origin.verify(db)?;
    let tenant: String = db.query_row(
        "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let namespace: String = db.query_row(
        "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let prior_genesis: i64 = db.query_row(
        "SELECT genesis_seq FROM kubernetes_session_reservation_meta WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    anyhow::ensure!(
        value.tenant_id == tenant
            && value.control_namespace_uuid == namespace
            && value.previous_seq.checked_add(1) == Some(stored.seq)
            && value.previous_hash == stored.prev_hash
            && prior_genesis < stored.seq
            && parse_time(&stored.event.timestamp)? <= parse_time(&stored.received_at)?,
        "broker checkpoint migration marker differs from retained control history"
    );
    Ok(())
}

pub(super) fn initialize(store: &Store, tx: &Transaction<'_>) -> anyhow::Result<()> {
    let schema: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    anyhow::ensure!(
        schema == 11,
        "broker checkpoint migration requires exact schema11"
    );
    validate(tx)?;
    write_genesis(store, tx, Origin::migrated())
}

pub(super) fn initialize_fresh(
    store: &Store,
    tx: &Transaction<'_>,
    origin: &FreshTenantOrigin,
) -> anyhow::Result<()> {
    let origin = Origin::fresh(tx, origin, GENESIS_KIND)?;
    write_genesis(store, tx, origin)?;
    validate(tx)
}

fn write_genesis(store: &Store, tx: &Transaction<'_>, origin: Origin) -> anyhow::Result<()> {
    let (previous_seq, previous_hash) = audit_head(tx)?;
    let namespace = tx.query_row(
        "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let mut event = Event::new(GENESIS_KIND);
    event.data = origin.encode(Genesis {
        version: 12,
        protocol: "broker_checkpoints_v1".into(),
        tenant_id: store.tenant_id.clone(),
        control_namespace_uuid: namespace,
        previous_seq,
        previous_hash,
    })?;
    marker(&event)?;
    let original = serde_json::to_value(&event)?;
    let (event, payload) = store.prepare_event(event)?;
    anyhow::ensure!(
        serde_json::to_value(&event)? == original,
        "migration marker was redacted"
    );
    // The control transaction owns the marker and its audit capacity.
    store.append_in_transaction(tx, event, payload)?;
    Ok(())
}

impl Store {
    /// Backed-up11→12 maintenance. The new record kind stays unavailable until
    /// this exact transaction and marker commit; no worker is started or freed.
    pub fn migrate_broker_checkpoints_v12(
        &self,
        backup: &Path,
    ) -> anyhow::Result<crate::control::MigrationReportV1> {
        self.migrate_control_version(backup, 11, 12)
    }
}
