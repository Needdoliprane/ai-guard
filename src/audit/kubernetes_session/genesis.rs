//! Audited genesis marker for the Kubernetes session reservation ledger.
use super::*;
use crate::audit::fresh_tenant::{
    FreshTenantOrigin,
    catalog_origin::{CatalogOrigin, read_markers},
};

type Origin = CatalogOrigin<10>;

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
    let (marker, origin) = Origin::decode::<Genesis>(&event.data)?;
    crate::tenancy::validate_tenant_id(&marker.tenant_id)?;
    uuid(&marker.control_namespace_uuid)?;
    uuid(&event.id)?;
    hash(&marker.previous_hash)?;
    require(
        marker.version == 2
            && marker.protocol == "kubernetes_session_reservation_v2"
            && marker.previous_seq > 0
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
    )?;
    Ok((marker, origin))
}

pub(super) fn genesis(db: &Connection, tenant: &str) -> anyhow::Result<(i64, String)> {
    let rows = read_markers(db, GENESIS_KIND)?;
    conflict(rows.len() == 1)?;
    let stored = &rows[0];
    let (marker, origin) = checked_marker(&stored.event)?;
    origin.verify(db)?;
    let namespace: String = db.query_row(
        "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    conflict(
        marker.tenant_id == tenant
            && marker.control_namespace_uuid == namespace
            && marker.previous_seq.checked_add(1) == Some(stored.seq)
            && marker.previous_hash == stored.prev_hash
            && parse_time(&stored.event.timestamp)? <= parse_time(&stored.received_at)?,
    )?;
    let meta: (i64, String) = db.query_row(
        "SELECT genesis_seq,genesis_hash FROM kubernetes_session_reservation_meta WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    conflict(meta == (stored.seq, stored.hash.clone()))?;
    let worker_marker: i64 = db.query_row(
        "SELECT seq FROM events WHERE kind='control.identity.workers_access.genesis'",
        [],
        |row| row.get(0),
    )?;
    conflict(worker_marker < stored.seq)?;
    Ok(meta)
}

pub(super) fn initialize_legacy_fixture(store: &Store, tx: &Transaction<'_>) -> anyhow::Result<()> {
    let schema: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    require(schema == 10)?;
    write_genesis(store, tx, Origin::migrated())
}

pub(in crate::audit) fn initialize_fresh(
    store: &Store,
    tx: &Transaction<'_>,
    origin: &FreshTenantOrigin,
) -> anyhow::Result<()> {
    let origin = Origin::fresh(tx, origin, GENESIS_KIND)?;
    write_genesis(store, tx, origin)?;
    genesis(tx, &store.tenant_id)?;
    Ok(())
}

fn write_genesis(store: &Store, tx: &Transaction<'_>, origin: Origin) -> anyhow::Result<()> {
    for (_, _, sql) in SCHEMA {
        tx.execute_batch(sql)?;
    }
    let (previous_seq, previous_hash) = audit_head(tx)?;
    let namespace = tx.query_row(
        "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let mut event = Event::new(GENESIS_KIND);
    event.data = origin.encode(Genesis {
        version: 2,
        protocol: "kubernetes_session_reservation_v2".into(),
        tenant_id: store.tenant_id.clone(),
        control_namespace_uuid: namespace,
        previous_seq,
        previous_hash,
    })?;
    marker(&event)?;
    let original = serde_json::to_value(&event)?;
    let (event, payload) = store.prepare_event(event)?;
    permission(serde_json::to_value(&event)? == original)?;
    let stored = store.append_in_transaction(tx, event, payload)?;
    tx.execute(
        "INSERT INTO kubernetes_session_reservation_meta(singleton,genesis_seq,genesis_hash) VALUES(1,?1,?2)",
        params![stored.seq, stored.hash],
    )?;
    Ok(())
}
