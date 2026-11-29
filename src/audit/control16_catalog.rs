//! SQLite objects for the native tenant's E2 flow and channel ledgers.

pub(in crate::audit) mod suffix;

const ACTIVE_WORKER_INDEX: &str = "egress_channel_active_worker";

pub(super) const SCHEMA: [(&str, &str, &str); 12] = [
    (
        "table",
        "egress_flow_meta",
        "CREATE TABLE egress_flow_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL CHECK(version=1),feature_contract TEXT NOT NULL CHECK(feature_contract='owned_egress_flow_v1'),genesis_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),genesis_hash TEXT NOT NULL,limits_json TEXT NOT NULL)",
    ),
    (
        "table",
        "egress_flow_heads",
        "CREATE TABLE egress_flow_heads(flow_operation_id TEXT PRIMARY KEY,broker_id TEXT NOT NULL,incarnation_id TEXT NOT NULL,session_id TEXT NOT NULL,flow_id INTEGER NOT NULL CHECK(flow_id>0),phase_revision INTEGER NOT NULL CHECK(phase_revision>0),state_json TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq))",
    ),
    (
        "table",
        "egress_flow_operations",
        "CREATE TABLE egress_flow_operations(operation_id TEXT PRIMARY KEY,flow_operation_id TEXT NOT NULL REFERENCES egress_flow_heads(flow_operation_id) DEFERRABLE INITIALLY DEFERRED,input_hash TEXT NOT NULL,receipt_json TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq))",
    ),
    (
        "table",
        "egress_flow_slots",
        "CREATE TABLE egress_flow_slots(flow_operation_id TEXT NOT NULL REFERENCES egress_flow_heads(flow_operation_id) DEFERRABLE INITIALLY DEFERRED,slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 5),operation_id TEXT NOT NULL UNIQUE REFERENCES egress_flow_operations(operation_id) DEFERRABLE INITIALLY DEFERRED,input_hash TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),PRIMARY KEY(flow_operation_id,slot))",
    ),
    (
        "table",
        "egress_flow_reservations",
        "CREATE TABLE egress_flow_reservations(flow_operation_id TEXT NOT NULL REFERENCES egress_flow_heads(flow_operation_id) DEFERRABLE INITIALLY DEFERRED,slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 5),broker_id TEXT NOT NULL,events INTEGER NOT NULL CHECK(events=1),bytes INTEGER NOT NULL CHECK(bytes=16384),PRIMARY KEY(flow_operation_id,slot))",
    ),
    (
        "table",
        "egress_channel_meta",
        "CREATE TABLE egress_channel_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL CHECK(version=1),feature_contract TEXT NOT NULL CHECK(feature_contract='owned_egress_flow_v1'),genesis_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),genesis_hash TEXT NOT NULL)",
    ),
    (
        "table",
        "egress_channel_heads",
        "CREATE TABLE egress_channel_heads(claim_operation_id TEXT PRIMARY KEY,worker_id TEXT NOT NULL,attempt_id TEXT NOT NULL,execution_generation INTEGER NOT NULL CHECK(execution_generation>0),broker_id TEXT NOT NULL,incarnation_id TEXT NOT NULL,transport_epoch INTEGER NOT NULL CHECK(transport_epoch>0),phase_revision INTEGER NOT NULL CHECK(phase_revision>0),state TEXT NOT NULL CHECK(state IN ('claimed','attached','failed','unknown','closed_no_exec','closed_observed','closed_unknown')),state_json TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),UNIQUE(worker_id,attempt_id,execution_generation,transport_epoch))",
    ),
    (
        "index",
        ACTIVE_WORKER_INDEX,
        "CREATE UNIQUE INDEX egress_channel_active_worker ON egress_channel_heads(worker_id,attempt_id,execution_generation) WHERE state IN ('claimed','attached','failed','unknown')",
    ),
    (
        "table",
        "egress_channel_operations",
        "CREATE TABLE egress_channel_operations(operation_id TEXT PRIMARY KEY,claim_operation_id TEXT NOT NULL REFERENCES egress_channel_heads(claim_operation_id) DEFERRABLE INITIALLY DEFERRED,input_hash TEXT NOT NULL,receipt_json TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq))",
    ),
    (
        "table",
        "egress_channel_slots",
        "CREATE TABLE egress_channel_slots(claim_operation_id TEXT NOT NULL REFERENCES egress_channel_heads(claim_operation_id) DEFERRABLE INITIALLY DEFERRED,slot INTEGER NOT NULL CHECK(slot IN (1,2)),operation_id TEXT NOT NULL UNIQUE REFERENCES egress_channel_operations(operation_id) DEFERRABLE INITIALLY DEFERRED,input_hash TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),PRIMARY KEY(claim_operation_id,slot))",
    ),
    (
        "table",
        "egress_channel_reservations",
        "CREATE TABLE egress_channel_reservations(claim_operation_id TEXT NOT NULL REFERENCES egress_channel_heads(claim_operation_id) DEFERRABLE INITIALLY DEFERRED,slot INTEGER NOT NULL CHECK(slot IN (1,2)),broker_id TEXT NOT NULL,events INTEGER NOT NULL CHECK(events=1),bytes INTEGER NOT NULL CHECK(bytes=16384),PRIMARY KEY(claim_operation_id,slot))",
    ),
    (
        "table",
        "egress_native_clock_floors",
        "CREATE TABLE egress_native_clock_floors(source_id TEXT NOT NULL,broker_id TEXT NOT NULL,incarnation_id TEXT NOT NULL,worker_id TEXT NOT NULL,attempt_id TEXT NOT NULL,arm_id TEXT NOT NULL,boot_id TEXT NOT NULL,method TEXT NOT NULL,continuous_ns TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),PRIMARY KEY(source_id,broker_id,incarnation_id,worker_id,attempt_id,arm_id))",
    ),
];

pub(super) const AUTO_INDEX_COUNTS: [(&str, u32); 11] = [
    ("egress_flow_meta", 1),
    ("egress_flow_heads", 2),
    ("egress_flow_operations", 2),
    ("egress_flow_slots", 3),
    ("egress_flow_reservations", 1),
    ("egress_channel_meta", 1),
    ("egress_channel_heads", 3),
    ("egress_channel_operations", 2),
    ("egress_channel_slots", 3),
    ("egress_channel_reservations", 1),
    ("egress_native_clock_floors", 2),
];

pub(super) fn index_table(name: &str) -> Option<&'static str> {
    (name == ACTIVE_WORKER_INDEX).then_some("egress_channel_heads")
}

/// The two singleton projections belong to the immutable origin. Any row in
/// one of the nine other E2 tables requires a matching post-genesis history.
pub(in crate::audit) fn has_projected_activity(db: &rusqlite::Connection) -> anyhow::Result<bool> {
    for (kind, table, _) in SCHEMA {
        if kind == "table" && !matches!(table, "egress_flow_meta" | "egress_channel_meta") {
            let occupied: bool = db.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                [],
                |row| row.get(0),
            )?;
            if occupied {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
