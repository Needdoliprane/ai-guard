//! MySQL 8.4 durable backend for persistent container sessions with keyset pagination (`FIAB-046`).
//!
//! Uses `utf8mb4` / `utf8mb4_bin` + `ascii_bin` for `session_id` so Unicode/emoji termination
//! reasons round-trip bit-for-bit identically to SQLite and descending `(created_at_ms DESC,
//! session_id DESC)` keyset scans execute in one consistent `REPEATABLE READ` snapshot transaction
//! with zero `OFFSET`.

use super::pagination::{
    PERSISTENT_SESSIONS_MAX_PAGE_ITEMS, PersistentSessionPageKeyV2, PersistentSessionPageRequestV2,
    PersistentSessionPagesSnapshotV2, PersistentSessionSegmentSliceV2,
};
use super::{
    PERSISTENT_SESSION_SCHEMA_V1, PersistentContainerHardeningV1, PersistentEgressModeV1,
    PersistentSessionError, PersistentSessionRecordV1, PersistentSessionStateV1,
    validate_identifier,
};
use mysql_async::{IsolationLevel, Opts, Params, Pool, Row, TxOpts, Value, prelude::Queryable};
use uuid::Uuid;

/// MySQL 8.4 store for persistent container sessions supporting consistent keyset pagination.
#[derive(Clone)]
pub struct MySqlPersistentSessionStore {
    pool: Pool,
}

impl MySqlPersistentSessionStore {
    /// Connect to a MySQL 8.4 server and initialize the `persistent_sessions` table and
    /// composite descending keyset indexes (`idx_ps_tenant_created_id`, `idx_ps_tenant_state_created_id`).
    pub async fn connect_and_init(opts: Opts) -> Result<Self, PersistentSessionError> {
        let pool = Pool::new(opts);
        let store = Self { pool };
        store.init_schema().await?;
        Ok(store)
    }

    /// Connect to an existing MySQL 8.4 database (reopen path) without dropping rows.
    pub async fn connect_existing(opts: Opts) -> Result<Self, PersistentSessionError> {
        let pool = Pool::new(opts);
        let store = Self { pool };
        store.init_schema().await?;
        Ok(store)
    }

    pub async fn disconnect(self) -> Result<(), PersistentSessionError> {
        self.pool
            .disconnect()
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql disconnect: {e}")))
    }

    async fn init_schema(&self) -> Result<(), PersistentSessionError> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql get_conn: {e}")))?;
        conn.query_drop(
            "CREATE TABLE IF NOT EXISTS persistent_sessions (
                session_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                tenant_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                owner_principal_id VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                mission_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
                image_ref VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                container_name VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                workspace_volume VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                state VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                hardening_json MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                egress_json MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                memory_mb BIGINT NOT NULL,
                cpus_millicores BIGINT NOT NULL,
                created_at_ms BIGINT NOT NULL,
                last_activity_at_ms BIGINT NOT NULL,
                expires_at_ms BIGINT NOT NULL,
                idle_timeout_secs BIGINT NOT NULL,
                exec_count BIGINT NOT NULL DEFAULT 0,
                checkpoint_count BIGINT NOT NULL DEFAULT 0,
                termination_reason TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
                terminated_at_ms BIGINT NULL,
                PRIMARY KEY (tenant_id, session_id),
                UNIQUE KEY uq_ps_container (tenant_id, container_name),
                UNIQUE KEY uq_ps_volume (tenant_id, workspace_volume),
                KEY idx_ps_tenant_created_id (tenant_id, created_at_ms DESC, session_id DESC),
                KEY idx_ps_tenant_state_created_id (tenant_id, state, created_at_ms DESC, session_id DESC)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await
        .map_err(|e| PersistentSessionError::Store(format!("mysql init schema: {e}")))?;
        Ok(())
    }

    /// Insert a single persistent session record durably.
    pub async fn insert_session(
        &self,
        rec: &PersistentSessionRecordV1,
    ) -> Result<(), PersistentSessionError> {
        self.insert_sessions_batch(std::slice::from_ref(rec)).await
    }

    /// Insert a batch of persistent session records inside one atomic transaction.
    pub async fn insert_sessions_batch(
        &self,
        records: &[PersistentSessionRecordV1],
    ) -> Result<(), PersistentSessionError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql get_conn: {e}")))?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql start_tx: {e}")))?;
        let stmt = tx
            .prep(
                "INSERT INTO persistent_sessions (
                    session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                    container_name, workspace_volume, state, hardening_json, egress_json,
                    memory_mb, cpus_millicores, created_at_ms, last_activity_at_ms,
                    expires_at_ms, idle_timeout_secs, exec_count, checkpoint_count,
                    termination_reason, terminated_at_ms
                 ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            )
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql prep insert: {e}")))?;
        for rec in records {
            let hardening_json = serde_json::to_string(&rec.hardening)
                .map_err(|e| PersistentSessionError::Store(format!("encode hardening: {e}")))?;
            let egress_json = serde_json::to_string(&rec.egress)
                .map_err(|e| PersistentSessionError::Store(format!("encode egress: {e}")))?;
            tx.exec_drop(
                &stmt,
                Params::Positional(vec![
                    Value::from(rec.session_id.to_string()),
                    Value::from(rec.tenant_id.as_str()),
                    Value::from(rec.owner_principal_id.as_str()),
                    Value::from(rec.mission_id.map(|m| m.to_string())),
                    Value::from(rec.image_ref.as_str()),
                    Value::from(rec.container_name.as_str()),
                    Value::from(rec.workspace_volume.as_str()),
                    Value::from(rec.state.as_str()),
                    Value::from(hardening_json),
                    Value::from(egress_json),
                    Value::from(rec.hardening.memory_mb as i64),
                    Value::from(rec.hardening.cpus_millicores as i64),
                    Value::from(rec.created_at_ms),
                    Value::from(rec.last_activity_at_ms),
                    Value::from(rec.expires_at_ms),
                    Value::from(rec.idle_timeout_secs as i64),
                    Value::from(rec.exec_count as i64),
                    Value::from(rec.checkpoint_count as i64),
                    Value::from(rec.termination_reason.as_deref()),
                    Value::from(rec.terminated_at_ms),
                ]),
            )
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql insert session: {e}")))?;
        }
        tx.commit()
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql commit insert: {e}")))?;
        Ok(())
    }

    /// Delete one session row (used to test inter-page deletions).
    pub async fn delete_session(
        &self,
        tenant_id: &str,
        session_id: Uuid,
    ) -> Result<u64, PersistentSessionError> {
        validate_identifier("tenant_id", tenant_id, 128)?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql get_conn: {e}")))?;
        conn.exec_drop(
            "DELETE FROM persistent_sessions WHERE tenant_id = ? AND session_id = ?",
            (tenant_id, session_id.to_string()),
        )
        .await
        .map_err(|e| PersistentSessionError::Store(format!("mysql delete session: {e}")))?;
        Ok(conn.affected_rows())
    }

    /// Execute a consistent single-snapshot keyset-paginated read across `active` and `history`
    /// segments ordered by `(created_at_ms DESC, session_id DESC)` with `LIMIT (limit + 1)`.
    pub async fn list_sessions_page_for_tenant(
        &self,
        tenant_id: &str,
        req: &PersistentSessionPageRequestV2,
    ) -> Result<PersistentSessionPagesSnapshotV2, PersistentSessionError> {
        validate_identifier("tenant_id", tenant_id, 128)?;
        req.validate()?;

        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql get_conn: {e}")))?;
        let mut tx_opts = TxOpts::default();
        tx_opts
            .with_isolation_level(IsolationLevel::RepeatableRead)
            .with_consistent_snapshot(true);
        let mut tx = conn
            .start_transaction(tx_opts)
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql start snapshot tx: {e}")))?;

        let active = if req.active_limit > 0 {
            query_mysql_segment(
                &mut tx,
                tenant_id,
                true,
                req.owner_filter.as_deref(),
                req.active_after,
                req.active_limit.min(PERSISTENT_SESSIONS_MAX_PAGE_ITEMS),
            )
            .await?
        } else {
            PersistentSessionSegmentSliceV2::default()
        };

        let history = if req.history_limit > 0 {
            query_mysql_segment(
                &mut tx,
                tenant_id,
                false,
                req.owner_filter.as_deref(),
                req.history_after,
                req.history_limit.min(PERSISTENT_SESSIONS_MAX_PAGE_ITEMS),
            )
            .await?
        } else {
            PersistentSessionSegmentSliceV2::default()
        };

        tx.commit()
            .await
            .map_err(|e| PersistentSessionError::Store(format!("mysql commit read tx: {e}")))?;

        Ok(PersistentSessionPagesSnapshotV2 { active, history })
    }
}

async fn query_mysql_segment(
    tx: &mut mysql_async::Transaction<'_>,
    tenant_id: &str,
    active_segment: bool,
    owner_filter: Option<&str>,
    after: Option<PersistentSessionPageKeyV2>,
    limit: usize,
) -> Result<PersistentSessionSegmentSliceV2, PersistentSessionError> {
    let state_clause = if active_segment {
        "state IN ('running', 'detached')"
    } else {
        "state NOT IN ('running', 'detached')"
    };
    let fetch_limit = (limit + 1) as u64;
    let rows: Vec<Row> = match (owner_filter, after) {
        (None, None) => {
            let sql = format!(
                "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                        exec_count, checkpoint_count, termination_reason, terminated_at_ms
                 FROM persistent_sessions
                 WHERE tenant_id = ? AND {state_clause}
                 ORDER BY created_at_ms DESC, session_id DESC
                 LIMIT ?"
            );
            tx.exec(sql, (tenant_id, fetch_limit)).await
        }
        (Some(owner), None) => {
            let sql = format!(
                "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                        exec_count, checkpoint_count, termination_reason, terminated_at_ms
                 FROM persistent_sessions
                 WHERE tenant_id = ? AND {state_clause} AND owner_principal_id = ?
                 ORDER BY created_at_ms DESC, session_id DESC
                 LIMIT ?"
            );
            tx.exec(sql, (tenant_id, owner, fetch_limit)).await
        }
        (None, Some(cursor)) => {
            let sql = format!(
                "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                        exec_count, checkpoint_count, termination_reason, terminated_at_ms
                 FROM persistent_sessions
                 WHERE tenant_id = ? AND {state_clause}
                   AND (created_at_ms < ? OR (created_at_ms = ? AND session_id < ?))
                 ORDER BY created_at_ms DESC, session_id DESC
                 LIMIT ?"
            );
            tx.exec(
                sql,
                (
                    tenant_id,
                    cursor.created_at_ms,
                    cursor.created_at_ms,
                    cursor.session_id.to_string(),
                    fetch_limit,
                ),
            )
            .await
        }
        (Some(owner), Some(cursor)) => {
            let sql = format!(
                "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                        exec_count, checkpoint_count, termination_reason, terminated_at_ms
                 FROM persistent_sessions
                 WHERE tenant_id = ? AND {state_clause} AND owner_principal_id = ?
                   AND (created_at_ms < ? OR (created_at_ms = ? AND session_id < ?))
                 ORDER BY created_at_ms DESC, session_id DESC
                 LIMIT ?"
            );
            tx.exec(
                sql,
                (
                    tenant_id,
                    owner,
                    cursor.created_at_ms,
                    cursor.created_at_ms,
                    cursor.session_id.to_string(),
                    fetch_limit,
                ),
            )
            .await
        }
    }
    .map_err(|e| PersistentSessionError::Store(format!("mysql keyset query: {e}")))?;

    let mut items = Vec::with_capacity(rows.len().min(limit));
    let mut has_more = false;
    for (idx, row) in rows.into_iter().enumerate() {
        if idx == limit {
            has_more = true;
            break;
        }
        items.push(mysql_row_to_record(row)?);
    }
    Ok(PersistentSessionSegmentSliceV2 { items, has_more })
}

fn mysql_row_to_record(row: Row) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
    let get_str = |idx: usize, field: &str| -> Result<String, PersistentSessionError> {
        row.get_opt::<String, usize>(idx)
            .ok_or_else(|| PersistentSessionError::Store(format!("missing column {field}")))?
            .map_err(|e| PersistentSessionError::Store(format!("decode {field}: {e}")))
    };
    let get_opt_str = |idx: usize, field: &str| -> Result<Option<String>, PersistentSessionError> {
        row.get_opt::<Option<String>, usize>(idx)
            .ok_or_else(|| PersistentSessionError::Store(format!("missing column {field}")))?
            .map_err(|e| PersistentSessionError::Store(format!("decode {field}: {e}")))
    };
    let get_i64 = |idx: usize, field: &str| -> Result<i64, PersistentSessionError> {
        row.get_opt::<i64, usize>(idx)
            .ok_or_else(|| PersistentSessionError::Store(format!("missing column {field}")))?
            .map_err(|e| PersistentSessionError::Store(format!("decode {field}: {e}")))
    };
    let get_opt_i64 = |idx: usize, field: &str| -> Result<Option<i64>, PersistentSessionError> {
        row.get_opt::<Option<i64>, usize>(idx)
            .ok_or_else(|| PersistentSessionError::Store(format!("missing column {field}")))?
            .map_err(|e| PersistentSessionError::Store(format!("decode {field}: {e}")))
    };

    let sid_raw = get_str(0, "session_id")?;
    let session_id = Uuid::parse_str(&sid_raw)
        .map_err(|e| PersistentSessionError::Store(format!("invalid session_id: {e}")))?;
    let tenant_id = get_str(1, "tenant_id")?;
    let owner_principal_id = get_str(2, "owner_principal_id")?;
    let mission_id = match get_opt_str(3, "mission_id")? {
        Some(raw) => Some(
            Uuid::parse_str(&raw)
                .map_err(|e| PersistentSessionError::Store(format!("invalid mission_id: {e}")))?,
        ),
        None => None,
    };
    let image_ref = get_str(4, "image_ref")?;
    let container_name = get_str(5, "container_name")?;
    let workspace_volume = get_str(6, "workspace_volume")?;
    let state_raw = get_str(7, "state")?;
    let state = PersistentSessionStateV1::parse(&state_raw)?;
    let hardening: PersistentContainerHardeningV1 =
        serde_json::from_str(&get_str(8, "hardening_json")?)
            .map_err(|e| PersistentSessionError::Store(format!("decode hardening_json: {e}")))?;
    let egress: PersistentEgressModeV1 = serde_json::from_str(&get_str(9, "egress_json")?)
        .map_err(|e| PersistentSessionError::Store(format!("decode egress_json: {e}")))?;

    Ok(PersistentSessionRecordV1 {
        schema_version: PERSISTENT_SESSION_SCHEMA_V1.to_owned(),
        session_id,
        tenant_id,
        owner_principal_id,
        mission_id,
        image_ref,
        container_name,
        workspace_volume,
        state,
        hardening,
        egress,
        created_at_ms: get_i64(10, "created_at_ms")?,
        last_activity_at_ms: get_i64(11, "last_activity_at_ms")?,
        expires_at_ms: get_i64(12, "expires_at_ms")?,
        idle_timeout_secs: get_i64(13, "idle_timeout_secs")?.max(0) as u64,
        exec_count: get_i64(14, "exec_count")?.max(0) as u64,
        checkpoint_count: get_i64(15, "checkpoint_count")?.max(0) as u64,
        termination_reason: get_opt_str(16, "termination_reason")?,
        terminated_at_ms: get_opt_i64(17, "terminated_at_ms")?,
    })
}
