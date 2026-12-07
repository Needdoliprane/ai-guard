//! Durable SQLite registry & hash-chained audit trail for persistent sessions.

use super::{
    PersistentContainerHardeningV1, PersistentEgressModeV1, PersistentSessionAuditEventV1,
    PersistentSessionCheckpointV1, PersistentSessionError, PersistentSessionQuotaV1,
    PersistentSessionRecordV1, PersistentSessionStateV1,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

const AUDIT_CHAIN_DOMAIN: &str = "ai-guard:persistent-session-audit:v1\0";
const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct PersistentSessionStore {
    conn: Mutex<Connection>,
}

impl PersistentSessionStore {
    pub fn open(db_path: &Path) -> Result<Self, PersistentSessionError> {
        #[cfg(unix)]
        {
            if let Ok(meta) = std::fs::symlink_metadata(db_path)
                && meta.file_type().is_symlink()
            {
                return Err(PersistentSessionError::Store(
                    "persistent_sessions.sqlite must not be a symlink".into(),
                ));
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db_path, flags)
            .map_err(|e| PersistentSessionError::Store(format!("open sqlite: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| PersistentSessionError::Store(format!("WAL pragma: {e}")))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| PersistentSessionError::Store(format!("synchronous pragma: {e}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| PersistentSessionError::Store(format!("foreign_keys pragma: {e}")))?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS persistent_sessions (
                session_id TEXT PRIMARY KEY NOT NULL,
                tenant_id TEXT NOT NULL,
                owner_principal_id TEXT NOT NULL,
                mission_id TEXT,
                image_ref TEXT NOT NULL,
                container_name TEXT NOT NULL UNIQUE,
                workspace_volume TEXT NOT NULL UNIQUE,
                state TEXT NOT NULL,
                hardening_json TEXT NOT NULL,
                egress_json TEXT NOT NULL,
                memory_mb INTEGER NOT NULL,
                cpus_millicores INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL,
                last_activity_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                idle_timeout_secs INTEGER NOT NULL,
                exec_count INTEGER NOT NULL DEFAULT 0,
                checkpoint_count INTEGER NOT NULL DEFAULT 0,
                termination_reason TEXT,
                terminated_at_ms INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_ps_tenant_state
                ON persistent_sessions(tenant_id, state);
            CREATE TABLE IF NOT EXISTS persistent_session_checkpoints (
                checkpoint_id TEXT PRIMARY KEY NOT NULL,
                session_id TEXT NOT NULL REFERENCES persistent_sessions(session_id),
                tenant_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                archive_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS persistent_session_audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                tenant_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                event_kind TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL
            );",
        )
        .map_err(|e| PersistentSessionError::Store(format!("init schema: {e}")))?;

        let store = Self {
            conn: Mutex::new(conn),
        };
        store.verify_audit_chain()?;
        Ok(store)
    }

    pub fn reserve_and_insert(
        &self,
        rec: &PersistentSessionRecordV1,
        quota: PersistentSessionQuotaV1,
    ) -> Result<(), PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(format!("begin tx: {e}")))?;

        let (active_count, used_mem, used_cpus): (i64, i64, i64) = tx
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(memory_mb), 0), COALESCE(SUM(cpus_millicores), 0)
                 FROM persistent_sessions
                 WHERE tenant_id = ?1 AND state IN ('running', 'detached')",
                params![&rec.tenant_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| PersistentSessionError::Store(format!("quota query: {e}")))?;

        if active_count as u64 >= u64::from(quota.max_active_sessions) {
            return Err(PersistentSessionError::QuotaExceeded(format!(
                "max_active_sessions ({}) reached for tenant `{}`",
                quota.max_active_sessions, rec.tenant_id
            )));
        }
        if (used_mem as u64).saturating_add(rec.hardening.memory_mb) > quota.max_total_memory_mb {
            return Err(PersistentSessionError::QuotaExceeded(format!(
                "max_total_memory_mb ({}) exceeded for tenant `{}`",
                quota.max_total_memory_mb, rec.tenant_id
            )));
        }
        if (used_cpus as u64).saturating_add(u64::from(rec.hardening.cpus_millicores))
            > u64::from(quota.max_total_cpus_millicores)
        {
            return Err(PersistentSessionError::QuotaExceeded(format!(
                "max_total_cpus_millicores ({}) exceeded for tenant `{}`",
                quota.max_total_cpus_millicores, rec.tenant_id
            )));
        }

        let hardening_json = serde_json::to_string(&rec.hardening)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let egress_json = serde_json::to_string(&rec.egress)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        tx.execute(
            "INSERT INTO persistent_sessions (
                session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                container_name, workspace_volume, state, hardening_json, egress_json,
                memory_mb, cpus_millicores, created_at_ms, last_activity_at_ms,
                expires_at_ms, idle_timeout_secs, exec_count, checkpoint_count,
                termination_reason, terminated_at_ms
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,0,0,NULL,NULL)",
            params![
                rec.session_id.to_string(),
                &rec.tenant_id,
                &rec.owner_principal_id,
                rec.mission_id.map(|m| m.to_string()),
                &rec.image_ref,
                &rec.container_name,
                &rec.workspace_volume,
                rec.state.as_str(),
                hardening_json,
                egress_json,
                rec.hardening.memory_mb as i64,
                i64::from(rec.hardening.cpus_millicores),
                rec.created_at_ms,
                rec.last_activity_at_ms,
                rec.expires_at_ms,
                rec.idle_timeout_secs as i64,
            ],
        )
        .map_err(|e| PersistentSessionError::Store(format!("insert session: {e}")))?;

        append_audit_in_tx(
            &tx,
            Some(rec.session_id),
            &rec.tenant_id,
            &rec.owner_principal_id,
            "created",
            &format!(
                "container={} volume={}",
                rec.container_name, rec.workspace_volume
            ),
            rec.created_at_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(format!("commit insert: {e}")))?;
        Ok(())
    }

    pub fn get_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<PersistentSessionRecordV1>, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        conn.query_row(
            "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                    container_name, workspace_volume, state, hardening_json, egress_json,
                    created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                    exec_count, checkpoint_count, termination_reason, terminated_at_ms
             FROM persistent_sessions WHERE session_id = ?1",
            params![session_id.to_string()],
            row_to_record,
        )
        .optional()
        .map_err(|e| PersistentSessionError::Store(format!("get session: {e}")))?
        .transpose()
    }

    pub fn list_sessions_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                        exec_count, checkpoint_count, termination_reason, terminated_at_ms
                 FROM persistent_sessions WHERE tenant_id = ?1 ORDER BY created_at_ms DESC",
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant_id], row_to_record)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| PersistentSessionError::Store(e.to_string()))??);
        }
        Ok(out)
    }

    pub fn list_active_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                        exec_count, checkpoint_count, termination_reason, terminated_at_ms
                 FROM persistent_sessions
                 WHERE tenant_id = ?1 AND state IN ('running', 'detached')",
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant_id], row_to_record)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| PersistentSessionError::Store(e.to_string()))??);
        }
        Ok(out)
    }

    pub fn list_all_active(
        &self,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                        exec_count, checkpoint_count, termination_reason, terminated_at_ms
                 FROM persistent_sessions
                 WHERE state IN ('running', 'detached')",
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let rows = stmt
            .query_map([], row_to_record)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| PersistentSessionError::Store(e.to_string()))??);
        }
        Ok(out)
    }

    pub fn record_exec(
        &self,
        session_id: Uuid,
        actor_id: &str,
        program: &str,
        exit_code: i32,
        now_ms: i64,
    ) -> Result<u64, PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let (tenant_id, prev_count): (String, i64) = tx
            .query_row(
                "SELECT tenant_id, exec_count FROM persistent_sessions WHERE session_id = ?1",
                params![session_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let next_count = prev_count.saturating_add(1);
        tx.execute(
            "UPDATE persistent_sessions
             SET exec_count = ?1, last_activity_at_ms = ?2
             WHERE session_id = ?3",
            params![next_count, now_ms, session_id.to_string()],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let safe_prog: String = program.chars().take(64).collect();
        append_audit_in_tx(
            &tx,
            Some(session_id),
            &tenant_id,
            actor_id,
            "exec",
            &format!("seq={next_count} program={safe_prog} exit_code={exit_code}"),
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(next_count as u64)
    }

    pub fn record_checkpoint(
        &self,
        ckpt: &PersistentSessionCheckpointV1,
        actor_id: &str,
    ) -> Result<(), PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        tx.execute(
            "INSERT INTO persistent_session_checkpoints (
                checkpoint_id, session_id, tenant_id, generation, archive_path, sha256, size_bytes, created_at_ms
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                ckpt.checkpoint_id.to_string(),
                ckpt.session_id.to_string(),
                &ckpt.tenant_id,
                ckpt.generation as i64,
                &ckpt.archive_path,
                &ckpt.sha256,
                ckpt.size_bytes as i64,
                ckpt.created_at_ms,
            ],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        tx.execute(
            "UPDATE persistent_sessions
             SET checkpoint_count = ?1, last_activity_at_ms = ?2
             WHERE session_id = ?3",
            params![
                ckpt.generation as i64,
                ckpt.created_at_ms,
                ckpt.session_id.to_string(),
            ],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        append_audit_in_tx(
            &tx,
            Some(ckpt.session_id),
            &ckpt.tenant_id,
            actor_id,
            "checkpoint",
            &format!(
                "gen={} sha256={} bytes={}",
                ckpt.generation, ckpt.sha256, ckpt.size_bytes
            ),
            ckpt.created_at_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    pub fn transition_active_state(
        &self,
        session_id: Uuid,
        new_state: PersistentSessionStateV1,
        actor_id: &str,
        event_kind: &str,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let tenant_id: String = tx
            .query_row(
                "SELECT tenant_id FROM persistent_sessions WHERE session_id = ?1",
                params![session_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        tx.execute(
            "UPDATE persistent_sessions
             SET state = ?1, last_activity_at_ms = ?2
             WHERE session_id = ?3 AND state IN ('running', 'detached')",
            params![new_state.as_str(), now_ms, session_id.to_string()],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        append_audit_in_tx(
            &tx,
            Some(session_id),
            &tenant_id,
            actor_id,
            event_kind,
            new_state.as_str(),
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    pub fn mark_terminated(
        &self,
        session_id: Uuid,
        terminal_state: PersistentSessionStateV1,
        reason: &str,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let tenant_id: String = tx
            .query_row(
                "SELECT tenant_id FROM persistent_sessions WHERE session_id = ?1",
                params![session_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let safe_reason: String = reason.chars().take(256).collect();
        tx.execute(
            "UPDATE persistent_sessions
             SET state = ?1, termination_reason = ?2, terminated_at_ms = ?3
             WHERE session_id = ?4",
            params![
                terminal_state.as_str(),
                &safe_reason,
                now_ms,
                session_id.to_string(),
            ],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        append_audit_in_tx(
            &tx,
            Some(session_id),
            &tenant_id,
            actor_id,
            terminal_state.as_str(),
            &safe_reason,
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    pub fn append_audit(
        &self,
        session_id: Option<Uuid>,
        tenant_id: &str,
        actor_id: &str,
        event_kind: &str,
        detail: &str,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        append_audit_in_tx(
            &tx, session_id, tenant_id, actor_id, event_kind, detail, now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    pub fn list_audit_events_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistentSessionAuditEventV1>, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, session_id, tenant_id, actor_id, event_kind, detail, created_at_ms, prev_hash, hash
                 FROM persistent_session_audit WHERE tenant_id = ?1 ORDER BY seq ASC",
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant_id], |r| {
                let sid_raw: Option<String> = r.get(1)?;
                let session_id = sid_raw.and_then(|s| Uuid::parse_str(&s).ok());
                Ok(PersistentSessionAuditEventV1 {
                    seq: r.get(0)?,
                    session_id,
                    tenant_id: r.get(2)?,
                    actor_id: r.get(3)?,
                    event_kind: r.get(4)?,
                    detail: r.get(5)?,
                    created_at_ms: r.get(6)?,
                    prev_hash: r.get(7)?,
                    hash: r.get(8)?,
                })
            })
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| PersistentSessionError::Store(e.to_string()))?);
        }
        Ok(out)
    }

    /// Cryptographically verify the entire persistent-session audit hash chain.
    pub fn verify_audit_chain(&self) -> Result<usize, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, session_id, tenant_id, actor_id, event_kind, detail, created_at_ms, prev_hash, hash
                 FROM persistent_session_audit ORDER BY seq ASC",
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut expected_prev = GENESIS_PREV_HASH.to_owned();
        let mut count = 0usize;
        for row in rows {
            let (seq, sid, tenant_id, actor_id, event_kind, detail, ts, prev_hash, hash) =
                row.map_err(|e| PersistentSessionError::Store(e.to_string()))?;
            if prev_hash != expected_prev {
                return Err(PersistentSessionError::Store(format!(
                    "audit chain broken at seq {seq}: prev_hash mismatch"
                )));
            }
            let recomputed = compute_audit_hash(
                &prev_hash,
                sid.as_deref(),
                &tenant_id,
                &actor_id,
                &event_kind,
                &detail,
                ts,
            );
            if recomputed != hash {
                return Err(PersistentSessionError::Store(format!(
                    "audit chain tampered at seq {seq}: hash mismatch"
                )));
            }
            expected_prev = hash;
            count += 1;
        }
        Ok(count)
    }
}

fn append_audit_in_tx(
    tx: &rusqlite::Transaction<'_>,
    session_id: Option<Uuid>,
    tenant_id: &str,
    actor_id: &str,
    event_kind: &str,
    detail: &str,
    now_ms: i64,
) -> Result<(), PersistentSessionError> {
    let prev_hash: String = tx
        .query_row(
            "SELECT hash FROM persistent_session_audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?
        .unwrap_or_else(|| GENESIS_PREV_HASH.to_owned());
    let sid_str = session_id.map(|s| s.to_string());
    let hash = compute_audit_hash(
        &prev_hash,
        sid_str.as_deref(),
        tenant_id,
        actor_id,
        event_kind,
        detail,
        now_ms,
    );
    tx.execute(
        "INSERT INTO persistent_session_audit
            (session_id, tenant_id, actor_id, event_kind, detail, created_at_ms, prev_hash, hash)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            sid_str, tenant_id, actor_id, event_kind, detail, now_ms, prev_hash, hash
        ],
    )
    .map_err(|e| PersistentSessionError::Store(format!("append audit: {e}")))?;
    Ok(())
}

fn compute_audit_hash(
    prev_hash: &str,
    session_id: Option<&str>,
    tenant_id: &str,
    actor_id: &str,
    event_kind: &str,
    detail: &str,
    ts: i64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_CHAIN_DOMAIN.as_bytes());
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(session_id.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(actor_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(event_kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(detail.as_bytes());
    hasher.update(b"\0");
    hasher.update(ts.to_be_bytes());
    hex::encode(hasher.finalize())
}

fn row_to_record(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<PersistentSessionRecordV1, PersistentSessionError>> {
    let sid_raw: String = r.get(0)?;
    let tenant_id: String = r.get(1)?;
    let owner_principal_id: String = r.get(2)?;
    let mission_raw: Option<String> = r.get(3)?;
    let image_ref: String = r.get(4)?;
    let container_name: String = r.get(5)?;
    let workspace_volume: String = r.get(6)?;
    let state_raw: String = r.get(7)?;
    let hardening_json: String = r.get(8)?;
    let egress_json: String = r.get(9)?;
    let created_at_ms: i64 = r.get(10)?;
    let last_activity_at_ms: i64 = r.get(11)?;
    let expires_at_ms: i64 = r.get(12)?;
    let idle_timeout_secs: i64 = r.get(13)?;
    let exec_count: i64 = r.get(14)?;
    let checkpoint_count: i64 = r.get(15)?;
    let termination_reason: Option<String> = r.get(16)?;
    let terminated_at_ms: Option<i64> = r.get(17)?;

    let parsed = (|| -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        let session_id = Uuid::parse_str(&sid_raw)
            .map_err(|e| PersistentSessionError::Store(format!("bad session_id: {e}")))?;
        let mission_id = mission_raw
            .map(|m| {
                Uuid::parse_str(&m)
                    .map_err(|e| PersistentSessionError::Store(format!("bad mission_id: {e}")))
            })
            .transpose()?;
        let state = PersistentSessionStateV1::parse(&state_raw)?;
        let hardening: PersistentContainerHardeningV1 = serde_json::from_str(&hardening_json)
            .map_err(|e| PersistentSessionError::Store(format!("bad hardening json: {e}")))?;
        let egress: PersistentEgressModeV1 = serde_json::from_str(&egress_json)
            .map_err(|e| PersistentSessionError::Store(format!("bad egress json: {e}")))?;
        Ok(PersistentSessionRecordV1 {
            schema_version: super::PERSISTENT_SESSION_SCHEMA_V1.to_owned(),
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
            created_at_ms,
            last_activity_at_ms,
            expires_at_ms,
            idle_timeout_secs: idle_timeout_secs.max(0) as u64,
            exec_count: exec_count.max(0) as u64,
            checkpoint_count: checkpoint_count.max(0) as u64,
            termination_reason,
            terminated_at_ms,
        })
    })();
    Ok(parsed)
}
