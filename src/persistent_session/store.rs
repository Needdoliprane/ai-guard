//! Per-tenant durable SQLite registries & hash-chained audit trails for persistent sessions.
//!
//! Security invariants:
//! - **Zero multi-tenant DB fusion**: every tenant owns an isolated SQLite file under
//!   `<state_dir>/tenants/tenant-<sha256_32hex>.sqlite` with its own independent SHA-256
//!   audit chain and bound `tenant_meta` identity.
//! - **Atomic private creation (`0o600`)**: files are pre-created with `O_NOFOLLOW | O_CLOEXEC`
//!   and mode `0o600` before SQLite opens them (zero umask TOCTOU), and existing files are
//!   verified to be regular, single-link, owner-matched, and mode `0o600`.
//! - **SQLite hardening**: `PRAGMA trusted_schema = OFF`, `WAL`, `synchronous = FULL`,
//!   `foreign_keys = ON`, `PRAGMA integrity_check` on every open, and full audit hash chain
//!   verification on open.
//! - **No legacy adoption**: a legacy fused `<state_dir>/persistent_sessions.sqlite` file
//!   is refused fail-closed.

use super::pagination::{
    PERSISTENT_SESSIONS_MAX_PAGE_ITEMS, PersistentSessionPageKeyV2, PersistentSessionPageRequestV2,
    PersistentSessionPagesSnapshotV2, PersistentSessionSegmentSliceV2,
};
use super::{
    PersistentContainerHardeningV1, PersistentEgressModeV1, PersistentSessionAuditEventV1,
    PersistentSessionCheckpointV1, PersistentSessionError, PersistentSessionQuotaV1,
    PersistentSessionRecordV1, PersistentSessionStateV1, ensure_private_dir, validate_identifier,
};
use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

const AUDIT_CHAIN_DOMAIN: &str = "ai-guard:persistent-session-audit:v1\0";
const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const LEGACY_FUSED_DB_FILENAME: &str = "persistent_sessions.sqlite";

/// Multi-tenant router managing one isolated SQLite store per tenant under `<state_dir>/tenants/`.
pub struct PersistentSessionStore {
    tenants_dir: PathBuf,
    /// Open per-tenant stores keyed by `tenant_id`.
    tenant_stores: Mutex<BTreeMap<String, Arc<TenantPersistentSessionStore>>>,
}

struct TenantPersistentSessionStore {
    tenant_id: String,
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl PersistentSessionStore {
    /// Open (or initialize) the per-tenant persistent-session store root under `state_dir`.
    ///
    /// Refuses fail-closed if a legacy fused `persistent_sessions.sqlite` exists,
    /// and verifies `PRAGMA integrity_check` + SHA-256 audit chains for every existing
    /// per-tenant database under `<state_dir>/tenants/`.
    pub fn open(state_dir: &Path) -> Result<Self, PersistentSessionError> {
        ensure_private_dir(state_dir)?;
        let legacy_path = state_dir.join(LEGACY_FUSED_DB_FILENAME);
        if std::fs::symlink_metadata(&legacy_path).is_ok() {
            return Err(PersistentSessionError::Store(format!(
                "legacy fused persistent session store `{}` is forbidden in V1; initialize a clean per-tenant store directory",
                legacy_path.display()
            )));
        }
        let tenants_dir = state_dir.join("tenants");
        ensure_private_dir(&tenants_dir)?;
        let tenants_dir = std::fs::canonicalize(&tenants_dir)
            .map_err(|e| PersistentSessionError::Store(format!("canonicalize tenants dir: {e}")))?;

        let store = Self {
            tenants_dir,
            tenant_stores: Mutex::new(BTreeMap::new()),
        };
        store.discover_and_verify_existing_tenants()?;
        Ok(store)
    }

    /// Deterministic isolated SQLite filename for a single tenant (non-secret public identifier).
    pub(crate) fn tenant_db_filename(tenant_id: &str) -> String {
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<Sha256>;
        const TENANT_DB_DOMAIN: &[u8] = b"ai-guard.persistent-session.tenant-db.v1";
        let mut mac = HmacSha256::new_from_slice(TENANT_DB_DOMAIN)
            .expect("domain key is valid for HMAC-SHA256");
        mac.update(tenant_id.as_bytes());
        let tag = mac.finalize().into_bytes();
        let digest = hex::encode(tag);
        format!("tenant-{}.sqlite", &digest[..32])
    }

    /// Deterministic isolated SQLite file path for a single tenant.
    pub fn tenant_db_path(&self, tenant_id: &str) -> PathBuf {
        self.tenants_dir.join(Self::tenant_db_filename(tenant_id))
    }

    /// Number of currently discovered/initialized per-tenant databases.
    pub fn tenant_count(&self) -> Result<usize, PersistentSessionError> {
        let guard = self
            .tenant_stores
            .lock()
            .map_err(|_| PersistentSessionError::Store("tenant store map lock poisoned".into()))?;
        Ok(guard.len())
    }

    fn discover_and_verify_existing_tenants(&self) -> Result<(), PersistentSessionError> {
        let entries = std::fs::read_dir(&self.tenants_dir)
            .map_err(|e| PersistentSessionError::Store(format!("read tenants dir: {e}")))?;
        let mut discovered = BTreeMap::new();
        for entry in entries {
            let entry = entry
                .map_err(|e| PersistentSessionError::Store(format!("read tenant entry: {e}")))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("tenant-") || !name.ends_with(".sqlite") {
                continue;
            }
            let tenant_store = TenantPersistentSessionStore::open_existing(&path)?;
            let expected_path = self.tenant_db_path(&tenant_store.tenant_id);
            if expected_path != path {
                return Err(PersistentSessionError::Store(format!(
                    "tenant store filename `{name}` does not match bound tenant_id `{}`",
                    tenant_store.tenant_id
                )));
            }
            discovered.insert(tenant_store.tenant_id.clone(), Arc::new(tenant_store));
        }
        let mut guard = self
            .tenant_stores
            .lock()
            .map_err(|_| PersistentSessionError::Store("tenant store map lock poisoned".into()))?;
        *guard = discovered;
        Ok(())
    }

    fn open_or_create_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Arc<TenantPersistentSessionStore>, PersistentSessionError> {
        validate_identifier("tenant_id", tenant_id, 128)?;
        let mut guard = self
            .tenant_stores
            .lock()
            .map_err(|_| PersistentSessionError::Store("tenant store map lock poisoned".into()))?;
        if let Some(existing) = guard.get(tenant_id) {
            return Ok(Arc::clone(existing));
        }
        let db_path = self.tenant_db_path(tenant_id);
        let opened = Arc::new(TenantPersistentSessionStore::open_or_create(
            &db_path, tenant_id,
        )?);
        guard.insert(tenant_id.to_owned(), Arc::clone(&opened));
        Ok(opened)
    }

    fn open_existing_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Option<Arc<TenantPersistentSessionStore>>, PersistentSessionError> {
        validate_identifier("tenant_id", tenant_id, 128)?;
        let mut guard = self
            .tenant_stores
            .lock()
            .map_err(|_| PersistentSessionError::Store("tenant store map lock poisoned".into()))?;
        if let Some(existing) = guard.get(tenant_id) {
            return Ok(Some(Arc::clone(existing)));
        }
        let db_path = self.tenant_db_path(tenant_id);
        if std::fs::symlink_metadata(&db_path).is_err() {
            return Ok(None);
        }
        let opened = Arc::new(TenantPersistentSessionStore::open_existing(&db_path)?);
        if opened.tenant_id != tenant_id {
            return Err(PersistentSessionError::Store(format!(
                "tenant store `{}` bound to unexpected tenant",
                db_path.display()
            )));
        }
        guard.insert(tenant_id.to_owned(), Arc::clone(&opened));
        Ok(Some(opened))
    }

    fn all_tenant_stores(
        &self,
    ) -> Result<Vec<Arc<TenantPersistentSessionStore>>, PersistentSessionError> {
        // Re-scan directory to pick up any tenant stores created by another trusted process.
        let entries = std::fs::read_dir(&self.tenants_dir)
            .map_err(|e| PersistentSessionError::Store(format!("read tenants dir: {e}")))?;
        let mut guard = self
            .tenant_stores
            .lock()
            .map_err(|_| PersistentSessionError::Store("tenant store map lock poisoned".into()))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| PersistentSessionError::Store(format!("read tenant entry: {e}")))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("tenant-") || !name.ends_with(".sqlite") {
                continue;
            }
            if guard.values().any(|s| s.db_path == path) {
                continue;
            }
            let opened = Arc::new(TenantPersistentSessionStore::open_existing(&path)?);
            let expected_path = self.tenant_db_path(&opened.tenant_id);
            if expected_path != path {
                return Err(PersistentSessionError::Store(format!(
                    "tenant store filename `{name}` does not match bound tenant_id `{}`",
                    opened.tenant_id
                )));
            }
            guard.insert(opened.tenant_id.clone(), opened);
        }
        Ok(guard.values().cloned().collect())
    }

    /// Atomically check tenant quota, insert the session record, and append a durable
    /// `create_requested` audit event BEFORE any container or volume is created.
    pub fn reserve_and_insert(
        &self,
        rec: &PersistentSessionRecordV1,
        quota: PersistentSessionQuotaV1,
    ) -> Result<(), PersistentSessionError> {
        let tenant_store = self.open_or_create_tenant(&rec.tenant_id)?;
        tenant_store.reserve_and_insert(rec, quota)
    }

    /// Fetch a session strictly from `tenant_id`'s isolated SQLite database.
    /// Returns `Ok(None)` if the tenant DB does not exist or the session is absent.
    pub fn get_session_for_tenant(
        &self,
        tenant_id: &str,
        session_id: Uuid,
    ) -> Result<Option<PersistentSessionRecordV1>, PersistentSessionError> {
        let Some(tenant_store) = self.open_existing_tenant(tenant_id)? else {
            return Ok(None);
        };
        tenant_store.get_session(session_id)
    }

    /// Internal lookup across tenant stores (used only by trusted-control system revocations
    /// when `expected_tenant_id` is `None`).
    pub(crate) fn find_session_across_tenants(
        &self,
        session_id: Uuid,
    ) -> Result<Option<PersistentSessionRecordV1>, PersistentSessionError> {
        for tenant_store in self.all_tenant_stores()? {
            if let Some(rec) = tenant_store.get_session(session_id)? {
                return Ok(Some(rec));
            }
        }
        Ok(None)
    }

    pub fn list_sessions_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        let Some(tenant_store) = self.open_existing_tenant(tenant_id)? else {
            return Ok(Vec::new());
        };
        tenant_store.list_sessions()
    }

    /// Keyset-paginated consistent single-transaction read of `active` and `history` segments
    /// ordered by `(created_at_ms DESC, session_id DESC)` with zero `OFFSET` (`FIAB-046`).
    pub fn list_sessions_page_for_tenant(
        &self,
        tenant_id: &str,
        req: &PersistentSessionPageRequestV2,
    ) -> Result<PersistentSessionPagesSnapshotV2, PersistentSessionError> {
        req.validate()?;
        let Some(tenant_store) = self.open_existing_tenant(tenant_id)? else {
            return Ok(PersistentSessionPagesSnapshotV2::default());
        };
        tenant_store.list_sessions_page(req)
    }

    pub fn list_active_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        let Some(tenant_store) = self.open_existing_tenant(tenant_id)? else {
            return Ok(Vec::new());
        };
        tenant_store.list_active()
    }

    pub fn list_all_active(
        &self,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        let mut all = Vec::new();
        for tenant_store in self.all_tenant_stores()? {
            all.extend(tenant_store.list_active()?);
        }
        Ok(all)
    }

    /// Audit-BEFORE-effect for `exec`: reserves next `exec_seq` and writes a durable
    /// `exec_requested` audit entry BEFORE invoking the container runtime.
    pub fn record_exec_requested(
        &self,
        tenant_id: &str,
        session_id: Uuid,
        actor_id: &str,
        program: &str,
        workdir: &str,
        now_ms: i64,
    ) -> Result<u64, PersistentSessionError> {
        let tenant_store = self
            .open_existing_tenant(tenant_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        tenant_store.record_exec_requested(session_id, actor_id, program, workdir, now_ms)
    }

    /// Record durable completion of an already-audited `exec`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_exec_completed(
        &self,
        tenant_id: &str,
        session_id: Uuid,
        actor_id: &str,
        exec_seq: u64,
        program: &str,
        exit_code: i32,
        duration_ms: u64,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        let tenant_store = self
            .open_existing_tenant(tenant_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        tenant_store.record_exec_completed(
            session_id,
            actor_id,
            exec_seq,
            program,
            exit_code,
            duration_ms,
            now_ms,
        )
    }

    /// Audit-BEFORE-effect for `checkpoint`: writes a durable `checkpoint_requested` event
    /// BEFORE reading `/workspace` or creating the snapshot archive.
    pub fn record_checkpoint_requested(
        &self,
        tenant_id: &str,
        session_id: Uuid,
        actor_id: &str,
        checkpoint_id: Uuid,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        let tenant_store = self
            .open_existing_tenant(tenant_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        tenant_store.record_checkpoint_requested(session_id, actor_id, checkpoint_id, now_ms)
    }

    /// Assign and return the generation in commit order, independent of capture start time.
    pub fn record_checkpoint_completed(
        &self,
        ckpt: &PersistentSessionCheckpointV1,
        actor_id: &str,
    ) -> Result<u64, PersistentSessionError> {
        let tenant_store = self
            .open_existing_tenant(&ckpt.tenant_id)?
            .ok_or(PersistentSessionError::NotFound(ckpt.session_id))?;
        tenant_store.record_checkpoint_completed(ckpt, actor_id)
    }

    pub fn transition_active_state(
        &self,
        tenant_id: &str,
        session_id: Uuid,
        new_state: PersistentSessionStateV1,
        actor_id: &str,
        event_kind: &str,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        let tenant_store = self
            .open_existing_tenant(tenant_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        tenant_store.transition_active_state(session_id, new_state, actor_id, event_kind, now_ms)
    }

    pub fn mark_terminated(
        &self,
        tenant_id: &str,
        session_id: Uuid,
        terminal_state: PersistentSessionStateV1,
        reason: &str,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        self.record_termination(
            tenant_id,
            session_id,
            terminal_state,
            reason,
            actor_id,
            now_ms,
        )
        .map(|_| ())
    }

    /// True only when this transaction committed the transition.
    pub(super) fn record_termination(
        &self,
        tenant_id: &str,
        session_id: Uuid,
        terminal_state: PersistentSessionStateV1,
        reason: &str,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<bool, PersistentSessionError> {
        let tenant_store = self
            .open_existing_tenant(tenant_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        tenant_store.mark_terminated(session_id, terminal_state, reason, actor_id, now_ms)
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
        let tenant_store = self.open_or_create_tenant(tenant_id)?;
        tenant_store.append_audit(session_id, actor_id, event_kind, detail, now_ms)
    }

    /// Persist a durable revocation record in the target tenant's isolated SQLite store so
    /// cold restarts and local trusted-control CLI operations enforce it fail-closed.
    pub fn record_durable_revocation(
        &self,
        record: &KillSwitchRecord,
    ) -> Result<(), PersistentSessionError> {
        let tenant_id = record.scope.tenant_id();
        let tenant_store = self.open_or_create_tenant(tenant_id)?;
        tenant_store.record_durable_revocation(record)
    }

    /// List durable revocations recorded in `tenant_id`'s isolated SQLite store.
    pub fn list_durable_revocations_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<KillSwitchRecord>, PersistentSessionError> {
        let Some(tenant_store) = self.open_existing_tenant(tenant_id)? else {
            return Ok(Vec::new());
        };
        tenant_store.list_durable_revocations()
    }

    /// List durable revocations across all discovered tenant stores.
    pub fn list_all_durable_revocations(
        &self,
    ) -> Result<Vec<KillSwitchRecord>, PersistentSessionError> {
        let mut out = Vec::new();
        for tenant_store in self.all_tenant_stores()? {
            out.extend(tenant_store.list_durable_revocations()?);
        }
        Ok(out)
    }

    pub fn list_audit_events_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistentSessionAuditEventV1>, PersistentSessionError> {
        let Some(tenant_store) = self.open_existing_tenant(tenant_id)? else {
            return Ok(Vec::new());
        };
        tenant_store.list_audit_events()
    }

    /// Verify SQLite structural integrity (`PRAGMA integrity_check`) and the entire
    /// SHA-256 audit chain for a single tenant's isolated store.
    pub fn verify_audit_chain_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<usize, PersistentSessionError> {
        let Some(tenant_store) = self.open_existing_tenant(tenant_id)? else {
            return Ok(0);
        };
        tenant_store.verify_integrity_and_audit_chain()
    }

    /// Verify SQLite structural integrity (`PRAGMA integrity_check`) and the entire
    /// SHA-256 audit hash chain across every discovered per-tenant store.
    pub fn verify_audit_chain(&self) -> Result<usize, PersistentSessionError> {
        let mut total = 0usize;
        for tenant_store in self.all_tenant_stores()? {
            total = total.saturating_add(tenant_store.verify_integrity_and_audit_chain()?);
        }
        Ok(total)
    }
}

impl TenantPersistentSessionStore {
    fn open_or_create(db_path: &Path, tenant_id: &str) -> Result<Self, PersistentSessionError> {
        if std::fs::symlink_metadata(db_path).is_err() {
            // Crash-safe atomic initialization (BUG-SIGKILL-01): stage schema + bound
            // `tenant_meta.tenant_id` in a hidden 0600 sibling file, checkpoint out of WAL,
            // fsync, and atomically rename into place. A SIGKILL at any microsecond can never
            // leave an unbound `tenant-*.sqlite` that permanently bricks gateway startup.
            let parent = db_path.parent().ok_or_else(|| {
                PersistentSessionError::Store(format!(
                    "tenant sqlite path `{}` has no parent directory",
                    db_path.display()
                ))
            })?;
            let tmp_path = parent.join(format!(
                ".tmp-init-{}-{}.sqlite",
                std::process::id(),
                Uuid::new_v4()
            ));
            let cleanup_tmp = |p: &Path| {
                let _ = std::fs::remove_file(p);
                let _ = std::fs::remove_file(format!("{}-wal", p.display()));
                let _ = std::fs::remove_file(format!("{}-shm", p.display()));
            };
            let stage_result = (|| -> Result<(), PersistentSessionError> {
                prepare_private_sqlite_file(&tmp_path, true)?;
                {
                    let conn = open_hardened_connection(&tmp_path)?;
                    init_schema(&conn)?;
                    let bound = read_or_bind_tenant_meta(&conn, tenant_id)?;
                    if bound != tenant_id {
                        return Err(PersistentSessionError::Store(format!(
                            "staged tenant store bound to `{bound}`, expected `{tenant_id}`"
                        )));
                    }
                    conn.execute_batch(
                        "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;",
                    )
                    .map_err(|e| {
                        PersistentSessionError::Store(format!(
                            "checkpoint staged tenant store: {e}"
                        ))
                    })?;
                }
                if let Ok(file) = std::fs::File::open(&tmp_path) {
                    let _ = file.sync_all();
                }
                let _ = std::fs::remove_file(format!("{}-wal", tmp_path.display()));
                let _ = std::fs::remove_file(format!("{}-shm", tmp_path.display()));
                std::fs::rename(&tmp_path, db_path).map_err(|e| {
                    PersistentSessionError::Store(format!(
                        "atomically publish tenant store `{}`: {e}",
                        db_path.display()
                    ))
                })?;
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
                Ok(())
            })();
            if let Err(err) = stage_result {
                cleanup_tmp(&tmp_path);
                return Err(err);
            }
        }

        prepare_private_sqlite_file(db_path, false)?;
        let conn = open_hardened_connection(db_path)?;
        init_schema(&conn)?;

        let bound_tenant = read_or_bind_tenant_meta(&conn, tenant_id)?;
        if bound_tenant != tenant_id {
            return Err(PersistentSessionError::Store(format!(
                "tenant store `{}` is bound to `{bound_tenant}`, refusing open for `{tenant_id}`",
                db_path.display()
            )));
        }

        let store = Self {
            tenant_id: bound_tenant,
            db_path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        };
        store.verify_integrity_and_audit_chain()?;
        Ok(store)
    }

    fn open_existing(db_path: &Path) -> Result<Self, PersistentSessionError> {
        prepare_private_sqlite_file(db_path, false)?;
        let conn = open_hardened_connection(db_path)?;
        init_schema(&conn)?;

        let bound_tenant: String = conn
            .query_row(
                "SELECT value FROM tenant_meta WHERE key = 'tenant_id'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| PersistentSessionError::Store(format!("read tenant_meta: {e}")))?
            .ok_or_else(|| {
                PersistentSessionError::Store(format!(
                    "existing tenant store `{}` missing bound tenant_meta.tenant_id",
                    db_path.display()
                ))
            })?;
        validate_identifier("tenant_id", &bound_tenant, 128)?;

        let store = Self {
            tenant_id: bound_tenant,
            db_path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        };
        store.verify_integrity_and_audit_chain()?;
        Ok(store)
    }

    fn reserve_and_insert(
        &self,
        rec: &PersistentSessionRecordV1,
        quota: PersistentSessionQuotaV1,
    ) -> Result<(), PersistentSessionError> {
        if rec.tenant_id != self.tenant_id {
            return Err(PersistentSessionError::Store(
                "tenant mismatch on reserve_and_insert".into(),
            ));
        }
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
                params![&self.tenant_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| PersistentSessionError::Store(format!("quota query: {e}")))?;

        if active_count as u64 >= u64::from(quota.max_active_sessions) {
            return Err(PersistentSessionError::QuotaExceeded(format!(
                "max_active_sessions ({}) reached for tenant `{}`",
                quota.max_active_sessions, self.tenant_id
            )));
        }
        if (used_mem as u64).saturating_add(rec.hardening.memory_mb) > quota.max_total_memory_mb {
            return Err(PersistentSessionError::QuotaExceeded(format!(
                "max_total_memory_mb ({}) exceeded for tenant `{}`",
                quota.max_total_memory_mb, self.tenant_id
            )));
        }
        if (used_cpus as u64).saturating_add(u64::from(rec.hardening.cpus_millicores))
            > u64::from(quota.max_total_cpus_millicores)
        {
            return Err(PersistentSessionError::QuotaExceeded(format!(
                "max_total_cpus_millicores ({}) exceeded for tenant `{}`",
                quota.max_total_cpus_millicores, self.tenant_id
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
            &self.tenant_id,
            &rec.owner_principal_id,
            "create_requested",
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

    fn get_session(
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
             FROM persistent_sessions WHERE session_id = ?1 AND tenant_id = ?2",
            params![session_id.to_string(), &self.tenant_id],
            row_to_record,
        )
        .optional()
        .map_err(|e| PersistentSessionError::Store(format!("get session: {e}")))?
        .transpose()
    }

    fn list_sessions(&self) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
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
                 FROM persistent_sessions WHERE tenant_id = ?1
                 ORDER BY created_at_ms DESC, session_id DESC",
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![&self.tenant_id], row_to_record)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| PersistentSessionError::Store(e.to_string()))??);
        }
        Ok(out)
    }

    fn list_sessions_page(
        &self,
        req: &PersistentSessionPageRequestV2,
    ) -> Result<PersistentSessionPagesSnapshotV2, PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| PersistentSessionError::Store(format!("begin page read tx: {e}")))?;

        let active = if req.active_limit > 0 {
            query_sqlite_segment(
                &tx,
                &self.tenant_id,
                true,
                req.owner_filter.as_deref(),
                req.active_after,
                req.active_limit.min(PERSISTENT_SESSIONS_MAX_PAGE_ITEMS),
            )?
        } else {
            PersistentSessionSegmentSliceV2::default()
        };

        let history = if req.history_limit > 0 {
            query_sqlite_segment(
                &tx,
                &self.tenant_id,
                false,
                req.owner_filter.as_deref(),
                req.history_after,
                req.history_limit.min(PERSISTENT_SESSIONS_MAX_PAGE_ITEMS),
            )?
        } else {
            PersistentSessionSegmentSliceV2::default()
        };

        Ok(PersistentSessionPagesSnapshotV2 { active, history })
    }

    fn list_active(&self) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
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
            .query_map(params![&self.tenant_id], row_to_record)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| PersistentSessionError::Store(e.to_string()))??);
        }
        Ok(out)
    }

    fn record_exec_requested(
        &self,
        session_id: Uuid,
        actor_id: &str,
        program: &str,
        workdir: &str,
        now_ms: i64,
    ) -> Result<u64, PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let prev_count: i64 = tx
            .query_row(
                "SELECT exec_count FROM persistent_sessions WHERE session_id = ?1 AND tenant_id = ?2",
                params![session_id.to_string(), &self.tenant_id],
                |r| r.get(0),
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let next_count = prev_count.saturating_add(1);
        tx.execute(
            "UPDATE persistent_sessions
             SET exec_count = ?1, last_activity_at_ms = MAX(last_activity_at_ms, ?2)
             WHERE session_id = ?3 AND tenant_id = ?4",
            params![next_count, now_ms, session_id.to_string(), &self.tenant_id],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let safe_prog: String = program.chars().take(64).collect();
        let safe_workdir: String = workdir.chars().take(128).collect();
        append_audit_in_tx(
            &tx,
            Some(session_id),
            &self.tenant_id,
            actor_id,
            "exec_requested",
            &format!("seq={next_count} program={safe_prog} workdir={safe_workdir}"),
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(next_count as u64)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_exec_completed(
        &self,
        session_id: Uuid,
        actor_id: &str,
        exec_seq: u64,
        program: &str,
        exit_code: i32,
        duration_ms: u64,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        tx.execute(
            "UPDATE persistent_sessions
             SET last_activity_at_ms = MAX(last_activity_at_ms, ?1)
             WHERE session_id = ?2 AND tenant_id = ?3",
            params![now_ms, session_id.to_string(), &self.tenant_id],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let safe_prog: String = program.chars().take(64).collect();
        append_audit_in_tx(
            &tx,
            Some(session_id),
            &self.tenant_id,
            actor_id,
            "exec_completed",
            &format!(
                "seq={exec_seq} program={safe_prog} exit_code={exit_code} duration_ms={duration_ms}"
            ),
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    fn record_checkpoint_requested(
        &self,
        session_id: Uuid,
        actor_id: &str,
        checkpoint_id: Uuid,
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
            &tx,
            Some(session_id),
            &self.tenant_id,
            actor_id,
            "checkpoint_requested",
            &format!("checkpoint_id={checkpoint_id}"),
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    fn record_checkpoint_completed(
        &self,
        ckpt: &PersistentSessionCheckpointV1,
        actor_id: &str,
    ) -> Result<u64, PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let generation: i64 = tx
            .query_row(
                "UPDATE persistent_sessions
                 SET checkpoint_count = checkpoint_count + 1,
                     last_activity_at_ms = MAX(last_activity_at_ms, ?1)
                 WHERE session_id = ?2 AND tenant_id = ?3 AND checkpoint_count >= 0
                 RETURNING checkpoint_count",
                params![
                    ckpt.created_at_ms,
                    ckpt.session_id.to_string(),
                    &self.tenant_id,
                ],
                |row| row.get(0),
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        tx.execute(
            "INSERT INTO persistent_session_checkpoints (
                checkpoint_id, session_id, tenant_id, generation, archive_path, sha256, size_bytes, created_at_ms
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                ckpt.checkpoint_id.to_string(),
                ckpt.session_id.to_string(),
                &self.tenant_id,
                generation,
                &ckpt.archive_path,
                &ckpt.sha256,
                ckpt.size_bytes as i64,
                ckpt.created_at_ms,
            ],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        append_audit_in_tx(
            &tx,
            Some(ckpt.session_id),
            &self.tenant_id,
            actor_id,
            "checkpoint_completed",
            &format!(
                "checkpoint_id={} gen={generation} sha256={} bytes={}",
                ckpt.checkpoint_id, ckpt.sha256, ckpt.size_bytes
            ),
            ckpt.created_at_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(generation as u64)
    }

    fn current_state(
        &self,
        tx: &rusqlite::Transaction<'_>,
        session_id: Uuid,
    ) -> Result<PersistentSessionStateV1, PersistentSessionError> {
        let state: String = tx
            .query_row(
                "SELECT state FROM persistent_sessions WHERE session_id = ?1 AND tenant_id = ?2",
                params![session_id.to_string(), &self.tenant_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        PersistentSessionStateV1::parse(&state)
    }

    fn transition_active_state(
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
        let changed = tx
            .execute(
                "UPDATE persistent_sessions
                 SET state = ?1, last_activity_at_ms = MAX(last_activity_at_ms, ?2)
                 WHERE session_id = ?3 AND tenant_id = ?4 AND state IN ('running', 'detached')",
                params![
                    new_state.as_str(),
                    now_ms,
                    session_id.to_string(),
                    &self.tenant_id
                ],
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        if changed == 0 {
            // A stop can commit while the caller is checking the runtime.
            return Err(PersistentSessionError::InvalidState {
                from: self.current_state(&tx, session_id)?.as_str(),
                operation: match new_state {
                    PersistentSessionStateV1::Running => "attach",
                    PersistentSessionStateV1::Detached => "detach",
                    _ => "transition",
                },
            });
        }
        append_audit_in_tx(
            &tx,
            Some(session_id),
            &self.tenant_id,
            actor_id,
            event_kind,
            new_state.as_str(),
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    fn mark_terminated(
        &self,
        session_id: Uuid,
        terminal_state: PersistentSessionStateV1,
        reason: &str,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<bool, PersistentSessionError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        // An overlapping stop or reaper may already have finalized this session.
        if matches!(
            terminal_state,
            PersistentSessionStateV1::Stopped | PersistentSessionStateV1::Expired
        ) && !self.current_state(&tx, session_id)?.is_active()
        {
            return Ok(false);
        }
        let safe_reason: String = reason.chars().take(256).collect();
        tx.execute(
            "UPDATE persistent_sessions
             SET state = ?1, termination_reason = ?2, terminated_at_ms = ?3
             WHERE session_id = ?4 AND tenant_id = ?5",
            params![
                terminal_state.as_str(),
                &safe_reason,
                now_ms,
                session_id.to_string(),
                &self.tenant_id,
            ],
        )
        .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        append_audit_in_tx(
            &tx,
            Some(session_id),
            &self.tenant_id,
            actor_id,
            terminal_state.as_str(),
            &safe_reason,
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(true)
    }

    fn append_audit(
        &self,
        session_id: Option<Uuid>,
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
            &tx,
            session_id,
            &self.tenant_id,
            actor_id,
            event_kind,
            detail,
            now_ms,
        )?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        Ok(())
    }

    fn record_durable_revocation(
        &self,
        record: &KillSwitchRecord,
    ) -> Result<(), PersistentSessionError> {
        let (scope_kind, scope_a, scope_b, scope_c) = encode_scope(&record.scope);
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO persistent_session_revocations (
                revocation_id, tenant_id, scope_kind, scope_a, scope_b, scope_c,
                reason, actor_id, revoked_at_ms
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                &record.revocation_id,
                &self.tenant_id,
                scope_kind,
                scope_a,
                scope_b,
                scope_c,
                &record.reason,
                &record.actor_id,
                record.revoked_at_ms,
            ],
        )
        .map_err(|e| PersistentSessionError::Store(format!("insert revocation: {e}")))?;
        tx.commit()
            .map_err(|e| PersistentSessionError::Store(format!("commit revocation: {e}")))?;
        Ok(())
    }

    fn list_durable_revocations(&self) -> Result<Vec<KillSwitchRecord>, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT revocation_id, tenant_id, scope_kind, scope_a, scope_b, scope_c,
                        reason, actor_id, revoked_at_ms
                 FROM persistent_session_revocations
                 WHERE tenant_id = ?1
                 ORDER BY revoked_at_ms ASC",
            )
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![&self.tenant_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })
            .map_err(|e| PersistentSessionError::Store(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (revocation_id, tenant_id, scope_kind, a, b, c, reason, actor_id, revoked_at_ms) =
                row.map_err(|e| PersistentSessionError::Store(e.to_string()))?;
            let scope = decode_scope(&tenant_id, &scope_kind, &a, &b, &c)?;
            out.push(KillSwitchRecord {
                revocation_id,
                scope,
                reason,
                actor_id,
                revoked_at_ms,
            });
        }
        Ok(out)
    }

    fn list_audit_events(
        &self,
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
            .query_map(params![&self.tenant_id], |r| {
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

    fn verify_integrity_and_audit_chain(&self) -> Result<usize, PersistentSessionError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PersistentSessionError::Store("lock poisoned".into()))?;
        run_sqlite_integrity_check(&conn)?;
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
            if tenant_id != self.tenant_id {
                return Err(PersistentSessionError::Store(format!(
                    "foreign tenant `{tenant_id}` found inside isolated store for `{}` at seq {seq}",
                    self.tenant_id
                )));
            }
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

#[cfg(unix)]
fn prepare_private_sqlite_file(
    db_path: &Path,
    allow_create: bool,
) -> Result<(), PersistentSessionError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if let Ok(meta) = std::fs::symlink_metadata(db_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PersistentSessionError::Store(format!(
                "tenant sqlite path `{}` must be a regular file (not a symlink)",
                db_path.display()
            )));
        }
        if meta.nlink() != 1 {
            return Err(PersistentSessionError::Store(format!(
                "tenant sqlite path `{}` must not be hard-linked",
                db_path.display()
            )));
        }
        // SAFETY: libc::geteuid() has no preconditions and is always safe to call.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(PersistentSessionError::Store(format!(
                "tenant sqlite path `{}` is owned by uid {}, refusing open as uid {euid}",
                db_path.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(PersistentSessionError::Store(format!(
                "tenant sqlite path `{}` has overly permissive mode {:04o} (expected 0600)",
                db_path.display(),
                mode
            )));
        }
    } else if allow_create {
        // Atomically create the SQLite file with strict mode 0600 and O_NOFOLLOW before
        // rusqlite opens it (eliminating any 0644 -> chmod TOCTOU window).
        let _file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(db_path)
            .map_err(|e| {
                PersistentSessionError::Store(format!(
                    "atomic 0600 create `{}`: {e}",
                    db_path.display()
                ))
            })?;
    } else {
        return Err(PersistentSessionError::Store(format!(
            "tenant sqlite store `{}` does not exist",
            db_path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_private_sqlite_file(
    db_path: &Path,
    allow_create: bool,
) -> Result<(), PersistentSessionError> {
    if !allow_create && !db_path.is_file() {
        return Err(PersistentSessionError::Store(format!(
            "tenant sqlite store `{}` does not exist",
            db_path.display()
        )));
    }
    Ok(())
}

fn open_hardened_connection(db_path: &Path) -> Result<Connection, PersistentSessionError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db_path, flags)
        .map_err(|e| PersistentSessionError::Store(format!("open sqlite: {e}")))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| PersistentSessionError::Store(format!("busy_timeout: {e}")))?;
    // Enforce trusted_schema = OFF FIRST before any DDL or query runs.
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| PersistentSessionError::Store(format!("sqlite hardening pragmas: {e}")))?;
    run_sqlite_integrity_check(&conn)?;
    Ok(conn)
}

fn run_sqlite_integrity_check(conn: &Connection) -> Result<(), PersistentSessionError> {
    let mut stmt = conn
        .prepare("PRAGMA integrity_check")
        .map_err(|e| PersistentSessionError::Store(format!("prepare integrity_check: {e}")))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| PersistentSessionError::Store(format!("query integrity_check: {e}")))?;
    let mut messages = Vec::new();
    for item in rows {
        messages.push(
            item.map_err(|e| PersistentSessionError::Store(format!("read integrity_check: {e}")))?,
        );
    }
    if messages.len() != 1 || messages[0] != "ok" {
        return Err(PersistentSessionError::Store(format!(
            "sqlite PRAGMA integrity_check failed: {}",
            messages.join("; ")
        )));
    }
    Ok(())
}

fn init_schema(conn: &Connection) -> Result<(), PersistentSessionError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS tenant_meta (
            key TEXT PRIMARY KEY NOT NULL,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS persistent_sessions (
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
        CREATE INDEX IF NOT EXISTS idx_ps_tenant_created_id
            ON persistent_sessions(tenant_id, created_at_ms DESC, session_id DESC);
        CREATE INDEX IF NOT EXISTS idx_ps_tenant_state_created_id
            ON persistent_sessions(tenant_id, state, created_at_ms DESC, session_id DESC);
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
        );
        CREATE TABLE IF NOT EXISTS persistent_session_revocations (
            revocation_id TEXT PRIMARY KEY NOT NULL,
            tenant_id TEXT NOT NULL,
            scope_kind TEXT NOT NULL,
            scope_a TEXT NOT NULL,
            scope_b TEXT NOT NULL,
            scope_c TEXT NOT NULL,
            reason TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            revoked_at_ms INTEGER NOT NULL
        );",
    )
    .map_err(|e| PersistentSessionError::Store(format!("init schema: {e}")))?;
    Ok(())
}

#[cfg(test)]
fn in_memory_session() -> (TenantPersistentSessionStore, Uuid) {
    let conn = Connection::open_in_memory().unwrap();
    init_schema(&conn).unwrap();
    let id = Uuid::new_v4();
    conn.execute(
        "INSERT INTO persistent_sessions (
            session_id, tenant_id, owner_principal_id, image_ref, container_name, workspace_volume,
            state, hardening_json, egress_json, memory_mb, cpus_millicores, created_at_ms,
            last_activity_at_ms, expires_at_ms, idle_timeout_secs
        ) VALUES (?1, 'a', 'alice', 'image', 'container', 'volume', 'running',
                  '{}', '{}', 512, 1000, 1000, 1000, 300000, 60)",
        [id.to_string()],
    )
    .unwrap();
    let store = TenantPersistentSessionStore {
        tenant_id: "a".into(),
        db_path: PathBuf::new(),
        conn: Mutex::new(conn),
    };
    (store, id)
}

#[test]
fn overlapping_checkpoints_preserve_each_completed_generation() {
    let (store, session_id) = in_memory_session();
    let checkpoint = |generation, created_at_ms| {
        let checkpoint_id = Uuid::new_v4();
        PersistentSessionCheckpointV1 {
            checkpoint_id,
            session_id,
            tenant_id: "a".into(),
            generation,
            archive_path: format!("ckpt-{checkpoint_id}.tar.gz"),
            sha256: format!("sha256:{}", "a".repeat(64)),
            size_bytes: 10,
            created_at_ms,
        }
    };
    let finish = |c: &PersistentSessionCheckpointV1| store.record_checkpoint_completed(c, "alice");
    let slow = checkpoint(1, 2000);
    let fast = checkpoint(1, 3000);
    let next = checkpoint(2, 4000);
    let request = |c: &PersistentSessionCheckpointV1| {
        store
            .record_checkpoint_requested(session_id, "alice", c.checkpoint_id, c.created_at_ms)
            .unwrap();
    };
    request(&slow);
    request(&fast);
    assert_eq!(finish(&fast).unwrap(), 1);
    request(&next);
    assert_eq!(finish(&next).unwrap(), 2);
    assert_eq!(finish(&slow).unwrap(), 3);
    assert!(finish(&slow).is_err());
    assert_eq!(store.verify_integrity_and_audit_chain().unwrap(), 6);
    let conn = store.conn.lock().unwrap();
    let totals: (i64, i64, i64) = conn
        .query_row(
            "SELECT checkpoint_count, (SELECT count(*) FROM persistent_session_checkpoints),
             (SELECT count(DISTINCT generation) FROM persistent_session_checkpoints)
             FROM persistent_sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(totals, (3, 3, 3));
}

#[test]
fn late_exec_completion_preserves_newer_session_activity() {
    let (store, id) = in_memory_session();
    let first = store
        .record_exec_requested(id, "alice", "one", "/", 2000)
        .unwrap();
    store
        .record_exec_requested(id, "alice", "two", "/", 30000)
        .unwrap();
    store
        .record_exec_completed(id, "alice", first, "one", 0, 31000, 2000)
        .unwrap();
    let last = || {
        store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT last_activity_at_ms FROM persistent_sessions",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(last(), 30000);
    store
        .record_exec_requested(id, "alice", "three", "/", 35000)
        .unwrap();
    assert_eq!(last(), 35000);
}

fn read_or_bind_tenant_meta(
    conn: &Connection,
    tenant_id: &str,
) -> Result<String, PersistentSessionError> {
    if let Some(existing) = conn
        .query_row(
            "SELECT value FROM tenant_meta WHERE key = 'tenant_id'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| PersistentSessionError::Store(format!("read tenant_meta: {e}")))?
    {
        return Ok(existing);
    }
    conn.execute(
        "INSERT OR IGNORE INTO tenant_meta (key, value) VALUES ('tenant_id', ?1)",
        params![tenant_id],
    )
    .map_err(|e| PersistentSessionError::Store(format!("bind tenant_meta: {e}")))?;
    conn.query_row(
        "SELECT value FROM tenant_meta WHERE key = 'tenant_id'",
        [],
        |r| r.get::<_, String>(0),
    )
    .map_err(|e| PersistentSessionError::Store(format!("re-read tenant_meta: {e}")))
}

fn encode_scope(scope: &KillSwitchScope) -> (&'static str, String, String, String) {
    match scope {
        KillSwitchScope::Tenant { .. } => ("tenant", String::new(), String::new(), String::new()),
        KillSwitchScope::Mission { mission_id, .. } => (
            "mission",
            mission_id.to_string(),
            String::new(),
            String::new(),
        ),
        KillSwitchScope::DataWorkspace {
            data_workspace_id, ..
        } => (
            "data_workspace",
            data_workspace_id.to_string(),
            String::new(),
            String::new(),
        ),
        KillSwitchScope::Subject {
            subject_kind,
            subject_key,
            ..
        } => (
            "subject",
            subject_kind.clone(),
            subject_key.clone(),
            String::new(),
        ),
        KillSwitchScope::ProjectSubject {
            project_id,
            subject_kind,
            subject_key,
            ..
        } => (
            "project_subject",
            project_id.clone(),
            subject_kind.clone(),
            subject_key.clone(),
        ),
        KillSwitchScope::WorkerEgress {
            session_id,
            worker_id,
            ..
        } => (
            "worker_egress",
            session_id.clone(),
            worker_id.clone(),
            String::new(),
        ),
    }
}

fn decode_scope(
    tenant_id: &str,
    scope_kind: &str,
    a: &str,
    b: &str,
    c: &str,
) -> Result<KillSwitchScope, PersistentSessionError> {
    match scope_kind {
        "tenant" => Ok(KillSwitchScope::Tenant {
            tenant_id: tenant_id.to_owned(),
        }),
        "mission" => {
            let mission_id = Uuid::parse_str(a).map_err(|e| {
                PersistentSessionError::Store(format!("corrupt revocation mission_id: {e}"))
            })?;
            Ok(KillSwitchScope::Mission {
                tenant_id: tenant_id.to_owned(),
                mission_id,
            })
        }
        "data_workspace" => {
            let data_workspace_id = Uuid::parse_str(a).map_err(|e| {
                PersistentSessionError::Store(format!("corrupt revocation data_workspace_id: {e}"))
            })?;
            Ok(KillSwitchScope::DataWorkspace {
                tenant_id: tenant_id.to_owned(),
                data_workspace_id,
            })
        }
        "subject" => Ok(KillSwitchScope::Subject {
            tenant_id: tenant_id.to_owned(),
            subject_kind: a.to_owned(),
            subject_key: b.to_owned(),
        }),
        "project_subject" => Ok(KillSwitchScope::ProjectSubject {
            tenant_id: tenant_id.to_owned(),
            project_id: a.to_owned(),
            subject_kind: b.to_owned(),
            subject_key: c.to_owned(),
        }),
        "worker_egress" => Ok(KillSwitchScope::WorkerEgress {
            tenant_id: tenant_id.to_owned(),
            session_id: a.to_owned(),
            worker_id: b.to_owned(),
        }),
        other => Err(PersistentSessionError::Store(format!(
            "unknown revocation scope_kind `{other}`"
        ))),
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

fn query_sqlite_segment(
    tx: &rusqlite::Transaction<'_>,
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
    let fetch_limit = (limit + 1) as i64;
    let after_ts = after.map(|k| k.created_at_ms);
    let after_sid = after.map(|k| k.session_id.to_string());
    let sql = format!(
        "SELECT session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                container_name, workspace_volume, state, hardening_json, egress_json,
                created_at_ms, last_activity_at_ms, expires_at_ms, idle_timeout_secs,
                exec_count, checkpoint_count, termination_reason, terminated_at_ms
         FROM persistent_sessions
         WHERE tenant_id = ?1
           AND {state_clause}
           AND (?2 IS NULL OR owner_principal_id = ?2)
           AND (?3 IS NULL OR created_at_ms < ?3 OR (created_at_ms = ?3 AND session_id < ?4))
         ORDER BY created_at_ms DESC, session_id DESC
         LIMIT ?5"
    );
    let mut stmt = tx
        .prepare(&sql)
        .map_err(|e| PersistentSessionError::Store(format!("prepare page segment: {e}")))?;
    let rows = stmt
        .query_map(
            params![tenant_id, owner_filter, after_ts, after_sid, fetch_limit],
            row_to_record,
        )
        .map_err(|e| PersistentSessionError::Store(format!("query page segment: {e}")))?;
    let mut items = Vec::with_capacity(limit);
    let mut has_more = false;
    for row in rows {
        let rec = row.map_err(|e| PersistentSessionError::Store(e.to_string()))??;
        if items.len() == limit {
            has_more = true;
            break;
        }
        items.push(rec);
    }
    Ok(PersistentSessionSegmentSliceV2 { items, has_more })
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

#[cfg(test)]
mod crash_recovery_tests {
    use super::*;
    use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
    use tempfile::TempDir;

    #[test]
    fn atomic_stage_and_publish_survives_aborted_tmp_files_and_binds_tenant_meta_durably() {
        let dir = TempDir::new().unwrap();
        let store = PersistentSessionStore::open(dir.path()).unwrap();

        // Simulate an interrupted SIGKILL leaving behind a half-written staging file
        let orphan_tmp = dir.path().join("tenants/.tmp-init-99999-aborted.sqlite");
        std::fs::write(&orphan_tmp, b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&orphan_tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Re-opening must ignore orphan staging files and never brick startup
        let reopened_before = PersistentSessionStore::open(dir.path()).unwrap();
        assert!(
            reopened_before
                .list_all_durable_revocations()
                .unwrap()
                .is_empty()
        );

        // Creating a real tenant store must publish an immediately-bound tenant_meta.tenant_id
        let ks = KillSwitchRecord {
            revocation_id: "rev-sigkill-proof".into(),
            scope: KillSwitchScope::Tenant {
                tenant_id: "tenant-sigkill-proof".into(),
            },
            reason: "sigkill_crash_safety".into(),
            actor_id: "operator".into(),
            revoked_at_ms: 1_700_000_000_000,
        };
        store.record_durable_revocation(&ks).unwrap();
        drop(store);

        // Even if the WAL sidecars were never created or discarded after a cold SIGKILL,
        // the published tenant-*.sqlite file must open cleanly and retain tenant_meta.tenant_id.
        let db_path = dir
            .path()
            .join("tenants")
            .join(PersistentSessionStore::tenant_db_filename(
                "tenant-sigkill-proof",
            ));
        assert!(db_path.is_file());
        let reopened = PersistentSessionStore::open(dir.path()).unwrap();
        let revs = reopened
            .list_durable_revocations_for_tenant("tenant-sigkill-proof")
            .unwrap();
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0].revocation_id, "rev-sigkill-proof");
    }
}
