//! Dedicated Mode 2 companion SQLite store (`aifm_control.sqlite`).
//!
//! Strictly isolated from Store15/16: opened privately via `control_fs`
//! (`0700` directory, `0600` regular single-link file, `O_NOFOLLOW`),
//! configured with `WAL`, `synchronous=FULL`, `foreign_keys=ON`,
//! `trusted_schema=OFF`, `user_version=1`, and a hash-chained append-only
//! `aifm_audit_events` log whose payloads are passed through `Redactor`.
use crate::{
    aifm::model::{
        AifmErrorCodeV1, MISSION_OBSERVATION_V1, MissionMutationRequestV1, MissionObservationV1,
        MissionOperationRequestV1, MissionOperationStateV1, POLICY_ACTIVATION_OBSERVATION_V1,
        POLICY_REVISION_OBSERVATION_V1, PolicyActivationObservationV1, PolicyActivationRequestV1,
        PolicyRevisionObservationV1, PutPolicyRevisionRequestV1, WorkloadIdentityV1,
    },
    control_fs,
    redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fmt,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};
use uuid::Uuid;

const AIFM_DB_FILENAME: &str = "aifm_control.sqlite";
const AIFM_SCHEMA_VERSION: i64 = 1;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const POLICY_SCHEMA: &str = r#"
CREATE TABLE aifm_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    active_policy_revision INTEGER NOT NULL,
    active_policy_generation INTEGER NOT NULL,
    active_policy_sha256 TEXT NOT NULL,
    active_policy_json TEXT NOT NULL,
    active_policy_source TEXT NOT NULL,
    activated_at INTEGER NOT NULL,
    audit_head_seq INTEGER NOT NULL DEFAULT 0,
    audit_head_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
);

CREATE TABLE policy_revisions (
    installation_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    operation_id TEXT NOT NULL UNIQUE,
    content_sha256 TEXT NOT NULL,
    content_json TEXT NOT NULL,
    profile TEXT NOT NULL,
    administrator_id TEXT NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (installation_id, revision)
);

CREATE TABLE policy_activations (
    operation_id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    expected_generation INTEGER NOT NULL,
    resulting_generation INTEGER NOT NULL,
    administrator_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    activated_at INTEGER NOT NULL,
    audit_seq INTEGER NOT NULL DEFAULT 0
);
"#;

const MISSION_OPERATIONS_SCHEMA: &str = r#"
CREATE TABLE mission_operations (
    operation_id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    mission_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    admission_id TEXT NOT NULL UNIQUE,
    request_sha256 TEXT NOT NULL,
    request_json TEXT NOT NULL,
    state TEXT NOT NULL,
    accepted INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    policy_generation INTEGER NOT NULL,
    cluster_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    job_name TEXT NOT NULL,
    job_uid TEXT,
    job_resource_version TEXT,
    pod_name TEXT,
    pod_uid TEXT,
    pod_replacement_detected INTEGER NOT NULL DEFAULT 0,
    identity_json TEXT,
    last_request_id TEXT NOT NULL,
    last_request_action TEXT NOT NULL,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    remove_requested INTEGER NOT NULL DEFAULT 0,
    delete_accepted INTEGER NOT NULL DEFAULT 0,
    terminal INTEGER NOT NULL DEFAULT 0,
    terminal_reason TEXT,
    resources_absent INTEGER NOT NULL DEFAULT 0,
    cleanup_confirmed INTEGER NOT NULL DEFAULT 0,
    revocation_reason TEXT,
    revoked_at INTEGER,
    quota_held INTEGER NOT NULL DEFAULT 0,
    audit_seq INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    UNIQUE (mission_id, attempt_id)
);

CREATE INDEX idx_mission_operations_mission
    ON mission_operations (mission_id, installation_id, tenant_id, created_at DESC);
"#;

const HISTORY_SCHEMA: &str = r#"
CREATE TABLE mission_admissions (
    admission_id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    pod_uid TEXT NOT NULL,
    pod_name TEXT NOT NULL,
    identity_json TEXT NOT NULL,
    active INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER,
    revocation_reason TEXT
);

CREATE INDEX idx_mission_admissions_mission ON mission_admissions (mission_id, active);

CREATE TABLE mission_mutations (
    request_id TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL,
    action TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    recorded_at INTEGER NOT NULL
);

CREATE TABLE aifm_audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    occurred_at INTEGER NOT NULL,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AifmStoreError {
    Conflict(String),
    NotFound,
    QuotaExceeded,
    Unavailable(String),
}

impl AifmStoreError {
    pub fn error_code(&self) -> AifmErrorCodeV1 {
        match self {
            Self::Conflict(_) => AifmErrorCodeV1::Conflict,
            Self::NotFound => AifmErrorCodeV1::NotFound,
            Self::QuotaExceeded => AifmErrorCodeV1::QuotaExceeded,
            Self::Unavailable(_) => AifmErrorCodeV1::ServiceUnavailable,
        }
    }
}

impl fmt::Display for AifmStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::NotFound => f.write_str("not found"),
            Self::QuotaExceeded => f.write_str("quota exceeded"),
            Self::Unavailable(msg) => write!(f, "store unavailable: {msg}"),
        }
    }
}

impl std::error::Error for AifmStoreError {}

#[derive(Clone, Debug)]
pub struct ActivePolicyRecord {
    pub revision: u64,
    pub generation: u64,
    pub content_sha256: String,
    pub content_json: String,
    pub source: String,
    pub activated_at: i64,
}

#[derive(Clone, Debug)]
pub enum PutPolicyRevisionOutcome {
    Created(PolicyRevisionObservationV1),
    Replayed(PolicyRevisionObservationV1),
}

#[derive(Clone, Debug)]
pub enum ActivatePolicyOutcome {
    Activated {
        observation: PolicyActivationObservationV1,
        policy_json: String,
    },
    Replayed {
        observation: PolicyActivationObservationV1,
    },
}

#[derive(Clone, Debug)]
pub struct MissionOperationRow {
    pub operation_id: Uuid,
    pub installation_id: Uuid,
    pub tenant_id: Uuid,
    pub mission_id: Uuid,
    pub admission_id: Uuid,
    pub request_sha256: String,
    pub request: MissionOperationRequestV1,
    pub state: MissionOperationStateV1,
    pub accepted: bool,
    pub generation: u64,
    pub policy_generation: u64,
    pub cluster_id: String,
    pub namespace: String,
    pub job_name: String,
    pub job_uid: Option<String>,
    pub job_resource_version: Option<String>,
    pub pod_name: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_replacement_detected: bool,
    pub identity: Option<WorkloadIdentityV1>,
    pub last_request_id: Uuid,
    pub last_request_action: String,
    pub cancel_requested: bool,
    pub remove_requested: bool,
    pub delete_accepted: bool,
    pub terminal: bool,
    pub terminal_reason: Option<String>,
    pub resources_absent: bool,
    pub cleanup_confirmed: bool,
    pub revocation_reason: Option<String>,
    pub revoked_at: Option<i64>,
    pub quota_held: bool,
    pub created_at: i64,
    pub observed_at: i64,
    pub expires_at: i64,
}

impl MissionOperationRow {
    pub fn to_observation(&self, observed_at: i64) -> MissionObservationV1 {
        MissionObservationV1 {
            schema_version: MISSION_OBSERVATION_V1.into(),
            operation_id: self.operation_id,
            admission_id: self.admission_id,
            accepted: self.accepted,
            state: self.state,
            generation: self.generation,
            policy_generation: self.policy_generation,
            cluster_id: self.cluster_id.clone(),
            namespace: self.namespace.clone(),
            job_name: self.job_name.clone(),
            job_uid: self.job_uid.clone(),
            pod_name: self.pod_name.clone(),
            pod_uid: self.pod_uid.clone(),
            pod_replacement_detected: self.pod_replacement_detected,
            identity: self.identity.clone(),
            observed_at,
            mission: self.request.mission.clone(),
            tenant_id: self.tenant_id,
            installation_id: self.installation_id,
            workflow_digest: self.request.workflow_digest.clone(),
            profile: self.request.profile.clone(),
            source_commit: self.request.source_commit.clone(),
            last_request_id: self.last_request_id,
            last_request_action: self.last_request_action.clone(),
            terminal: self.terminal,
            terminal_reason: self.terminal_reason.clone(),
            resources_absent: self.resources_absent,
            cleanup_confirmed: self.cleanup_confirmed,
            revocation_reason: self.revocation_reason.clone(),
            revoked_at: self.revoked_at,
        }
    }
}

#[derive(Clone, Debug)]
pub enum ReserveMissionOutcome {
    Reserved(MissionOperationRow),
    Existing(MissionOperationRow),
}

#[derive(Clone, Debug)]
pub enum RecordMutationOutcome {
    Recorded(MissionOperationRow),
    Replayed(MissionOperationRow),
}

#[derive(Clone, Debug)]
pub struct ReconciledMissionUpdate {
    pub operation_id: Uuid,
    pub installation_id: Uuid,
    pub tenant_id: Uuid,
    pub actor_id: String,
    pub now_unix: i64,
    pub state: MissionOperationStateV1,
    pub accepted: bool,
    pub job_uid: Option<String>,
    pub job_resource_version: Option<String>,
    pub pod_name: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_replacement_detected: bool,
    pub identity: Option<WorkloadIdentityV1>,
    pub terminal: bool,
    pub terminal_reason: Option<String>,
    pub resources_absent: bool,
    pub cleanup_confirmed: bool,
    pub revocation_reason: Option<String>,
    pub revoked_at: Option<i64>,
    pub quota_held: bool,
    pub audit_kind: Option<String>,
    pub audit_payload: Value,
}

pub struct AifmStore {
    db: Mutex<Connection>,
    db_path: PathBuf,
    installation_id: Uuid,
    tenant_id: Uuid,
    redactor: Redactor,
    last_audit_seq: AtomicI64,
}

impl fmt::Debug for AifmStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AifmStore")
            .field("installation_id", &self.installation_id)
            .field("tenant_id", &self.tenant_id)
            .finish_non_exhaustive()
    }
}

impl AifmStore {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        state_dir: &Path,
        installation_id: Uuid,
        tenant_id: Uuid,
        initial_policy_json: &str,
        initial_policy_sha256: &str,
        initial_policy_source: &str,
        now_unix: i64,
        redactor: Redactor,
    ) -> Result<Self> {
        ensure!(
            !installation_id.is_nil() && !tenant_id.is_nil(),
            "AIFM store requires non-nil installation_id and tenant_id"
        );
        let db_path = prepare_private_db_path(state_dir)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut conn = Connection::open_with_flags(&db_path, flags)
            .context("open AIFM companion SQLite store")?;
        conn.busy_timeout(Duration::from_secs(5))
            .context("configure AIFM SQLite busy timeout")?;
        conn.execute_batch(
            "PRAGMA trusted_schema = OFF;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )
        .context("configure AIFM SQLite pragmas")?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("begin AIFM store open transaction")?;
        let user_version: i64 = tx
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .context("read AIFM SQLite user_version")?;
        let initial_audit_head_seq: i64 = match user_version {
            0 => {
                crate::policy::Policy::parse_strict_aifm(initial_policy_json.as_bytes()).map_err(
                    |reason| {
                        anyhow::anyhow!(
                            "initial Mode 2 policy violates strict AIFM parser/privilege ceiling: {reason}"
                        )
                    },
                )?;
                for schema in [POLICY_SCHEMA, MISSION_OPERATIONS_SCHEMA, HISTORY_SCHEMA] {
                    tx.execute_batch(schema)
                        .context("initialize AIFM companion SQLite schema")?;
                }
                tx.execute(
                    "INSERT INTO aifm_meta (
                        singleton, schema_version, installation_id, tenant_id,
                        active_policy_revision, active_policy_generation,
                        active_policy_sha256, active_policy_json,
                        active_policy_source, activated_at,
                        audit_head_seq, audit_head_hash
                    ) VALUES (1, ?1, ?2, ?3, 1, 1, ?4, ?5, ?6, ?7, 0, ?8)",
                    params![
                        AIFM_SCHEMA_VERSION,
                        installation_id.to_string(),
                        tenant_id.to_string(),
                        initial_policy_sha256,
                        initial_policy_json,
                        initial_policy_source,
                        now_unix,
                        GENESIS_HASH,
                    ],
                )
                .context("seed AIFM metadata row")?;
                tx.execute(
                    "INSERT INTO policy_revisions (
                        installation_id, revision, operation_id, content_sha256,
                        content_json, profile, administrator_id, stored_at
                    ) VALUES (?1, 1, ?2, ?3, ?4, 'bootstrap', ?5, ?6)",
                    params![
                        installation_id.to_string(),
                        Uuid::new_v4().to_string(),
                        initial_policy_sha256,
                        initial_policy_json,
                        installation_id.to_string(),
                        now_unix,
                    ],
                )
                .context("seed initial AIFM policy revision")?;
                let seq = append_audit_event_tx(
                    &tx,
                    &redactor,
                    installation_id,
                    tenant_id,
                    "system",
                    "installation.initialized",
                    &json!({
                        "policy_generation": 1,
                        "policy_revision": 1,
                        "content_sha256": initial_policy_sha256,
                        "source": initial_policy_source,
                    }),
                    now_unix,
                )?;
                tx.pragma_update(None, "user_version", AIFM_SCHEMA_VERSION)
                    .context("set AIFM SQLite user_version")?;
                seq
            }
            AIFM_SCHEMA_VERSION => {
                let (stored_inst, stored_tenant): (String, String) = tx
                    .query_row(
                        "SELECT installation_id, tenant_id FROM aifm_meta WHERE singleton = 1",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .context("read AIFM metadata binding")?;
                ensure!(
                    stored_inst == installation_id.to_string()
                        && stored_tenant == tenant_id.to_string(),
                    "AIFM companion SQLite store belongs to a different installation or tenant"
                );
                migrate_companion_columns_tx(&tx)
                    .context("migrate AIFM companion SQLite columns")?;
                let count =
                    verify_audit_chain_tx(&tx).context("verify AIFM audit hash chain on open")?;
                i64::try_from(count).unwrap_or(i64::MAX)
            }
            other => {
                anyhow::bail!("unsupported AIFM companion SQLite schema version {other}");
            }
        };
        tx.commit().context("commit AIFM store open transaction")?;

        Ok(Self {
            db: Mutex::new(conn),
            db_path,
            installation_id,
            tenant_id,
            redactor,
            last_audit_seq: AtomicI64::new(initial_audit_head_seq),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn record_audit_high_water(&self, seq: i64) {
        self.last_audit_seq.fetch_max(seq, Ordering::AcqRel);
    }

    pub fn verify_audit_chain(&self) -> Result<u64, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let count = verify_audit_chain_conn(&conn)
            .map_err(|e| AifmStoreError::Unavailable(format!("audit chain invalid: {e}")))?;
        let count_i64 = i64::try_from(count).unwrap_or(i64::MAX);
        let prev = self.last_audit_seq.load(Ordering::Acquire);
        if count_i64 < prev {
            return Err(AifmStoreError::Unavailable(format!(
                "audit head sequence regressed (observed={count_i64}, expected>={prev})"
            )));
        }
        self.record_audit_high_water(count_i64);
        Ok(count)
    }

    pub fn active_policy_meta(&self) -> Result<ActivePolicyRecord, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        conn.query_row(
            "SELECT active_policy_revision, active_policy_generation, active_policy_sha256,
                    active_policy_json, active_policy_source, activated_at
             FROM aifm_meta WHERE singleton = 1",
            [],
            |row| {
                Ok(ActivePolicyRecord {
                    revision: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    generation: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    content_sha256: row.get(2)?,
                    content_json: row.get(3)?,
                    source: row.get(4)?,
                    activated_at: row.get(5)?,
                })
            },
        )
        .map_err(|_| AifmStoreError::Unavailable("failed reading active policy metadata".into()))
    }

    pub fn get_policy_revision_content(
        &self,
        installation_id: Uuid,
        revision: u64,
    ) -> Result<Option<(String, String)>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        conn.query_row(
            "SELECT content_sha256, content_json FROM policy_revisions
             WHERE installation_id = ?1 AND revision = ?2",
            params![installation_id.to_string(), revision as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| AifmStoreError::Unavailable("read policy revision content failed".into()))
    }

    pub fn put_policy_revision(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        req: &PutPolicyRevisionRequestV1,
        decoded_policy_json: &str,
        now_unix: i64,
    ) -> Result<PutPolicyRevisionOutcome, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin transaction failed".into()))?;

        // Check if operation_id was already used for a DIFFERENT revision.
        let op_exists: Option<i64> = tx
            .query_row(
                "SELECT revision FROM policy_revisions WHERE operation_id = ?1",
                params![req.operation_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query policy operation failed".into()))?;
        if let Some(other_rev) = op_exists
            && other_rev != req.revision as i64
        {
            return Err(AifmStoreError::Conflict(
                "policy operation_id already used for another revision".into(),
            ));
        }

        let existing_rev: Option<(String, String, String, String, i64)> = tx
            .query_row(
                "SELECT operation_id, content_sha256, profile, administrator_id, stored_at
                 FROM policy_revisions WHERE installation_id = ?1 AND revision = ?2",
                params![installation_id.to_string(), req.revision as i64],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query policy revision failed".into()))?;

        if let Some((op_id, sha, profile, admin_id, _stored_at)) = existing_rev {
            // 11-016: Identical canonical SHA-256 on the same revision returns
            // 200 OK idempotently (replayed: true), even with a fresh operation_id.
            if sha == req.content_sha256 {
                let stored_op_id = Uuid::parse_str(&op_id)
                    .map_err(|_| AifmStoreError::Unavailable("corrupt operation_id".into()))?;
                let stored_admin_id = Uuid::parse_str(&admin_id)
                    .map_err(|_| AifmStoreError::Unavailable("corrupt administrator_id".into()))?;
                tx.commit()
                    .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
                return Ok(PutPolicyRevisionOutcome::Replayed(
                    PolicyRevisionObservationV1 {
                        schema_version: POLICY_REVISION_OBSERVATION_V1.into(),
                        operation_id: stored_op_id,
                        revision: req.revision,
                        content_sha256: sha,
                        administrator_id: stored_admin_id,
                        profile,
                        state: "stored".into(),
                        replayed: true,
                        observed_at: now_unix,
                    },
                ));
            }
            return Err(AifmStoreError::Conflict(
                "policy revision already stored with divergent content".into(),
            ));
        }

        tx.execute(
            "INSERT INTO policy_revisions (
                installation_id, revision, operation_id, content_sha256,
                content_json, profile, administrator_id, stored_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                installation_id.to_string(),
                req.revision as i64,
                req.operation_id.to_string(),
                req.content_sha256,
                decoded_policy_json,
                req.profile,
                req.administrator_id.to_string(),
                now_unix,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert policy revision failed".into()))?;

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "policy.revision.stored",
            &json!({
                "operation_id": req.operation_id,
                "revision": req.revision,
                "content_sha256": req.content_sha256,
                "profile": req.profile,
                "administrator_id": req.administrator_id,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append policy revision audit failed".into()))?;

        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit policy revision failed".into()))?;
        self.record_audit_high_water(audit_seq);

        Ok(PutPolicyRevisionOutcome::Created(
            PolicyRevisionObservationV1 {
                schema_version: POLICY_REVISION_OBSERVATION_V1.into(),
                operation_id: req.operation_id,
                revision: req.revision,
                content_sha256: req.content_sha256.clone(),
                administrator_id: req.administrator_id,
                profile: req.profile.clone(),
                state: "stored".into(),
                replayed: false,
                observed_at: now_unix,
            },
        ))
    }

    pub fn get_policy_revision(
        &self,
        installation_id: Uuid,
        revision: u64,
        now_unix: i64,
    ) -> Result<Option<PolicyRevisionObservationV1>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let row: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT operation_id, content_sha256, profile, administrator_id
                 FROM policy_revisions WHERE installation_id = ?1 AND revision = ?2",
                params![installation_id.to_string(), revision as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("read policy revision failed".into()))?;
        let Some((op_str, sha, profile, admin_str)) = row else {
            return Ok(None);
        };
        let operation_id = Uuid::parse_str(&op_str)
            .map_err(|_| AifmStoreError::Unavailable("corrupt operation_id".into()))?;
        let administrator_id = Uuid::parse_str(&admin_str)
            .map_err(|_| AifmStoreError::Unavailable("corrupt administrator_id".into()))?;
        Ok(Some(PolicyRevisionObservationV1 {
            schema_version: POLICY_REVISION_OBSERVATION_V1.into(),
            operation_id,
            revision,
            content_sha256: sha,
            administrator_id,
            profile,
            state: "stored".into(),
            replayed: false,
            observed_at: now_unix,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn activate_policy(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        instance_id: Uuid,
        req: &PolicyActivationRequestV1,
        now_unix: i64,
    ) -> Result<ActivatePolicyOutcome, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin activation tx failed".into()))?;

        struct ExistingActivationRow {
            inst: String,
            rev: i64,
            sha: String,
            exp_gen: i64,
            res_gen: i64,
            admin: String,
            stored_inst_id: String,
            activated_at: i64,
        }

        let existing: Option<ExistingActivationRow> = tx
            .query_row(
                "SELECT installation_id, revision, content_sha256, expected_generation,
                        resulting_generation, administrator_id, instance_id, activated_at
                 FROM policy_activations WHERE operation_id = ?1",
                params![req.operation_id.to_string()],
                |row| {
                    Ok(ExistingActivationRow {
                        inst: row.get(0)?,
                        rev: row.get(1)?,
                        sha: row.get(2)?,
                        exp_gen: row.get(3)?,
                        res_gen: row.get(4)?,
                        admin: row.get(5)?,
                        stored_inst_id: row.get(6)?,
                        activated_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query policy activation failed".into()))?;

        if let Some(ExistingActivationRow {
            inst,
            rev,
            sha,
            exp_gen,
            res_gen,
            admin,
            stored_inst_id,
            activated_at,
        }) = existing
        {
            if inst == installation_id.to_string()
                && rev == req.revision as i64
                && sha == req.content_sha256
                && exp_gen == req.expected_generation as i64
                && admin == req.administrator_id.to_string()
            {
                let current_generation: i64 = tx
                    .query_row(
                        "SELECT active_policy_generation FROM aifm_meta WHERE singleton = 1",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|_| {
                        AifmStoreError::Unavailable("read active_policy_generation failed".into())
                    })?;
                let stored_instance_id = Uuid::parse_str(&stored_inst_id)
                    .map_err(|_| AifmStoreError::Unavailable("corrupt instance_id".into()))?;
                // 11-008: audit significant activation replays without mutating active policy.
                let audit_seq = append_audit_event_tx(
                    &tx,
                    &self.redactor,
                    installation_id,
                    tenant_id,
                    actor_id,
                    "policy.activation.replayed",
                    &json!({
                        "operation_id": req.operation_id,
                        "revision": req.revision,
                        "replayed_generation": res_gen,
                        "active_policy_generation": current_generation,
                        "stale_replay": res_gen < current_generation,
                    }),
                    now_unix,
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("append activation replay audit failed".into())
                })?;
                tx.commit()
                    .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
                self.record_audit_high_water(audit_seq);
                return Ok(ActivatePolicyOutcome::Replayed {
                    observation: PolicyActivationObservationV1 {
                        schema_version: POLICY_ACTIVATION_OBSERVATION_V1.into(),
                        operation_id: req.operation_id,
                        revision: req.revision,
                        content_sha256: req.content_sha256.clone(),
                        administrator_id: req.administrator_id,
                        expected_generation: req.expected_generation,
                        state: "activated".into(),
                        instance_id: stored_instance_id,
                        policy_generation: u64::try_from(res_gen).unwrap_or(1),
                        activated_at,
                        observed_at: now_unix,
                    },
                });
            }
            return Err(AifmStoreError::Conflict(
                "policy activation operation_id already recorded differently".into(),
            ));
        }

        let stored_rev: Option<(String, String)> = tx
            .query_row(
                "SELECT content_sha256, content_json FROM policy_revisions
                 WHERE installation_id = ?1 AND revision = ?2",
                params![installation_id.to_string(), req.revision as i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("read policy revision failed".into()))?;

        let Some((rev_sha, policy_json)) = stored_rev else {
            return Err(AifmStoreError::NotFound);
        };
        if rev_sha != req.content_sha256 {
            return Err(AifmStoreError::Conflict(
                "content_sha256 does not match stored policy revision".into(),
            ));
        }

        let current_generation: i64 = tx
            .query_row(
                "SELECT active_policy_generation FROM aifm_meta WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("read active_policy_generation failed".into())
            })?;

        if current_generation != req.expected_generation as i64 {
            return Err(AifmStoreError::Conflict(
                "expected_generation does not match active policy generation".into(),
            ));
        }

        let resulting_generation = current_generation
            .checked_add(1)
            .ok_or_else(|| AifmStoreError::Unavailable("policy generation overflow".into()))?;

        tx.execute(
            "UPDATE aifm_meta
             SET active_policy_revision = ?1,
                 active_policy_generation = ?2,
                 active_policy_sha256 = ?3,
                 active_policy_json = ?4,
                 active_policy_source = 'api',
                 activated_at = ?5
             WHERE singleton = 1",
            params![
                req.revision as i64,
                resulting_generation,
                req.content_sha256,
                policy_json,
                now_unix,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update active policy metadata failed".into()))?;

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "policy.activated",
            &json!({
                "operation_id": req.operation_id,
                "revision": req.revision,
                "content_sha256": req.content_sha256,
                "expected_generation": req.expected_generation,
                "policy_generation": resulting_generation,
                "administrator_id": req.administrator_id,
                "instance_id": instance_id,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append policy activation audit failed".into()))?;

        tx.execute(
            "INSERT INTO policy_activations (
                operation_id, installation_id, revision, content_sha256,
                expected_generation, resulting_generation, administrator_id,
                instance_id, activated_at, audit_seq
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                req.operation_id.to_string(),
                installation_id.to_string(),
                req.revision as i64,
                req.content_sha256,
                req.expected_generation as i64,
                resulting_generation,
                req.administrator_id.to_string(),
                instance_id.to_string(),
                now_unix,
                audit_seq,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert policy activation failed".into()))?;

        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit policy activation failed".into()))?;
        self.record_audit_high_water(audit_seq);

        Ok(ActivatePolicyOutcome::Activated {
            observation: PolicyActivationObservationV1 {
                schema_version: POLICY_ACTIVATION_OBSERVATION_V1.into(),
                operation_id: req.operation_id,
                revision: req.revision,
                content_sha256: req.content_sha256.clone(),
                administrator_id: req.administrator_id,
                expected_generation: req.expected_generation,
                state: "activated".into(),
                instance_id,
                policy_generation: u64::try_from(resulting_generation).unwrap_or(1),
                activated_at: now_unix,
                observed_at: now_unix,
            },
            policy_json,
        })
    }

    pub fn get_policy_activation(
        &self,
        installation_id: Uuid,
        operation_id: Uuid,
        now_unix: i64,
    ) -> Result<Option<PolicyActivationObservationV1>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let row: Option<(i64, String, i64, i64, String, String, i64)> = conn
            .query_row(
                "SELECT revision, content_sha256, expected_generation, resulting_generation,
                        administrator_id, instance_id, activated_at
                 FROM policy_activations
                 WHERE installation_id = ?1 AND operation_id = ?2",
                params![installation_id.to_string(), operation_id.to_string()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("read policy activation failed".into()))?;
        let Some((rev, sha, exp_gen, res_gen, admin_str, inst_str, activated_at)) = row else {
            return Ok(None);
        };
        let administrator_id = Uuid::parse_str(&admin_str)
            .map_err(|_| AifmStoreError::Unavailable("corrupt administrator_id".into()))?;
        let instance_id = Uuid::parse_str(&inst_str)
            .map_err(|_| AifmStoreError::Unavailable("corrupt instance_id".into()))?;
        Ok(Some(PolicyActivationObservationV1 {
            schema_version: POLICY_ACTIVATION_OBSERVATION_V1.into(),
            operation_id,
            revision: u64::try_from(rev).unwrap_or(1),
            content_sha256: sha,
            administrator_id,
            expected_generation: u64::try_from(exp_gen).unwrap_or(1),
            state: "activated".into(),
            instance_id,
            policy_generation: u64::try_from(res_gen).unwrap_or(1),
            activated_at,
            observed_at: now_unix,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_refusal(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        kind: &str,
        details: &Value,
        now_unix: i64,
    ) -> Result<(), AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin refusal tx failed".into()))?;
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            kind,
            details,
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append refusal audit failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit refusal audit failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reserve_mission_operation(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        req: &MissionOperationRequestV1,
        request_sha256: &str,
        policy_generation: u64,
        cluster_id: &str,
        namespace: &str,
        job_name: &str,
        max_active_missions: u32,
        now_unix: i64,
    ) -> Result<ReserveMissionOutcome, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin mission reserve tx failed".into()))?;

        if let Some(existing) = load_operation_tx(&tx, &req.operation_id.to_string())? {
            if existing.installation_id != installation_id || existing.tenant_id != tenant_id {
                return Err(AifmStoreError::Conflict(
                    "operation_id belongs to another scope".into(),
                ));
            }
            if existing.request_sha256 == request_sha256 {
                tx.commit()
                    .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
                return Ok(ReserveMissionOutcome::Existing(existing));
            }
            return Err(AifmStoreError::Conflict(
                "operation_id already reserved with divergent payload".into(),
            ));
        }

        // 11-002: Enforce uniqueness on (mission_id, attempt_id) AND ensure no
        // other active/non-terminal (or quota-holding) attempt exists for mission_id.
        let attempt_exists: Option<String> = tx
            .query_row(
                "SELECT operation_id FROM mission_operations
                 WHERE mission_id = ?1 AND attempt_id = ?2",
                params![
                    req.mission.mission_id.to_string(),
                    req.mission.attempt_id.to_string(),
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query mission attempt failed".into()))?;
        if attempt_exists.is_some() {
            return Err(AifmStoreError::Conflict(
                "mission_id and attempt_id already reserved under another operation_id".into(),
            ));
        }

        let active_mission_exists: Option<String> = tx
            .query_row(
                "SELECT operation_id FROM mission_operations
                 WHERE mission_id = ?1 AND (terminal = 0 OR quota_held = 1)
                 LIMIT 1",
                params![req.mission.mission_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query active mission_id failed".into()))?;
        if active_mission_exists.is_some() {
            return Err(AifmStoreError::Conflict(
                "mission_id already has an active non-terminal operation".into(),
            ));
        }

        let active_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM mission_operations
                 WHERE installation_id = ?1 AND tenant_id = ?2 AND quota_held = 1",
                params![installation_id.to_string(), tenant_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query active mission quota failed".into()))?;

        if active_count >= i64::from(max_active_missions) {
            let audit_seq = append_audit_event_tx(
                &tx,
                &self.redactor,
                installation_id,
                tenant_id,
                actor_id,
                "mission.refused.quota",
                &json!({
                    "operation_id": req.operation_id,
                    "mission_id": req.mission.mission_id,
                    "active_missions": active_count,
                    "max_active_missions": max_active_missions,
                }),
                now_unix,
            )
            .map_err(|_| AifmStoreError::Unavailable("append quota refusal audit failed".into()))?;
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit quota refusal failed".into()))?;
            self.record_audit_high_water(audit_seq);
            return Err(AifmStoreError::QuotaExceeded);
        }

        let admission_id = Uuid::new_v4();
        let mut safe_req = req.clone();
        safe_req.mission.workflow = self.redactor.text(&safe_req.mission.workflow);
        safe_req.profile = self.redactor.text(&safe_req.profile);
        let request_json = serde_json::to_string(&safe_req)
            .map_err(|_| AifmStoreError::Unavailable("serialize mission request failed".into()))?;

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.operation.reserved",
            &json!({
                "operation_id": req.operation_id,
                "mission_id": req.mission.mission_id,
                "attempt_id": req.mission.attempt_id,
                "admission_id": admission_id,
                "job_name": job_name,
                "policy_generation": policy_generation,
                "profile": req.profile,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append reservation audit failed".into()))?;

        tx.execute(
            "INSERT INTO mission_operations (
                operation_id, installation_id, tenant_id, mission_id, attempt_id, admission_id,
                request_sha256, request_json, state, accepted, generation,
                policy_generation, cluster_id, namespace, job_name,
                last_request_id, last_request_action,
                quota_held, audit_seq, created_at, observed_at, expires_at
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, 'accepted', 0, ?9,
                ?10, ?11, ?12, ?13,
                ?14, 'submit',
                1, ?15, ?16, ?17, ?18
            )",
            params![
                req.operation_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
                req.mission.mission_id.to_string(),
                req.mission.attempt_id.to_string(),
                admission_id.to_string(),
                request_sha256,
                request_json,
                req.mission.generation as i64,
                policy_generation as i64,
                cluster_id,
                namespace,
                job_name,
                req.operation_id.to_string(),
                audit_seq,
                now_unix,
                now_unix,
                req.mission.expires_at,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert mission operation failed".into()))?;

        let row = load_operation_tx(&tx, &req.operation_id.to_string())?.ok_or_else(|| {
            AifmStoreError::Unavailable("reload reserved operation failed".into())
        })?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit mission reservation failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(ReserveMissionOutcome::Reserved(row))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_job_created(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        job_uid: &str,
        resource_version: &str,
        now_unix: i64,
    ) -> Result<MissionOperationRow, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin job created tx failed".into()))?;
        let existing =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        if existing.job_uid.as_deref() == Some(job_uid) {
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
            return Ok(existing);
        }
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.job.observed",
            &json!({
                "operation_id": operation_id,
                "mission_id": existing.mission_id,
                "job_name": existing.job_name,
                "job_uid": job_uid,
                "resource_version": resource_version,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append job observed audit failed".into()))?;
        tx.execute(
            "UPDATE mission_operations
             SET job_uid = ?1, job_resource_version = ?2, observed_at = ?3,
                 audit_seq = MAX(audit_seq, ?4)
             WHERE operation_id = ?5",
            params![
                job_uid,
                resource_version,
                now_unix,
                audit_seq,
                operation_id.to_string()
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update job_uid failed".into()))?;
        let row =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit job observed failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(row)
    }

    pub fn apply_reconciled_observation(
        &self,
        update: ReconciledMissionUpdate,
    ) -> Result<MissionOperationRow, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin reconcile tx failed".into()))?;

        let previous = load_operation_tx(&tx, &update.operation_id.to_string())?
            .ok_or(AifmStoreError::NotFound)?;

        let identity_json = update
            .identity
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| {
                AifmStoreError::Unavailable("serialize workload identity failed".into())
            })?;

        let safe_terminal_reason = update
            .terminal_reason
            .as_deref()
            .map(|r| self.redactor.text(r));
        let safe_revocation_reason = update
            .revocation_reason
            .as_deref()
            .map(|r| self.redactor.text(r));

        let audit_seq = if let Some(kind) = &update.audit_kind {
            Some(
                append_audit_event_tx(
                    &tx,
                    &self.redactor,
                    update.installation_id,
                    update.tenant_id,
                    &update.actor_id,
                    kind,
                    &update.audit_payload,
                    update.now_unix,
                )
                .map_err(|_| AifmStoreError::Unavailable("append reconcile audit failed".into()))?,
            )
        } else {
            None
        };

        tx.execute(
            "UPDATE mission_operations
             SET state = ?1,
                 accepted = ?2,
                 job_uid = ?3,
                 job_resource_version = ?4,
                 pod_name = ?5,
                 pod_uid = ?6,
                 pod_replacement_detected = ?7,
                 identity_json = ?8,
                 terminal = ?9,
                 terminal_reason = ?10,
                 resources_absent = ?11,
                 cleanup_confirmed = ?12,
                 revocation_reason = ?13,
                 revoked_at = ?14,
                 quota_held = ?15,
                 observed_at = ?16,
                 audit_seq = MAX(audit_seq, ?17)
             WHERE operation_id = ?18",
            params![
                update.state.as_str(),
                i64::from(update.accepted),
                update.job_uid,
                update.job_resource_version,
                update.pod_name,
                update.pod_uid,
                i64::from(update.pod_replacement_detected),
                identity_json,
                i64::from(update.terminal),
                safe_terminal_reason,
                i64::from(update.resources_absent),
                i64::from(update.cleanup_confirmed),
                safe_revocation_reason,
                update.revoked_at,
                i64::from(update.quota_held),
                update.now_unix,
                audit_seq.unwrap_or(0),
                update.operation_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update reconciled mission failed".into()))?;

        if update.accepted {
            if let (Some(pod_uid), Some(pod_name), Some(id_json)) =
                (&update.pod_uid, &update.pod_name, &identity_json)
            {
                tx.execute(
                    "INSERT OR IGNORE INTO mission_admissions (
                        admission_id, mission_id, operation_id, tenant_id, installation_id,
                        pod_uid, pod_name, identity_json, active, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)",
                    params![
                        previous.admission_id.to_string(),
                        previous.mission_id.to_string(),
                        previous.operation_id.to_string(),
                        update.tenant_id.to_string(),
                        update.installation_id.to_string(),
                        pod_uid,
                        pod_name,
                        id_json,
                        update.now_unix,
                    ],
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("record mission admission failed".into())
                })?;
            }
        } else if update.revoked_at.is_some() || update.pod_replacement_detected || update.terminal
        {
            let reason = safe_revocation_reason
                .as_deref()
                .or(safe_terminal_reason.as_deref())
                .unwrap_or("admission_closed");
            tx.execute(
                "UPDATE mission_admissions
                 SET active = 0,
                     revoked_at = COALESCE(revoked_at, ?1),
                     revocation_reason = COALESCE(revocation_reason, ?2)
                 WHERE mission_id = ?3 AND active = 1",
                params![
                    update.revoked_at.unwrap_or(update.now_unix),
                    reason,
                    previous.mission_id.to_string(),
                ],
            )
            .map_err(|_| AifmStoreError::Unavailable("revoke mission admissions failed".into()))?;
        }

        let updated = load_operation_tx(&tx, &update.operation_id.to_string())?
            .ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit reconcile failed".into()))?;
        if let Some(seq) = audit_seq {
            self.record_audit_high_water(seq);
        }
        Ok(updated)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_mission_mutation(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        operation_id: Uuid,
        action: &str,
        req: &MissionMutationRequestV1,
        request_sha256: &str,
        now_unix: i64,
    ) -> Result<RecordMutationOutcome, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin mutation tx failed".into()))?;

        let existing = load_operation_tx(&tx, &operation_id.to_string())?
            .filter(|row| row.installation_id == installation_id && row.tenant_id == tenant_id)
            .ok_or(AifmStoreError::NotFound)?;

        let prev_mutation: Option<(String, String, String)> = tx
            .query_row(
                "SELECT operation_id, action, request_sha256 FROM mission_mutations
                 WHERE request_id = ?1",
                params![req.request_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query mission mutation failed".into()))?;

        if let Some((prev_op, prev_action, prev_sha)) = prev_mutation {
            if prev_op == operation_id.to_string()
                && prev_action == action
                && prev_sha == request_sha256
            {
                tx.commit()
                    .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
                return Ok(RecordMutationOutcome::Replayed(existing));
            }
            return Err(AifmStoreError::Conflict(
                "mutation request_id already used with divergent intent".into(),
            ));
        }

        if existing.generation != req.expected_generation {
            return Err(AifmStoreError::Conflict(
                "expected_generation does not match mission operation".into(),
            ));
        }
        if let Some(expected_job_uid) = &req.job_uid
            && existing.job_uid.as_deref() != Some(expected_job_uid.as_str())
        {
            return Err(AifmStoreError::Conflict(
                "expected job_uid does not match observed Job UID".into(),
            ));
        }
        if let Some(expected_pod_uid) = &req.pod_uid
            && existing.pod_uid.as_deref() != Some(expected_pod_uid.as_str())
        {
            return Err(AifmStoreError::Conflict(
                "expected pod_uid does not match observed Pod UID".into(),
            ));
        }
        if existing.state == MissionOperationStateV1::Removed && action == "cancel" {
            return Err(AifmStoreError::Conflict(
                "cannot cancel an already removed mission".into(),
            ));
        }

        tx.execute(
            "INSERT INTO mission_mutations (request_id, operation_id, action, request_sha256, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                req.request_id.to_string(),
                operation_id.to_string(),
                action,
                request_sha256,
                now_unix,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert mission mutation failed".into()))?;

        // 11-006: Redact free-text reason BEFORE any SQLite write (never enters .sqlite or -wal!).
        let raw_reason = req.reason.as_deref().unwrap_or(if action == "cancel" {
            "cancelled_by_operator"
        } else {
            "removed_by_operator"
        });
        let revocation_reason = self.redactor.text(raw_reason);
        let cancel_flag = i64::from(existing.cancel_requested || action == "cancel");
        let remove_flag = i64::from(existing.remove_requested || action == "remove");

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            &format!("mission.{action}.requested"),
            &json!({
                "operation_id": operation_id,
                "mission_id": existing.mission_id,
                "request_id": req.request_id,
                "expected_generation": req.expected_generation,
                "job_uid": req.job_uid,
                "pod_uid": req.pod_uid,
                "reason": revocation_reason,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append mutation audit failed".into()))?;

        // Immediately revoke active admission on cancel or remove so C12 stops
        // authorizing any further fetches/acks/claims before K8s cleanup finishes.
        tx.execute(
            "UPDATE mission_operations
             SET accepted = 0,
                 last_request_id = ?1,
                 last_request_action = ?2,
                 cancel_requested = ?3,
                 remove_requested = ?4,
                 revocation_reason = COALESCE(revocation_reason, ?5),
                 revoked_at = COALESCE(revoked_at, ?6),
                 observed_at = ?7,
                 audit_seq = MAX(audit_seq, ?8)
             WHERE operation_id = ?9",
            params![
                req.request_id.to_string(),
                action,
                cancel_flag,
                remove_flag,
                revocation_reason,
                now_unix,
                now_unix,
                audit_seq,
                operation_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update mission mutation failed".into()))?;

        tx.execute(
            "UPDATE mission_admissions
             SET active = 0,
                 revoked_at = COALESCE(revoked_at, ?1),
                 revocation_reason = COALESCE(revocation_reason, ?2)
             WHERE mission_id = ?3 AND active = 1",
            params![now_unix, revocation_reason, existing.mission_id.to_string(),],
        )
        .map_err(|_| AifmStoreError::Unavailable("revoke mission admissions failed".into()))?;

        let updated =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit mutation failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(RecordMutationOutcome::Recorded(updated))
    }

    pub fn mark_delete_accepted(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<(), AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin delete_accepted tx failed".into()))?;
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.delete.accepted",
            &json!({ "operation_id": operation_id }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append delete accepted audit failed".into()))?;
        tx.execute(
            "UPDATE mission_operations
             SET delete_accepted = 1, observed_at = ?1, audit_seq = MAX(audit_seq, ?2)
             WHERE operation_id = ?3 AND installation_id = ?4 AND tenant_id = ?5",
            params![
                now_unix,
                audit_seq,
                operation_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update delete_accepted failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit delete_accepted failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(())
    }

    pub fn get_operation(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        operation_id: Uuid,
    ) -> Result<Option<MissionOperationRow>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let row = load_operation_conn(&conn, &operation_id.to_string())?;
        Ok(row.filter(|r| r.installation_id == installation_id && r.tenant_id == tenant_id))
    }

    pub fn get_operation_by_mission(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Uuid,
    ) -> Result<Option<MissionOperationRow>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let op_id: Option<String> = conn
            .query_row(
                "SELECT operation_id FROM mission_operations
                 WHERE mission_id = ?1 AND installation_id = ?2 AND tenant_id = ?3
                 ORDER BY CASE WHEN terminal = 0 THEN 0 ELSE 1 END ASC, created_at DESC, rowid DESC
                 LIMIT 1",
                params![
                    mission_id.to_string(),
                    installation_id.to_string(),
                    tenant_id.to_string(),
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query mission by id failed".into()))?;
        let Some(op_id) = op_id else {
            return Ok(None);
        };
        load_operation_conn(&conn, &op_id)
    }

    pub fn active_quota_count(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
    ) -> Result<u32, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM mission_operations
                 WHERE installation_id = ?1 AND tenant_id = ?2 AND quota_held = 1",
                params![installation_id.to_string(), tenant_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query quota count failed".into()))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }
}

#[cfg(unix)]
fn prepare_private_db_path(state_dir: &Path) -> Result<PathBuf> {
    let abs = control_fs::absolute_path(state_dir).context("AIFM state_dir must be canonical")?;
    let dir = control_fs::Directory::open_or_create(&abs)
        .context("open or create private AIFM state directory (0700)")?;
    let entry_name = OsStr::new(AIFM_DB_FILENAME);
    if dir.private_entry(entry_name)?.is_none() {
        let created = dir
            .create_private_entry(entry_name)
            .context("create private AIFM companion SQLite file (0600)")?;
        drop(created);
        dir.sync().context("sync private AIFM state directory")?;
    }
    Ok(dir.path().join(AIFM_DB_FILENAME))
}

#[cfg(not(unix))]
fn prepare_private_db_path(state_dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(state_dir)?;
    let path = state_dir.join(AIFM_DB_FILENAME);
    if !path.exists() {
        let _ = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
    }
    Ok(path)
}

fn load_operation_tx(
    tx: &Transaction<'_>,
    operation_id: &str,
) -> Result<Option<MissionOperationRow>, AifmStoreError> {
    load_operation_conn(tx, operation_id)
}

fn load_operation_conn(
    conn: &Connection,
    operation_id: &str,
) -> Result<Option<MissionOperationRow>, AifmStoreError> {
    let raw = conn
        .query_row(
            "SELECT operation_id, installation_id, tenant_id, mission_id, admission_id,
                    request_sha256, request_json, state, accepted, generation,
                    policy_generation, cluster_id, namespace, job_name, job_uid,
                    job_resource_version, pod_name, pod_uid, pod_replacement_detected,
                    identity_json, last_request_id, last_request_action,
                    cancel_requested, remove_requested, delete_accepted, terminal, terminal_reason,
                    resources_absent, cleanup_confirmed, revocation_reason, revoked_at,
                    quota_held, created_at, observed_at, expires_at
             FROM mission_operations WHERE operation_id = ?1",
            params![operation_id],
            |row| {
                Ok((
                    (
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, i64>(10)?,
                    ),
                    (
                        row.get::<_, String>(11)?,
                        row.get::<_, String>(12)?,
                        row.get::<_, String>(13)?,
                        row.get::<_, Option<String>>(14)?,
                        row.get::<_, Option<String>>(15)?,
                        row.get::<_, Option<String>>(16)?,
                        row.get::<_, Option<String>>(17)?,
                        row.get::<_, i64>(18)?,
                        row.get::<_, Option<String>>(19)?,
                        row.get::<_, String>(20)?,
                        row.get::<_, String>(21)?,
                    ),
                    (
                        row.get::<_, i64>(22)?,
                        row.get::<_, i64>(23)?,
                        row.get::<_, i64>(24)?,
                        row.get::<_, i64>(25)?,
                        row.get::<_, Option<String>>(26)?,
                        row.get::<_, i64>(27)?,
                        row.get::<_, i64>(28)?,
                        row.get::<_, Option<String>>(29)?,
                        row.get::<_, Option<i64>>(30)?,
                        row.get::<_, i64>(31)?,
                        row.get::<_, i64>(32)?,
                        row.get::<_, i64>(33)?,
                        row.get::<_, i64>(34)?,
                    ),
                ))
            },
        )
        .optional()
        .map_err(|_| AifmStoreError::Unavailable("read mission_operations failed".into()))?;

    let Some((a, b, c)) = raw else {
        return Ok(None);
    };
    let parse_uuid = |s: &str| {
        Uuid::parse_str(s).map_err(|_| AifmStoreError::Unavailable("corrupt UUID in store".into()))
    };
    let request: MissionOperationRequestV1 = serde_json::from_str(&a.6)
        .map_err(|_| AifmStoreError::Unavailable("corrupt request_json in store".into()))?;
    let state = MissionOperationStateV1::from_db(&a.7)
        .ok_or_else(|| AifmStoreError::Unavailable("corrupt state in store".into()))?;
    let identity: Option<WorkloadIdentityV1> =
        b.8.as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| AifmStoreError::Unavailable("corrupt identity_json in store".into()))?;

    Ok(Some(MissionOperationRow {
        operation_id: parse_uuid(&a.0)?,
        installation_id: parse_uuid(&a.1)?,
        tenant_id: parse_uuid(&a.2)?,
        mission_id: parse_uuid(&a.3)?,
        admission_id: parse_uuid(&a.4)?,
        request_sha256: a.5,
        request,
        state,
        accepted: a.8 != 0,
        generation: u64::try_from(a.9).unwrap_or(1),
        policy_generation: u64::try_from(a.10).unwrap_or(1),
        cluster_id: b.0,
        namespace: b.1,
        job_name: b.2,
        job_uid: b.3,
        job_resource_version: b.4,
        pod_name: b.5,
        pod_uid: b.6,
        pod_replacement_detected: b.7 != 0,
        identity,
        last_request_id: parse_uuid(&b.9)?,
        last_request_action: b.10,
        cancel_requested: c.0 != 0,
        remove_requested: c.1 != 0,
        delete_accepted: c.2 != 0,
        terminal: c.3 != 0,
        terminal_reason: c.4,
        resources_absent: c.5 != 0,
        cleanup_confirmed: c.6 != 0,
        revocation_reason: c.7,
        revoked_at: c.8,
        quota_held: c.9 != 0,
        created_at: c.10,
        observed_at: c.11,
        expires_at: c.12,
    }))
}

fn table_has_column(tx: &Transaction<'_>, table: &str, column: &str) -> Result<bool> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Cleanly migrate older Mode 2 companion SQLite databases opened on version 1
/// that predate `audit_head_seq`/`audit_head_hash`, `audit_seq`, or `attempt_id`.
fn migrate_companion_columns_tx(tx: &Transaction<'_>) -> Result<()> {
    if !table_has_column(tx, "aifm_meta", "audit_head_seq")? {
        tx.execute_batch(
            "ALTER TABLE aifm_meta ADD COLUMN audit_head_seq INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE aifm_meta ADD COLUMN audit_head_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000';",
        )?;
        let tail: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, hash FROM aifm_audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (head_seq, head_hash) = tail.unwrap_or_else(|| (0, GENESIS_HASH.to_owned()));
        tx.execute(
            "UPDATE aifm_meta SET audit_head_seq = ?1, audit_head_hash = ?2 WHERE singleton = 1",
            params![head_seq, head_hash],
        )?;
    }
    if !table_has_column(tx, "policy_activations", "audit_seq")? {
        tx.execute_batch(
            "ALTER TABLE policy_activations ADD COLUMN audit_seq INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    if !table_has_column(tx, "mission_operations", "audit_seq")? {
        tx.execute_batch(
            "ALTER TABLE mission_operations ADD COLUMN audit_seq INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    migrate_mission_attempts_tx(tx)
}

/// Early v1 stores made the mission itself unique. Some were already opened
/// by a release that appended attempt_id without replacing that constraint.
fn migrate_mission_attempts_tx(tx: &Transaction<'_>) -> Result<()> {
    let unique_mission: bool = tx.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM pragma_index_list('mission_operations') AS idx
             JOIN pragma_index_info(idx.name) AS col
             WHERE idx.origin = 'u'
             GROUP BY idx.name
             HAVING count(*) = 1 AND min(col.name) = 'mission_id'
         )",
        [],
        |row| row.get(0),
    )?;
    if !unique_mission && table_has_column(tx, "mission_operations", "attempt_id")? {
        return Ok(());
    }

    tx.execute_batch("ALTER TABLE mission_operations RENAME TO previous_mission_operations;")?;
    tx.execute_batch(MISSION_OPERATIONS_SCHEMA)?;
    // The target table has just been created from the static schema above.
    // Preserve rowid (mission observation tie-breaker), all existing fields and
    // audit references. The retained request supplied the original attempt ID.
    let columns: String = tx.query_row(
        "SELECT group_concat(name, ',') FROM (
             SELECT name FROM pragma_table_info('mission_operations')
             WHERE name <> 'attempt_id' ORDER BY cid
         )",
        [],
        |row| row.get(0),
    )?;
    tx.execute_batch(&format!(
        "INSERT INTO mission_operations (rowid, attempt_id, {columns})
         SELECT rowid, json_extract(request_json, '$.mission.attempt_id'), {columns}
         FROM previous_mission_operations;
         DROP TABLE previous_mission_operations;"
    ))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_audit_event_tx(
    tx: &Transaction<'_>,
    redactor: &Redactor,
    installation_id: Uuid,
    tenant_id: Uuid,
    actor_id: &str,
    kind: &str,
    payload: &Value,
    occurred_at: i64,
) -> Result<i64> {
    let redacted_payload = redactor.value(payload);
    let payload_json = serde_json::to_string(&redacted_payload)?;
    let (meta_head_seq, meta_head_hash): (i64, String) = tx.query_row(
        "SELECT audit_head_seq, audit_head_hash FROM aifm_meta WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let tail: Option<(i64, String)> = tx
        .query_row(
            "SELECT seq, hash FROM aifm_audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (actual_seq, prev_hash) = tail.unwrap_or_else(|| (0, GENESIS_HASH.to_owned()));
    ensure!(
        actual_seq == meta_head_seq && prev_hash == meta_head_hash,
        "audit head mismatch before append (table=({actual_seq},{prev_hash}), meta=({meta_head_seq},{meta_head_hash}))"
    );
    let next_seq = actual_seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("audit sequence overflow"))?;
    let event_id = Uuid::new_v4().to_string();
    let inst_str = installation_id.to_string();
    let tenant_str = tenant_id.to_string();
    let safe_actor = redactor.text(actor_id);
    let hash = compute_audit_hash(
        next_seq,
        &event_id,
        occurred_at,
        &inst_str,
        &tenant_str,
        &safe_actor,
        kind,
        &payload_json,
        &prev_hash,
    );
    tx.execute(
        "INSERT INTO aifm_audit_events (
            seq, event_id, occurred_at, installation_id, tenant_id,
            actor_id, kind, payload_json, prev_hash, hash
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            next_seq,
            event_id,
            occurred_at,
            inst_str,
            tenant_str,
            safe_actor,
            kind,
            payload_json,
            prev_hash,
            hash,
        ],
    )?;
    let updated = tx.execute(
        "UPDATE aifm_meta
         SET audit_head_seq = ?1, audit_head_hash = ?2
         WHERE singleton = 1 AND audit_head_seq = ?3",
        params![next_seq, hash, meta_head_seq],
    )?;
    ensure!(updated == 1, "failed to advance aifm_meta audit head");
    Ok(next_seq)
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    seq: i64,
    event_id: &str,
    occurred_at: i64,
    installation_id: &str,
    tenant_id: &str,
    actor_id: &str,
    kind: &str,
    payload_json: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ai-guard:aifm-audit:v1\0");
    hasher.update(seq.to_be_bytes());
    hasher.update(occurred_at.to_be_bytes());
    for field in [
        event_id,
        installation_id,
        tenant_id,
        actor_id,
        kind,
        payload_json,
        prev_hash,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn verify_audit_chain_tx(tx: &Transaction<'_>) -> Result<u64> {
    verify_audit_chain_conn(tx)
}

fn verify_audit_chain_conn(conn: &Connection) -> Result<u64> {
    let mut expected_prev = GENESIS_HASH.to_owned();
    let mut count = 0u64;
    let mut last_seq = 0i64;
    {
        let mut stmt = conn.prepare(
            "SELECT seq, event_id, occurred_at, installation_id, tenant_id,
                    actor_id, kind, payload_json, prev_hash, hash
             FROM aifm_audit_events ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
            ))
        })?;
        for (expected_seq, row) in (1i64..).zip(rows) {
            let (seq, event_id, occurred_at, inst, tenant, actor, kind, payload, prev_hash, hash) =
                row?;
            ensure!(
                seq == expected_seq,
                "audit sequence gap at seq {seq} (expected {expected_seq})"
            );
            ensure!(
                prev_hash == expected_prev,
                "audit prev_hash mismatch at seq {seq}"
            );
            let recomputed = compute_audit_hash(
                seq,
                &event_id,
                occurred_at,
                &inst,
                &tenant,
                &actor,
                &kind,
                &payload,
                &prev_hash,
            );
            ensure!(recomputed == hash, "audit hash mismatch at seq {seq}");
            expected_prev = hash;
            last_seq = seq;
            count += 1;
        }
    }

    // 11-008: Verify actual chain tail against anchored aifm_meta head (catches tail truncation).
    let (meta_head_seq, meta_head_hash): (i64, String) = conn.query_row(
        "SELECT audit_head_seq, audit_head_hash FROM aifm_meta WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(
        meta_head_seq >= 1,
        "aifm_meta audit_head_seq must be >= 1 (found {meta_head_seq})"
    );
    ensure!(
        last_seq == meta_head_seq && expected_prev == meta_head_hash,
        "audit tail truncation or head mismatch detected (observed=({last_seq},{expected_prev}), meta=({meta_head_seq},{meta_head_hash}))"
    );

    // Cross-check referenced audit_seq in policy_activations and mission_operations.
    let max_act_seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(audit_seq), 0) FROM policy_activations",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        meta_head_seq >= max_act_seq,
        "audit head ({meta_head_seq}) precedes policy_activations audit_seq ({max_act_seq})"
    );
    let max_mission_seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(audit_seq), 0) FROM mission_operations",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        meta_head_seq >= max_mission_seq,
        "audit head ({meta_head_seq}) precedes mission_operations audit_seq ({max_mission_seq})"
    );

    Ok(count)
}
