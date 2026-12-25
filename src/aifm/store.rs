//! Dedicated Mode 2 companion SQLite store (`aifm_control.sqlite`).
//!
//! Strictly isolated from Store15/16: opened privately via `control_fs`
//! (`0700` directory, `0600` regular single-link file, `O_NOFOLLOW`),
//! configured with `WAL`, `synchronous=FULL`, `foreign_keys=ON`,
//! `trusted_schema=OFF`, `user_version=1`, and a hash-chained append-only
//! `aifm_audit_events` log whose payloads are passed through `Redactor`.
use crate::{
    aifm::{
        model::{
            AifmErrorCodeV1, MISSION_OBSERVATION_V1, MissionApprovalCheckpointV1,
            MissionMutationRequestV1, MissionObservationV1, MissionOperationRequestV1,
            MissionOperationStateV1, MissionResumeRequestV1, MissionSuspendForApprovalRequestV1,
            POLICY_ACTIVATION_OBSERVATION_V1, POLICY_REVISION_OBSERVATION_V1,
            PolicyActivationObservationV1, PolicyActivationRequestV1, PolicyRevisionObservationV1,
            PutPolicyRevisionRequestV1, WorkloadIdentityV1,
        },
        persistent_workspaces::{
            PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceC14RelayConfigV1,
            PersistentWorkspaceCheckpointResponseV1, PersistentWorkspaceRecordV1,
            PersistentWorkspaceResourcesV1, PersistentWorkspaceRuntimeKindV1,
            PersistentWorkspaceStateV1, UI_PROXY_PATH_PREFIX, UiProxyAccessError,
            UiTicketResponseV1, VerifiedUiProxySessionV1, generate_opaque_secret_token,
            sha256_hex_bytes, sign_ui_ticket_binding, verify_ui_ticket_binding,
            workspace_checkpoint_archive,
        },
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
mod workspace_updates;

const AIFM_SCHEMA_VERSION: i64 = 2;
const CHECKPOINTS_KEPT_PER_WORKSPACE: i64 = 5;
/// Expired UI tickets and sessions outlive their expiry by this much (clock skew, refusal reason).
const UI_ACCESS_PURGE_GRACE_SECS: i64 = 3600;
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
    approval_checkpoint_json TEXT,
    resumed_from_operation_id TEXT,
    previous_pod_uid TEXT,
    resume_operation_id TEXT,
    execution_mode TEXT,
    data_workspace_id TEXT,
    data_workspace_slug TEXT,
    UNIQUE (mission_id, attempt_id)
);

CREATE INDEX idx_mission_operations_mission
    ON mission_operations (mission_id, installation_id, tenant_id, created_at DESC);
CREATE INDEX idx_mission_operations_data_ws
    ON mission_operations (installation_id, tenant_id, data_workspace_id, created_at DESC);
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

CREATE TABLE revoked_missions (
    mission_id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    revocation_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at INTEGER NOT NULL,
    audit_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE revoked_tenants (
    tenant_id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    revocation_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at INTEGER NOT NULL,
    audit_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE revoked_data_workspaces (
    tenant_id TEXT NOT NULL,
    data_workspace_id TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    revocation_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at INTEGER NOT NULL,
    audit_seq INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, data_workspace_id)
);

CREATE TABLE aifm_audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    occurred_at INTEGER NOT NULL,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    data_workspace_id TEXT,
    actor_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE INDEX idx_aifm_audit_events_data_ws
    ON aifm_audit_events (installation_id, tenant_id, data_workspace_id, seq DESC);

CREATE TABLE browser_egress_permits (
    permit_id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    mission_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    mission_kind TEXT NOT NULL DEFAULT 'web_research',
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    not_before_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at_ms INTEGER,
    audit_seq INTEGER NOT NULL,
    audit_hash TEXT NOT NULL,
    resolution_digest TEXT
);

CREATE INDEX idx_browser_egress_permits_mission
    ON browser_egress_permits (installation_id, tenant_id, mission_id, attempt_id);
"#;

const PERSISTENT_WORKSPACES_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS persistent_workspaces (
    workspace_id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL,
    owner_display_name TEXT NOT NULL,
    label TEXT NOT NULL,
    state TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    runtime_kind TEXT NOT NULL,
    image_digest TEXT NOT NULL,
    image_ref TEXT NOT NULL,
    volume_name TEXT NOT NULL UNIQUE,
    workload_name TEXT NOT NULL UNIQUE,
    internal_ui_endpoint TEXT,
    ui_base_path TEXT NOT NULL,
    resources_json TEXT NOT NULL,
    idle_sleep_secs INTEGER NOT NULL,
    ttl_secs INTEGER NOT NULL,
    c14_relay_config_json TEXT NOT NULL,
    proxy_hmac_key_hex TEXT NOT NULL,
    latest_checkpoint_sha256 TEXT,
    latest_checkpoint_bytes INTEGER,
    storage_bytes_used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_active_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    killed_at INTEGER,
    kill_reason TEXT,
    data_workspace_id TEXT,
    data_workspace_slug TEXT
);

CREATE INDEX IF NOT EXISTS idx_persistent_workspaces_scope
    ON persistent_workspaces (installation_id, tenant_id, owner_principal_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_persistent_workspaces_data_ws
    ON persistent_workspaces (installation_id, tenant_id, data_workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS persistent_workspace_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    audit_seq INTEGER NOT NULL,
    audit_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_persistent_workspace_checkpoints_ws
    ON persistent_workspace_checkpoints (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS persistent_workspace_ui_tickets (
    ticket_sha256 TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL,
    owner_display_name TEXT NOT NULL,
    generation INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    data_workspace_id TEXT,
    data_workspace_slug TEXT,
    ticket_binding_mac TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_persistent_workspace_ui_tickets_ws
    ON persistent_workspace_ui_tickets (workspace_id, consumed_at);

CREATE TABLE IF NOT EXISTS persistent_workspace_ui_sessions (
    session_sha256 TEXT PRIMARY KEY,
    session_id TEXT NOT NULL UNIQUE,
    workspace_id TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL,
    owner_display_name TEXT NOT NULL,
    generation INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    data_workspace_id TEXT,
    data_workspace_slug TEXT
);

CREATE INDEX IF NOT EXISTS idx_persistent_workspace_ui_sessions_ws
    ON persistent_workspace_ui_sessions (workspace_id, revoked_at);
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

/// Durable creation phase for an ephemeral mission Job (`ASTRA-008`).
///
/// Persisted atomically alongside `mission_operations` inside `BEGIN IMMEDIATE`
/// transactions so a concurrent kill-switch or `/remove` never releases quota
/// while a `create_job` call is in flight or has an uncertain outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissionCreatePhaseV1 {
    /// Reservation committed; no Kubernetes Job CREATE has been dispatched yet.
    NotSent,
    /// Kubernetes Job CREATE is in flight or terminated with an uncertain transport outcome.
    InFlight,
    /// Kubernetes Job creation confirmed with an authoritative `job_uid`.
    Created,
    /// Kubernetes API explicitly returned a transient HTTP rejection (`408`/`429`/`5xx`).
    ApiRejectedTransient,
    /// Kubernetes or preflight definitively refused creation before any Job existed.
    RejectedBeforeCreate,
    /// Revocation or removal won the atomic race BEFORE any CREATE left the process.
    AbortedBeforeCreate,
}

impl MissionCreatePhaseV1 {
    const fn as_db(self) -> &'static str {
        match self {
            Self::NotSent => "create_not_sent",
            Self::InFlight => "create_in_flight",
            Self::Created => "create_confirmed",
            Self::ApiRejectedTransient => "create_api_rejected_transient",
            Self::RejectedBeforeCreate => "create_rejected_before_create",
            Self::AbortedBeforeCreate => "create_aborted_before_send",
        }
    }

    fn from_db(raw: &str) -> Option<Self> {
        match raw {
            "create_not_sent" => Some(Self::NotSent),
            "create_in_flight" => Some(Self::InFlight),
            "create_confirmed" => Some(Self::Created),
            "create_api_rejected_transient" => Some(Self::ApiRejectedTransient),
            "create_rejected_before_create" => Some(Self::RejectedBeforeCreate),
            "create_aborted_before_send" => Some(Self::AbortedBeforeCreate),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum BeginJobCreateOutcome {
    Proceed(MissionOperationRow),
    AbortedBeforeCreate(MissionOperationRow),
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
    pub approval_checkpoint: Option<MissionApprovalCheckpointV1>,
    pub resumed_from_operation_id: Option<Uuid>,
    pub previous_pod_uid: Option<String>,
    pub resume_operation_id: Option<Uuid>,
    pub execution_mode: Option<String>,
    pub data_workspace_id: Option<Uuid>,
    pub data_workspace_slug: Option<String>,
    pub create_phase: MissionCreatePhaseV1,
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
            approval_checkpoint: self.approval_checkpoint.clone(),
            resumed_from_operation_id: self.resumed_from_operation_id,
            previous_pod_uid: self.previous_pod_uid.clone(),
            resume_operation_id: self.resume_operation_id,
            execution_mode: self.execution_mode.clone(),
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
        let db_path = inspect_private_db_path(state_dir)?;
        // CDX-GUARD-022: Before opening read-write or setting `PRAGMA journal_mode = WAL`
        // (which mutates SQLite header bytes on disk), verify any existing non-empty DB
        // read-only so legacy `user_version = 1` or unknown schemas are refused fail-closed
        // without modifying a single byte on disk.
        let existing_len = std::fs::symlink_metadata(&db_path)
            .map(|m| m.len())
            .unwrap_or(0);
        if existing_len > 0 {
            let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
            let ro = Connection::open_with_flags(&db_path, ro_flags)
                .context("open existing AIFM companion SQLite store read-only for schema check")?;
            let ro_ver: i64 = ro
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .context("read existing AIFM SQLite user_version")?;
            if ro_ver != AIFM_SCHEMA_VERSION {
                anyhow::bail!(
                    "unsupported legacy or incompatible AIFM companion SQLite schema version {ro_ver}; V1 requires schema version {AIFM_SCHEMA_VERSION} without in-place migration"
                );
            }
            drop(ro);
        } else {
            // BUG-SIGKILL-02: Never write `PRAGMA journal_mode = WAL` (which stamps a
            // 4096-byte `user_version = 0` header on disk) directly onto `aifm_control.sqlite`
            // before strict policy validation and full genesis initialization commit.
            // Stage in a hidden private `0600` file, checkpoint back to DELETE mode, fsync,
            // and atomically rename into place so a rejected bootstrap policy or mid-init
            // SIGKILL can never brick subsequent boots.
            crate::policy::Policy::parse_strict_aifm(initial_policy_json.as_bytes()).map_err(
                |reason| {
                    anyhow::anyhow!(
                        "initial Mode 2 policy violates strict AIFM parser/privilege ceiling: {reason}"
                    )
                },
            )?;
            let parent_dir = db_path
                .parent()
                .context("AIFM companion SQLite path missing parent directory")?;
            let tmp_name = format!(
                ".tmp-init-{}-{}.sqlite",
                std::process::id(),
                Uuid::new_v4().simple()
            );
            let tmp_path = create_private_staging_file(parent_dir, &tmp_name)?;
            let stage_result: Result<()> = (|| {
                let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
                let mut stage_conn = Connection::open_with_flags(&tmp_path, flags)
                    .context("open staged AIFM companion SQLite store")?;
                stage_conn
                    .busy_timeout(Duration::from_secs(5))
                    .context("configure staged AIFM SQLite busy timeout")?;
                stage_conn
                    .execute_batch(
                        "PRAGMA trusted_schema = OFF;
                         PRAGMA journal_mode = WAL;
                         PRAGMA synchronous = FULL;
                         PRAGMA foreign_keys = ON;",
                    )
                    .context("configure staged AIFM SQLite pragmas")?;
                let tx = stage_conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .context("begin staged AIFM store init transaction")?;
                for schema in [
                    POLICY_SCHEMA,
                    MISSION_OPERATIONS_SCHEMA,
                    HISTORY_SCHEMA,
                    PERSISTENT_WORKSPACES_SCHEMA,
                ] {
                    tx.execute_batch(schema)
                        .context("initialize staged AIFM companion SQLite schema")?;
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
                .context("seed staged AIFM metadata row")?;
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
                .context("seed staged initial AIFM policy revision")?;
                let _ = append_audit_event_tx(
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
                    .context("set staged AIFM SQLite user_version")?;
                tx.commit()
                    .context("commit staged AIFM store init transaction")?;
                stage_conn
                    .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
                    .context("checkpoint staged AIFM SQLite store before atomic publish")?;
                drop(stage_conn);
                if let Ok(file) = std::fs::File::open(&tmp_path) {
                    let _ = file.sync_all();
                }
                std::fs::rename(&tmp_path, &db_path)
                    .context("atomically publish initialized AIFM companion SQLite store")?;
                sync_private_state_dir(parent_dir)?;
                Ok(())
            })();
            if let Err(err) = stage_result {
                let _ = std::fs::remove_file(&tmp_path);
                let _ = std::fs::remove_file(format!("{}-wal", tmp_path.display()));
                let _ = std::fs::remove_file(format!("{}-shm", tmp_path.display()));
                return Err(err);
            }
        }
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
        max_active_missions_for_data_workspace: Option<u32>,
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

        let tenant_revoked: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?1)",
                params![tenant_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query revoked_tenants failed".into()))?;
        if tenant_revoked {
            return Err(AifmStoreError::Conflict(
                "tenant has been revoked by kill-switch".into(),
            ));
        }

        let mission_revoked: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_missions WHERE mission_id = ?1)",
                params![req.mission.mission_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query revoked_missions failed".into()))?;
        if mission_revoked {
            return Err(AifmStoreError::Conflict(
                "mission_id has been revoked by kill-switch".into(),
            ));
        }

        if let Some(dws_id) = req.mission.data_workspace_id {
            let dws_revoked: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
                    params![tenant_id.to_string(), dws_id.to_string()],
                    |row| row.get(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query revoked_data_workspaces failed".into())
                })?;
            if dws_revoked {
                return Err(AifmStoreError::Conflict(
                    "data_workspace_id has been revoked by kill-switch".into(),
                ));
            }
        }

        // CDX-GUARD-023: Re-verify active policy generation & digest inside the IMMEDIATE
        // reservation transaction so a concurrent policy activation after async preflight
        // cannot slip past with a stale policy generation or digest.
        let (active_gen, active_sha): (i64, String) = tx
            .query_row(
                "SELECT active_policy_generation, active_policy_sha256 FROM aifm_meta WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| AifmStoreError::Unavailable("query active policy meta failed".into()))?;
        if active_gen != policy_generation as i64 || active_sha != req.mission.policy_digest {
            return Err(AifmStoreError::Conflict(
                "active policy changed before mission reservation commit".into(),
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
                    "data_workspace_id": req.mission.data_workspace_id,
                    "data_workspace_slug": req.mission.data_workspace_slug,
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

        if let (Some(dws_id), Some(dws_limit)) = (
            req.mission.data_workspace_id,
            max_active_missions_for_data_workspace,
        ) {
            let effective_limit = dws_limit.min(max_active_missions);
            let ws_active: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM mission_operations
                     WHERE installation_id = ?1 AND tenant_id = ?2
                       AND data_workspace_id = ?3 AND quota_held = 1",
                    params![
                        installation_id.to_string(),
                        tenant_id.to_string(),
                        dws_id.to_string()
                    ],
                    |row| row.get(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query data workspace mission quota failed".into())
                })?;
            if ws_active >= i64::from(effective_limit) {
                let audit_seq = append_audit_event_tx(
                    &tx,
                    &self.redactor,
                    installation_id,
                    tenant_id,
                    actor_id,
                    "mission.refused.data_workspace_quota",
                    &json!({
                        "operation_id": req.operation_id,
                        "mission_id": req.mission.mission_id,
                        "data_workspace_id": dws_id,
                        "data_workspace_slug": req.mission.data_workspace_slug,
                        "active_missions": ws_active,
                        "max_active_missions_for_data_workspace": effective_limit,
                    }),
                    now_unix,
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("append ws quota refusal audit failed".into())
                })?;
                tx.commit().map_err(|_| {
                    AifmStoreError::Unavailable("commit ws quota refusal failed".into())
                })?;
                self.record_audit_high_water(audit_seq);
                return Err(AifmStoreError::QuotaExceeded);
            }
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
                "data_workspace_id": req.mission.data_workspace_id,
                "data_workspace_slug": req.mission.data_workspace_slug,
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
                quota_held, audit_seq, created_at, observed_at, expires_at,
                data_workspace_id, data_workspace_slug
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, 'accepted', 0, ?9,
                ?10, ?11, ?12, ?13,
                ?14, 'submit',
                1, ?15, ?16, ?17, ?18,
                ?19, ?20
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
                req.mission.data_workspace_id.map(|id| id.to_string()),
                req.mission.data_workspace_slug.as_deref(),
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
            upsert_create_phase_tx(&tx, operation_id, MissionCreatePhaseV1::Created, now_unix)?;
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
            let mut unchanged = existing;
            unchanged.create_phase = MissionCreatePhaseV1::Created;
            return Ok(unchanged);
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
                "data_workspace_id": existing.data_workspace_id,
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
        upsert_create_phase_tx(&tx, operation_id, MissionCreatePhaseV1::Created, now_unix)?;
        let row =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit job observed failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(row)
    }

    /// ASTRA-008: Atomically arbitrate Kubernetes Job CREATE dispatch against concurrent
    /// kill-switch, cancellation, or removal under `BEGIN IMMEDIATE` (zero network wait
    /// inside the transaction).
    ///
    /// - If revocation/cancel/remove won BEFORE CREATE was sent, permanently records
    ///   `AbortedBeforeCreate` and (for revocation/removal) finalizes `Removed` with quota
    ///   released so zero CREATE ever leaves the process.
    /// - Otherwise records `InFlight` durably before returning `Proceed` so concurrent
    ///   kill-switch / removal / reconcile cannot release quota until CREATE resolves.
    pub fn begin_job_create_dispatch(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<BeginJobCreateOutcome, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin create dispatch tx failed".into()))?;
        let existing =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        if existing.installation_id != installation_id || existing.tenant_id != tenant_id {
            return Err(AifmStoreError::NotFound);
        }

        let scope_revoked = is_operation_scope_revoked_tx(&tx, &existing)?;
        let blocked = scope_revoked
            || existing.cancel_requested
            || existing.remove_requested
            || existing.revoked_at.is_some()
            || existing.terminal
            || existing.create_phase == MissionCreatePhaseV1::AbortedBeforeCreate;

        if blocked {
            let can_abort_unsent = existing.job_uid.is_none()
                && !matches!(
                    existing.create_phase,
                    MissionCreatePhaseV1::InFlight | MissionCreatePhaseV1::Created
                );
            let mut high_water = 0_i64;
            if can_abort_unsent {
                upsert_create_phase_tx(
                    &tx,
                    operation_id,
                    MissionCreatePhaseV1::AbortedBeforeCreate,
                    now_unix,
                )?;
                if (existing.remove_requested || scope_revoked || existing.revoked_at.is_some())
                    && !(existing.terminal
                        && existing.cleanup_confirmed
                        && existing.resources_absent
                        && !existing.quota_held)
                {
                    let audit_seq = append_audit_event_tx(
                        &tx,
                        &self.redactor,
                        installation_id,
                        tenant_id,
                        actor_id,
                        "mission.removed",
                        &json!({
                            "operation_id": operation_id,
                            "mission_id": existing.mission_id,
                            "data_workspace_id": existing.data_workspace_id,
                            "resources_absent": true,
                            "aborted_before_create": true,
                        }),
                        now_unix,
                    )
                    .map_err(|_| {
                        AifmStoreError::Unavailable(
                            "append abort-before-create audit failed".into(),
                        )
                    })?;
                    high_water = audit_seq;
                    tx.execute(
                        "UPDATE mission_operations
                         SET state = 'removed',
                             accepted = 0,
                             remove_requested = 1,
                             cancel_requested = 1,
                             delete_accepted = 1,
                             terminal = 1,
                             terminal_reason = COALESCE(terminal_reason, 'aborted_before_create'),
                             resources_absent = 1,
                             cleanup_confirmed = 1,
                             revocation_reason = COALESCE(revocation_reason, 'revoked_before_create'),
                             revoked_at = COALESCE(revoked_at, ?1),
                             quota_held = 0,
                             observed_at = ?1,
                             audit_seq = MAX(audit_seq, ?2)
                         WHERE operation_id = ?3",
                        params![now_unix, audit_seq, operation_id.to_string()],
                    )
                    .map_err(|_| {
                        AifmStoreError::Unavailable("finalize abort-before-create failed".into())
                    })?;
                }
            }
            let updated = load_operation_tx(&tx, &operation_id.to_string())?
                .ok_or(AifmStoreError::NotFound)?;
            tx.commit().map_err(|_| {
                AifmStoreError::Unavailable("commit abort-before-create failed".into())
            })?;
            if high_water > 0 {
                self.record_audit_high_water(high_water);
            }
            return Ok(BeginJobCreateOutcome::AbortedBeforeCreate(updated));
        }

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.job.create_in_flight",
            &json!({
                "operation_id": operation_id,
                "mission_id": existing.mission_id,
                "data_workspace_id": existing.data_workspace_id,
                "job_name": existing.job_name,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append create_in_flight audit failed".into()))?;
        upsert_create_phase_tx(&tx, operation_id, MissionCreatePhaseV1::InFlight, now_unix)?;
        tx.execute(
            "UPDATE mission_operations
             SET observed_at = ?1, audit_seq = MAX(audit_seq, ?2)
             WHERE operation_id = ?3",
            params![now_unix, audit_seq, operation_id.to_string()],
        )
        .map_err(|_| AifmStoreError::Unavailable("touch create_in_flight row failed".into()))?;
        let updated =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit create_in_flight failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(BeginJobCreateOutcome::Proceed(updated))
    }

    /// ASTRA-008: Durably record a non-uncertain CREATE phase transition (`ApiRejectedTransient`
    /// or `RejectedBeforeCreate`) when no `job_uid` was ever created.
    pub fn mark_job_create_phase(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        phase: MissionCreatePhaseV1,
        now_unix: i64,
    ) -> Result<(), AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin create_phase tx failed".into()))?;
        let existing =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        if existing.installation_id != installation_id || existing.tenant_id != tenant_id {
            return Err(AifmStoreError::NotFound);
        }
        // Never downgrade a confirmed Job UID back to a pre-create phase.
        if existing.job_uid.is_none() {
            upsert_create_phase_tx(&tx, operation_id, phase, now_unix)?;
        }
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit create_phase failed".into()))?;
        Ok(())
    }

    /// ASTRA-008: During kill-switch, if an operation has NOT yet started sending CREATE
    /// (`job_uid.is_none() && create_phase == NotSent`), atomically transition it to
    /// `AbortedBeforeCreate` + `Removed` with quota released so zero CREATE can ever be sent.
    ///
    /// Returns `Ok(Some(row))` when finalized as never-sent, or `Ok(None)` when CREATE is
    /// already `InFlight` or confirmed (caller MUST await resolution / delete by UID).
    pub fn try_abort_unsent_operation_on_kill_switch(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<Option<MissionOperationRow>, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin unsent abort tx failed".into()))?;
        let existing =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        if existing.installation_id != installation_id || existing.tenant_id != tenant_id {
            return Err(AifmStoreError::NotFound);
        }
        if existing.job_uid.is_some()
            || matches!(
                existing.create_phase,
                MissionCreatePhaseV1::InFlight | MissionCreatePhaseV1::Created
            )
        {
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit unsent check failed".into()))?;
            return Ok(None);
        }
        if existing.terminal
            && existing.cleanup_confirmed
            && existing.resources_absent
            && !existing.quota_held
        {
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit unsent noop failed".into()))?;
            return Ok(Some(existing));
        }
        upsert_create_phase_tx(
            &tx,
            operation_id,
            MissionCreatePhaseV1::AbortedBeforeCreate,
            now_unix,
        )?;
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.removed",
            &json!({
                "operation_id": operation_id,
                "mission_id": existing.mission_id,
                "data_workspace_id": existing.data_workspace_id,
                "resources_absent": true,
                "aborted_before_create": true,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append unsent abort audit failed".into()))?;
        tx.execute(
            "UPDATE mission_operations
             SET state = 'removed',
                 accepted = 0,
                 remove_requested = 1,
                 cancel_requested = 1,
                 delete_accepted = 1,
                 terminal = 1,
                 terminal_reason = COALESCE(terminal_reason, 'aborted_before_create'),
                 resources_absent = 1,
                 cleanup_confirmed = 1,
                 revocation_reason = COALESCE(revocation_reason, 'kill_switch_before_create'),
                 revoked_at = COALESCE(revoked_at, ?1),
                 quota_held = 0,
                 observed_at = ?1,
                 audit_seq = MAX(audit_seq, ?2)
             WHERE operation_id = ?3",
            params![now_unix, audit_seq, operation_id.to_string()],
        )
        .map_err(|_| AifmStoreError::Unavailable("update unsent abort row failed".into()))?;
        let updated =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit unsent abort failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(Some(updated))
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

        // Monotonic state guard inside IMMEDIATE transaction: a stale async reconcile
        // must never resurrect a concurrently cancelled, removed, revoked, suspended, or
        // confirmed-terminal operation back to `accepted = 1`. Allow a late explicit
        // `POST /remove` to advance an already-reconciled terminal operation into `Removed`.
        let late_remove_transition = previous.remove_requested
            && update.state == MissionOperationStateV1::Removed
            && previous.state != MissionOperationStateV1::Removed;
        if previous.terminal
            && previous.cleanup_confirmed
            && previous.resources_absent
            && !previous.quota_held
            && !late_remove_transition
        {
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit reconcile no-op failed".into()))?;
            return Ok(previous);
        }
        if previous.state == MissionOperationStateV1::SuspendedForApproval
            && previous.cleanup_confirmed
            && previous.resources_absent
            && !previous.quota_held
            && !matches!(
                update.state,
                MissionOperationStateV1::Cancelled | MissionOperationStateV1::Removed
            )
        {
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit reconcile no-op failed".into()))?;
            return Ok(previous);
        }

        let mission_revoked = is_operation_scope_revoked_tx(&tx, &previous)?;

        let concurrently_revoked = previous.cancel_requested
            || previous.remove_requested
            || previous.revoked_at.is_some()
            || mission_revoked;
        // ASTRA-008: While CREATE is still in flight / uncertain with no observed `job_uid`,
        // forbid finalizing `Removed` / `Cancelled` / `cleanup_confirmed` / `resources_absent`
        // or releasing held quota under the same IMMEDIATE transaction.
        let create_still_uncertain = previous.job_uid.is_none()
            && update.job_uid.is_none()
            && previous.create_phase == MissionCreatePhaseV1::InFlight;
        let effective_resources_absent = if create_still_uncertain {
            false
        } else {
            update.resources_absent
        };
        let effective_cleanup_confirmed = if create_still_uncertain {
            false
        } else {
            update.cleanup_confirmed
        };
        let effective_accepted = if concurrently_revoked || previous.terminal {
            false
        } else {
            update.accepted
        };
        let effective_terminal = if create_still_uncertain {
            previous.terminal
        } else {
            previous.terminal || update.terminal
        };
        let effective_state = if previous.state == MissionOperationStateV1::Removed {
            MissionOperationStateV1::Removed
        } else if create_still_uncertain
            && matches!(
                update.state,
                MissionOperationStateV1::Removed
                    | MissionOperationStateV1::Cancelled
                    | MissionOperationStateV1::Failed
            )
        {
            previous.state
        } else if previous.state == MissionOperationStateV1::Cancelled
            && update.state != MissionOperationStateV1::Removed
        {
            MissionOperationStateV1::Cancelled
        } else if concurrently_revoked
            && matches!(
                update.state,
                MissionOperationStateV1::Accepted | MissionOperationStateV1::PodObserved
            )
        {
            previous.state
        } else {
            update.state
        };
        let effective_revoked_at = previous.revoked_at.or(update.revoked_at);
        let effective_revocation_reason = previous.revocation_reason.clone().or_else(|| {
            update
                .revocation_reason
                .as_deref()
                .map(|r| self.redactor.text(r))
        });
        let effective_terminal_reason = previous.terminal_reason.clone().or_else(|| {
            if create_still_uncertain {
                None
            } else {
                update
                    .terminal_reason
                    .as_deref()
                    .map(|r| self.redactor.text(r))
            }
        });
        let effective_quota_held = if !previous.quota_held {
            false
        } else if create_still_uncertain
            || (!update.quota_held && !(effective_resources_absent && effective_cleanup_confirmed))
        {
            // Invariant HYP-GRD-001 + ASTRA-008: never release held quota while CREATE is
            // uncertain or without confirmed resource absence AND cleanup confirmation.
            true
        } else {
            update.quota_held
        };

        let identity_json = update
            .identity
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| {
                AifmStoreError::Unavailable("serialize workload identity failed".into())
            })?;

        let audit_seq = if let Some(kind) = &update.audit_kind {
            let mut payload = update.audit_payload.clone();
            if let (Some(dws_id), Some(map)) = (previous.data_workspace_id, payload.as_object_mut())
            {
                map.entry("data_workspace_id")
                    .or_insert_with(|| json!(dws_id));
            }
            Some(
                append_audit_event_tx(
                    &tx,
                    &self.redactor,
                    update.installation_id,
                    update.tenant_id,
                    &update.actor_id,
                    kind,
                    &payload,
                    update.now_unix,
                )
                .map_err(|_| AifmStoreError::Unavailable("append reconcile audit failed".into()))?,
            )
        } else {
            None
        };

        let effective_job_uid = update.job_uid.or(previous.job_uid);
        let effective_job_rv = update
            .job_resource_version
            .or(previous.job_resource_version);
        let effective_pod_name = update.pod_name.or(previous.pod_name);
        let effective_pod_uid = update.pod_uid.or(previous.pod_uid);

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
                effective_state.as_str(),
                i64::from(effective_accepted),
                effective_job_uid,
                effective_job_rv,
                effective_pod_name,
                effective_pod_uid,
                i64::from(previous.pod_replacement_detected || update.pod_replacement_detected),
                identity_json,
                i64::from(effective_terminal),
                effective_terminal_reason,
                i64::from(effective_resources_absent),
                i64::from(effective_cleanup_confirmed),
                effective_revocation_reason,
                effective_revoked_at,
                i64::from(effective_quota_held),
                update.now_unix,
                audit_seq.unwrap_or(0),
                update.operation_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update reconciled mission failed".into()))?;

        if effective_accepted {
            if let (Some(pod_uid), Some(pod_name), Some(id_json)) =
                (&effective_pod_uid, &effective_pod_name, &identity_json)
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
        } else if effective_revoked_at.is_some()
            || update.pod_replacement_detected
            || effective_terminal
        {
            let reason = effective_revocation_reason
                .as_deref()
                .or(effective_terminal_reason.as_deref())
                .unwrap_or("admission_closed");
            tx.execute(
                "UPDATE mission_admissions
                 SET active = 0,
                     revoked_at = COALESCE(revoked_at, ?1),
                     revocation_reason = COALESCE(revocation_reason, ?2)
                 WHERE mission_id = ?3 AND active = 1",
                params![
                    effective_revoked_at.unwrap_or(update.now_unix),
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

        if action == "cancel" {
            tx.execute(
                "INSERT OR REPLACE INTO revoked_missions (
                    mission_id, installation_id, tenant_id, revocation_id,
                    actor_id, reason, revoked_at, audit_seq
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    existing.mission_id.to_string(),
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    format!("aifm-cancel-{}", req.request_id),
                    actor_id,
                    revocation_reason,
                    now_unix,
                    audit_seq,
                ],
            )
            .map_err(|_| AifmStoreError::Unavailable("insert revoked_missions failed".into()))?;
        }

        let updated =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit mutation failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(RecordMutationOutcome::Recorded(updated))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_suspend_for_approval_request(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        operation_id: Uuid,
        req: &MissionSuspendForApprovalRequestV1,
        request_sha256: &str,
        now_unix: i64,
    ) -> Result<RecordMutationOutcome, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin suspend tx failed".into()))?;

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
                && prev_action == "suspend_for_approval"
                && prev_sha == request_sha256
            {
                tx.commit()
                    .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
                return Ok(RecordMutationOutcome::Replayed(existing));
            }
            return Err(AifmStoreError::Conflict(
                "suspend request_id already used with divergent intent".into(),
            ));
        }

        let mission_revoked: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_missions WHERE mission_id = ?1)",
                params![existing.mission_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query revoked_missions failed".into()))?;
        if mission_revoked
            || existing.terminal
            || existing.revoked_at.is_some()
            || existing.cancel_requested
            || existing.remove_requested
        {
            return Err(AifmStoreError::Conflict(
                "cannot suspend a revoked or terminal mission".into(),
            ));
        }
        if existing.state == MissionOperationStateV1::SuspendedForApproval
            || existing.approval_checkpoint.is_some()
        {
            return Err(AifmStoreError::Conflict(
                "mission is already suspended for approval".into(),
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

        let checkpoint = MissionApprovalCheckpointV1 {
            approval_request_id: self.redactor.text(&req.approval_request_id),
            approval_digest: req.approval_digest.clone(),
            checkpoint_sha256: req.checkpoint_sha256.clone(),
            checkpoint_generation: req.checkpoint_generation,
            approval_expires_at: req.approval_expires_at,
            pod1_uid: existing.pod_uid.clone().or_else(|| req.pod_uid.clone()),
            pod1_destruction_confirmed: false,
            suspended_at: now_unix,
        };
        let checkpoint_json = serde_json::to_string(&checkpoint).map_err(|_| {
            AifmStoreError::Unavailable("serialize approval checkpoint failed".into())
        })?;

        tx.execute(
            "INSERT INTO mission_mutations (request_id, operation_id, action, request_sha256, recorded_at)
             VALUES (?1, ?2, 'suspend_for_approval', ?3, ?4)",
            params![
                req.request_id.to_string(),
                operation_id.to_string(),
                request_sha256,
                now_unix,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert suspend mutation failed".into()))?;

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.suspend_for_approval.requested",
            &json!({
                "operation_id": operation_id,
                "mission_id": existing.mission_id,
                "request_id": req.request_id,
                "approval_request_id": checkpoint.approval_request_id,
                "approval_digest": checkpoint.approval_digest,
                "checkpoint_sha256": checkpoint.checkpoint_sha256,
                "checkpoint_generation": checkpoint.checkpoint_generation,
                "pod1_uid": checkpoint.pod1_uid,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append suspend audit failed".into()))?;

        tx.execute(
            "UPDATE mission_operations
             SET accepted = 0,
                 last_request_id = ?1,
                 last_request_action = 'suspend_for_approval',
                 approval_checkpoint_json = ?2,
                 observed_at = ?3,
                 audit_seq = MAX(audit_seq, ?4)
             WHERE operation_id = ?5",
            params![
                req.request_id.to_string(),
                checkpoint_json,
                now_unix,
                audit_seq,
                operation_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update suspend mission failed".into()))?;

        tx.execute(
            "UPDATE mission_admissions
             SET active = 0,
                 revoked_at = COALESCE(revoked_at, ?1),
                 revocation_reason = COALESCE(revocation_reason, 'suspended_for_approval')
             WHERE mission_id = ?2 AND active = 1",
            params![now_unix, existing.mission_id.to_string()],
        )
        .map_err(|_| AifmStoreError::Unavailable("close admission on suspend failed".into()))?;

        let updated =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit suspend failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(RecordMutationOutcome::Recorded(updated))
    }

    /// Persist confirmed Pod 1 / Job 1 destruction and immediately release the
    /// tenant's active mission quota slot (`quota_held = 0`) while retaining the
    /// durable `SUSPENDED_FOR_APPROVAL` checkpoint for Pod 2 resume.
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_suspended_for_approval(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<MissionOperationRow, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin confirm suspend tx failed".into()))?;

        let existing = load_operation_tx(&tx, &operation_id.to_string())?
            .filter(|row| row.installation_id == installation_id && row.tenant_id == tenant_id)
            .ok_or(AifmStoreError::NotFound)?;

        let mission_or_tenant_revoked: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_missions WHERE mission_id = ?1)
                     OR EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?2)",
                params![existing.mission_id.to_string(), tenant_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query revocation state failed".into()))?;
        if mission_or_tenant_revoked
            || existing.cancel_requested
            || existing.remove_requested
            || existing.terminal
            || existing.revoked_at.is_some()
        {
            return Err(AifmStoreError::Conflict(
                "cannot confirm suspend_for_approval for a revoked, cancelled, or terminal mission"
                    .into(),
            ));
        }

        let mut checkpoint = existing.approval_checkpoint.clone().ok_or_else(|| {
            AifmStoreError::Conflict("mission has no pending approval checkpoint".into())
        })?;
        if existing.state == MissionOperationStateV1::SuspendedForApproval
            && checkpoint.pod1_destruction_confirmed
            && existing.resources_absent
            && existing.cleanup_confirmed
            && !existing.quota_held
        {
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
            return Ok(existing);
        }
        checkpoint.pod1_destruction_confirmed = true;
        if checkpoint.pod1_uid.is_none() {
            checkpoint.pod1_uid = existing.pod_uid.clone();
        }
        let checkpoint_json = serde_json::to_string(&checkpoint).map_err(|_| {
            AifmStoreError::Unavailable("serialize approval checkpoint failed".into())
        })?;

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.suspended_for_approval.confirmed",
            &json!({
                "operation_id": operation_id,
                "mission_id": existing.mission_id,
                "approval_request_id": checkpoint.approval_request_id,
                "approval_digest": checkpoint.approval_digest,
                "checkpoint_sha256": checkpoint.checkpoint_sha256,
                "checkpoint_generation": checkpoint.checkpoint_generation,
                "pod1_uid": checkpoint.pod1_uid,
                "pod1_destruction_confirmed": true,
                "quota_released": true,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append confirm suspend audit failed".into()))?;

        tx.execute(
            "UPDATE mission_operations
             SET state = 'suspended_for_approval',
                 accepted = 0,
                 delete_accepted = 1,
                 resources_absent = 1,
                 cleanup_confirmed = 1,
                 quota_held = 0,
                 approval_checkpoint_json = ?1,
                 observed_at = ?2,
                 audit_seq = MAX(audit_seq, ?3)
             WHERE operation_id = ?4",
            params![
                checkpoint_json,
                now_unix,
                audit_seq,
                operation_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("confirm suspended_for_approval failed".into()))?;

        let updated =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit confirm suspend failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(updated)
    }

    /// Atomically verify checkpoint/digest/non-revocation/non-expiration, enforce
    /// at-most-once resume idempotency, acquire a fresh tenant quota slot, and
    /// reserve a brand-new Pod 2 operation (`execution_mode = "resume"`).
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_mission_resume(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        suspended_operation_id: Uuid,
        req: &MissionResumeRequestV1,
        resume_request_sha256: &str,
        policy_generation: u64,
        cluster_id: &str,
        namespace: &str,
        job_name: &str,
        max_active_missions: u32,
        max_active_missions_for_data_workspace: Option<u32>,
        now_unix: i64,
    ) -> Result<ReserveMissionOutcome, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin resume tx failed".into()))?;

        let op1 = load_operation_tx(&tx, &suspended_operation_id.to_string())?
            .filter(|row| row.installation_id == installation_id && row.tenant_id == tenant_id)
            .ok_or(AifmStoreError::NotFound)?;

        // 1. Idempotent replay check on `resume_operation_id`.
        if let Some(existing_op2) = load_operation_tx(&tx, &req.resume_operation_id.to_string())? {
            if existing_op2.installation_id != installation_id
                || existing_op2.tenant_id != tenant_id
                || existing_op2.resumed_from_operation_id != Some(suspended_operation_id)
            {
                return Err(AifmStoreError::Conflict(
                    "resume_operation_id already belongs to another operation".into(),
                ));
            }
            if existing_op2.request_sha256 == resume_request_sha256 {
                tx.commit()
                    .map_err(|_| AifmStoreError::Unavailable("commit failed".into()))?;
                return Ok(ReserveMissionOutcome::Existing(existing_op2));
            }
            return Err(AifmStoreError::Conflict(
                "resume_operation_id already reserved with divergent payload".into(),
            ));
        }

        // 2. Enforce at-most-once resume on `op1`.
        if op1.resume_operation_id.is_some() {
            return Err(AifmStoreError::Conflict(
                "suspended mission was already resumed by another resume_operation_id".into(),
            ));
        }

        // 3. Fail closed if tenant or mission was revoked, cancelled, removed, or terminated.
        let mission_revoked: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_missions WHERE mission_id = ?1)
                     OR EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?2)",
                params![op1.mission_id.to_string(), tenant_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query revoked_missions failed".into()))?;
        if mission_revoked
            || op1.revoked_at.is_some()
            || op1.cancel_requested
            || op1.remove_requested
            || op1.terminal
        {
            return Err(AifmStoreError::Conflict(
                "cannot resume a revoked or terminated mission".into(),
            ));
        }

        // 4. Require confirmed SUSPENDED_FOR_APPROVAL + Pod 1 destruction + released quota.
        if op1.state != MissionOperationStateV1::SuspendedForApproval
            || !op1.cleanup_confirmed
            || !op1.resources_absent
            || op1.quota_held
        {
            return Err(AifmStoreError::Conflict(
                "mission is not suspended with confirmed Pod 1 destruction".into(),
            ));
        }

        let Some(checkpoint) = op1.approval_checkpoint.clone() else {
            return Err(AifmStoreError::Conflict(
                "suspended mission has no durable approval checkpoint".into(),
            ));
        };
        if !checkpoint.pod1_destruction_confirmed {
            return Err(AifmStoreError::Conflict(
                "Pod 1 destruction not yet confirmed".into(),
            ));
        }
        if op1.generation != req.expected_generation {
            return Err(AifmStoreError::Conflict(
                "expected_generation does not match suspended mission".into(),
            ));
        }

        // 5. Verify exact approval correlation, canonical digest, and checkpoint match.
        let digest_match = crate::audit::constant_time_eq(
            checkpoint.approval_digest.as_bytes(),
            req.approval_digest.as_bytes(),
        );
        let ckpt_match = crate::audit::constant_time_eq(
            checkpoint.checkpoint_sha256.as_bytes(),
            req.checkpoint_sha256.as_bytes(),
        );
        if checkpoint.approval_request_id != req.approval_request_id
            || !digest_match
            || !ckpt_match
            || checkpoint.checkpoint_generation != req.checkpoint_generation
        {
            let audit_seq = append_audit_event_tx(
                &tx,
                &self.redactor,
                installation_id,
                tenant_id,
                actor_id,
                "mission.resume.refused.mismatch",
                &json!({
                    "suspended_operation_id": suspended_operation_id,
                    "resume_operation_id": req.resume_operation_id,
                    "mission_id": op1.mission_id,
                }),
                now_unix,
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("append resume refusal audit failed".into())
            })?;
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit resume refusal failed".into()))?;
            self.record_audit_high_water(audit_seq);
            return Err(AifmStoreError::Conflict(
                "approval request, canonical digest, or checkpoint mismatch".into(),
            ));
        }

        // 6. Verify non-expiration.
        if checkpoint
            .approval_expires_at
            .is_some_and(|exp| now_unix >= exp)
            || now_unix >= req.expires_at
        {
            let audit_seq = append_audit_event_tx(
                &tx,
                &self.redactor,
                installation_id,
                tenant_id,
                actor_id,
                "mission.resume.refused.expired",
                &json!({
                    "suspended_operation_id": suspended_operation_id,
                    "resume_operation_id": req.resume_operation_id,
                    "mission_id": op1.mission_id,
                }),
                now_unix,
            )
            .map_err(|_| AifmStoreError::Unavailable("append resume expiry audit failed".into()))?;
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit resume expiry failed".into()))?;
            self.record_audit_high_water(audit_seq);
            return Err(AifmStoreError::Conflict(
                "approval window or resume deadline expired".into(),
            ));
        }

        // 7. Distinct attempt_id required for Pod 2.
        if req.resume_attempt_id == op1.request.mission.attempt_id {
            return Err(AifmStoreError::Conflict(
                "resume_attempt_id must be distinct from Pod 1 attempt_id".into(),
            ));
        }
        let attempt_exists: Option<String> = tx
            .query_row(
                "SELECT operation_id FROM mission_operations
                 WHERE mission_id = ?1 AND attempt_id = ?2",
                params![
                    op1.mission_id.to_string(),
                    req.resume_attempt_id.to_string()
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| AifmStoreError::Unavailable("query resume attempt failed".into()))?;
        if attempt_exists.is_some() {
            return Err(AifmStoreError::Conflict(
                "resume_attempt_id already reserved for this mission".into(),
            ));
        }

        // CDX-GUARD-023: Re-verify active policy generation & digest inside the IMMEDIATE
        // resume reservation transaction after async sandbox preflight.
        let (active_gen, active_sha): (i64, String) = tx
            .query_row(
                "SELECT active_policy_generation, active_policy_sha256 FROM aifm_meta WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| AifmStoreError::Unavailable("query active policy meta failed".into()))?;
        if active_gen != req.expected_policy_generation as i64 || active_sha != req.policy_digest {
            return Err(AifmStoreError::Conflict(
                "active policy changed before mission resume reservation commit".into(),
            ));
        }

        if let Some(dws_id) = op1.data_workspace_id {
            let dws_revoked: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
                    params![tenant_id.to_string(), dws_id.to_string()],
                    |row| row.get(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query revoked_data_workspaces failed".into())
                })?;
            if dws_revoked {
                return Err(AifmStoreError::Conflict(
                    "data_workspace_id has been revoked by kill-switch".into(),
                ));
            }
        }

        // 8. Acquire fresh quota slot for Pod 2.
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
                "mission.resume.refused.quota",
                &json!({
                    "suspended_operation_id": suspended_operation_id,
                    "resume_operation_id": req.resume_operation_id,
                    "mission_id": op1.mission_id,
                    "data_workspace_id": op1.data_workspace_id,
                    "data_workspace_slug": op1.data_workspace_slug,
                    "active_missions": active_count,
                    "max_active_missions": max_active_missions,
                }),
                now_unix,
            )
            .map_err(|_| AifmStoreError::Unavailable("append resume quota audit failed".into()))?;
            tx.commit()
                .map_err(|_| AifmStoreError::Unavailable("commit resume quota failed".into()))?;
            self.record_audit_high_water(audit_seq);
            return Err(AifmStoreError::QuotaExceeded);
        }
        if let (Some(dws_id), Some(dws_limit)) = (
            op1.data_workspace_id,
            max_active_missions_for_data_workspace,
        ) {
            let effective_limit = dws_limit.min(max_active_missions);
            let ws_active: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM mission_operations
                     WHERE installation_id = ?1 AND tenant_id = ?2
                       AND data_workspace_id = ?3 AND quota_held = 1",
                    params![
                        installation_id.to_string(),
                        tenant_id.to_string(),
                        dws_id.to_string()
                    ],
                    |row| row.get(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query data workspace mission quota failed".into())
                })?;
            if ws_active >= i64::from(effective_limit) {
                let audit_seq = append_audit_event_tx(
                    &tx,
                    &self.redactor,
                    installation_id,
                    tenant_id,
                    actor_id,
                    "mission.resume.refused.data_workspace_quota",
                    &json!({
                        "suspended_operation_id": suspended_operation_id,
                        "resume_operation_id": req.resume_operation_id,
                        "mission_id": op1.mission_id,
                        "data_workspace_id": dws_id,
                        "data_workspace_slug": op1.data_workspace_slug,
                        "active_missions": ws_active,
                        "max_active_missions_for_data_workspace": effective_limit,
                    }),
                    now_unix,
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("append resume ws quota audit failed".into())
                })?;
                tx.commit().map_err(|_| {
                    AifmStoreError::Unavailable("commit resume ws quota failed".into())
                })?;
                self.record_audit_high_water(audit_seq);
                return Err(AifmStoreError::QuotaExceeded);
            }
        }

        // 9. Build Pod 2 MissionOperationRequestV1 derived from op1 with incremented
        // generation, fresh attempt_id, updated policy_digest and expires_at.
        let next_generation = op1
            .generation
            .checked_add(1)
            .ok_or_else(|| AifmStoreError::Unavailable("generation overflow".into()))?;
        let mut op2_req = op1.request.clone();
        op2_req.operation_id = req.resume_operation_id;
        op2_req.expected_policy_generation = req.expected_policy_generation;
        op2_req.mission.attempt_id = req.resume_attempt_id;
        op2_req.mission.generation = next_generation;
        op2_req.mission.policy_digest = req.policy_digest.clone();
        op2_req.mission.expires_at = req.expires_at;

        let admission_id = Uuid::new_v4();
        let op2_req_json = serde_json::to_string(&op2_req).map_err(|_| {
            AifmStoreError::Unavailable("serialize resume op2 request failed".into())
        })?;
        let checkpoint_json = serde_json::to_string(&checkpoint)
            .map_err(|_| AifmStoreError::Unavailable("serialize checkpoint failed".into()))?;
        let prev_pod_uid = checkpoint.pod1_uid.clone().or_else(|| op1.pod_uid.clone());

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.resume.reserved",
            &json!({
                "suspended_operation_id": suspended_operation_id,
                "resume_operation_id": req.resume_operation_id,
                "mission_id": op1.mission_id,
                "resume_attempt_id": req.resume_attempt_id,
                "admission_id": admission_id,
                "generation": next_generation,
                "job_name": job_name,
                "approval_request_id": req.approval_request_id,
                "approval_digest": req.approval_digest,
                "approval_id": req.approval_id,
                "approver_id": req.approver_id,
                "checkpoint_sha256": req.checkpoint_sha256,
                "checkpoint_generation": req.checkpoint_generation,
                "previous_pod_uid": prev_pod_uid,
                "execution_mode": "resume",
                "data_workspace_id": op1.data_workspace_id,
                "data_workspace_slug": op1.data_workspace_slug,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append resume audit failed".into()))?;

        // Close op1 durably as resumed (at-most-once link to op2).
        tx.execute(
            "UPDATE mission_operations
             SET terminal = 1,
                 terminal_reason = 'resumed_for_approval',
                 resume_operation_id = ?1,
                 observed_at = ?2,
                 audit_seq = MAX(audit_seq, ?3)
             WHERE operation_id = ?4",
            params![
                req.resume_operation_id.to_string(),
                now_unix,
                audit_seq,
                suspended_operation_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("close suspended op1 on resume failed".into()))?;

        // Reserve fresh op2 with quota_held = 1 and previous_pod_uid binding.
        tx.execute(
            "INSERT INTO mission_operations (
                operation_id, installation_id, tenant_id, mission_id, attempt_id, admission_id,
                request_sha256, request_json, state, accepted, generation,
                policy_generation, cluster_id, namespace, job_name,
                last_request_id, last_request_action,
                quota_held, audit_seq, created_at, observed_at, expires_at,
                approval_checkpoint_json, resumed_from_operation_id, previous_pod_uid, execution_mode,
                data_workspace_id, data_workspace_slug
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, 'accepted', 0, ?9,
                ?10, ?11, ?12, ?13,
                ?14, 'resume',
                1, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, 'resume',
                ?22, ?23
            )",
            params![
                req.resume_operation_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
                op1.mission_id.to_string(),
                req.resume_attempt_id.to_string(),
                admission_id.to_string(),
                resume_request_sha256,
                op2_req_json,
                next_generation as i64,
                policy_generation as i64,
                cluster_id,
                namespace,
                job_name,
                req.resume_operation_id.to_string(),
                audit_seq,
                now_unix,
                now_unix,
                req.expires_at,
                checkpoint_json,
                suspended_operation_id.to_string(),
                prev_pod_uid,
                op1.data_workspace_id.map(|id| id.to_string()),
                op1.data_workspace_slug.as_deref(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert resumed mission operation failed".into()))?;

        let op2 =
            load_operation_tx(&tx, &req.resume_operation_id.to_string())?.ok_or_else(|| {
                AifmStoreError::Unavailable("reload resumed mission operation failed".into())
            })?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit mission resume failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(ReserveMissionOutcome::Reserved(op2))
    }

    /// Durably record a kill-switch revocation for `mission_id` and return all
    /// live operations for that mission requiring immediate Kubernetes deletion.
    #[allow(clippy::too_many_arguments)]
    pub fn record_kill_switch_revocation_for_mission(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
        now_unix: i64,
    ) -> Result<Vec<MissionOperationRow>, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin kill-switch tx failed".into()))?;

        let foreign_owner: bool = tx
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM mission_operations
                    WHERE mission_id = ?1 AND (installation_id != ?2 OR tenant_id != ?3)
                 ) OR EXISTS(
                    SELECT 1 FROM revoked_missions
                    WHERE mission_id = ?1 AND (installation_id != ?2 OR tenant_id != ?3)
                 )",
                params![
                    mission_id.to_string(),
                    installation_id.to_string(),
                    tenant_id.to_string(),
                ],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("check mission tenant ownership failed".into())
            })?;
        if foreign_owner {
            return Ok(Vec::new());
        }

        let safe_reason = self.redactor.text(reason);
        let safe_actor = self.redactor.text(actor_id);
        let safe_rev_id = self.redactor.text(revocation_id);

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            &safe_actor,
            "mission.kill_switch.revoked",
            &json!({
                "mission_id": mission_id,
                "revocation_id": safe_rev_id,
                "reason": safe_reason,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append kill-switch audit failed".into()))?;

        tx.execute(
            "INSERT OR REPLACE INTO revoked_missions (
                mission_id, installation_id, tenant_id, revocation_id,
                actor_id, reason, revoked_at, audit_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                mission_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
                safe_rev_id,
                safe_actor,
                safe_reason,
                now_unix,
                audit_seq,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("upsert revoked_missions failed".into()))?;

        let op_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT operation_id FROM mission_operations
                     WHERE mission_id = ?1 AND installation_id = ?2 AND tenant_id = ?3
                       AND (terminal = 0 OR quota_held = 1)",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare kill-switch ops failed".into())
                })?;
            let rows = stmt
                .query_map(
                    params![
                        mission_id.to_string(),
                        installation_id.to_string(),
                        tenant_id.to_string(),
                    ],
                    |row| row.get(0),
                )
                .map_err(|_| AifmStoreError::Unavailable("query kill-switch ops failed".into()))?;
            let mut ids = Vec::new();
            for item in rows {
                ids.push(item.map_err(|_| {
                    AifmStoreError::Unavailable("read kill-switch op id failed".into())
                })?);
            }
            ids
        };

        tx.execute(
            "UPDATE mission_admissions
             SET active = 0,
                 revoked_at = COALESCE(revoked_at, ?1),
                 revocation_reason = COALESCE(revocation_reason, ?2)
             WHERE mission_id = ?3 AND installation_id = ?4 AND tenant_id = ?5 AND active = 1",
            params![
                now_unix,
                safe_reason,
                mission_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("revoke admissions on kill-switch failed".into())
        })?;

        let mut affected = Vec::new();
        for op_id in op_ids {
            let Some(existing) = load_operation_tx(&tx, &op_id)? else {
                continue;
            };
            if existing.state == MissionOperationStateV1::SuspendedForApproval
                && existing.resources_absent
                && existing.cleanup_confirmed
            {
                // Pod 1 was already destroyed; finalize immediately as Cancelled + revoked.
                tx.execute(
                    "UPDATE mission_operations
                     SET state = 'cancelled',
                         accepted = 0,
                         cancel_requested = 1,
                         terminal = 1,
                         terminal_reason = 'revoked_by_kill_switch',
                         revocation_reason = COALESCE(revocation_reason, ?1),
                         revoked_at = COALESCE(revoked_at, ?2),
                         quota_held = 0,
                         observed_at = ?3,
                         audit_seq = MAX(audit_seq, ?4)
                     WHERE operation_id = ?5",
                    params![safe_reason, now_unix, now_unix, audit_seq, op_id],
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("cancel suspended op on kill-switch failed".into())
                })?;
            } else {
                tx.execute(
                    "UPDATE mission_operations
                     SET accepted = 0,
                         cancel_requested = 1,
                         remove_requested = 1,
                         revocation_reason = COALESCE(revocation_reason, ?1),
                         revoked_at = COALESCE(revoked_at, ?2),
                         observed_at = ?3,
                         audit_seq = MAX(audit_seq, ?4)
                     WHERE operation_id = ?5",
                    params![safe_reason, now_unix, now_unix, audit_seq, op_id],
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("mark active op on kill-switch failed".into())
                })?;
                if let Some(updated) = load_operation_tx(&tx, &op_id)? {
                    affected.push(updated);
                }
            }
        }

        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit kill-switch failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(affected)
    }

    /// Durably revoke the tenant AND every active/suspended mission for `(installation_id, tenant_id)`
    /// inside one atomic IMMEDIATE transaction (preventing new mission admissions both immediately
    /// and across cold gateway restarts).
    pub fn record_kill_switch_revocation_all_active(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
        now_unix: i64,
    ) -> Result<Vec<MissionOperationRow>, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| {
                AifmStoreError::Unavailable("begin tenant kill-switch tx failed".into())
            })?;

        let safe_reason = self.redactor.text(reason);
        let safe_actor = self.redactor.text(actor_id);
        let safe_rev_id = self.redactor.text(revocation_id);

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            &safe_actor,
            "tenant.kill_switch.revoked",
            &json!({
                "tenant_id": tenant_id,
                "revocation_id": safe_rev_id,
                "reason": safe_reason,
            }),
            now_unix,
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("append tenant kill-switch audit failed".into())
        })?;

        tx.execute(
            "INSERT OR REPLACE INTO revoked_tenants (
                tenant_id, installation_id, revocation_id, actor_id, reason, revoked_at, audit_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                tenant_id.to_string(),
                installation_id.to_string(),
                safe_rev_id,
                safe_actor,
                safe_reason,
                now_unix,
                audit_seq,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("upsert revoked_tenants failed".into()))?;

        let active_ops: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT operation_id, mission_id FROM mission_operations
                     WHERE installation_id = ?1 AND tenant_id = ?2
                       AND (terminal = 0 OR quota_held = 1)",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare active ops query failed".into())
                })?;
            let rows = stmt
                .query_map(
                    params![installation_id.to_string(), tenant_id.to_string()],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .map_err(|_| AifmStoreError::Unavailable("query active ops failed".into()))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(
                    row.map_err(|_| AifmStoreError::Unavailable("read active op failed".into()))?,
                );
            }
            out
        };

        let mut seen_missions = std::collections::HashSet::new();
        for (_, mid_str) in &active_ops {
            if seen_missions.insert(mid_str.clone()) {
                tx.execute(
                    "INSERT OR REPLACE INTO revoked_missions (
                        mission_id, installation_id, tenant_id, revocation_id,
                        actor_id, reason, revoked_at, audit_seq
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        mid_str,
                        installation_id.to_string(),
                        tenant_id.to_string(),
                        safe_rev_id,
                        safe_actor,
                        safe_reason,
                        now_unix,
                        audit_seq,
                    ],
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("upsert revoked_missions failed".into())
                })?;
            }
        }

        tx.execute(
            "UPDATE mission_admissions
             SET active = 0,
                 revoked_at = COALESCE(revoked_at, ?1),
                 revocation_reason = COALESCE(revocation_reason, ?2)
             WHERE installation_id = ?3 AND tenant_id = ?4 AND active = 1",
            params![
                now_unix,
                safe_reason,
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("revoke tenant admissions on kill-switch failed".into())
        })?;

        let mut all_affected = Vec::new();
        for (op_id, _) in active_ops {
            let Some(existing) = load_operation_tx(&tx, &op_id)? else {
                continue;
            };
            if existing.state == MissionOperationStateV1::SuspendedForApproval
                && existing.resources_absent
                && existing.cleanup_confirmed
            {
                tx.execute(
                    "UPDATE mission_operations
                     SET state = 'cancelled',
                         accepted = 0,
                         cancel_requested = 1,
                         terminal = 1,
                         terminal_reason = 'revoked_by_kill_switch',
                         revocation_reason = COALESCE(revocation_reason, ?1),
                         revoked_at = COALESCE(revoked_at, ?2),
                         quota_held = 0,
                         observed_at = ?3,
                         audit_seq = MAX(audit_seq, ?4)
                     WHERE operation_id = ?5",
                    params![safe_reason, now_unix, now_unix, audit_seq, op_id],
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("cancel suspended op on tenant kill-switch".into())
                })?;
            } else {
                tx.execute(
                    "UPDATE mission_operations
                     SET accepted = 0,
                         cancel_requested = 1,
                         remove_requested = 1,
                         revocation_reason = COALESCE(revocation_reason, ?1),
                         revoked_at = COALESCE(revoked_at, ?2),
                         observed_at = ?3,
                         audit_seq = MAX(audit_seq, ?4)
                     WHERE operation_id = ?5",
                    params![safe_reason, now_unix, now_unix, audit_seq, op_id],
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("mark active op on tenant kill-switch".into())
                })?;
                if let Some(updated) = load_operation_tx(&tx, &op_id)? {
                    all_affected.push(updated);
                }
            }
        }

        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit tenant kill-switch failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(all_affected)
    }

    pub fn is_tenant_revoked(&self, tenant_id: Uuid) -> Result<bool, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?1)",
            params![tenant_id.to_string()],
            |row| row.get(0),
        )
        .map_err(|_| AifmStoreError::Unavailable("query revoked_tenants failed".into()))
    }

    /// Record an observed Pod UID on an operation if not already recorded (and backfill
    /// `approval_checkpoint.pod1_uid` if a suspend checkpoint is pending without `pod1_uid`).
    pub fn record_observed_pod_uid_if_missing(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        pod_name: &str,
        pod_uid: &str,
    ) -> Result<MissionOperationRow, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin pod_uid capture tx failed".into()))?;
        let existing = load_operation_tx(&tx, &operation_id.to_string())?
            .filter(|row| row.installation_id == installation_id && row.tenant_id == tenant_id)
            .ok_or(AifmStoreError::NotFound)?;
        let updated_checkpoint_json =
            match existing.approval_checkpoint.clone() {
                Some(mut ckpt) if ckpt.pod1_uid.is_none() => {
                    ckpt.pod1_uid = Some(pod_uid.to_owned());
                    Some(serde_json::to_string(&ckpt).map_err(|_| {
                        AifmStoreError::Unavailable("serialize checkpoint failed".into())
                    })?)
                }
                Some(ckpt) => Some(serde_json::to_string(&ckpt).map_err(|_| {
                    AifmStoreError::Unavailable("serialize checkpoint failed".into())
                })?),
                None => None,
            };
        tx.execute(
            "UPDATE mission_operations
             SET pod_name = COALESCE(pod_name, ?1),
                 pod_uid = COALESCE(pod_uid, ?2),
                 approval_checkpoint_json = COALESCE(?3, approval_checkpoint_json)
             WHERE operation_id = ?4",
            params![
                pod_name,
                pod_uid,
                updated_checkpoint_json,
                operation_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update observed pod_uid failed".into()))?;
        let updated =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit pod_uid capture failed".into()))?;
        Ok(updated)
    }

    /// Hydrate durable AIFM revocations, mission-egress correlations, and Pod 1
    /// WorkerEgress revocations into `KillSwitchCoordinator` after a cold gateway restart.
    pub fn hydrate_kill_switch(
        &self,
        kill_switch: &crate::guard_v1::kill_switch::KillSwitchCoordinator,
    ) -> Result<(), AifmStoreError> {
        use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;

        // 1. Bind all known operations so mission revocations cascade to session/worker/attempt.
        {
            let mut stmt = conn
                .prepare(
                    "SELECT tenant_id, mission_id, operation_id, attempt_id, pod_uid,
                            state, cancel_requested, remove_requested, revocation_reason,
                            revoked_at, approval_checkpoint_json
                     FROM mission_operations",
                )
                .map_err(|_| AifmStoreError::Unavailable("prepare hydrate ops failed".into()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, i64>(6)? != 0,
                        row.get::<_, i64>(7)? != 0,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<i64>>(9)?,
                        row.get::<_, Option<String>>(10)?,
                    ))
                })
                .map_err(|_| AifmStoreError::Unavailable("query hydrate ops failed".into()))?;
            for item in rows {
                let (
                    tenant_id,
                    mission_str,
                    op_id,
                    attempt_id,
                    pod_uid,
                    state,
                    cancel_req,
                    remove_req,
                    rev_reason,
                    revoked_at,
                    ckpt_json,
                ) = item.map_err(|_| {
                    AifmStoreError::Unavailable("read hydrate op row failed".into())
                })?;
                if let Ok(mid) = Uuid::parse_str(&mission_str) {
                    kill_switch.bind_mission_egress(
                        &tenant_id,
                        mid,
                        Some(&op_id),
                        pod_uid.as_deref(),
                        Some(&attempt_id),
                    );
                }
                // Re-apply Pod 1 / removed / cancelled WorkerEgress revocations.
                if state == "suspended_for_approval" || cancel_req || remove_req {
                    let pod1_uid = ckpt_json
                        .as_deref()
                        .and_then(|raw| {
                            serde_json::from_str::<MissionApprovalCheckpointV1>(raw).ok()
                        })
                        .and_then(|c| c.pod1_uid)
                        .or(pod_uid)
                        .unwrap_or_default();
                    kill_switch.activate(KillSwitchRecord {
                        revocation_id: format!("aifm-hydrated-op-{op_id}"),
                        scope: KillSwitchScope::WorkerEgress {
                            tenant_id,
                            session_id: op_id,
                            worker_id: pod1_uid,
                        },
                        reason: rev_reason.unwrap_or_else(|| format!("hydrated_{state}")),
                        actor_id: "aifm_store_hydration".to_owned(),
                        revoked_at_ms: revoked_at.unwrap_or(0).saturating_mul(1000),
                    });
                }
            }
        }

        // 2. Re-apply durable mission revocations.
        {
            let mut stmt = conn
                .prepare(
                    "SELECT tenant_id, mission_id, revocation_id, actor_id, reason, revoked_at
                     FROM revoked_missions",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare hydrate revoked_missions failed".into())
                })?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                })
                .map_err(|_| {
                    AifmStoreError::Unavailable("query hydrate revoked_missions failed".into())
                })?;
            for item in rows {
                let (tenant_id, mission_str, revocation_id, actor_id, reason, revoked_at) = item
                    .map_err(|_| {
                        AifmStoreError::Unavailable("read hydrate revoked_mission failed".into())
                    })?;
                if let Ok(mission_id) = Uuid::parse_str(&mission_str) {
                    kill_switch.activate(KillSwitchRecord {
                        revocation_id,
                        scope: KillSwitchScope::Mission {
                            tenant_id,
                            mission_id,
                        },
                        reason,
                        actor_id,
                        revoked_at_ms: revoked_at.saturating_mul(1000),
                    });
                }
            }
        }

        // 3. Re-apply durable tenant revocations.
        {
            let mut stmt = conn
                .prepare(
                    "SELECT tenant_id, revocation_id, actor_id, reason, revoked_at
                     FROM revoked_tenants",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare hydrate revoked_tenants failed".into())
                })?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })
                .map_err(|_| {
                    AifmStoreError::Unavailable("query hydrate revoked_tenants failed".into())
                })?;
            for item in rows {
                let (tenant_id, revocation_id, actor_id, reason, revoked_at) =
                    item.map_err(|_| {
                        AifmStoreError::Unavailable("read hydrate revoked_tenant failed".into())
                    })?;
                kill_switch.activate(KillSwitchRecord {
                    revocation_id,
                    scope: KillSwitchScope::Tenant { tenant_id },
                    reason,
                    actor_id,
                    revoked_at_ms: revoked_at.saturating_mul(1000),
                });
            }
        }

        // 4. Re-apply durable business data-workspace revocations (`ovpt.workspaces.v1`).
        {
            let mut stmt = conn
                .prepare(
                    "SELECT tenant_id, data_workspace_id, revocation_id, actor_id, reason, revoked_at
                     FROM revoked_data_workspaces",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable(
                        "prepare hydrate revoked_data_workspaces failed".into(),
                    )
                })?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                })
                .map_err(|_| {
                    AifmStoreError::Unavailable(
                        "query hydrate revoked_data_workspaces failed".into(),
                    )
                })?;
            for item in rows {
                let (tenant_id, dws_str, revocation_id, actor_id, reason, revoked_at) = item
                    .map_err(|_| {
                        AifmStoreError::Unavailable(
                            "read hydrate revoked_data_workspace failed".into(),
                        )
                    })?;
                if let Ok(data_workspace_id) = Uuid::parse_str(&dws_str) {
                    kill_switch.activate(KillSwitchRecord {
                        revocation_id,
                        scope: KillSwitchScope::DataWorkspace {
                            tenant_id,
                            data_workspace_id,
                        },
                        reason,
                        actor_id,
                        revoked_at_ms: revoked_at.saturating_mul(1000),
                    });
                }
            }
        }

        Ok(())
    }

    pub fn is_data_workspace_revoked(
        &self,
        tenant_id: Uuid,
        data_workspace_id: Uuid,
    ) -> Result<bool, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
            params![tenant_id.to_string(), data_workspace_id.to_string()],
            |row| row.get(0),
        )
        .map_err(|_| AifmStoreError::Unavailable("query revoked_data_workspaces failed".into()))
    }

    /// Durably record a `(tenant_id, data_workspace_id)` kill-switch revocation:
    /// - Marks `(tenant_id, data_workspace_id)` in `revoked_data_workspaces`.
    /// - Revokes all active/suspended ephemeral missions of that data workspace.
    /// - Revokes all UI proxy tickets & sessions ONLY for that data workspace.
    /// - Returns affected ephemeral operations, non-killed persistent workspaces, and UI session count.
    #[allow(clippy::too_many_arguments)]
    pub fn record_kill_switch_revocation_for_data_workspace(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        data_workspace_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
        now_unix: i64,
    ) -> Result<
        (
            Vec<MissionOperationRow>,
            Vec<PersistentWorkspaceRecordV1>,
            u64,
        ),
        AifmStoreError,
    > {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| {
                AifmStoreError::Unavailable("begin data workspace kill-switch tx failed".into())
            })?;

        let safe_reason = self.redactor.text(reason);
        let safe_actor = self.redactor.text(actor_id);
        let safe_rev_id = self.redactor.text(revocation_id);
        let inst_str = installation_id.to_string();
        let tenant_str = tenant_id.to_string();
        let dws_str = data_workspace_id.to_string();

        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            &safe_actor,
            "kill_switch.data_workspace_revoked",
            &json!({
                "data_workspace_id": data_workspace_id,
                "revocation_id": safe_rev_id,
                "reason": safe_reason,
            }),
            now_unix,
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("append data workspace kill-switch audit failed".into())
        })?;

        tx.execute(
            "INSERT INTO revoked_data_workspaces (
                tenant_id, data_workspace_id, installation_id, revocation_id,
                actor_id, reason, revoked_at, audit_seq
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(tenant_id, data_workspace_id) DO UPDATE SET
                revocation_id = excluded.revocation_id,
                actor_id = excluded.actor_id,
                reason = excluded.reason,
                revoked_at = excluded.revoked_at,
                audit_seq = excluded.audit_seq",
            params![
                &tenant_str,
                &dws_str,
                &inst_str,
                &safe_rev_id,
                &safe_actor,
                &safe_reason,
                now_unix,
                audit_seq,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert revoked_data_workspaces failed".into()))?;

        let op_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT operation_id FROM mission_operations
                     WHERE installation_id = ?1 AND tenant_id = ?2 AND data_workspace_id = ?3
                       AND (terminal = 0 OR cleanup_confirmed = 0 OR quota_held = 1)
                     ORDER BY created_at ASC",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare ws mission revocation failed".into())
                })?;
            let rows = stmt
                .query_map(params![&inst_str, &tenant_str, &dws_str], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(|_| {
                    AifmStoreError::Unavailable("query ws mission revocation failed".into())
                })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|_| {
                    AifmStoreError::Unavailable("read ws mission id failed".into())
                })?);
            }
            out
        };

        tx.execute(
            "UPDATE mission_operations
             SET cancel_requested = 1,
                 remove_requested = 1,
                 accepted = 0,
                 revocation_reason = COALESCE(revocation_reason, ?1),
                 revoked_at = COALESCE(revoked_at, ?2),
                 observed_at = ?2,
                 audit_seq = MAX(audit_seq, ?3)
             WHERE installation_id = ?4 AND tenant_id = ?5 AND data_workspace_id = ?6
               AND (terminal = 0 OR cleanup_confirmed = 0 OR quota_held = 1)",
            params![
                format!("kill_switch:{safe_rev_id}:{safe_reason}"),
                now_unix,
                audit_seq,
                &inst_str,
                &tenant_str,
                &dws_str,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("revoke data workspace missions failed".into()))?;

        tx.execute(
            "UPDATE mission_admissions
             SET active = 0,
                 revoked_at = COALESCE(revoked_at, ?1),
                 revocation_reason = COALESCE(revocation_reason, ?2)
             WHERE installation_id = ?3 AND tenant_id = ?4 AND active = 1
               AND operation_id IN (
                   SELECT operation_id FROM mission_operations
                   WHERE installation_id = ?3 AND tenant_id = ?4 AND data_workspace_id = ?5
               )",
            params![
                now_unix,
                format!("kill_switch:{safe_rev_id}:{safe_reason}"),
                &inst_str,
                &tenant_str,
                &dws_str,
            ],
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("revoke data workspace admissions failed".into())
        })?;

        let revoked_sessions = tx
            .execute(
                "UPDATE persistent_workspace_ui_sessions
                 SET revoked_at = COALESCE(revoked_at, ?1)
                 WHERE installation_id = ?2 AND tenant_id = ?3
                   AND data_workspace_id = ?4 AND revoked_at IS NULL",
                params![now_unix, &inst_str, &tenant_str, &dws_str],
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("revoke data workspace UI sessions failed".into())
            })? as u64;

        let _ = tx
            .execute(
                "UPDATE persistent_workspace_ui_tickets
                 SET consumed_at = COALESCE(consumed_at, ?1)
                 WHERE installation_id = ?2 AND tenant_id = ?3
                   AND data_workspace_id = ?4 AND consumed_at IS NULL",
                params![now_unix, &inst_str, &tenant_str, &dws_str],
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("revoke data workspace UI tickets failed".into())
            })?;

        let pw_ids: Vec<Uuid> = {
            let mut stmt = tx
                .prepare(
                    "SELECT workspace_id FROM persistent_workspaces
                     WHERE installation_id = ?1 AND tenant_id = ?2
                       AND data_workspace_id = ?3 AND state != 'KILLED'
                     ORDER BY created_at ASC",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare ws persistent list failed".into())
                })?;
            let rows = stmt
                .query_map(params![&inst_str, &tenant_str, &dws_str], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(|_| {
                    AifmStoreError::Unavailable("query ws persistent list failed".into())
                })?;
            let mut out = Vec::new();
            for item in rows {
                let raw = item.map_err(|_| {
                    AifmStoreError::Unavailable("read ws persistent id failed".into())
                })?;
                let id = Uuid::parse_str(&raw).map_err(|_| {
                    AifmStoreError::Unavailable("corrupt persistent workspace id".into())
                })?;
                out.push(id);
            }
            out
        };

        let mut affected_ops = Vec::with_capacity(op_ids.len());
        for op_id in op_ids {
            if let Some(row) = load_operation_tx(&tx, &op_id)? {
                affected_ops.push(row);
            }
        }
        let mut affected_pws = Vec::with_capacity(pw_ids.len());
        for pw_id in pw_ids {
            if let Some((rec, _)) =
                load_persistent_workspace_conn(&tx, installation_id, tenant_id, pw_id)?
            {
                affected_pws.push(rec);
            }
        }

        tx.commit().map_err(|_| {
            AifmStoreError::Unavailable("commit data workspace kill-switch failed".into())
        })?;
        self.record_audit_high_water(audit_seq);
        Ok((affected_ops, affected_pws, revoked_sessions))
    }

    pub fn revoke_data_workspace_ui_sessions_only(
        &self,
        tenant_id: Uuid,
        data_workspace_id: Uuid,
        now_unix: i64,
    ) -> Result<u64, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin ws ui revoke tx failed".into()))?;
        let revoked = tx
            .execute(
                "UPDATE persistent_workspace_ui_sessions
                 SET revoked_at = COALESCE(revoked_at, ?1)
                 WHERE tenant_id = ?2 AND data_workspace_id = ?3 AND revoked_at IS NULL",
                params![
                    now_unix,
                    tenant_id.to_string(),
                    data_workspace_id.to_string()
                ],
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("revoke data workspace sessions failed".into())
            })? as u64;
        let _ = tx
            .execute(
                "UPDATE persistent_workspace_ui_tickets
                 SET consumed_at = COALESCE(consumed_at, ?1)
                 WHERE tenant_id = ?2 AND data_workspace_id = ?3 AND consumed_at IS NULL",
                params![
                    now_unix,
                    tenant_id.to_string(),
                    data_workspace_id.to_string()
                ],
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("revoke data workspace tickets failed".into())
            })?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit ws ui revoke failed".into()))?;
        Ok(revoked)
    }

    /// Look up mission IDs matching a `mission_id`, `operation_id`, or `pod_uid`.
    pub fn find_mission_ids_for_identifier(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        identifier: &str,
    ) -> Result<Vec<Uuid>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT mission_id FROM mission_operations
                 WHERE installation_id = ?1 AND tenant_id = ?2
                   AND (mission_id = ?3 OR operation_id = ?3 OR pod_uid = ?3 OR job_name = ?3)",
            )
            .map_err(|_| AifmStoreError::Unavailable("prepare identifier lookup failed".into()))?;
        let rows = stmt
            .query_map(
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    identifier
                ],
                |row| row.get::<_, String>(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query identifier lookup failed".into()))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row
                .map_err(|_| AifmStoreError::Unavailable("read identifier match failed".into()))?;
            if let Ok(mid) = Uuid::parse_str(&raw) {
                out.push(mid);
            }
        }
        Ok(out)
    }

    pub fn is_mission_revoked(&self, mission_id: Uuid) -> Result<bool, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM revoked_missions WHERE mission_id = ?1)",
            params![mission_id.to_string()],
            |row| row.get(0),
        )
        .map_err(|_| AifmStoreError::Unavailable("query revoked_missions failed".into()))
    }

    /// Returns `true` if the mission has been cancelled/removed/revoked mission-wide,
    /// OR if no active `mission_operations` row exists for `(installation_id, tenant_id, mission_id, attempt_id)`
    /// (AUD-GUARD-005 / A18: unknown missions and `suspended_for_approval` missions fail closed).
    pub fn is_mission_operation_inactive(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
        now_unix: i64,
    ) -> Result<bool, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let mission_revoked: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM mission_operations
                    WHERE installation_id = ?1
                      AND tenant_id = ?2
                      AND mission_id = ?3
                      AND (cancel_requested = 1
                           OR remove_requested = 1
                           OR revoked_at IS NOT NULL)
                )",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.to_string(),
                ],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable(
                    "query mission_operations revocation status failed".into(),
                )
            })?;
        if mission_revoked {
            return Ok(true);
        }
        let has_active_attempt: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM mission_operations
                    WHERE installation_id = ?1
                      AND tenant_id = ?2
                      AND mission_id = ?3
                      AND attempt_id = ?4
                      AND accepted = 1
                      AND terminal = 0
                      AND cancel_requested = 0
                      AND remove_requested = 0
                      AND revoked_at IS NULL
                      AND state NOT IN ('cancelled', 'removed', 'refused', 'failed', 'succeeded', 'completed', 'suspended_for_approval')
                      AND expires_at > ?5
                )",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.to_string(),
                    attempt_id.to_string(),
                    now_unix,
                ],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("query active mission_operations row failed".into())
            })?;
        Ok(!has_active_attempt)
    }
}

/// OPUS-031 (G4/G5b): Server-authoritative active mission binding derived from
/// `mission_operations`, including its immutable resource profile (`worker-v2-web`, etc.).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveMissionBindingV1 {
    pub operation_id: Uuid,
    pub mission_id: Uuid,
    pub attempt_id: Uuid,
    pub pod_uid: Option<String>,
    pub resource_profile: String,
}

impl AifmStore {
    /// OPUS-031 (G4): Derive server-authoritative `(operation_id, pod_uid, resource_profile)`
    /// for an active, non-terminal, non-revoked, non-expired mission attempt.
    pub fn active_mission_operation_binding_with_profile(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
        now_unix: i64,
    ) -> Result<Option<ActiveMissionBindingV1>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let mission_revoked: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM mission_operations
                    WHERE installation_id = ?1
                      AND tenant_id = ?2
                      AND mission_id = ?3
                      AND (cancel_requested != 0 OR remove_requested != 0 OR revoked_at IS NOT NULL)
                )",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.to_string(),
                ],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable(
                    "query mission_operations revocation status failed".into(),
                )
            })?;
        if mission_revoked {
            return Ok(None);
        }
        let row: Option<(String, Option<String>, String)> = conn
            .query_row(
                "SELECT operation_id, pod_uid, request_json FROM mission_operations
                 WHERE installation_id = ?1
                   AND tenant_id = ?2
                   AND mission_id = ?3
                   AND attempt_id = ?4
                   AND accepted = 1
                   AND job_uid IS NOT NULL
                   AND terminal = 0
                   AND cancel_requested = 0
                   AND remove_requested = 0
                   AND revoked_at IS NULL
                   AND state NOT IN ('cancelled', 'removed', 'refused', 'failed', 'succeeded', 'completed', 'suspended_for_approval')
                   AND expires_at > ?5
                 LIMIT 1",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.to_string(),
                    attempt_id.to_string(),
                    now_unix,
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| {
                AifmStoreError::Unavailable("query active mission_operations binding failed".into())
            })?;
        match row {
            None => Ok(None),
            Some((op_raw, pod_uid, request_json)) => {
                let op_id = Uuid::parse_str(&op_raw).map_err(|_| {
                    AifmStoreError::Unavailable("corrupt operation_id in mission_operations".into())
                })?;
                let parsed: serde_json::Value =
                    serde_json::from_str(&request_json).map_err(|_| {
                        AifmStoreError::Unavailable(
                            "corrupt request_json in mission_operations".into(),
                        )
                    })?;
                let resource_profile = parsed
                    .get("profile")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                Ok(Some(ActiveMissionBindingV1 {
                    operation_id: op_id,
                    mission_id,
                    attempt_id,
                    pod_uid,
                    resource_profile,
                }))
            }
        }
    }

    /// OPUS-031 (G5b): Derive server-authoritative active `worker-v2-web` binding
    /// exclusively from the Kubernetes `pod_uid` verified by `TokenReview`.
    pub fn active_worker_v2_web_by_pod_uid(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        pod_uid: &str,
        now_unix: i64,
    ) -> Result<Option<ActiveMissionBindingV1>, AifmStoreError> {
        if pod_uid.trim().is_empty() || pod_uid.len() > 128 {
            return Ok(None);
        }
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let row: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT operation_id, mission_id, attempt_id, request_json FROM mission_operations
                 WHERE installation_id = ?1
                   AND tenant_id = ?2
                   AND pod_uid = ?3
                   AND accepted = 1
                   AND job_uid IS NOT NULL
                   AND terminal = 0
                   AND cancel_requested = 0
                   AND remove_requested = 0
                   AND revoked_at IS NULL
                   AND state NOT IN ('cancelled', 'removed', 'refused', 'failed', 'succeeded', 'completed', 'suspended_for_approval')
                   AND expires_at > ?4
                 LIMIT 1",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    pod_uid,
                    now_unix,
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| {
                AifmStoreError::Unavailable("query active worker-v2-web by pod_uid failed".into())
            })?;
        let Some((op_raw, mission_raw, attempt_raw, request_json)) = row else {
            return Ok(None);
        };
        let mission_revoked: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM mission_operations
                    WHERE installation_id = ?1
                      AND tenant_id = ?2
                      AND mission_id = ?3
                      AND (cancel_requested != 0 OR remove_requested != 0 OR revoked_at IS NOT NULL)
                )",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    &mission_raw
                ],
                |r| r.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable(
                    "query mission_operations revocation status failed".into(),
                )
            })?;
        if mission_revoked {
            return Ok(None);
        }
        let parsed: serde_json::Value = serde_json::from_str(&request_json).map_err(|_| {
            AifmStoreError::Unavailable("corrupt request_json in mission_operations".into())
        })?;
        let resource_profile = parsed
            .get("profile")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        if resource_profile != "worker-v2-web" {
            return Ok(None);
        }
        let operation_id = Uuid::parse_str(&op_raw).map_err(|_| {
            AifmStoreError::Unavailable("corrupt operation_id in mission_operations".into())
        })?;
        let mission_id = Uuid::parse_str(&mission_raw).map_err(|_| {
            AifmStoreError::Unavailable("corrupt mission_id in mission_operations".into())
        })?;
        let attempt_id = Uuid::parse_str(&attempt_raw).map_err(|_| {
            AifmStoreError::Unavailable("corrupt attempt_id in mission_operations".into())
        })?;
        Ok(Some(ActiveMissionBindingV1 {
            operation_id,
            mission_id,
            attempt_id,
            pod_uid: Some(pod_uid.to_owned()),
            resource_profile,
        }))
    }

    /// OPUS-031 (G5b): Load server-authoritative unrevoked `web_research` browser permits
    /// bound to `(installation_id, tenant_id, mission_id, attempt_id)`.
    pub fn list_active_browser_egress_permits_for_attempt(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
        now_ms: i64,
    ) -> Result<Vec<crate::egress::DurableConnectPermitV1>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT permit_id, host, port, not_before_ms, expires_at_ms,
                        audit_seq, audit_hash, resolution_digest
                 FROM browser_egress_permits
                 WHERE installation_id = ?1
                   AND tenant_id = ?2
                   AND mission_id = ?3
                   AND attempt_id = ?4
                   AND mission_kind = 'web_research'
                   AND revoked = 0
                   AND not_before_ms <= ?5
                   AND expires_at_ms > ?5
                 ORDER BY audit_seq DESC
                 LIMIT 256",
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("prepare list_active_browser_egress_permits".into())
            })?;
        let rows = stmt
            .query_map(
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.to_string(),
                    attempt_id.to_string(),
                    now_ms,
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("query list_active_browser_egress_permits".into())
            })?;
        let mut out = Vec::new();
        for item in rows {
            let (pid_raw, host, port_i64, nb, exp, audit_seq, audit_hash, resolution_digest) = item
                .map_err(|_| {
                    AifmStoreError::Unavailable("read browser_egress_permits row".into())
                })?;
            let Ok(permit_id) = crate::egress::ids::IdV1::parse(&pid_raw) else {
                continue;
            };
            let Ok(port) = u16::try_from(port_i64) else {
                continue;
            };
            let resolution_digest = match resolution_digest {
                Some(raw) => crate::egress::browser_profile::parse_aifm_sha256_digest(&raw).ok(),
                None => None,
            };
            out.push(crate::egress::DurableConnectPermitV1 {
                permit_id,
                tenant_id,
                mission_id,
                attempt_id,
                mission_kind: crate::egress::EgressMissionKindV1::WebResearch,
                host,
                port,
                not_before_ms: nb,
                expires_at_ms: exp,
                revoked: false,
                revoked_at_ms: None,
                audit_seq,
                audit_hash,
                resolution_digest,
            });
        }
        Ok(out)
    }
}

impl AifmStore {
    pub fn active_mission_operation_binding(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
        now_unix: i64,
    ) -> Result<Option<(Uuid, Option<String>)>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let mission_revoked: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM mission_operations
                    WHERE installation_id = ?1
                      AND tenant_id = ?2
                      AND mission_id = ?3
                      AND (cancel_requested != 0 OR remove_requested != 0 OR revoked_at IS NOT NULL)
                )",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.to_string(),
                ],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable(
                    "query mission_operations revocation status failed".into(),
                )
            })?;
        if mission_revoked {
            return Ok(None);
        }
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT operation_id, pod_uid FROM mission_operations
                 WHERE installation_id = ?1
                   AND tenant_id = ?2
                   AND mission_id = ?3
                   AND attempt_id = ?4
                   AND accepted = 1
                   AND job_uid IS NOT NULL
                   AND terminal = 0
                   AND cancel_requested = 0
                   AND remove_requested = 0
                   AND revoked_at IS NULL
                   AND state NOT IN ('cancelled', 'removed', 'refused', 'failed', 'succeeded', 'completed', 'suspended_for_approval')
                   AND expires_at > ?5
                 LIMIT 1",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.to_string(),
                    attempt_id.to_string(),
                    now_unix,
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| {
                AifmStoreError::Unavailable("query active mission_operations binding failed".into())
            })?;
        match row {
            None => Ok(None),
            Some((op_raw, pod_uid)) => {
                let op_id = Uuid::parse_str(&op_raw).map_err(|_| {
                    AifmStoreError::Unavailable("corrupt operation_id in mission_operations".into())
                })?;
                Ok(Some((op_id, pod_uid)))
            }
        }
    }

    /// List all revoked/cancelled mission operations whose Kubernetes cleanup is still
    /// unconfirmed (`cleanup_confirmed = 0`) so `reconcile_pending_kill_switch_deletions`
    /// can retry deletion after transient Kubernetes API outages (PNC-G5).
    pub fn list_pending_kill_switch_operations(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
    ) -> Result<Vec<MissionOperationRow>, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| {
                AifmStoreError::Unavailable("begin pending kill-switch query tx".into())
            })?;
        let op_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT operation_id FROM mission_operations
                     WHERE installation_id = ?1
                       AND tenant_id = ?2
                       AND (revoked_at IS NOT NULL OR cancel_requested != 0)
                       AND cleanup_confirmed = 0
                     ORDER BY observed_at ASC
                     LIMIT 256",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare pending kill-switch ops failed".into())
                })?;
            let rows = stmt
                .query_map(
                    params![installation_id.to_string(), tenant_id.to_string()],
                    |row| row.get::<_, String>(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query pending kill-switch ops failed".into())
                })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|_| {
                    AifmStoreError::Unavailable("read pending kill-switch op failed".into())
                })?);
            }
            out
        };
        let mut ops = Vec::with_capacity(op_ids.len());
        for op_id in op_ids {
            if let Some(row) = load_operation_tx(&tx, &op_id)? {
                ops.push(row);
            }
        }
        Ok(ops)
    }

    /// M183: List all mission operations for `(installation_id, tenant_id)` currently holding a
    /// tenant quota slot (`quota_held = 1`) so startup, periodic, and pre-429 reconciliation can
    /// detect terminal (`Failed`/`Succeeded`), expired, cancelled-absent, or vanished (`404`)
    /// Kubernetes Jobs and release stale quota slots fail-safely.
    pub fn list_quota_held_operations(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
    ) -> Result<Vec<MissionOperationRow>, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| AifmStoreError::Unavailable("begin quota-held ops query tx".into()))?;
        let op_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT operation_id FROM mission_operations
                     WHERE installation_id = ?1
                       AND tenant_id = ?2
                       AND quota_held = 1
                     ORDER BY observed_at ASC
                     LIMIT 256",
                )
                .map_err(|_| AifmStoreError::Unavailable("prepare quota-held ops failed".into()))?;
            let rows = stmt
                .query_map(
                    params![installation_id.to_string(), tenant_id.to_string()],
                    |row| row.get::<_, String>(0),
                )
                .map_err(|_| AifmStoreError::Unavailable("query quota-held ops failed".into()))?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|_| {
                    AifmStoreError::Unavailable("read quota-held op failed".into())
                })?);
            }
            out
        };
        let mut ops = Vec::with_capacity(op_ids.len());
        for op_id in op_ids {
            if let Some(row) = load_operation_tx(&tx, &op_id)? {
                ops.push(row);
            }
        }
        Ok(ops)
    }

    /// List recent Mode 2 ephemeral mission operations for one `(installation_id, tenant_id)` pair,
    /// optionally filtered by business `data_workspace_id`.
    pub fn list_mission_operations_for_tenant(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        data_workspace_filter: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<MissionOperationRow>, AifmStoreError> {
        let bounded = i64::try_from(limit.clamp(1, 200)).unwrap_or(100);
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| AifmStoreError::Unavailable("begin ephemeral sandbox list tx".into()))?;
        let op_ids: Vec<String> = if let Some(dws_id) = data_workspace_filter {
            let mut stmt = tx
                .prepare(
                    "SELECT operation_id FROM mission_operations
                     WHERE installation_id = ?1
                       AND tenant_id = ?2
                       AND data_workspace_id = ?3
                     ORDER BY created_at DESC, rowid DESC
                     LIMIT ?4",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare ephemeral sandbox list failed".into())
                })?;
            let rows = stmt
                .query_map(
                    params![
                        installation_id.to_string(),
                        tenant_id.to_string(),
                        dws_id.to_string(),
                        bounded
                    ],
                    |row| row.get::<_, String>(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query ephemeral sandbox list failed".into())
                })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|_| {
                    AifmStoreError::Unavailable("read ephemeral sandbox id failed".into())
                })?);
            }
            out
        } else {
            let mut stmt = tx
                .prepare(
                    "SELECT operation_id FROM mission_operations
                     WHERE installation_id = ?1
                       AND tenant_id = ?2
                     ORDER BY created_at DESC, rowid DESC
                     LIMIT ?3",
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("prepare ephemeral sandbox list failed".into())
                })?;
            let rows = stmt
                .query_map(
                    params![installation_id.to_string(), tenant_id.to_string(), bounded],
                    |row| row.get::<_, String>(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query ephemeral sandbox list failed".into())
                })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|_| {
                    AifmStoreError::Unavailable("read ephemeral sandbox id failed".into())
                })?);
            }
            out
        };
        let mut ops = Vec::with_capacity(op_ids.len());
        for op_id in op_ids {
            if let Some(row) = load_operation_tx(&tx, &op_id)? {
                ops.push(row);
            }
        }
        Ok(ops)
    }

    /// Fetch one Mode 2 ephemeral mission operation scoped to `(installation_id, tenant_id)`.
    pub fn get_mission_operation_for_tenant(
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

    /// Record a durable audit entry when a warm-pool virgin Pod candidate is admitted
    /// via HTTP, honestly tagging `attestation_source = caller_declared_unobserved` (AUD-GUARD-005).
    pub fn record_warm_pool_virgin_admission_audit(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        pod_uid: &str,
        now_unix: i64,
    ) -> Result<i64, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin warm_pool audit tx failed".into()))?;
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "warm_pool.virgin_pod.admitted",
            &json!({
                "pod_uid": pod_uid,
                "attestation_source": "caller_declared_unobserved",
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append warm_pool audit failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit warm_pool audit failed".into()))?;
        self.record_audit_high_water(seq);
        Ok(seq)
    }

    /// Durably record an authorized browser egress `connect-permit` in SQLite +
    /// `aifm_audit_events` BEFORE it can be honored by `evaluate_browser_egress`.
    /// Returns `(permit, replayed)` where `replayed == true` iff an identical non-revoked
    /// permit with the same `permit_id` already exists (CDX-GUARD-024).
    pub fn record_browser_egress_permit_checked(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        permit: &crate::egress::DurableConnectPermitV1,
        now_unix: i64,
    ) -> Result<(crate::egress::DurableConnectPermitV1, bool), AifmStoreError> {
        if permit.tenant_id != tenant_id {
            return Err(AifmStoreError::Conflict(
                "permit tenant_id does not match installation tenant".into(),
            ));
        }
        if !permit.mission_kind.allows_external_web_research() {
            return Err(AifmStoreError::Conflict(
                "browser egress permits are strictly restricted to web_research missions".into(),
            ));
        }
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin permit tx failed".into()))?;
        // CDX-GUARD-024: Check for existing permit_id:
        // - Exact non-revoked match in same (installation_id, tenant_id) -> idempotent replay (replayed=true, 0 extra audit).
        // - Revoked, divergent payload, or foreign scope -> fail-closed 409 Conflict!
        let existing_raw = tx
            .query_row(
                "SELECT installation_id, tenant_id, mission_id, attempt_id, mission_kind,
                        host, port, not_before_ms, expires_at_ms, revoked, revoked_at_ms,
                        audit_seq, audit_hash, resolution_digest
                 FROM browser_egress_permits WHERE permit_id = ?1",
                params![permit.permit_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, Option<i64>>(10)?,
                        row.get::<_, i64>(11)?,
                        row.get::<_, String>(12)?,
                        row.get::<_, Option<String>>(13)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| {
                AifmStoreError::Unavailable("query existing browser_egress_permits failed".into())
            })?;
        if let Some((
            ex_inst,
            ex_tenant,
            ex_mission,
            ex_attempt,
            ex_kind,
            ex_host,
            ex_port,
            ex_nb,
            ex_exp,
            ex_rev,
            ex_rev_at,
            ex_seq,
            ex_hash,
            ex_dig,
        )) = existing_raw
        {
            let req_dig = permit
                .resolution_digest
                .as_ref()
                .map(|d| d.as_str().to_owned());
            let identical = ex_inst == installation_id.to_string()
                && ex_tenant == tenant_id.to_string()
                && ex_mission == permit.mission_id.to_string()
                && ex_attempt == permit.attempt_id.to_string()
                && ex_kind == permit.mission_kind.as_str()
                && ex_host == permit.host.to_ascii_lowercase()
                && ex_port == i64::from(permit.port)
                && ex_nb == permit.not_before_ms
                && ex_exp == permit.expires_at_ms
                && ex_dig == req_dig
                && ex_rev == 0;
            if identical {
                let mut replayed = permit.clone();
                replayed.host = ex_host;
                replayed.revoked = false;
                replayed.revoked_at_ms = ex_rev_at;
                replayed.audit_seq = ex_seq;
                replayed.audit_hash = ex_hash;
                tx.commit().map_err(|_| {
                    AifmStoreError::Unavailable("commit permit replay failed".into())
                })?;
                return Ok((replayed, true));
            }
            return Err(AifmStoreError::Conflict(
                "browser egress permit_id already exists with divergent payload or is revoked"
                    .into(),
            ));
        }
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "egress.browser.permit_issued",
            &json!({
                "permit_id": permit.permit_id.as_str(),
                "mission_id": permit.mission_id,
                "attempt_id": permit.attempt_id,
                "host": permit.host,
                "port": permit.port,
                "not_before_ms": permit.not_before_ms,
                "expires_at_ms": permit.expires_at_ms,
                "resolution_digest": permit.resolution_digest.as_ref().map(|d| format!("sha256:{}", d.as_str())),
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append permit audit failed".into()))?;
        let raw_hash: String = tx
            .query_row(
                "SELECT hash FROM aifm_audit_events WHERE seq = ?1",
                params![audit_seq],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("read permit audit hash failed".into()))?;
        let audit_hash = format!("sha256:{raw_hash}");
        let mut stored = permit.clone();
        stored.audit_seq = audit_seq;
        stored.audit_hash = audit_hash.clone();
        stored.revoked = false;
        stored.revoked_at_ms = None;
        tx.execute(
            "INSERT INTO browser_egress_permits (
                permit_id, installation_id, tenant_id, mission_id, attempt_id, mission_kind,
                host, port, not_before_ms, expires_at_ms, revoked, revoked_at_ms,
                audit_seq, audit_hash, resolution_digest
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, NULL, ?11, ?12, ?13)",
            params![
                stored.permit_id.as_str(),
                installation_id.to_string(),
                tenant_id.to_string(),
                stored.mission_id.to_string(),
                stored.attempt_id.to_string(),
                stored.mission_kind.as_str(),
                stored.host.to_ascii_lowercase(),
                i64::from(stored.port),
                stored.not_before_ms,
                stored.expires_at_ms,
                stored.audit_seq,
                stored.audit_hash,
                stored
                    .resolution_digest
                    .as_ref()
                    .map(|d| d.as_str().to_owned()),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert browser_egress_permits failed".into()))?;
        tx.commit().map_err(|_| {
            AifmStoreError::Unavailable("commit browser_egress_permits failed".into())
        })?;
        self.record_audit_high_water(audit_seq);
        Ok((stored, false))
    }

    pub fn record_browser_egress_permit(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        permit: &crate::egress::DurableConnectPermitV1,
        now_unix: i64,
    ) -> Result<crate::egress::DurableConnectPermitV1, AifmStoreError> {
        let (stored, _) = self.record_browser_egress_permit_checked(
            installation_id,
            tenant_id,
            actor_id,
            permit,
            now_unix,
        )?;
        Ok(stored)
    }

    /// CDX-GUARD-024: Fetch a single durable browser egress permit by `permit_id`
    /// scoped strictly to `(installation_id, tenant_id)`.
    pub fn get_browser_egress_permit(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        permit_id: &str,
    ) -> Result<Option<crate::egress::DurableConnectPermitV1>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let raw = conn
            .query_row(
                "SELECT permit_id, mission_id, attempt_id, mission_kind, host, port, not_before_ms,
                        expires_at_ms, revoked, revoked_at_ms, audit_seq, audit_hash,
                        resolution_digest
                 FROM browser_egress_permits
                 WHERE permit_id = ?1 AND installation_id = ?2 AND tenant_id = ?3",
                params![
                    permit_id,
                    installation_id.to_string(),
                    tenant_id.to_string()
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, Option<i64>>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, Option<String>>(12)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| {
                AifmStoreError::Unavailable("query get browser_egress_permits failed".into())
            })?;
        let Some((
            permit_id,
            mission_raw,
            attempt_raw,
            mission_kind_raw,
            host,
            port,
            not_before_ms,
            expires_at_ms,
            revoked,
            revoked_at_ms,
            audit_seq,
            audit_hash,
            resolution_digest_raw,
        )) = raw
        else {
            return Ok(None);
        };
        let permit_id = crate::egress::ids::IdV1::parse(&permit_id).map_err(|_| {
            AifmStoreError::Unavailable("corrupt permit_id in browser_egress_permits".into())
        })?;
        let mission_uuid = Uuid::parse_str(&mission_raw).map_err(|_| {
            AifmStoreError::Unavailable("corrupt mission_id in browser_egress_permits".into())
        })?;
        let attempt_uuid = Uuid::parse_str(&attempt_raw).map_err(|_| {
            AifmStoreError::Unavailable("corrupt attempt_id in browser_egress_permits".into())
        })?;
        let mission_kind = crate::egress::EgressMissionKindV1::parse_str(&mission_kind_raw)
            .ok_or_else(|| {
                AifmStoreError::Unavailable("corrupt mission_kind in browser_egress_permits".into())
            })?;
        let port = u16::try_from(port).map_err(|_| {
            AifmStoreError::Unavailable("corrupt port in browser_egress_permits".into())
        })?;
        let resolution_digest = match resolution_digest_raw {
            Some(raw) => Some(
                crate::egress::browser_profile::parse_aifm_sha256_digest(&raw).map_err(|_| {
                    AifmStoreError::Unavailable(
                        "corrupt resolution_digest in browser_egress_permits".into(),
                    )
                })?,
            ),
            None => None,
        };
        Ok(Some(crate::egress::DurableConnectPermitV1 {
            permit_id,
            tenant_id,
            mission_id: mission_uuid,
            attempt_id: attempt_uuid,
            mission_kind,
            host,
            port,
            not_before_ms,
            expires_at_ms,
            revoked: revoked != 0,
            revoked_at_ms,
            audit_seq,
            audit_hash,
            resolution_digest,
        }))
    }

    /// Durably revoke an issued browser egress `connect-permit`.
    ///
    /// AUD-GUARD-003: verifies the permit exists for `(installation_id, tenant_id)`
    /// BEFORE writing any audit event (returns `NotFound` with 0 audit event on
    /// unknown IDs, and returns `Ok(false)` idempotently when already revoked).
    pub fn revoke_browser_egress_permit(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        permit_id: &str,
        now_unix: i64,
    ) -> Result<bool, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin revoke permit tx failed".into()))?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT revoked FROM browser_egress_permits
                 WHERE permit_id = ?1 AND installation_id = ?2 AND tenant_id = ?3",
                params![
                    permit_id,
                    installation_id.to_string(),
                    tenant_id.to_string()
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| {
                AifmStoreError::Unavailable("query browser_egress_permits failed".into())
            })?;
        let Some(already_revoked) = existing else {
            return Err(AifmStoreError::NotFound);
        };
        if already_revoked != 0 {
            return Ok(false);
        }
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "egress.browser.permit_revoked",
            &json!({ "permit_id": permit_id }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append permit revocation audit failed".into()))?;
        let updated = tx
            .execute(
                "UPDATE browser_egress_permits
                 SET revoked = 1, revoked_at_ms = ?1
                 WHERE permit_id = ?2 AND installation_id = ?3 AND tenant_id = ?4 AND revoked = 0",
                params![
                    now_unix.saturating_mul(1_000),
                    permit_id,
                    installation_id.to_string(),
                    tenant_id.to_string(),
                ],
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("update browser_egress_permits failed".into())
            })?;
        if updated != 1 {
            return Err(AifmStoreError::Unavailable(
                "expected exactly 1 browser_egress_permits row updated".into(),
            ));
        }
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit permit revocation failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(true)
    }

    /// List durably persisted browser egress `connect-permits` for this installation/tenant
    /// (optionally filtered by `mission_id`), newest first with cursor pagination (CDX-GUARD-024).
    pub fn list_browser_egress_permits_paginated(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Option<Uuid>,
        before_audit_seq: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<crate::egress::DurableConnectPermitV1>, Option<String>), AifmStoreError> {
        let clamped_limit = limit.clamp(1, 500);
        let fetch_limit = i64::try_from(clamped_limit.saturating_add(1)).unwrap_or(501);
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT permit_id, mission_id, attempt_id, mission_kind, host, port, not_before_ms,
                        expires_at_ms, revoked, revoked_at_ms, audit_seq, audit_hash,
                        resolution_digest
                 FROM browser_egress_permits
                 WHERE installation_id = ?1
                   AND tenant_id = ?2
                   AND (?3 IS NULL OR mission_id = ?3)
                   AND (?4 IS NULL OR audit_seq < ?4)
                 ORDER BY audit_seq DESC
                 LIMIT ?5",
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("prepare list browser_egress_permits failed".into())
            })?;
        let rows = stmt
            .query_map(
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    mission_id.map(|id| id.to_string()),
                    before_audit_seq,
                    fetch_limit,
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, Option<i64>>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, Option<String>>(12)?,
                    ))
                },
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("query list browser_egress_permits failed".into())
            })?;
        let mut permits = Vec::new();
        for item in rows {
            let (
                permit_id,
                mission_raw,
                attempt_raw,
                mission_kind_raw,
                host,
                port,
                not_before_ms,
                expires_at_ms,
                revoked,
                revoked_at_ms,
                audit_seq,
                audit_hash,
                resolution_digest_raw,
            ) = item.map_err(|_| {
                AifmStoreError::Unavailable("read browser_egress_permits row failed".into())
            })?;
            let permit_id = crate::egress::ids::IdV1::parse(&permit_id).map_err(|_| {
                AifmStoreError::Unavailable("corrupt permit_id in browser_egress_permits".into())
            })?;
            let mission_uuid = Uuid::parse_str(&mission_raw).map_err(|_| {
                AifmStoreError::Unavailable("corrupt mission_id in browser_egress_permits".into())
            })?;
            let attempt_uuid = Uuid::parse_str(&attempt_raw).map_err(|_| {
                AifmStoreError::Unavailable("corrupt attempt_id in browser_egress_permits".into())
            })?;
            let mission_kind = crate::egress::EgressMissionKindV1::parse_str(&mission_kind_raw)
                .ok_or_else(|| {
                    AifmStoreError::Unavailable(
                        "corrupt mission_kind in browser_egress_permits".into(),
                    )
                })?;
            let port = u16::try_from(port).map_err(|_| {
                AifmStoreError::Unavailable("corrupt port in browser_egress_permits".into())
            })?;
            let resolution_digest = match resolution_digest_raw {
                Some(raw) => Some(
                    crate::egress::browser_profile::parse_aifm_sha256_digest(&raw).map_err(
                        |_| {
                            AifmStoreError::Unavailable(
                                "corrupt resolution_digest in browser_egress_permits".into(),
                            )
                        },
                    )?,
                ),
                None => None,
            };
            permits.push(crate::egress::DurableConnectPermitV1 {
                permit_id,
                tenant_id,
                mission_id: mission_uuid,
                attempt_id: attempt_uuid,
                mission_kind,
                host,
                port,
                not_before_ms,
                expires_at_ms,
                revoked: revoked != 0,
                revoked_at_ms,
                audit_seq,
                audit_hash,
                resolution_digest,
            });
        }
        let next_cursor = if permits.len() > clamped_limit {
            permits.truncate(clamped_limit);
            permits.last().map(|p| p.audit_seq.to_string())
        } else {
            None
        };
        Ok((permits, next_cursor))
    }

    pub fn list_browser_egress_permits(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Option<Uuid>,
    ) -> Result<Vec<crate::egress::DurableConnectPermitV1>, AifmStoreError> {
        let (permits, _) = self.list_browser_egress_permits_paginated(
            installation_id,
            tenant_id,
            mission_id,
            None,
            500,
        )?;
        Ok(permits)
    }

    /// Filter caller-supplied browser egress permits against the durable SQLite
    /// `browser_egress_permits` table so forged, altered, or server-revoked permits
    /// are NEVER trusted from the HTTP request body.
    pub fn verify_browser_egress_permits(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
        expected_mission_kind: crate::egress::EgressMissionKindV1,
        candidates: &[crate::egress::DurableConnectPermitV1],
    ) -> Result<Vec<crate::egress::DurableConnectPermitV1>, AifmStoreError> {
        if !expected_mission_kind.allows_external_web_research() {
            return Ok(Vec::new());
        }
        struct StoredBrowserPermitRow {
            mission_id: String,
            attempt_id: String,
            mission_kind: String,
            host: String,
            port: i64,
            not_before_ms: i64,
            expires_at_ms: i64,
            revoked: i64,
            revoked_at_ms: Option<i64>,
            audit_seq: i64,
            audit_hash: String,
            resolution_digest: Option<String>,
        }
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let mut verified = Vec::new();
        for cand in candidates {
            let row = conn
                .query_row(
                    "SELECT mission_id, attempt_id, mission_kind, host, port, not_before_ms,
                            expires_at_ms, revoked, revoked_at_ms, audit_seq, audit_hash,
                            resolution_digest
                     FROM browser_egress_permits
                     WHERE permit_id = ?1 AND installation_id = ?2 AND tenant_id = ?3",
                    params![
                        cand.permit_id.as_str(),
                        installation_id.to_string(),
                        tenant_id.to_string(),
                    ],
                    |row| {
                        Ok(StoredBrowserPermitRow {
                            mission_id: row.get(0)?,
                            attempt_id: row.get(1)?,
                            mission_kind: row.get(2)?,
                            host: row.get(3)?,
                            port: row.get(4)?,
                            not_before_ms: row.get(5)?,
                            expires_at_ms: row.get(6)?,
                            revoked: row.get(7)?,
                            revoked_at_ms: row.get(8)?,
                            audit_seq: row.get(9)?,
                            audit_hash: row.get(10)?,
                            resolution_digest: row.get(11)?,
                        })
                    },
                )
                .optional()
                .map_err(|_| {
                    AifmStoreError::Unavailable("query browser_egress_permits failed".into())
                })?;
            let Some(stored) = row else {
                // Unknown/unregistered body-supplied permit is ignored fail-closed.
                continue;
            };
            let cand_res = cand.resolution_digest.as_ref().map(|d| d.as_str());
            if stored.mission_id != mission_id.to_string()
                || stored.attempt_id != attempt_id.to_string()
                || stored.mission_kind != expected_mission_kind.as_str()
                || cand.mission_kind != expected_mission_kind
                || cand.tenant_id != tenant_id
                || cand.mission_id != mission_id
                || cand.attempt_id != attempt_id
                || !stored.host.eq_ignore_ascii_case(&cand.host)
                || stored.port != i64::from(cand.port)
                || stored.not_before_ms != cand.not_before_ms
                || stored.expires_at_ms != cand.expires_at_ms
                || stored.audit_seq != cand.audit_seq
                || stored.audit_hash != cand.audit_hash
                || stored.resolution_digest.as_deref() != cand_res
            {
                continue;
            }
            let mut trusted = cand.clone();
            if stored.revoked != 0 {
                trusted.revoked = true;
                trusted.revoked_at_ms = stored.revoked_at_ms;
            }
            verified.push(trusted);
        }
        Ok(verified)
    }

    /// Persist a durable egress evaluation audit record in `aifm_audit_events`
    /// BEFORE returning any decision on `/egress/{browser,c12}-evaluate`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_egress_evaluation(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        kind: &str,
        decision: &crate::egress::BrowserEgressDecisionV1,
        now_unix: i64,
    ) -> Result<i64, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin egress audit tx failed".into()))?;
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            kind,
            &json!({
                "allowed": decision.allowed,
                "deny_reason": decision.deny_reason,
                "audit_record": decision.audit_record,
                "pinned_ip_count": decision.pinned_resolved_ips.len(),
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append egress audit failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit egress audit failed".into()))?;
        self.record_audit_high_water(audit_seq);
        Ok(audit_seq)
    }

    /// Mark Kubernetes deletion accepted under `BEGIN IMMEDIATE`.
    ///
    /// ASTRA-008: Returns `Ok(false)` (no-op) if `job_uid.is_none()` and `create_phase` is
    /// still `InFlight`, preventing premature `Removed` / quota release while CREATE is
    /// unresolved. If `job_uid.is_none()` and `create_phase == NotSent`, atomically marks
    /// `AbortedBeforeCreate` so no concurrent CREATE can be dispatched afterwards.
    pub fn mark_delete_accepted(
        &self,
        operation_id: Uuid,
        installation_id: Uuid,
        tenant_id: Uuid,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<bool, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin delete_accepted tx failed".into()))?;
        let existing =
            load_operation_tx(&tx, &operation_id.to_string())?.ok_or(AifmStoreError::NotFound)?;
        if existing.installation_id != installation_id || existing.tenant_id != tenant_id {
            return Err(AifmStoreError::NotFound);
        }
        if existing.job_uid.is_none() && existing.create_phase == MissionCreatePhaseV1::InFlight {
            tx.commit().map_err(|_| {
                AifmStoreError::Unavailable("commit delete_accepted defer failed".into())
            })?;
            return Ok(false);
        }
        if existing.job_uid.is_none() && existing.create_phase == MissionCreatePhaseV1::NotSent {
            upsert_create_phase_tx(
                &tx,
                operation_id,
                MissionCreatePhaseV1::AbortedBeforeCreate,
                now_unix,
            )?;
        }
        let audit_seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "mission.delete.accepted",
            &json!({
                "operation_id": operation_id,
                "mission_id": existing.mission_id,
                "data_workspace_id": existing.data_workspace_id,
            }),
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
        Ok(true)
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

    pub fn active_quota_count_for_data_workspace(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        data_workspace_id: Uuid,
    ) -> Result<u32, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM mission_operations
                 WHERE installation_id = ?1 AND tenant_id = ?2
                   AND data_workspace_id = ?3 AND quota_held = 1",
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    data_workspace_id.to_string(),
                ],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("query data workspace quota count failed".into())
            })?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    // -------------------------------------------------------------------------
    // Mode 2 Persistent Unleash Workspaces (Mandat 41 — aifm.persistent-workspace.v1)
    // -------------------------------------------------------------------------

    /// CLD-077: default aggregate `storage_gib` budget across non-killed persistent workspaces
    /// per installation when `max_total_workspace_storage_gib` is not explicitly configured.
    pub const DEFAULT_MAX_TOTAL_WORKSPACE_STORAGE_GIB: u32 = 100;

    fn allocated_workspace_storage_gib_tx(
        tx: &rusqlite::Transaction<'_>,
        installation_id: Uuid,
        exclude_workspace_id: Option<&str>,
    ) -> Result<u64, AifmStoreError> {
        let total: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(COALESCE(CAST(json_extract(resources_json, '$.storage_gib') AS INTEGER), 10)), 0)
                 FROM persistent_workspaces
                 WHERE installation_id = ?1
                   AND state != 'KILLED'
                   AND (?2 IS NULL OR workspace_id != ?2)",
                params![installation_id.to_string(), exclude_workspace_id],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("query aggregate workspace storage_gib failed".into())
            })?;
        Ok(u64::try_from(total).unwrap_or(0))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_persistent_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
        actor_id: &str,
        max_for_data_workspace: Option<u32>,
        now_unix: i64,
    ) -> Result<PersistentWorkspaceRecordV1, AifmStoreError> {
        self.create_persistent_workspace_with_storage_budget(
            record,
            proxy_hmac_key,
            actor_id,
            max_for_data_workspace,
            Self::DEFAULT_MAX_TOTAL_WORKSPACE_STORAGE_GIB,
            now_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_persistent_workspace_with_storage_budget(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
        actor_id: &str,
        max_for_data_workspace: Option<u32>,
        max_total_storage_gib: u32,
        now_unix: i64,
    ) -> Result<PersistentWorkspaceRecordV1, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| {
                AifmStoreError::Unavailable("begin persistent workspace tx failed".into())
            })?;
        let ws_id = record.workspace_id.to_string();
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM persistent_workspaces WHERE workspace_id = ?1)",
                params![&ws_id],
                |row| row.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("check persistent workspace exists failed".into())
            })?;
        if exists {
            return Err(AifmStoreError::Conflict(
                "persistent workspace already exists".into(),
            ));
        }
        let tenant_revoked: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?1)",
                params![record.tenant_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("query revoked_tenants failed".into()))?;
        if tenant_revoked {
            return Err(AifmStoreError::Conflict(
                "tenant has been revoked by kill-switch".into(),
            ));
        }
        if let Some(dws_id) = record.data_workspace_id {
            let dws_revoked: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
                    params![record.tenant_id.to_string(), dws_id.to_string()],
                    |row| row.get(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query revoked_data_workspaces failed".into())
                })?;
            if dws_revoked {
                return Err(AifmStoreError::Conflict(
                    "data_workspace_id has been revoked by kill-switch".into(),
                ));
            }
            if let Some(limit) = max_for_data_workspace {
                let current_count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM persistent_workspaces
                         WHERE installation_id = ?1 AND tenant_id = ?2
                           AND data_workspace_id = ?3 AND state != 'KILLED'",
                        params![
                            record.installation_id.to_string(),
                            record.tenant_id.to_string(),
                            dws_id.to_string(),
                        ],
                        |row| row.get(0),
                    )
                    .map_err(|_| {
                        AifmStoreError::Unavailable(
                            "query persistent workspace quota failed".into(),
                        )
                    })?;
                if current_count >= i64::from(limit) {
                    let seq = append_audit_event_tx(
                        &tx,
                        &self.redactor,
                        record.installation_id,
                        record.tenant_id,
                        actor_id,
                        "persistent_workspace.refused.data_workspace_quota",
                        &json!({
                            "workspace_id": record.workspace_id,
                            "data_workspace_id": dws_id,
                            "data_workspace_slug": record.data_workspace_slug,
                            "active_workspaces": current_count,
                            "max_persistent_workspaces_for_data_workspace": limit,
                        }),
                        now_unix,
                    )
                    .map_err(|_| {
                        AifmStoreError::Unavailable("append ws quota refusal audit failed".into())
                    })?;
                    tx.commit().map_err(|_| {
                        AifmStoreError::Unavailable("commit ws quota refusal failed".into())
                    })?;
                    self.last_audit_seq.store(seq, Ordering::Release);
                    return Err(AifmStoreError::QuotaExceeded);
                }
            }
        }
        let allocated_gib =
            Self::allocated_workspace_storage_gib_tx(&tx, record.installation_id, None)?;
        let requested_gib = u64::from(record.resources.storage_gib);
        if allocated_gib.saturating_add(requested_gib) > u64::from(max_total_storage_gib) {
            let seq = append_audit_event_tx(
                &tx,
                &self.redactor,
                record.installation_id,
                record.tenant_id,
                actor_id,
                "persistent_workspace.refused.storage_budget_exceeded",
                &json!({
                    "workspace_id": record.workspace_id,
                    "data_workspace_id": record.data_workspace_id,
                    "allocated_storage_gib": allocated_gib,
                    "requested_storage_gib": requested_gib,
                    "max_total_workspace_storage_gib": max_total_storage_gib,
                }),
                now_unix,
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("append storage budget refusal audit failed".into())
            })?;
            tx.commit().map_err(|_| {
                AifmStoreError::Unavailable("commit storage budget refusal failed".into())
            })?;
            self.last_audit_seq.store(seq, Ordering::Release);
            return Err(AifmStoreError::QuotaExceeded);
        }
        let resources_json = serde_json::to_string(&record.resources).map_err(|_| {
            AifmStoreError::Unavailable("serialize workspace resources failed".into())
        })?;
        let c14_json = serde_json::to_string(&record.c14_relay_config)
            .map_err(|_| AifmStoreError::Unavailable("serialize c14_relay_config failed".into()))?;
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            record.installation_id,
            record.tenant_id,
            actor_id,
            "persistent_workspace.created",
            &json!({
                "workspace_id": record.workspace_id,
                "owner_principal_id": record.owner_principal_id,
                "label": record.label,
                "runtime_kind": record.runtime_kind.as_str(),
                "image_digest": record.image_digest,
                "volume_name": record.volume_name,
                "workload_name": record.workload_name,
                "data_workspace_id": record.data_workspace_id,
                "data_workspace_slug": record.data_workspace_slug,
            }),
            now_unix,
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("append persistent workspace audit failed".into())
        })?;
        tx.execute(
            "INSERT INTO persistent_workspaces (
                workspace_id, installation_id, tenant_id, owner_principal_id, owner_display_name,
                label, state, generation, runtime_kind, image_digest, image_ref,
                volume_name, workload_name, internal_ui_endpoint, ui_base_path,
                resources_json, idle_sleep_secs, ttl_secs, c14_relay_config_json,
                proxy_hmac_key_hex, latest_checkpoint_sha256, latest_checkpoint_bytes,
                storage_bytes_used, created_at, updated_at, last_active_at, expires_at,
                killed_at, kill_reason, data_workspace_id, data_workspace_slug
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15,
                ?16, ?17, ?18, ?19,
                ?20, ?21, ?22,
                ?23, ?24, ?25, ?26, ?27,
                ?28, ?29, ?30, ?31
            )",
            params![
                ws_id,
                record.installation_id.to_string(),
                record.tenant_id.to_string(),
                record.owner_principal_id,
                record.owner_display_name,
                record.label,
                record.state.as_str(),
                i64::try_from(record.generation).unwrap_or(1),
                record.runtime_kind.as_str(),
                record.image_digest,
                record.image_ref,
                record.volume_name,
                record.workload_name,
                record.internal_ui_endpoint,
                record.ui_base_path,
                resources_json,
                i64::try_from(record.idle_sleep_secs).unwrap_or(1800),
                i64::try_from(record.ttl_secs).unwrap_or(604_800),
                c14_json,
                hex::encode(proxy_hmac_key),
                record.latest_checkpoint_sha256,
                record
                    .latest_checkpoint_bytes
                    .map(|b| i64::try_from(b).unwrap_or(i64::MAX)),
                i64::try_from(record.storage_bytes_used).unwrap_or(0),
                record.created_at,
                record.updated_at,
                record.last_active_at,
                record.expires_at,
                record.killed_at,
                record.kill_reason,
                record.data_workspace_id.map(|id| id.to_string()),
                record.data_workspace_slug.as_deref(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert persistent workspace failed".into()))?;
        tx.commit().map_err(|_| {
            AifmStoreError::Unavailable("commit persistent workspace failed".into())
        })?;
        self.last_audit_seq.store(seq, Ordering::Release);
        Ok(record.clone())
    }

    pub fn get_persistent_workspace(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
    ) -> Result<Option<PersistentWorkspaceRecordV1>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        Ok(
            load_persistent_workspace_conn(&conn, installation_id, tenant_id, workspace_id)?
                .map(|(record, _)| record),
        )
    }

    pub fn get_persistent_workspace_with_hmac_key(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
    ) -> Result<Option<(PersistentWorkspaceRecordV1, Vec<u8>)>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        load_persistent_workspace_conn(&conn, installation_id, tenant_id, workspace_id)
    }

    pub fn list_persistent_workspaces(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        owner_filter: Option<&str>,
        data_workspace_filter: Option<Uuid>,
    ) -> Result<Vec<PersistentWorkspaceRecordV1>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let dws_str = data_workspace_filter.map(|id| id.to_string());
        let mut stmt = conn
            .prepare(&format!(
                "{WORKSPACE_SELECT}
                 WHERE installation_id = ?1 AND tenant_id = ?2
                   AND (?3 IS NULL OR owner_principal_id = ?3)
                   AND (?4 IS NULL OR data_workspace_id = ?4)
                 ORDER BY created_at DESC"
            ))
            .map_err(|_| AifmStoreError::Unavailable("prepare list workspaces failed".into()))?;
        let rows = stmt
            .query_map(
                params![
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    owner_filter,
                    dws_str.as_deref(),
                ],
                |row| Ok(read_workspace_row(row).map(|(record, _)| record)),
            )
            .map_err(|_| AifmStoreError::Unavailable("query list workspaces failed".into()))?;
        rows.map(|row| row.map_err(workspace_read_error)?).collect()
    }

    pub fn mark_persistent_workspace_running(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        internal_ui_endpoint: &str,
        actor_id: &str,
        now: impl FnOnce() -> i64,
    ) -> Result<PersistentWorkspaceRecordV1, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin workspace start tx failed".into()))?;
        let Some((mut record, _)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmStoreError::NotFound);
        };
        // Starting the backend and acquiring the write transaction can both take time.
        let now_unix = now();
        if !record.can_start_at(now_unix) {
            return Err(AifmStoreError::Conflict(
                "workspace cannot be started from its current state or is expired".into(),
            ));
        }
        record.generation = record.generation.saturating_add(1);
        record.state = PersistentWorkspaceStateV1::Running;
        record.internal_ui_endpoint = Some(internal_ui_endpoint.to_owned());
        record.updated_at = now_unix;
        record.last_active_at = now_unix;
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "persistent_workspace.started",
            &json!({
                "workspace_id": workspace_id,
                "data_workspace_id": record.data_workspace_id,
                "generation": record.generation,
                "state": record.state.as_str(),
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append workspace start audit failed".into()))?;
        tx.execute(
            "UPDATE persistent_workspaces
             SET state = ?1, generation = ?2, internal_ui_endpoint = ?3,
                 updated_at = ?4, last_active_at = ?4
             WHERE workspace_id = ?5 AND installation_id = ?6 AND tenant_id = ?7",
            params![
                record.state.as_str(),
                i64::try_from(record.generation).unwrap_or(i64::MAX),
                internal_ui_endpoint,
                now_unix,
                workspace_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update workspace running failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit workspace start failed".into()))?;
        self.last_audit_seq.store(seq, Ordering::Release);
        Ok(record)
    }

    pub fn mark_persistent_workspace_paused(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        reason: &str,
        now_unix: i64,
    ) -> Result<(PersistentWorkspaceRecordV1, u64), AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin workspace pause tx failed".into()))?;
        let Some((mut record, _)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmStoreError::NotFound);
        };
        if record.state == PersistentWorkspaceStateV1::Killed {
            return Err(AifmStoreError::Conflict(
                "killed persistent workspace cannot be paused".into(),
            ));
        }
        record.state = PersistentWorkspaceStateV1::Paused;
        record.internal_ui_endpoint = None;
        // A checkpoint may have committed while pause was waiting for the backend.
        record.updated_at = record.updated_at.max(now_unix);
        let ws_str = workspace_id.to_string();
        let revoked_sessions = tx
            .execute(
                "UPDATE persistent_workspace_ui_sessions
                 SET revoked_at = ?1
                 WHERE workspace_id = ?2 AND revoked_at IS NULL",
                params![now_unix, &ws_str],
            )
            .map_err(|_| AifmStoreError::Unavailable("revoke ui sessions on pause failed".into()))?
            as u64;
        tx.execute(
            "UPDATE persistent_workspace_ui_tickets
             SET consumed_at = ?1
             WHERE workspace_id = ?2 AND consumed_at IS NULL",
            params![now_unix, &ws_str],
        )
        .map_err(|_| AifmStoreError::Unavailable("invalidate ui tickets on pause failed".into()))?;
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "persistent_workspace.paused",
            &json!({
                "workspace_id": workspace_id,
                "data_workspace_id": record.data_workspace_id,
                "generation": record.generation,
                "reason": reason,
                "ui_sessions_revoked": revoked_sessions,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append workspace pause audit failed".into()))?;
        tx.execute(
            "UPDATE persistent_workspaces
             SET state = ?1, internal_ui_endpoint = NULL, updated_at = ?2
             WHERE workspace_id = ?3 AND installation_id = ?4 AND tenant_id = ?5",
            params![
                record.state.as_str(),
                record.updated_at,
                ws_str,
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update workspace paused failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit workspace pause failed".into()))?;
        self.last_audit_seq.store(seq, Ordering::Release);
        Ok((record, revoked_sessions))
    }

    /// Records a checkpoint, prunes older ones beyond retention and returns their archive names.
    #[allow(clippy::too_many_arguments)]
    pub fn record_persistent_workspace_checkpoint(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        checkpoint_id: Uuid,
        sha256: &str,
        size_bytes: u64,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<(PersistentWorkspaceCheckpointResponseV1, Vec<String>), AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin checkpoint tx failed".into()))?;
        let Some((record, _)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmStoreError::NotFound);
        };
        if record.state == PersistentWorkspaceStateV1::Killed {
            return Err(AifmStoreError::Conflict(
                "cannot checkpoint killed persistent workspace".into(),
            ));
        }
        // An older capture can finish after the five newer receipts have committed.
        // Equal capture times still favor the incoming receipt by sequence.
        let outside_window: bool = tx
            .query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM persistent_workspace_checkpoints
                    WHERE workspace_id = ?1 AND installation_id = ?2 AND tenant_id = ?3
                      AND created_at > ?4
                    LIMIT 1 OFFSET ?5
                )",
                params![
                    workspace_id.to_string(),
                    installation_id.to_string(),
                    tenant_id.to_string(),
                    now_unix,
                    CHECKPOINTS_KEPT_PER_WORKSPACE - 1,
                ],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("read checkpoint window failed".into()))?;
        if outside_window {
            return Err(AifmStoreError::Conflict(
                "newer captures already fill the checkpoint window".into(),
            ));
        }
        let pruned: Vec<(String, i64)> = tx
            .prepare(
                "DELETE FROM persistent_workspace_checkpoints WHERE checkpoint_id IN (
                    SELECT checkpoint_id FROM persistent_workspace_checkpoints
                    WHERE workspace_id = ?1 AND installation_id = ?2 AND tenant_id = ?3
                    ORDER BY created_at DESC, audit_seq DESC LIMIT -1 OFFSET ?4
                 ) RETURNING checkpoint_id, created_at",
            )
            .and_then(|mut stmt| {
                stmt.query_map(
                    params![
                        workspace_id.to_string(),
                        installation_id.to_string(),
                        tenant_id.to_string(),
                        CHECKPOINTS_KEPT_PER_WORKSPACE - 1,
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?
                .collect()
            })
            .map_err(|_| AifmStoreError::Unavailable("prune checkpoints failed".into()))?;
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "persistent_workspace.checkpointed",
            &json!({
                "workspace_id": workspace_id,
                "data_workspace_id": record.data_workspace_id,
                "checkpoint_id": checkpoint_id,
                "sha256": sha256,
                "size_bytes": size_bytes,
                "pruned_checkpoint_ids": pruned.iter().map(|(id, _)| id).collect::<Vec<_>>(),
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append checkpoint audit failed".into()))?;
        let audit_hash: String = tx
            .query_row(
                "SELECT hash FROM aifm_audit_events WHERE seq = ?1",
                params![seq],
                |row| row.get(0),
            )
            .map_err(|_| AifmStoreError::Unavailable("read checkpoint audit hash failed".into()))?;
        tx.execute(
            "INSERT INTO persistent_workspace_checkpoints (
                checkpoint_id, workspace_id, installation_id, tenant_id,
                sha256, size_bytes, created_at, audit_seq, audit_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                checkpoint_id.to_string(),
                workspace_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
                sha256,
                i64::try_from(size_bytes).unwrap_or(i64::MAX),
                now_unix,
                seq,
                &audit_hash,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert checkpoint row failed".into()))?;
        tx.execute(
            workspace_updates::CHECKPOINT,
            params![
                i64::try_from(size_bytes).unwrap_or(i64::MAX),
                now_unix,
                workspace_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("update workspace checkpoint metadata failed".into())
        })?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit checkpoint failed".into()))?;
        self.last_audit_seq.store(seq, Ordering::Release);
        let receipt = PersistentWorkspaceCheckpointResponseV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            workspace_id,
            checkpoint_id,
            sha256: sha256.to_owned(),
            size_bytes,
            created_at: now_unix,
            audit_seq: seq,
            audit_hash,
        };
        let pruned = pruned
            .into_iter()
            .filter_map(|(id, at)| {
                let id = Uuid::parse_str(&id).ok()?;
                Some(workspace_checkpoint_archive(workspace_id, at, id))
            })
            .collect();
        Ok((receipt, pruned))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_persistent_workspace_ui_ticket(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        owner_principal_id: &str,
        owner_display_name: Option<&str>,
        ttl_seconds: u64,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<UiTicketResponseV1, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin ui-ticket tx failed".into()))?;
        let Some((record, proxy_hmac_key)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmStoreError::NotFound);
        };
        if record.owner_principal_id != owner_principal_id {
            return Err(AifmStoreError::Conflict(
                "owner_principal_id_mismatch".into(),
            ));
        }
        if let Some(dws_id) = record.data_workspace_id {
            let dws_revoked: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
                    params![tenant_id.to_string(), dws_id.to_string()],
                    |row| row.get(0),
                )
                .map_err(|_| {
                    AifmStoreError::Unavailable("query revoked_data_workspaces failed".into())
                })?;
            if dws_revoked {
                return Err(AifmStoreError::Conflict(
                    "data_workspace_id has been revoked by kill-switch".into(),
                ));
            }
        }
        if record.state != PersistentWorkspaceStateV1::Running
            || record.internal_ui_endpoint.is_none()
            || now_unix >= record.expires_at
        {
            return Err(AifmStoreError::Conflict(
                "workspace is not running or has expired".into(),
            ));
        }
        // Every UI access starts with a ticket: drop expired tickets and sessions and their owner names.
        let cutoff = now_unix.saturating_sub(UI_ACCESS_PURGE_GRACE_SECS);
        tx.execute(
            "DELETE FROM persistent_workspace_ui_tickets WHERE expires_at <= ?1",
            params![cutoff],
        )
        .and_then(|_| {
            tx.execute(
                "DELETE FROM persistent_workspace_ui_sessions WHERE expires_at <= ?1",
                params![cutoff],
            )
        })
        .map_err(|_| AifmStoreError::Unavailable("purge expired ui access failed".into()))?;
        let raw_ticket = generate_opaque_secret_token()
            .map_err(|_| AifmStoreError::Unavailable("csprng failed".into()))?;
        let ticket_sha256 = sha256_hex_bytes(raw_ticket.as_bytes());
        let ticket_binding_mac = sign_ui_ticket_binding(
            &proxy_hmac_key,
            &ticket_sha256,
            tenant_id,
            record.data_workspace_id,
            owner_principal_id,
            workspace_id,
            record.generation,
        )
        .map_err(|_| AifmStoreError::Unavailable("sign ui ticket binding failed".into()))?;
        let expires_at = now_unix.saturating_add(i64::try_from(ttl_seconds).unwrap_or(60));
        let display = owner_display_name.unwrap_or(&record.owner_display_name);
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "persistent_workspace.ui_ticket_issued",
            &json!({
                "workspace_id": workspace_id,
                "owner_principal_id": owner_principal_id,
                "generation": record.generation,
                "expires_at": expires_at,
                "data_workspace_id": record.data_workspace_id,
                "data_workspace_slug": record.data_workspace_slug,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append ui-ticket audit failed".into()))?;
        tx.execute(
            "INSERT INTO persistent_workspace_ui_tickets (
                ticket_sha256, workspace_id, installation_id, tenant_id,
                owner_principal_id, owner_display_name, generation,
                created_at, expires_at, consumed_at,
                data_workspace_id, data_workspace_slug, ticket_binding_mac
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, ?12)",
            params![
                ticket_sha256,
                workspace_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
                owner_principal_id,
                display,
                i64::try_from(record.generation).unwrap_or(1),
                now_unix,
                expires_at,
                record.data_workspace_id.map(|id| id.to_string()),
                record.data_workspace_slug.as_deref(),
                ticket_binding_mac,
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("insert ui ticket failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit ui ticket failed".into()))?;
        self.last_audit_seq.store(seq, Ordering::Release);
        Ok(UiTicketResponseV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            workspace_id,
            ticket: raw_ticket,
            exchange_path: format!("{UI_PROXY_PATH_PREFIX}/{workspace_id}/_auth/exchange"),
            ui_base_path: record.ui_base_path,
            expires_at,
            generation: record.generation,
            data_workspace_id: record.data_workspace_id,
            data_workspace_slug: record.data_workspace_slug,
            ui_origin: None,
        })
    }

    pub fn exchange_persistent_workspace_ui_ticket(
        &self,
        workspace_id: Uuid,
        raw_ticket: &str,
        expected_data_workspace_id: Option<Uuid>,
        session_ttl_secs: u64,
        now_unix: i64,
    ) -> Result<(String, VerifiedUiProxySessionV1), UiProxyAccessError> {
        if raw_ticket.is_empty() || raw_ticket.len() > 256 {
            return Err(UiProxyAccessError::Unauthorized("invalid_ticket"));
        }
        let ticket_sha256 = sha256_hex_bytes(raw_ticket.as_bytes());
        let mut conn = self
            .db
            .lock()
            .map_err(|_| UiProxyAccessError::Unavailable("store_poisoned"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| UiProxyAccessError::Unavailable("tx_failed"))?;
        struct UiTicketRow {
            workspace_id: String,
            installation_id: String,
            tenant_id: String,
            owner_principal_id: String,
            owner_display_name: String,
            generation: i64,
            expires_at: i64,
            consumed_at: Option<i64>,
            data_workspace_id: Option<String>,
            data_workspace_slug: Option<String>,
            ticket_binding_mac: String,
        }
        let row: Option<UiTicketRow> = tx
            .query_row(
                "SELECT workspace_id, installation_id, tenant_id, owner_principal_id,
                        owner_display_name, generation, expires_at, consumed_at,
                        data_workspace_id, data_workspace_slug, ticket_binding_mac
                 FROM persistent_workspace_ui_tickets
                 WHERE ticket_sha256 = ?1",
                params![&ticket_sha256],
                |r| {
                    Ok(UiTicketRow {
                        workspace_id: r.get(0)?,
                        installation_id: r.get(1)?,
                        tenant_id: r.get(2)?,
                        owner_principal_id: r.get(3)?,
                        owner_display_name: r.get(4)?,
                        generation: r.get(5)?,
                        expires_at: r.get(6)?,
                        consumed_at: r.get(7)?,
                        data_workspace_id: r.get(8)?,
                        data_workspace_slug: r.get(9)?,
                        ticket_binding_mac: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(|_| UiProxyAccessError::Unavailable("query_ticket_failed"))?;
        let Some(UiTicketRow {
            workspace_id: ticket_ws_str,
            installation_id: inst_str,
            tenant_id: tenant_str,
            owner_principal_id,
            owner_display_name,
            generation: ticket_gen,
            expires_at: ticket_expires_at,
            consumed_at,
            data_workspace_id: ticket_dws_str,
            data_workspace_slug: ticket_dws_slug,
            ticket_binding_mac,
        }) = row
        else {
            return Err(UiProxyAccessError::Unauthorized("unknown_ticket"));
        };
        if consumed_at.is_some() {
            return Err(UiProxyAccessError::Unauthorized("ticket_already_consumed"));
        }
        if now_unix >= ticket_expires_at {
            return Err(UiProxyAccessError::Unauthorized("ticket_expired"));
        }
        let ticket_ws_id = Uuid::parse_str(&ticket_ws_str)
            .map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        if ticket_ws_id != workspace_id {
            return Err(UiProxyAccessError::Forbidden("ticket_workspace_mismatch"));
        }
        let ticket_dws_id = ticket_dws_str
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        if let Some(expected_dws) = expected_data_workspace_id
            && ticket_dws_id != Some(expected_dws)
        {
            return Err(UiProxyAccessError::Forbidden("data_workspace_mismatch"));
        }
        let installation_id =
            Uuid::parse_str(&inst_str).map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        let tenant_id =
            Uuid::parse_str(&tenant_str).map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        let Some((record, proxy_hmac_key)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)
                .map_err(|_| UiProxyAccessError::Unavailable("load_workspace_failed"))?
        else {
            return Err(UiProxyAccessError::Forbidden("workspace_not_found"));
        };
        if record.data_workspace_id != ticket_dws_id {
            return Err(UiProxyAccessError::Forbidden("data_workspace_mismatch"));
        }
        let ticket_gen_u64 = u64::try_from(ticket_gen).unwrap_or(0);
        if !verify_ui_ticket_binding(
            &proxy_hmac_key,
            &ticket_sha256,
            tenant_id,
            ticket_dws_id,
            &owner_principal_id,
            workspace_id,
            ticket_gen_u64,
            &ticket_binding_mac,
        ) {
            return Err(UiProxyAccessError::Forbidden("ticket_binding_invalid"));
        }
        let tenant_revoked: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?1)",
                params![tenant_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|_| UiProxyAccessError::Unavailable("query_revoked_tenant_failed"))?;
        if tenant_revoked {
            return Err(UiProxyAccessError::Forbidden("kill_switch_revoked"));
        }
        if let Some(dws_id) = record.data_workspace_id {
            let dws_revoked: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
                    params![tenant_id.to_string(), dws_id.to_string()],
                    |r| r.get(0),
                )
                .map_err(|_| UiProxyAccessError::Unavailable("query_revoked_ws_failed"))?;
            if dws_revoked {
                return Err(UiProxyAccessError::Forbidden("data_workspace_revoked"));
            }
        }
        if record.state != PersistentWorkspaceStateV1::Running
            || record.generation != ticket_gen_u64
            || record.owner_principal_id != owner_principal_id
            || now_unix >= record.expires_at
        {
            return Err(UiProxyAccessError::Forbidden("workspace_not_running"));
        }
        let Some(internal_ui_endpoint) = record.internal_ui_endpoint.clone() else {
            return Err(UiProxyAccessError::Forbidden("workspace_endpoint_missing"));
        };
        // Atomically mark ticket consumed (single-use enforcement).
        let updated = tx
            .execute(
                "UPDATE persistent_workspace_ui_tickets
                 SET consumed_at = ?1
                 WHERE ticket_sha256 = ?2 AND consumed_at IS NULL",
                params![now_unix, &ticket_sha256],
            )
            .map_err(|_| UiProxyAccessError::Unavailable("consume_ticket_failed"))?;
        if updated != 1 {
            return Err(UiProxyAccessError::Unauthorized("ticket_already_consumed"));
        }
        let raw_session = generate_opaque_secret_token()
            .map_err(|_| UiProxyAccessError::Unavailable("csprng_failed"))?;
        let session_sha256 = sha256_hex_bytes(raw_session.as_bytes());
        let session_id = Uuid::new_v4();
        let session_expires_at = now_unix
            .saturating_add(i64::try_from(session_ttl_secs).unwrap_or(28_800))
            .min(record.expires_at);
        let data_workspace_slug = record.data_workspace_slug.clone().or(ticket_dws_slug);
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            &owner_principal_id,
            "persistent_workspace.ui_session_started",
            &json!({
                "workspace_id": workspace_id,
                "session_id": session_id,
                "generation": record.generation,
                "data_workspace_id": record.data_workspace_id,
                "data_workspace_slug": data_workspace_slug,
            }),
            now_unix,
        )
        .map_err(|_| UiProxyAccessError::Unavailable("audit_failed"))?;
        tx.execute(
            "INSERT INTO persistent_workspace_ui_sessions (
                session_sha256, session_id, workspace_id, installation_id, tenant_id,
                owner_principal_id, owner_display_name, generation,
                created_at, expires_at, revoked_at,
                data_workspace_id, data_workspace_slug
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12)",
            params![
                session_sha256,
                session_id.to_string(),
                workspace_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
                &owner_principal_id,
                &owner_display_name,
                i64::try_from(record.generation).unwrap_or(1),
                now_unix,
                session_expires_at,
                record.data_workspace_id.map(|id| id.to_string()),
                data_workspace_slug.as_deref(),
            ],
        )
        .map_err(|_| UiProxyAccessError::Unavailable("insert_session_failed"))?;
        tx.commit()
            .map_err(|_| UiProxyAccessError::Unavailable("commit_session_failed"))?;
        self.last_audit_seq.store(seq, Ordering::Release);
        Ok((
            raw_session,
            VerifiedUiProxySessionV1 {
                session_id,
                workspace_id,
                installation_id,
                tenant_id,
                owner_principal_id,
                owner_display_name,
                generation: record.generation,
                internal_ui_endpoint,
                proxy_hmac_key,
                expires_at: session_expires_at,
                data_workspace_id: record.data_workspace_id,
                data_workspace_slug,
            },
        ))
    }

    pub fn validate_persistent_workspace_ui_session(
        &self,
        requested_workspace_id: Uuid,
        raw_session_token: &str,
        now_unix: i64,
    ) -> Result<VerifiedUiProxySessionV1, UiProxyAccessError> {
        if raw_session_token.is_empty() || raw_session_token.len() > 256 {
            return Err(UiProxyAccessError::Unauthorized("missing_session"));
        }
        let session_sha256 = sha256_hex_bytes(raw_session_token.as_bytes());
        let conn = self
            .db
            .lock()
            .map_err(|_| UiProxyAccessError::Unavailable("store_poisoned"))?;
        struct UiSessionRow {
            session_id: String,
            workspace_id: String,
            installation_id: String,
            tenant_id: String,
            owner_principal_id: String,
            owner_display_name: String,
            generation: i64,
            expires_at: i64,
            revoked_at: Option<i64>,
            data_workspace_id: Option<String>,
            data_workspace_slug: Option<String>,
        }
        let row: Option<UiSessionRow> = conn
            .query_row(
                "SELECT session_id, workspace_id, installation_id, tenant_id,
                        owner_principal_id, owner_display_name, generation,
                        expires_at, revoked_at, data_workspace_id, data_workspace_slug
                 FROM persistent_workspace_ui_sessions
                 WHERE session_sha256 = ?1",
                params![&session_sha256],
                |r| {
                    Ok(UiSessionRow {
                        session_id: r.get(0)?,
                        workspace_id: r.get(1)?,
                        installation_id: r.get(2)?,
                        tenant_id: r.get(3)?,
                        owner_principal_id: r.get(4)?,
                        owner_display_name: r.get(5)?,
                        generation: r.get(6)?,
                        expires_at: r.get(7)?,
                        revoked_at: r.get(8)?,
                        data_workspace_id: r.get(9)?,
                        data_workspace_slug: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(|_| UiProxyAccessError::Unavailable("query_session_failed"))?;
        let Some(UiSessionRow {
            session_id: session_id_str,
            workspace_id: bound_ws_str,
            installation_id: inst_str,
            tenant_id: tenant_str,
            owner_principal_id,
            owner_display_name,
            generation: bound_gen,
            expires_at,
            revoked_at,
            data_workspace_id: session_dws_str,
            data_workspace_slug: session_dws_slug,
        }) = row
        else {
            return Err(UiProxyAccessError::Unauthorized("unknown_session"));
        };
        if revoked_at.is_some() {
            return Err(UiProxyAccessError::Forbidden("session_revoked"));
        }
        if now_unix >= expires_at {
            return Err(UiProxyAccessError::Unauthorized("session_expired"));
        }
        let bound_ws_id = Uuid::parse_str(&bound_ws_str)
            .map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        if bound_ws_id != requested_workspace_id {
            // Strict anti-IDOR: a valid session for workspace A attempting to access workspace B gets 403.
            return Err(UiProxyAccessError::Forbidden("workspace_scope_mismatch"));
        }
        let session_dws_id = session_dws_str
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        let session_id = Uuid::parse_str(&session_id_str)
            .map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        let installation_id =
            Uuid::parse_str(&inst_str).map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        let tenant_id =
            Uuid::parse_str(&tenant_str).map_err(|_| UiProxyAccessError::Unavailable("corrupt"))?;
        let Some((record, proxy_hmac_key)) = load_persistent_workspace_conn(
            &conn,
            installation_id,
            tenant_id,
            requested_workspace_id,
        )
        .map_err(|_| UiProxyAccessError::Unavailable("load_workspace_failed"))?
        else {
            return Err(UiProxyAccessError::Forbidden("workspace_not_found"));
        };
        if record.data_workspace_id != session_dws_id {
            return Err(UiProxyAccessError::Forbidden("data_workspace_mismatch"));
        }
        let tenant_revoked: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?1)",
                params![tenant_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|_| UiProxyAccessError::Unavailable("query_revoked_tenant_failed"))?;
        if tenant_revoked {
            return Err(UiProxyAccessError::Forbidden("kill_switch_revoked"));
        }
        if let Some(dws_id) = record.data_workspace_id {
            let dws_revoked: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
                    params![tenant_id.to_string(), dws_id.to_string()],
                    |r| r.get(0),
                )
                .map_err(|_| UiProxyAccessError::Unavailable("query_revoked_ws_failed"))?;
            if dws_revoked {
                return Err(UiProxyAccessError::Forbidden("data_workspace_revoked"));
            }
        }
        let bound_gen_u64 = u64::try_from(bound_gen).unwrap_or(0);
        if record.state != PersistentWorkspaceStateV1::Running
            || record.generation != bound_gen_u64
            || record.tenant_id != tenant_id
            || record.owner_principal_id != owner_principal_id
            || now_unix >= record.expires_at
        {
            return Err(UiProxyAccessError::Forbidden(
                "workspace_inactive_or_revoked",
            ));
        }
        let Some(internal_ui_endpoint) = record.internal_ui_endpoint else {
            return Err(UiProxyAccessError::Forbidden("workspace_endpoint_missing"));
        };
        Ok(VerifiedUiProxySessionV1 {
            session_id,
            workspace_id: requested_workspace_id,
            installation_id,
            tenant_id,
            owner_principal_id,
            owner_display_name,
            generation: record.generation,
            internal_ui_endpoint,
            proxy_hmac_key,
            expires_at: expires_at.min(record.expires_at),
            data_workspace_id: record.data_workspace_id,
            data_workspace_slug: record.data_workspace_slug.or(session_dws_slug),
        })
    }

    /// OPUS-114: Autonomous retention sweep purging expired UI tickets and sessions
    /// (and their stored `owner_display_name` PII) beyond `UI_ACCESS_PURGE_GRACE_SECS`,
    /// independent of future `ui-ticket` issuance so idle or killed installations never
    /// retain expired access rows indefinitely.
    pub fn sweep_expired_ui_access(&self, now_unix: i64) -> Result<(u64, u64), AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin ui access sweep tx failed".into()))?;
        let cutoff = now_unix.saturating_sub(UI_ACCESS_PURGE_GRACE_SECS);
        let tickets = tx
            .execute(
                "DELETE FROM persistent_workspace_ui_tickets WHERE expires_at <= ?1",
                params![cutoff],
            )
            .map_err(|_| AifmStoreError::Unavailable("sweep expired ui tickets failed".into()))?
            as u64;
        let sessions = tx
            .execute(
                "DELETE FROM persistent_workspace_ui_sessions WHERE expires_at <= ?1",
                params![cutoff],
            )
            .map_err(|_| AifmStoreError::Unavailable("sweep expired ui sessions failed".into()))?
            as u64;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit ui access sweep tx failed".into()))?;
        Ok((tickets, sessions))
    }

    /// Accepted UI proxy traffic keeps the workspace awake: AIFM compares `last_active_at`
    /// with `idle_sleep_secs`, so one write per `min(60, idle_sleep_secs / 2)` seconds
    /// keeps it below the threshold.
    pub fn touch_persistent_workspace_activity(
        &self,
        session: &VerifiedUiProxySessionV1,
        now_unix: i64,
    ) -> Result<(), UiProxyAccessError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| UiProxyAccessError::Unavailable("store_poisoned"))?;
        conn.execute(
            "UPDATE persistent_workspaces SET last_active_at = ?1
             WHERE workspace_id = ?2 AND installation_id = ?3 AND tenant_id = ?4
               AND generation = ?5 AND state = 'RUNNING' AND last_active_at <= ?1 - MIN(60, idle_sleep_secs / 2)",
            params![
                now_unix,
                session.workspace_id.to_string(),
                session.installation_id.to_string(),
                session.tenant_id.to_string(),
                i64::try_from(session.generation).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|_| UiProxyAccessError::Unavailable("touch_workspace_failed"))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    /// CDX-GUARD-003: Durable audit-before-effect intent recorded BEFORE starting
    /// an external persistent workspace container/Pod.
    pub fn record_persistent_workspace_start_intent(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        now_unix: i64,
    ) -> Result<PersistentWorkspaceRecordV1, AifmStoreError> {
        self.record_persistent_workspace_start_intent_with_storage_budget(
            installation_id,
            tenant_id,
            workspace_id,
            actor_id,
            Self::DEFAULT_MAX_TOTAL_WORKSPACE_STORAGE_GIB,
            now_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    /// CLD-077 + CDX-GUARD-003: Re-checks aggregate `storage_gib` budget inside `BEGIN IMMEDIATE`
    /// before committing `persistent_workspace.start_requested`.
    pub fn record_persistent_workspace_start_intent_with_storage_budget(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        max_total_storage_gib: u32,
        now_unix: i64,
    ) -> Result<PersistentWorkspaceRecordV1, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| {
                AifmStoreError::Unavailable("begin workspace start-intent tx failed".into())
            })?;
        let Some((record, _)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmStoreError::NotFound);
        };
        if !record.can_start_at(now_unix) {
            return Err(AifmStoreError::Conflict(
                "persistent workspace cannot be started from its current state or is expired"
                    .into(),
            ));
        }
        let ws_id_str = workspace_id.to_string();
        let other_allocated_gib =
            Self::allocated_workspace_storage_gib_tx(&tx, installation_id, Some(&ws_id_str))?;
        let requested_gib = u64::from(record.resources.storage_gib);
        if other_allocated_gib.saturating_add(requested_gib) > u64::from(max_total_storage_gib) {
            let seq = append_audit_event_tx(
                &tx,
                &self.redactor,
                installation_id,
                tenant_id,
                actor_id,
                "persistent_workspace.refused.storage_budget_exceeded",
                &json!({
                    "workspace_id": workspace_id,
                    "data_workspace_id": record.data_workspace_id,
                    "allocated_storage_gib": other_allocated_gib,
                    "requested_storage_gib": requested_gib,
                    "max_total_workspace_storage_gib": max_total_storage_gib,
                }),
                now_unix,
            )
            .map_err(|_| {
                AifmStoreError::Unavailable(
                    "append start storage budget refusal audit failed".into(),
                )
            })?;
            tx.commit().map_err(|_| {
                AifmStoreError::Unavailable("commit start storage budget refusal failed".into())
            })?;
            self.last_audit_seq.store(seq, Ordering::Release);
            return Err(AifmStoreError::QuotaExceeded);
        }
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "persistent_workspace.start_requested",
            &json!({
                "workspace_id": workspace_id,
                "data_workspace_id": record.data_workspace_id,
                "generation": record.generation,
                "workload_name": record.workload_name,
            }),
            now_unix,
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("append workspace start_requested audit failed".into())
        })?;
        tx.commit().map_err(|_| {
            AifmStoreError::Unavailable("commit workspace start_requested tx failed".into())
        })?;
        let _ = seq;
        Ok(record)
    }

    /// CDX-GUARD-003: Immediately revoke all UI sessions and tickets and record
    /// `persistent_workspace.kill_requested` BEFORE awaiting backend container/Pod destruction,
    /// leaving `state` non-`Killed` until destruction is actually confirmed by the runtime.
    pub fn revoke_persistent_workspace_ui_access(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        reason: &str,
        now_unix: i64,
    ) -> Result<u64, AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| {
                AifmStoreError::Unavailable("begin workspace revoke-ui tx failed".into())
            })?;
        let Some((record, _)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmStoreError::NotFound);
        };
        let ws_str = workspace_id.to_string();
        let revoked_sessions = tx
            .execute(
                "UPDATE persistent_workspace_ui_sessions
                 SET revoked_at = ?1
                 WHERE workspace_id = ?2 AND revoked_at IS NULL",
                params![now_unix, &ws_str],
            )
            .map_err(|_| AifmStoreError::Unavailable("revoke ui sessions failed".into()))?
            as u64;
        tx.execute(
            "UPDATE persistent_workspace_ui_tickets
             SET consumed_at = ?1
             WHERE workspace_id = ?2 AND consumed_at IS NULL",
            params![now_unix, &ws_str],
        )
        .map_err(|_| AifmStoreError::Unavailable("invalidate ui tickets failed".into()))?;
        let next_gen = if record.state == PersistentWorkspaceStateV1::Killed {
            record.generation
        } else {
            record.generation.saturating_add(1)
        };
        tx.execute(
            workspace_updates::REQUEST_KILL,
            params![
                i64::try_from(next_gen).unwrap_or(1),
                now_unix,
                reason,
                &ws_str
            ],
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("update workspace kill_requested failed".into())
        })?;
        let _ = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "persistent_workspace.kill_requested",
            &json!({
                "workspace_id": workspace_id,
                "data_workspace_id": record.data_workspace_id,
                "generation": next_gen,
                "reason": reason,
                "ui_sessions_revoked": revoked_sessions,
            }),
            now_unix,
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("append workspace kill_requested audit failed".into())
        })?;
        tx.commit().map_err(|_| {
            AifmStoreError::Unavailable("commit workspace revoke-ui tx failed".into())
        })?;
        Ok(revoked_sessions)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn kill_persistent_workspace(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        reason: &str,
        remove_volume: bool,
        now_unix: i64,
    ) -> Result<(PersistentWorkspaceRecordV1, u64), AifmStoreError> {
        self.kill_persistent_workspace_with_receipt(
            installation_id,
            tenant_id,
            workspace_id,
            actor_id,
            reason,
            remove_volume,
            remove_volume,
            now_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn kill_persistent_workspace_with_receipt(
        &self,
        installation_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        reason: &str,
        remove_volume_requested: bool,
        volume_removed: bool,
        now_unix: i64,
    ) -> Result<(PersistentWorkspaceRecordV1, u64), AifmStoreError> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AifmStoreError::Unavailable("begin workspace kill tx failed".into()))?;
        let Some((mut record, _)) =
            load_persistent_workspace_conn(&tx, installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmStoreError::NotFound);
        };
        let ws_str = workspace_id.to_string();
        let revoked_sessions = tx
            .execute(
                "UPDATE persistent_workspace_ui_sessions
                 SET revoked_at = ?1
                 WHERE workspace_id = ?2 AND revoked_at IS NULL",
                params![now_unix, &ws_str],
            )
            .map_err(|_| AifmStoreError::Unavailable("revoke ui sessions on kill failed".into()))?
            as u64;
        tx.execute(
            "UPDATE persistent_workspace_ui_tickets
             SET consumed_at = ?1
             WHERE workspace_id = ?2 AND consumed_at IS NULL",
            params![now_unix, &ws_str],
        )
        .map_err(|_| AifmStoreError::Unavailable("invalidate ui tickets on kill failed".into()))?;
        // The service deletes the archives after commit: their receipts go with them.
        let checkpoints_purged = tx
            .execute(
                "DELETE FROM persistent_workspace_checkpoints
                 WHERE workspace_id = ?1 AND installation_id = ?2 AND tenant_id = ?3",
                params![&ws_str, installation_id.to_string(), tenant_id.to_string()],
            )
            .map_err(|_| AifmStoreError::Unavailable("purge checkpoints on kill failed".into()))?;
        tx.execute(
            "UPDATE persistent_workspaces
             SET latest_checkpoint_sha256 = NULL, latest_checkpoint_bytes = NULL, storage_bytes_used = 0
             WHERE workspace_id = ?1 AND installation_id = ?2 AND tenant_id = ?3",
            params![&ws_str, installation_id.to_string(), tenant_id.to_string()],
        )
        .map_err(|_| {
            AifmStoreError::Unavailable("clear checkpoint summary on kill failed".into())
        })?;
        record.latest_checkpoint_sha256 = None;
        record.latest_checkpoint_bytes = None;
        record.storage_bytes_used = 0;
        // A retry can still remove the volume. Keep the original stop receipt intact.
        if record.state != PersistentWorkspaceStateV1::Killed {
            record.generation = record.generation.saturating_add(1);
            record.state = PersistentWorkspaceStateV1::Killed;
            record.internal_ui_endpoint = None;
            record.updated_at = now_unix;
            record.killed_at = Some(now_unix);
            record.kill_reason = Some(reason.to_owned());
        }
        let seq = append_audit_event_tx(
            &tx,
            &self.redactor,
            installation_id,
            tenant_id,
            actor_id,
            "persistent_workspace.killed",
            &json!({
                "workspace_id": workspace_id,
                "data_workspace_id": record.data_workspace_id,
                "generation": record.generation,
                "reason": reason,
                "remove_volume": remove_volume_requested,
                "volume_removed": volume_removed,
                "checkpoints_purged": checkpoints_purged,
                "ui_sessions_revoked": revoked_sessions,
            }),
            now_unix,
        )
        .map_err(|_| AifmStoreError::Unavailable("append workspace kill audit failed".into()))?;
        tx.execute(
            workspace_updates::CONFIRM_KILL,
            params![
                record.state.as_str(),
                i64::try_from(record.generation).unwrap_or(i64::MAX),
                now_unix,
                reason,
                ws_str,
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
        )
        .map_err(|_| AifmStoreError::Unavailable("update workspace killed failed".into()))?;
        tx.commit()
            .map_err(|_| AifmStoreError::Unavailable("commit workspace kill failed".into()))?;
        self.last_audit_seq.store(seq, Ordering::Release);
        Ok((record, revoked_sessions))
    }

    pub fn persistent_workspace_tenant(
        &self,
        installation_id: Uuid,
        workspace_id: Uuid,
    ) -> Result<Option<Uuid>, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT tenant_id FROM persistent_workspaces
                 WHERE installation_id = ?1 AND workspace_id = ?2",
                params![installation_id.to_string(), workspace_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| {
                AifmStoreError::Unavailable("query persistent workspace tenant failed".into())
            })?;
        raw.as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| AifmStoreError::Unavailable("corrupt persistent workspace tenant".into()))
    }

    pub fn revoke_all_tenant_workspace_ui_sessions(
        &self,
        tenant_id: Uuid,
        now_unix: i64,
    ) -> Result<u64, AifmStoreError> {
        let conn = self
            .db
            .lock()
            .map_err(|_| AifmStoreError::Unavailable("AIFM store mutex poisoned".into()))?;
        let revoked = conn
            .execute(
                "UPDATE persistent_workspace_ui_sessions
                 SET revoked_at = ?1
                 WHERE tenant_id = ?2 AND revoked_at IS NULL",
                params![now_unix, tenant_id.to_string()],
            )
            .map_err(|_| AifmStoreError::Unavailable("revoke tenant ui sessions failed".into()))?
            as u64;
        let _ = conn.execute(
            "UPDATE persistent_workspace_ui_tickets
             SET consumed_at = ?1
             WHERE tenant_id = ?2 AND consumed_at IS NULL",
            params![now_unix, tenant_id.to_string()],
        );
        Ok(revoked)
    }
}

const WORKSPACE_SELECT: &str =
    "SELECT workspace_id, installation_id, tenant_id, owner_principal_id, owner_display_name,
       label, state, generation, runtime_kind, image_digest, image_ref,
       volume_name, workload_name, internal_ui_endpoint, ui_base_path,
       resources_json, idle_sleep_secs, ttl_secs, c14_relay_config_json,
       proxy_hmac_key_hex, latest_checkpoint_sha256, latest_checkpoint_bytes,
       storage_bytes_used, created_at, updated_at, last_active_at, expires_at,
       killed_at, kill_reason, data_workspace_id, data_workspace_slug
FROM persistent_workspaces";

fn workspace_read_error(_: rusqlite::Error) -> AifmStoreError {
    AifmStoreError::Unavailable("read persistent_workspaces failed".into())
}

fn load_persistent_workspace_conn(
    conn: &Connection,
    installation_id: Uuid,
    tenant_id: Uuid,
    workspace_id: Uuid,
) -> Result<Option<(PersistentWorkspaceRecordV1, Vec<u8>)>, AifmStoreError> {
    let raw = conn
        .query_row(
            &format!("{WORKSPACE_SELECT} WHERE workspace_id = ?1 AND installation_id = ?2 AND tenant_id = ?3"),
            params![
                workspace_id.to_string(),
                installation_id.to_string(),
                tenant_id.to_string(),
            ],
            |row| Ok(read_workspace_row(row)),
        )
        .optional()
        .map_err(workspace_read_error)?;
    raw.transpose()
}

fn read_workspace_row(
    row: &rusqlite::Row<'_>,
) -> Result<(PersistentWorkspaceRecordV1, Vec<u8>), AifmStoreError> {
    let read = || -> rusqlite::Result<_> {
        Ok((
            (
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
            ),
            (
                row.get::<_, String>(10)?,
                row.get::<_, String>(11)?,
                row.get::<_, String>(12)?,
                row.get::<_, Option<String>>(13)?,
                row.get::<_, String>(14)?,
                row.get::<_, String>(15)?,
                row.get::<_, i64>(16)?,
                row.get::<_, i64>(17)?,
                row.get::<_, String>(18)?,
                row.get::<_, String>(19)?,
            ),
            (
                row.get::<_, Option<String>>(20)?,
                row.get::<_, Option<i64>>(21)?,
                row.get::<_, i64>(22)?,
                row.get::<_, i64>(23)?,
                row.get::<_, i64>(24)?,
                row.get::<_, i64>(25)?,
                row.get::<_, i64>(26)?,
                row.get::<_, Option<i64>>(27)?,
                row.get::<_, Option<String>>(28)?,
                row.get::<_, Option<String>>(29)?,
                row.get::<_, Option<String>>(30)?,
            ),
        ))
    };
    let (a, b, c) = read().map_err(workspace_read_error)?;
    let ws_id = Uuid::parse_str(&a.0)
        .map_err(|_| AifmStoreError::Unavailable("corrupt workspace_id in store".into()))?;
    let inst_id = Uuid::parse_str(&a.1)
        .map_err(|_| AifmStoreError::Unavailable("corrupt installation_id in store".into()))?;
    let t_id = Uuid::parse_str(&a.2)
        .map_err(|_| AifmStoreError::Unavailable("corrupt tenant_id in store".into()))?;
    let state = PersistentWorkspaceStateV1::parse(&a.6)
        .ok_or_else(|| AifmStoreError::Unavailable("corrupt workspace state".into()))?;
    let runtime_kind = PersistentWorkspaceRuntimeKindV1::parse(&a.8)
        .ok_or_else(|| AifmStoreError::Unavailable("corrupt runtime_kind".into()))?;
    let resources: PersistentWorkspaceResourcesV1 = serde_json::from_str(&b.5)
        .map_err(|_| AifmStoreError::Unavailable("corrupt resources_json".into()))?;
    let c14_relay_config: PersistentWorkspaceC14RelayConfigV1 = serde_json::from_str(&b.8)
        .map_err(|_| AifmStoreError::Unavailable("corrupt c14_relay_config_json".into()))?;
    let proxy_hmac_key = hex::decode(&b.9)
        .map_err(|_| AifmStoreError::Unavailable("corrupt proxy_hmac_key_hex".into()))?;
    let data_workspace_id = c
        .9
        .as_deref()
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|_| AifmStoreError::Unavailable("corrupt data_workspace_id in store".into()))?;
    Ok((
        PersistentWorkspaceRecordV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            workspace_id: ws_id,
            installation_id: inst_id,
            tenant_id: t_id,
            owner_principal_id: a.3,
            owner_display_name: a.4,
            label: a.5,
            state,
            generation: u64::try_from(a.7).unwrap_or(1),
            runtime_kind,
            image_digest: a.9,
            image_ref: b.0,
            volume_name: b.1,
            workload_name: b.2,
            internal_ui_endpoint: b.3,
            ui_base_path: b.4,
            resources,
            idle_sleep_secs: u64::try_from(b.6).unwrap_or(1800),
            ttl_secs: u64::try_from(b.7).unwrap_or(604_800),
            c14_relay_config,
            latest_checkpoint_sha256: c.0,
            latest_checkpoint_bytes: c.1.and_then(|v| u64::try_from(v).ok()),
            storage_bytes_used: u64::try_from(c.2).unwrap_or(0),
            created_at: c.3,
            updated_at: c.4,
            last_active_at: c.5,
            expires_at: c.6,
            killed_at: c.7,
            kill_reason: c.8,
            data_workspace_id,
            data_workspace_slug: c.10,
        },
        proxy_hmac_key,
    ))
}

#[cfg(unix)]
fn inspect_private_db_path(state_dir: &Path) -> Result<PathBuf> {
    let abs = control_fs::absolute_path(state_dir).context("AIFM state_dir must be canonical")?;
    let dir = control_fs::Directory::open_or_create(&abs)
        .context("open or create private AIFM state directory (0700)")?;
    // Enforce single-link private `0600` checks if the DB already exists without creating an empty file yet.
    let _ = dir.private_entry(OsStr::new(AIFM_DB_FILENAME))?;
    Ok(dir.path().join(AIFM_DB_FILENAME))
}

#[cfg(not(unix))]
fn inspect_private_db_path(state_dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(state_dir)?;
    Ok(state_dir.join(AIFM_DB_FILENAME))
}

#[cfg(unix)]
fn create_private_staging_file(parent_dir: &Path, name: &str) -> Result<PathBuf> {
    let dir = control_fs::Directory::open_or_create(parent_dir)
        .context("open private AIFM state directory for staging")?;
    let created = dir
        .create_private_entry(OsStr::new(name))
        .context("create private staged AIFM SQLite file (0600)")?;
    drop(created);
    Ok(dir.path().join(name))
}

#[cfg(not(unix))]
fn create_private_staging_file(parent_dir: &Path, name: &str) -> Result<PathBuf> {
    let path = parent_dir.join(name);
    let _ = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    Ok(path)
}

#[cfg(unix)]
fn sync_private_state_dir(parent_dir: &Path) -> Result<()> {
    let dir = control_fs::Directory::open_or_create(parent_dir)
        .context("reopen private AIFM state directory for sync")?;
    dir.sync().context("sync private AIFM state directory")
}

#[cfg(not(unix))]
fn sync_private_state_dir(_parent_dir: &Path) -> Result<()> {
    Ok(())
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
                    quota_held, created_at, observed_at, expires_at,
                    approval_checkpoint_json, resumed_from_operation_id, previous_pod_uid,
                    resume_operation_id, execution_mode, data_workspace_id, data_workspace_slug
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
                    (
                        row.get::<_, Option<String>>(35)?,
                        row.get::<_, Option<String>>(36)?,
                        row.get::<_, Option<String>>(37)?,
                        row.get::<_, Option<String>>(38)?,
                        row.get::<_, Option<String>>(39)?,
                        row.get::<_, Option<String>>(40)?,
                        row.get::<_, Option<String>>(41)?,
                    ),
                ))
            },
        )
        .optional()
        .map_err(|_| AifmStoreError::Unavailable("read mission_operations failed".into()))?;

    let Some((a, b, c, d)) = raw else {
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
    let approval_checkpoint: Option<MissionApprovalCheckpointV1> =
        d.0.as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| {
                AifmStoreError::Unavailable("corrupt approval_checkpoint_json in store".into())
            })?;
    let resumed_from_operation_id = d.1.as_deref().map(parse_uuid).transpose()?;
    let resume_operation_id = d.3.as_deref().map(parse_uuid).transpose()?;
    let data_workspace_id =
        d.5.as_deref()
            .map(parse_uuid)
            .transpose()?
            .or(request.mission.data_workspace_id);
    let data_workspace_slug = d.6.or_else(|| request.mission.data_workspace_slug.clone());
    let create_phase = load_create_phase_conn(conn, operation_id, b.3.is_some())?;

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
        approval_checkpoint,
        resumed_from_operation_id,
        previous_pod_uid: d.2,
        resume_operation_id,
        execution_mode: d.4,
        data_workspace_id,
        data_workspace_slug,
        create_phase,
    }))
}

fn create_phase_key(operation_id: &str) -> String {
    format!("create_phase:{operation_id}")
}

fn upsert_create_phase_tx(
    tx: &Transaction<'_>,
    operation_id: Uuid,
    phase: MissionCreatePhaseV1,
    now_unix: i64,
) -> Result<(), AifmStoreError> {
    let op_str = operation_id.to_string();
    tx.execute(
        "INSERT INTO mission_mutations (request_id, operation_id, action, request_sha256, recorded_at)
         VALUES (?1, ?2, ?3, '', ?4)
         ON CONFLICT(request_id) DO UPDATE SET action = excluded.action, recorded_at = excluded.recorded_at",
        params![create_phase_key(&op_str), op_str, phase.as_db(), now_unix],
    )
    .map_err(|_| AifmStoreError::Unavailable("upsert create_phase failed".into()))?;
    Ok(())
}

fn load_create_phase_conn(
    conn: &Connection,
    operation_id: &str,
    has_job_uid: bool,
) -> Result<MissionCreatePhaseV1, AifmStoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT action FROM mission_mutations WHERE request_id = ?1",
            params![create_phase_key(operation_id)],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| AifmStoreError::Unavailable("read create_phase failed".into()))?;
    match raw.as_deref() {
        Some(action) => MissionCreatePhaseV1::from_db(action)
            .ok_or_else(|| AifmStoreError::Unavailable("corrupt create_phase in store".into())),
        None => Ok(if has_job_uid {
            MissionCreatePhaseV1::Created
        } else {
            MissionCreatePhaseV1::NotSent
        }),
    }
}

fn is_operation_scope_revoked_tx(
    tx: &Transaction<'_>,
    row: &MissionOperationRow,
) -> Result<bool, AifmStoreError> {
    let revoked_core: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM revoked_missions WHERE mission_id = ?1)
                 OR EXISTS(SELECT 1 FROM revoked_tenants WHERE tenant_id = ?2)",
            params![row.mission_id.to_string(), row.tenant_id.to_string()],
            |r| r.get(0),
        )
        .map_err(|_| AifmStoreError::Unavailable("query revocation guard failed".into()))?;
    if revoked_core {
        return Ok(true);
    }
    if let Some(dws_id) = row.data_workspace_id {
        let revoked_dws: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_data_workspaces WHERE tenant_id = ?1 AND data_workspace_id = ?2)",
                params![row.tenant_id.to_string(), dws_id.to_string()],
                |r| r.get(0),
            )
            .map_err(|_| {
                AifmStoreError::Unavailable("query data_workspace revocation guard failed".into())
            })?;
        return Ok(revoked_dws);
    }
    Ok(false)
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
    let data_workspace_id = redacted_payload
        .get("data_workspace_id")
        .and_then(Value::as_str)
        .filter(|s| Uuid::parse_str(s).is_ok_and(|u| !u.is_nil()))
        .map(str::to_owned);
    tx.execute(
        "INSERT INTO aifm_audit_events (
            seq, event_id, occurred_at, installation_id, tenant_id,
            data_workspace_id, actor_id, kind, payload_json, prev_hash, hash
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            next_seq,
            event_id,
            occurred_at,
            inst_str,
            tenant_str,
            data_workspace_id,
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
    let has_revoked_table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='revoked_missions')",
        [],
        |row| row.get(0),
    )?;
    if has_revoked_table {
        let max_rev_seq: i64 = conn.query_row(
            "SELECT COALESCE(MAX(audit_seq), 0) FROM revoked_missions",
            [],
            |row| row.get(0),
        )?;
        ensure!(
            meta_head_seq >= max_rev_seq,
            "audit head ({meta_head_seq}) precedes revoked_missions audit_seq ({max_rev_seq})"
        );
    }

    Ok(count)
}

#[cfg(test)]
mod atomic_open_tests {
    use super::*;
    use crate::policy::Policy;

    fn valid_aifm_policy_json() -> String {
        let json = serde_json::to_string(&Policy::default_aifm()).unwrap();
        Policy::parse_strict_aifm(json.as_bytes()).expect("valid strict aifm policy");
        json
    }

    #[test]
    fn aifm_store_open_rejected_initial_policy_never_bricks_subsequent_valid_open() {
        let dir = tempfile::Builder::new()
            .prefix("aifm-atomic-open-")
            .tempdir()
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let inst = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        let redactor = Redactor::new(Vec::new());

        // 1. First boot with a policy rejected by strict AIFM validation MUST fail...
        let invalid_policy = r#"{"allowed_argv":[["/bin/sh","-c","id"]],"denied_executables":[]}"#;
        let err = AifmStore::open(
            dir.path(),
            inst,
            tenant,
            invalid_policy,
            &"a".repeat(64),
            "bootstrap-invalid",
            1_700_000_000,
            redactor.clone(),
        )
        .expect_err("strict AIFM parser must reject default_action=allow");
        assert!(
            err.to_string().contains("strict AIFM"),
            "unexpected error: {err}"
        );

        // 2. ...WITHOUT leaving a 4096-byte user_version=0 SQLite file that permanently bricks
        //    subsequent boots with a valid policy (BUG-SIGKILL-02).
        let valid_policy = valid_aifm_policy_json();
        let store = AifmStore::open(
            dir.path(),
            inst,
            tenant,
            &valid_policy,
            &"b".repeat(64),
            "bootstrap-valid",
            1_700_000_010,
            redactor,
        )
        .expect("subsequent valid AifmStore::open must succeed cleanly after failed first boot");
        assert_eq!(store.verify_audit_chain().unwrap(), 1);
    }

    #[test]
    fn aifm_store_open_refuses_preexisting_legacy_user_version_without_modifying_bytes() {
        let dir = tempfile::Builder::new()
            .prefix("aifm-legacy-ro-")
            .tempdir()
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let db_path = dir.path().join(AIFM_DB_FILENAME);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.pragma_update(None, "user_version", 1i64).unwrap();
            conn.execute("CREATE TABLE legacy_marker (id INTEGER PRIMARY KEY)", [])
                .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let before = std::fs::read(&db_path).unwrap();

        let err = AifmStore::open(
            dir.path(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &valid_aifm_policy_json(),
            &"c".repeat(64),
            "bootstrap-valid",
            1_700_000_020,
            Redactor::new(Vec::new()),
        )
        .expect_err("legacy user_version=1 must be rejected fail-closed");
        assert!(
            err.to_string().contains("schema version 1"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&db_path).unwrap(),
            before,
            "CDX-GUARD-022: legacy DB bytes must remain untouched on disk"
        );
    }
}
