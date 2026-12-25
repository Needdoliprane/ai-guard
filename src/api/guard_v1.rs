//! Dedicated Unleash GuardPort v1 / v1.1 (`EXT-GUARD`) HTTP router.
//!
//! Mounts `/v1/health`, `/v1/capabilities`, `/v1/evaluate`, `/v1/revocations`,
//! `/v1/revocations/{revocation_id}`, `/v1/policy/summary`, and
//! `/v1/audit/{audit_ref}` without modifying `/healthz`, `/api/v1/decide`,
//! `/api/decide`, supervision, owned human, or AIFM-023 endpoints.

use super::{
    GatewayState, TenantState,
    auth::{CredentialBinding, CredentialRole, bearer},
};
use crate::{
    audit::{
        HumanSourceAccess, Store,
        guard_v1::{
            GuardAuditLookup, GuardIdempotencyCheck, NewGuardEvaluation, SUBJECT_REVOKED_MESSAGE,
            StoredGuardEvaluation, StoredGuardRevocation,
        },
    },
    guard_v1::{
        APPROVAL_V1_PROFILE_ID, CONTRACT_V1, CONTRACT_V1_1, ContractVersion,
        DOMAIN_CANONICAL_REVOCATION_V1, GUARD_PORT_PROTOCOL_VERSION, MAX_GUARD_REQUEST_BYTES,
        MAX_GUARD_RESPONSE_BYTES, NONE_ACCEPTED_PROFILE_ID,
        approval::{
            ApprovalV1Correlation, HEADER_MAPPING_PROFILE, MappingProfile,
            canonical_action_approval_digest, deterministic_approval_request_id,
        },
        jcs,
        kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope},
        policy::{
            GuardV1Config, GuardV1PeerRole, JevFailurePolicy, MAX_ALLOW_TTL_MS,
            NormalizedEvaluateInput, evaluate_static, validate_scope_project_id,
        },
        wire::{
            GuardAuditReferenceResponseV1, GuardCapabilitiesBodyV1, GuardCapabilitiesResponseV1,
            GuardConstraintV1, GuardErrorCodeV1, GuardErrorDetailV1, GuardErrorResponseV1,
            GuardEvaluateRequestV1, GuardEvaluateRequestV1_1, GuardEvaluateResponseV1,
            GuardEvaluateResponseV1_1, GuardHealthResponseV1, GuardHealthResponseV1_1,
            GuardPolicySummaryResponseV1, GuardRevocationRequestV1, GuardRevocationResponseV1,
            ReasonEntryV1_1, SUPPORTED_EFFECT_CLASSES, WireGuardDecision, WireHealthStatus,
            WireValidationError, bounded_revocation_ref, check_document_text,
            check_no_sensitive_text, sanitize_response_text, validate_non_empty_wire_field,
            validate_revocation_subject,
        },
    },
    model::Outcome,
    tls::PeerClientCert,
};
use arc_swap::ArcSwap;
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{FromRequestParts, Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HEADER_CONTRACT: &str = "x-unleash-guard-contract";
const HEADER_REQUEST_ID: &str = "x-unleash-request-id";
const HEADER_TIMEOUT_MS: &str = "x-unleash-timeout-ms";
const HEADER_APPROVAL_AUTHORITY: &str = "x-aiguard-approval-authority";
const HEADER_APPROVAL_CORRELATION: &str = "x-aiguard-approval-correlation";
const HEADER_APPROVAL_ENDPOINT: &str = "x-aiguard-approval-endpoint";

pub(super) const GUARD_V1_TEMPLATES: &[&str] = &[
    "/v1/health",
    "/v1/capabilities",
    "/v1/evaluate",
    "/v1/revocations",
    "/v1/revocations/{revocation_id}",
    "/v1/policy/summary",
    "/v1/audit/{audit_ref}",
];

pub(super) fn is_guard_v1_template(template: &str, prefix: Option<&str>) -> bool {
    if GUARD_V1_TEMPLATES.contains(&template) {
        return true;
    }
    if let Some(prefix) = prefix
        && let Some(rest) = template.strip_prefix(prefix)
    {
        return GUARD_V1_TEMPLATES.contains(&rest);
    }
    false
}

/// Durable revocation write queued for catch-up when `POST /v1/revocations`
/// (or AIFM revocation mirror) activates the in-memory `KillSwitchCoordinator`
/// during a SQLite/audit outage (`AGENTS.md` revocation-under-audit-outage invariant).
#[derive(Clone, Debug)]
struct PendingRevocationDebt {
    tenant_index: usize,
    tenant_id: String,
    req: GuardRevocationRequestV1,
    request_hash: String,
    revoked_at_ms: i64,
}

const MAX_PENDING_REVOCATION_DEBT_PER_TENANT: usize = 1024;
const REVOCATION_DEBT_SPOOL_FILE: &str = "guard_v1_revocation_debt.sqlite";

fn inspect_private_spool_path(path: &std::path::Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(anyhow::anyhow!(
            "inspect private spool `{}` failed: {err}",
            path.display()
        )),
        Ok(meta) => {
            anyhow::ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "revocation debt spool `{}` must be a regular file (not a symlink)",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                anyhow::ensure!(
                    meta.nlink() == 1,
                    "revocation debt spool `{}` must not be hardlinked",
                    path.display()
                );
                let mode = meta.permissions().mode() & 0o777;
                anyhow::ensure!(
                    mode & 0o077 == 0,
                    "revocation debt spool `{}` must not be group/world accessible (mode {:o})",
                    path.display(),
                    mode
                );
            }
            Ok(true)
        }
    }
}

fn verify_private_spool_sidecars(db_path: &std::path::Path) -> anyhow::Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = db_path.as_os_str().to_owned();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        let _ = inspect_private_spool_path(&sidecar_path)?;
    }
    Ok(())
}

fn tighten_spool_sidecars(db_path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = db_path.as_os_str().to_owned();
            sidecar.push(suffix);
            let sidecar_path = std::path::PathBuf::from(sidecar);
            if let Ok(meta) = std::fs::symlink_metadata(&sidecar_path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_file()
            {
                let _ =
                    std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
}

fn open_revocation_debt_spool(dir: &std::path::Path) -> anyhow::Result<rusqlite::Connection> {
    let canonical_dir = std::fs::canonicalize(dir)?;
    let path = canonical_dir.join(REVOCATION_DEBT_SPOOL_FILE);
    let existed = inspect_private_spool_path(&path)?;
    verify_private_spool_sidecars(&path)?;

    let rw_nofollow =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;

    if !existed {
        // BUG-SIGKILL-03: Stage first-boot SQLite creation in a hidden private 0600 file,
        // fold WAL into a single self-contained file, fsync, and publish atomically via rename.
        let tmp_path = canonical_dir.join(format!(
            ".tmp-init-guard-spool-{}-{}.sqlite",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let stage_res: anyhow::Result<()> = (|| {
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            drop(opts.open(&tmp_path)?);
            {
                let stage_conn = rusqlite::Connection::open_with_flags(&tmp_path, rw_nofollow)?;
                stage_conn.busy_timeout(Duration::from_secs(2))?;
                stage_conn.execute_batch(
                    "PRAGMA trusted_schema = OFF;
                     PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = FULL;
                     CREATE TABLE IF NOT EXISTS pending_revocation_debt (
                         tenant_id TEXT NOT NULL,
                         revocation_id TEXT NOT NULL,
                         request_json TEXT NOT NULL,
                         request_hash TEXT NOT NULL,
                         revoked_at_ms INTEGER NOT NULL,
                         PRIMARY KEY (tenant_id, revocation_id)
                     );
                     PRAGMA wal_checkpoint(TRUNCATE);
                     PRAGMA journal_mode = DELETE;",
                )?;
            }
            std::fs::File::open(&tmp_path)?.sync_all()?;
            std::fs::rename(&tmp_path, &path)?;
            if let Ok(dir_file) = std::fs::File::open(&canonical_dir) {
                let _ = dir_file.sync_all();
            }
            Ok(())
        })();
        if let Err(err) = stage_res {
            let _ = std::fs::remove_file(&tmp_path);
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = tmp_path.as_os_str().to_owned();
                sidecar.push(suffix);
                let _ = std::fs::remove_file(std::path::PathBuf::from(sidecar));
            }
            return Err(err);
        }
    }

    let conn = rusqlite::Connection::open_with_flags(&path, rw_nofollow)?;
    conn.busy_timeout(Duration::from_secs(2))?;
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS pending_revocation_debt (
             tenant_id TEXT NOT NULL,
             revocation_id TEXT NOT NULL,
             request_json TEXT NOT NULL,
             request_hash TEXT NOT NULL,
             revoked_at_ms INTEGER NOT NULL,
             PRIMARY KEY (tenant_id, revocation_id)
         );",
    )?;
    tighten_spool_sidecars(&path);
    Ok(conn)
}

#[derive(Clone)]
struct GuardCredentialBinding {
    tenant_index: usize,
    role: CredentialRole,
    mtls_allowed_identities: Vec<String>,
    required_contract_version: Option<ContractVersion>,
}

#[derive(Default)]
struct GuardV1LiveState {
    config: GuardV1Config,
    credential_index: Vec<([u8; 32], GuardCredentialBinding)>,
}

/// Runtime state for `/v1/*` GuardPort endpoints inside `GatewayState`.
#[derive(Default)]
pub(super) struct GuardV1Runtime {
    live: ArcSwap<GuardV1LiveState>,
    tenant_order: Vec<String>,
    reload_lock: Mutex<()>,
    explicit_enabled: bool,
    rates: Mutex<HashMap<String, (Instant, u32)>>,
    kill_switch: Arc<KillSwitchCoordinator>,
    consumed_approvals: Mutex<HashMap<(String, String), String>>,
    /// PNC-G1: Per-tenant bounded revocation catch-up debt backed by a companion
    /// SQLite spool (`guard_v1_revocation_debt.sqlite`) so revocations during a
    /// primary audit outage survive cold gateway restarts and NEVER silently evict.
    pending_revocation_debt: Mutex<HashMap<String, Vec<PendingRevocationDebt>>>,
    revocation_debt_spool_dirs: Mutex<HashMap<String, std::path::PathBuf>>,
    revocation_debt_saturated: Mutex<std::collections::HashSet<String>>,
}

fn build_guard_v1_credential_index(
    config: &GuardV1Config,
    tenant_order: &[String],
) -> anyhow::Result<Vec<([u8; 32], GuardCredentialBinding)>> {
    config.validate()?;
    let mut tenant_positions = HashMap::new();
    for (idx, tenant_id) in tenant_order.iter().enumerate() {
        tenant_positions.insert(tenant_id.as_str(), idx);
    }
    for tenant_id in config.tenants.keys() {
        anyhow::ensure!(
            tenant_positions.contains_key(tenant_id.as_str()),
            "guard_v1 tenant '{}' is not registered on this gateway",
            tenant_id
        );
    }

    let mut credential_index: Vec<([u8; 32], GuardCredentialBinding)> = Vec::new();
    let mut register_token = |tenant_index: usize,
                              role: CredentialRole,
                              token: &str,
                              mtls_allowed_identities: Vec<String>,
                              required_contract_version: Option<ContractVersion>|
     -> anyhow::Result<()> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        anyhow::ensure!(
            !credential_index
                .iter()
                .any(|(existing, _)| crate::audit::constant_time_eq(existing, &digest)),
            "ambiguous or duplicate guard_v1 machine token"
        );
        credential_index.push((
            digest,
            GuardCredentialBinding {
                tenant_index,
                role,
                mtls_allowed_identities,
                required_contract_version,
            },
        ));
        Ok(())
    };

    let mut register_tenant_cfg = |tenant_index: usize,
                                   cfg: &crate::guard_v1::policy::GuardV1TenantConfig|
     -> anyhow::Result<()> {
        if let Some(tok) = &cfg.runner_token {
            register_token(tenant_index, CredentialRole::Runner, tok, Vec::new(), None)?;
        }
        if let Some(tok) = &cfg.viewer_token {
            register_token(tenant_index, CredentialRole::Viewer, tok, Vec::new(), None)?;
        }
        for peer in &cfg.peer_credentials {
            let role = match peer.role {
                GuardV1PeerRole::Runner => CredentialRole::Runner,
                GuardV1PeerRole::Viewer => CredentialRole::Viewer,
            };
            register_token(
                tenant_index,
                role,
                &peer.token,
                peer.mtls_allowed_identities.clone(),
                peer.required_contract_version,
            )?;
        }
        Ok(())
    };

    for (tenant_id, cfg) in &config.tenants {
        let tenant_index = tenant_positions[tenant_id.as_str()];
        register_tenant_cfg(tenant_index, cfg)?;
    }
    if tenant_order.len() == 1 && !config.tenants.contains_key(&tenant_order[0]) {
        register_tenant_cfg(0, &config.default_tenant)?;
    }
    // AUD-P5-AIGUARD-001: Fail closed at startup if GuardPort is configured with
    // default_tenant tokens on a multi-tenant gateway without explicit per-tenant
    // `tenants` bindings (which would otherwise leave `credential_index` silently empty).
    let default_has_creds = config.default_tenant.runner_token.is_some()
        || config.default_tenant.viewer_token.is_some()
        || !config.default_tenant.peer_credentials.is_empty();
    anyhow::ensure!(
        !(tenant_order.len() > 1 && credential_index.is_empty() && default_has_creds),
        "guard_v1 multi-tenant gateway ({} tenants) has default_tenant credentials but empty `tenants` map; configure explicit per-tenant credentials",
        tenant_order.len()
    );
    Ok(credential_index)
}

impl GuardV1Runtime {
    pub(super) fn new(
        config: GuardV1Config,
        tenant_order: &[String],
        kill_switch: Arc<KillSwitchCoordinator>,
    ) -> anyhow::Result<Self> {
        let credential_index = build_guard_v1_credential_index(&config, tenant_order)?;
        Ok(Self {
            live: ArcSwap::from_pointee(GuardV1LiveState {
                config,
                credential_index,
            }),
            tenant_order: tenant_order.to_vec(),
            reload_lock: Mutex::new(()),
            explicit_enabled: true,
            rates: Mutex::new(HashMap::new()),
            kill_switch,
            consumed_approvals: Mutex::new(HashMap::new()),
            pending_revocation_debt: Mutex::new(HashMap::new()),
            revocation_debt_spool_dirs: Mutex::new(HashMap::new()),
            revocation_debt_saturated: Mutex::new(std::collections::HashSet::new()),
        })
    }

    /// Force a fail-closed hot-reload of `guard-v1-config.json` and all referenced
    /// HMAC keys and Bearer token files. Preserves the last known-good snapshot on error.
    pub(super) fn reload_now(&self) -> anyhow::Result<bool> {
        let _guard = self
            .reload_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("guard_v1 reload lock poisoned"))?;
        let current = self.live.load();
        let Some(reloaded) = current.config.reload_from_source()? else {
            return Ok(false);
        };
        let credential_index = build_guard_v1_credential_index(&reloaded, &self.tenant_order)?;
        let changed = reloaded.watched_digests() != current.config.watched_digests()
            || !current.config.watched_files_unchanged();
        self.live.store(Arc::new(GuardV1LiveState {
            config: reloaded,
            credential_index,
        }));
        Ok(changed)
    }

    fn current_live(&self) -> Arc<GuardV1LiveState> {
        let current = self.live.load();
        if current.config.watched_files_unchanged() {
            return Arc::clone(&current);
        }
        if self.reload_now().is_err() {
            crate::observability::gateway_warn_with(
                "guard_v1.secret_hot_reload_rejected",
                None,
                None,
            );
        }
        Arc::clone(&self.live.load())
    }

    /// PNC-G1: Register a tenant's SQLite directory for durable catch-up spooling
    /// and rehydrate any persisted revocation debt across cold gateway restarts.
    pub(super) fn hydrate_revocation_debt_spool(
        &self,
        tenant_index: usize,
        tenant_id: &str,
        dir: std::path::PathBuf,
    ) {
        if let Ok(mut dirs) = self.revocation_debt_spool_dirs.lock() {
            dirs.insert(tenant_id.to_owned(), dir.clone());
        }
        let spool_path = dir.join(REVOCATION_DEBT_SPOOL_FILE);
        if !spool_path.exists() {
            return;
        }
        let Ok(conn) = open_revocation_debt_spool(&dir) else {
            return;
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT request_json, request_hash, revoked_at_ms
             FROM pending_revocation_debt
             WHERE tenant_id = ?1
             ORDER BY revoked_at_ms ASC",
        ) else {
            return;
        };
        let Ok(rows) = stmt.query_map(rusqlite::params![tenant_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        }) else {
            return;
        };
        for item in rows.flatten() {
            let (req_json, request_hash, revoked_at_ms) = item;
            let Ok(req) = serde_json::from_str::<GuardRevocationRequestV1>(&req_json) else {
                continue;
            };
            let debt = PendingRevocationDebt {
                tenant_index,
                tenant_id: tenant_id.to_owned(),
                req,
                request_hash,
                revoked_at_ms,
            };
            let synthetic = synthetic_revocation_from_debt(&debt);
            hydrate_kill_switch_from_revocation(&self.kill_switch, tenant_id, &synthetic);
            if let Ok(mut guard) = self.pending_revocation_debt.lock() {
                let queue = guard.entry(tenant_id.to_owned()).or_default();
                if !queue
                    .iter()
                    .any(|e| e.req.revocation_id == debt.req.revocation_id)
                {
                    if queue.len() < MAX_PENDING_REVOCATION_DEBT_PER_TENANT {
                        queue.push(debt);
                    } else if let Ok(mut sat) = self.revocation_debt_saturated.lock() {
                        sat.insert(tenant_id.to_owned());
                    }
                }
            }
        }
    }

    fn persist_revocation_debt_row(&self, debt: &PendingRevocationDebt) {
        let dir = self
            .revocation_debt_spool_dirs
            .lock()
            .ok()
            .and_then(|dirs| dirs.get(&debt.tenant_id).cloned());
        let Some(dir) = dir else {
            return;
        };
        let Ok(req_json) = serde_json::to_string(&debt.req) else {
            return;
        };
        if let Ok(conn) = open_revocation_debt_spool(&dir) {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO pending_revocation_debt (
                    tenant_id, revocation_id, request_json, request_hash, revoked_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    debt.tenant_id,
                    debt.req.revocation_id,
                    req_json,
                    debt.request_hash,
                    debt.revoked_at_ms,
                ],
            );
        }
    }

    fn clear_persisted_revocation_debt(&self, tenant_id: &str, revocation_id: &str) {
        let dir = self
            .revocation_debt_spool_dirs
            .lock()
            .ok()
            .and_then(|dirs| dirs.get(tenant_id).cloned());
        let Some(dir) = dir else {
            return;
        };
        if let Ok(conn) = open_revocation_debt_spool(&dir) {
            let _ = conn.execute(
                "DELETE FROM pending_revocation_debt WHERE tenant_id = ?1 AND revocation_id = ?2",
                rusqlite::params![tenant_id, revocation_id],
            );
        }
    }

    fn enqueue_revocation_debt(&self, debt: PendingRevocationDebt) {
        self.persist_revocation_debt_row(&debt);
        if let Ok(mut guard) = self.pending_revocation_debt.lock() {
            let queue = guard.entry(debt.tenant_id.clone()).or_default();
            if queue
                .iter()
                .any(|existing| existing.req.revocation_id == debt.req.revocation_id)
            {
                return;
            }
            if queue.len() >= MAX_PENDING_REVOCATION_DEBT_PER_TENANT {
                // PNC-G1: NEVER silently evict an older pending revocation!
                // The row is already durably persisted in `guard_v1_revocation_debt.sqlite`;
                // mark the tenant saturated so `/v1/health` stays degraded until drained.
                if let Ok(mut sat) = self.revocation_debt_saturated.lock() {
                    sat.insert(debt.tenant_id.clone());
                }
                return;
            }
            queue.push(debt);
        }
    }

    fn has_pending_revocation_debt(&self, tenant_id: &str) -> bool {
        let in_mem = self
            .pending_revocation_debt
            .lock()
            .is_ok_and(|guard| guard.get(tenant_id).is_some_and(|q| !q.is_empty()));
        let saturated = self
            .revocation_debt_saturated
            .lock()
            .is_ok_and(|sat| sat.contains(tenant_id));
        in_mem || saturated
    }

    fn take_revocation_debt_for_tenant(&self, tenant_id: &str) -> Vec<PendingRevocationDebt> {
        let Ok(mut guard) = self.pending_revocation_debt.lock() else {
            return Vec::new();
        };
        guard.remove(tenant_id).unwrap_or_default()
    }

    fn find_pending_revocation(
        &self,
        tenant_id: &str,
        revocation_id: &str,
    ) -> Option<StoredGuardRevocation> {
        let guard = self.pending_revocation_debt.lock().ok()?;
        guard
            .get(tenant_id)?
            .iter()
            .find(|item| item.req.revocation_id == revocation_id)
            .map(synthetic_revocation_from_debt)
    }

    pub(super) fn kill_switch(&self) -> &Arc<KillSwitchCoordinator> {
        &self.kill_switch
    }

    pub(super) fn hydrate_consumed_approvals(
        &self,
        tenant_id: &str,
        entries: Vec<(String, String)>,
    ) {
        if let Ok(mut guard) = self.consumed_approvals.lock() {
            for (prev_eval_id, eval_id) in entries {
                guard
                    .entry((tenant_id.to_owned(), prev_eval_id))
                    .or_insert(eval_id);
            }
        }
    }

    /// Enforce at-most-once consumption of a Phase 1 `require_approval` evaluation
    /// under `approval_v1`. Returns `Ok(true)` if newly claimed, `Ok(false)` if
    /// already owned by the exact same Phase 2 `evaluation_id`, or `Err(existing_id)`
    /// if already consumed by another Phase 2 evaluation.
    fn try_consume_approval(
        &self,
        tenant_id: &str,
        previous_evaluation_id: &str,
        evaluation_id: &str,
    ) -> Result<bool, String> {
        let mut guard = self
            .consumed_approvals
            .lock()
            .map_err(|_| "lock_poisoned".to_owned())?;
        let key = (tenant_id.to_owned(), previous_evaluation_id.to_owned());
        if let Some(existing) = guard.get(&key) {
            if existing == evaluation_id {
                return Ok(false);
            }
            return Err(existing.clone());
        }
        guard.insert(key, evaluation_id.to_owned());
        Ok(true)
    }

    fn release_consumed_approval(
        &self,
        tenant_id: &str,
        previous_evaluation_id: &str,
        evaluation_id: &str,
    ) {
        if let Ok(mut guard) = self.consumed_approvals.lock() {
            let key = (tenant_id.to_owned(), previous_evaluation_id.to_owned());
            if guard.get(&key).is_some_and(|owner| owner == evaluation_id) {
                guard.remove(&key);
            }
        }
    }

    pub(super) fn explicit_enabled(&self) -> bool {
        self.explicit_enabled
    }

    pub(super) fn rules_for_tenant(
        &self,
        tenant_id: &str,
    ) -> crate::guard_v1::policy::GuardV1PolicyRules {
        self.current_live()
            .config
            .for_tenant(tenant_id)
            .rules
            .clone()
    }

    pub(super) fn path_prefix(&self) -> Option<String> {
        self.live.load().config.path_prefix.clone()
    }

    fn has_dedicated_credentials(&self) -> bool {
        !self.current_live().credential_index.is_empty()
    }

    fn lookup_dedicated_token(&self, token: &str) -> Option<GuardCredentialBinding> {
        let live = self.current_live();
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut matched = None;
        for (stored, binding) in &live.credential_index {
            if crate::audit::constant_time_eq(stored, &digest) {
                matched = Some(binding.clone());
            }
        }
        matched
    }

    fn check_rate_limit(&self, tenant_id: &str, max_per_sec: u32) -> Result<(), u64> {
        let mut guard = self.rates.lock().map_err(|_| 1u64)?;
        let entry = guard
            .entry(tenant_id.to_owned())
            .or_insert_with(|| (Instant::now(), 0));
        if entry.0.elapsed() >= Duration::from_secs(1) {
            *entry = (Instant::now(), 0);
        }
        if entry.1 >= max_per_sec {
            return Err(1);
        }
        entry.1 += 1;
        Ok(())
    }
}

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/evaluate", post(evaluate))
        .route("/v1/revocations", post(create_revocation))
        .route("/v1/revocations/{revocation_id}", get(get_revocation))
        .route("/v1/policy/summary", get(policy_summary))
        .route("/v1/audit/{audit_ref}", get(get_audit_reference))
        .method_not_allowed_fallback(|headers: HeaderMap| async move {
            outer_rejection(
                &headers,
                StatusCode::METHOD_NOT_ALLOWED,
                "Méthode HTTP non prise en charge.",
            )
        })
}

struct GuardCallContext {
    started_at: Instant,
    contract: ContractVersion,
    mapping_profile: MappingProfile,
    request_id_header: Option<String>,
    client_timeout_ms: Option<u64>,
    tenant_index: usize,
    tenant: TenantState,
}

impl FromRequestParts<GatewayState> for GuardCallContext {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &GatewayState) -> Result<Self, Response> {
        let is_write = parts.method == Method::POST;
        let is_capabilities_route = parts.method == Method::GET
            && match state.guard_v1.path_prefix() {
                Some(prefix) => {
                    parts.uri.path() == "/v1/capabilities"
                        || parts.uri.path().strip_prefix(&prefix) == Some("/v1/capabilities")
                }
                None => parts.uri.path() == "/v1/capabilities",
            };
        let ctx = authenticate_guard_request(
            state,
            &parts.headers,
            parts.extensions.get::<PeerClientCert>(),
            is_write,
            is_capabilities_route,
        )
        .map_err(|response| *response)?;
        if super::has_forbidden_identity_header(&parts.headers) {
            return Err(map_validation_error(
                WireValidationError::InvalidRequest(
                    "En-tête d'identité ou de rôle interdit : le tenant provient uniquement du jeton authentifié.",
                ),
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
            ));
        }
        if parts.uri.query().is_some() {
            return Err(map_validation_error(
                WireValidationError::InvalidRequest(
                    "Cet endpoint ne prend aucun paramètre de requête.",
                ),
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
            ));
        }
        if is_write {
            check_json_content_type(
                &parts.headers,
                ctx.contract,
                ctx.request_id_header.as_deref(),
            )
            .map_err(|response| *response)?;
        }
        Ok(ctx)
    }
}

fn now_unix_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1u128, |d| d.as_millis());
    i64::try_from(millis).unwrap_or(i64::MAX).max(1)
}

fn format_audit_hash(raw: &str) -> String {
    if raw.starts_with("sha256:") {
        raw.to_owned()
    } else {
        format!("sha256:{raw}")
    }
}

fn build_json_response(
    status: StatusCode,
    bytes: Vec<u8>,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    retry_after_s: Option<u64>,
) -> Response {
    let mut response = (status, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(val) = HeaderValue::from_str(contract.as_str()) {
        headers.insert(HeaderName::from_static(HEADER_CONTRACT), val);
    }
    if let Some(req_id) = request_id_header
        && let Ok(val) = HeaderValue::from_str(req_id)
    {
        headers.insert(HeaderName::from_static(HEADER_REQUEST_ID), val);
    }
    if let Some(secs) = retry_after_s {
        let clamped = secs.clamp(1, 60);
        if let Ok(val) = HeaderValue::from_str(&clamped.to_string()) {
            headers.insert(header::RETRY_AFTER, val);
        }
    }
    response
}

#[allow(clippy::too_many_arguments)]
fn error_response(
    status: StatusCode,
    code: GuardErrorCodeV1,
    message: impl Into<String>,
    retryable: bool,
    retry_after_s: Option<u64>,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    body_request_id: Option<String>,
    audit_ref: Option<String>,
    existing_request_hash: Option<String>,
) -> Response {
    let payload = GuardErrorResponseV1 {
        schema_version: contract.as_str().to_owned(),
        error: GuardErrorDetailV1 {
            code,
            message: message.into(),
            retryable,
            retry_after_s,
            request_id: body_request_id
                .filter(|id| validate_non_empty_wire_field(id, 512).is_ok())
                .or_else(|| request_id_header.map(str::to_owned)),
            audit_ref,
            existing_request_hash,
        },
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| {
        br#"{"schema_version":"unleash.guard.v1","error":{"code":"INTERNAL_ERROR","message":"serialization failed","retryable":false,"retry_after_s":null,"request_id":null}}"#.to_vec()
    });
    build_json_response(status, bytes, contract, request_id_header, retry_after_s)
}

/// These refusals occur before the route has checked a correlation ID.
pub(super) fn outer_rejection(
    headers: &HeaderMap,
    status: StatusCode,
    message: &'static str,
) -> Response {
    let contract = negotiate_contract(headers, None).unwrap_or(ContractVersion::V1);
    error_response(
        status,
        GuardErrorCodeV1::InvalidRequest,
        message,
        false,
        None,
        contract,
        None,
        None,
        None,
        None,
    )
}

const HEADER_GUARD_KEY_ID: &str = "x-unleash-guard-key-id";

fn format_verified_human_principal(principal: &crate::identity::PrincipalRefV1) -> String {
    match principal {
        crate::identity::PrincipalRefV1::HumanLocal { account_id, .. } => {
            format!("human_local:{account_id}")
        }
        crate::identity::PrincipalRefV1::HumanOidc { subject, .. } => {
            format!("human_oidc:{subject}")
        }
        crate::identity::PrincipalRefV1::LegacyControl { credential_id, .. } => {
            format!("control:{credential_id}")
        }
        crate::identity::PrincipalRefV1::TrustedControl { local_uid, .. } => {
            format!("trusted_control:uid:{local_uid}")
        }
    }
}

fn attach_hmac_key_id(mut response: Response, key_id: Option<&str>) -> Response {
    if let Some(kid) = key_id
        && let Ok(val) = HeaderValue::from_str(kid)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_GUARD_KEY_ID), val);
    }
    response
}

fn attach_approval_authority_headers(
    mut response: Response,
    require_local_human_approval: bool,
) -> Response {
    let authority = if require_local_human_approval {
        "local_human_required"
    } else {
        "remote_delegation_opt_in"
    };
    response.headers_mut().insert(
        HeaderName::from_static(HEADER_APPROVAL_AUTHORITY),
        HeaderValue::from_static(authority),
    );
    response.headers_mut().insert(
        HeaderName::from_static(HEADER_APPROVAL_CORRELATION),
        HeaderValue::from_static("previous_evaluation_id"),
    );
    if require_local_human_approval {
        response.headers_mut().insert(
            HeaderName::from_static(HEADER_APPROVAL_ENDPOINT),
            HeaderValue::from_static("/api/v1/human/approvals/{evaluation_id}/decide"),
        );
    }
    response
}

fn ok_signed_json_response<T: Serialize>(
    payload: &T,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    hmac_key_id: Option<&str>,
) -> Response {
    attach_hmac_key_id(
        ok_json_response(payload, contract, request_id_header),
        hmac_key_id,
    )
}

fn ok_json_response<T: Serialize>(
    payload: &T,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Response {
    // Older stores can contain full-width SQLite integers. Unsigned responses
    // must preserve the same integer identities as the HMAC signing projection.
    if !serde_json::to_value(payload).is_ok_and(|value| jcs::has_only_safe_integers(&value)) {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "La réponse ne peut pas être représentée exactement en JSON GuardPort.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        );
    }
    match serde_json::to_vec(payload) {
        Ok(bytes) if bytes.len() <= MAX_GUARD_RESPONSE_BYTES => {
            build_json_response(StatusCode::OK, bytes, contract, request_id_header, None)
        }
        Ok(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "La réponse dépasse le plafond de taille GuardPort v1 (64 KiB).",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ),
        Err(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de sérialisation de la réponse GuardPort v1.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn error_box(
    status: StatusCode,
    code: GuardErrorCodeV1,
    message: impl Into<String>,
    retryable: bool,
    retry_after_s: Option<u64>,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    body_request_id: Option<String>,
    audit_ref: Option<String>,
    existing_request_hash: Option<String>,
) -> Box<Response> {
    Box::new(error_response(
        status,
        code,
        message,
        retryable,
        retry_after_s,
        contract,
        request_id_header,
        body_request_id,
        audit_ref,
        existing_request_hash,
    ))
}

fn parse_request_id_header(
    headers: &HeaderMap,
    redactor: &crate::redaction::Redactor,
) -> Result<Option<String>, Box<Response>> {
    let Some(raw) = headers.get(HEADER_REQUEST_ID) else {
        return Ok(None);
    };
    let Ok(text) = raw.to_str() else {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "En-tête x-unleash-request-id non ASCII.",
            false,
            None,
            ContractVersion::V1,
            None,
            None,
            None,
            None,
        ));
    };
    if headers.get_all(HEADER_REQUEST_ID).iter().count() != 1
        || validate_non_empty_wire_field(text, 512).is_err()
        || check_no_sensitive_text(text, redactor).is_err()
    {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "En-tête x-unleash-request-id invalide.",
            false,
            None,
            ContractVersion::V1,
            None,
            None,
            None,
            None,
        ));
    }
    Ok(Some(text.to_owned()))
}

fn negotiate_contract(
    headers: &HeaderMap,
    request_id_header: Option<&str>,
) -> Result<ContractVersion, Box<Response>> {
    let Some(raw) = headers.get(HEADER_CONTRACT) else {
        return Ok(ContractVersion::V1);
    };
    let Ok(text) = raw.to_str() else {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::UnsupportedContractVersion,
            "En-tête x-unleash-guard-contract invalide.",
            false,
            None,
            ContractVersion::V1,
            request_id_header,
            None,
            None,
            None,
        ));
    };
    let version = ContractVersion::parse(text)
        .filter(|_| headers.get_all(HEADER_CONTRACT).iter().count() == 1);
    version.ok_or_else(|| {
        error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::UnsupportedContractVersion,
            "Version de contrat inconnue ou ambiguë.",
            false,
            None,
            ContractVersion::V1,
            request_id_header,
            None,
            None,
            None,
        )
    })
}

fn parse_mapping_profile_header(
    headers: &HeaderMap,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<MappingProfile, Box<Response>> {
    let Some(raw) = headers.get(HEADER_MAPPING_PROFILE) else {
        return Ok(MappingProfile::NoneAccepted);
    };
    let parsed = raw
        .to_str()
        .ok()
        .and_then(|s| MappingProfile::parse(s.trim()))
        .filter(|_| headers.get_all(HEADER_MAPPING_PROFILE).iter().count() == 1);
    match parsed {
        Some(profile) => Ok(profile),
        None => Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "En-tête x-unleash-guard-mapping-profile inconnu ou ambigu.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        )),
    }
}

fn parse_timeout_header(
    headers: &HeaderMap,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<Option<u64>, Box<Response>> {
    let Some(raw) = headers.get(HEADER_TIMEOUT_MS) else {
        return Ok(None);
    };
    let parsed = raw
        .to_str()
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| {
            (100..=60_000).contains(v) && headers.get_all(HEADER_TIMEOUT_MS).iter().count() == 1
        });
    match parsed {
        Some(ms) => Ok(Some(ms)),
        None => Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidDeadline,
            "En-tête x-unleash-timeout-ms invalide (attendu 100..=60000).",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        )),
    }
}

/// Authenticate Bearer token, enforce role (`Runner` vs `Viewer`), and validate optional mTLS binding
/// and per-peer minimum contract version BEFORE touching request body or path queries.
fn authenticate_guard_request(
    state: &GatewayState,
    headers: &HeaderMap,
    peer_cert: Option<&PeerClientCert>,
    require_runner: bool,
    is_capabilities_route: bool,
) -> Result<GuardCallContext, Box<Response>> {
    let started_at = Instant::now();
    // Keep valid correlation on auth refusals. Unauthenticated callers get the
    // same auth outcome even when their other headers are invalid.
    let parsed_id = parse_request_id_header(headers, &state.redactor);
    let request_id_header = parsed_id.as_ref().ok().and_then(|id| id.as_deref());
    let has_explicit_contract_header = headers.get(HEADER_CONTRACT).is_some();
    let negotiated = negotiate_contract(headers, request_id_header);
    let contract = negotiated.as_ref().copied().unwrap_or(ContractVersion::V1);

    if !state.valid_credentials {
        return Err(error_box(
            StatusCode::SERVICE_UNAVAILABLE,
            GuardErrorCodeV1::ServiceUnavailable,
            "Configuration d'identité passerelle invalide.",
            true,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    }

    let Some(token) = bearer(headers) else {
        return Err(error_box(
            StatusCode::UNAUTHORIZED,
            GuardErrorCodeV1::Unauthorized,
            "Jeton Bearer requis.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    };

    let binding = if state.guard_v1.has_dedicated_credentials() {
        state.guard_v1.lookup_dedicated_token(token)
    } else {
        state
            .credential_index
            .lookup(token)
            .map(|b: CredentialBinding| GuardCredentialBinding {
                tenant_index: b.tenant_index,
                role: b.role,
                mtls_allowed_identities: Vec::new(),
                required_contract_version: None,
            })
    };
    let Some(binding) = binding else {
        return Err(error_box(
            StatusCode::UNAUTHORIZED,
            GuardErrorCodeV1::Unauthorized,
            "Jeton Bearer invalide.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    };

    let Some(tenant) = state.tenants.get(binding.tenant_index).cloned() else {
        return Err(error_box(
            StatusCode::SERVICE_UNAVAILABLE,
            GuardErrorCodeV1::ServiceUnavailable,
            "Tenant authentifié introuvable.",
            true,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    };

    if require_runner && binding.role != CredentialRole::Runner {
        return Err(error_box(
            StatusCode::FORBIDDEN,
            GuardErrorCodeV1::ForbiddenRole,
            "Le rôle Viewer ne peut pas invoquer cet endpoint d'écriture/évaluation.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    }

    let guard_live = state.guard_v1.current_live();
    let tenant_cfg = guard_live.config.for_tenant(&tenant.tenant_id);
    let effective_mtls_allowed: &[String] = if !binding.mtls_allowed_identities.is_empty() {
        &binding.mtls_allowed_identities
    } else {
        &tenant_cfg.mtls_allowed_identities
    };
    if !effective_mtls_allowed.is_empty()
        && peer_cert.is_none_or(|cert| {
            !effective_mtls_allowed
                .iter()
                .any(|allowed| cert.matches_allowed(allowed))
        })
    {
        return Err(error_box(
            StatusCode::FORBIDDEN,
            GuardErrorCodeV1::MtlsIdentityMismatch,
            "Identité de certificat client mTLS absente ou non autorisée pour ce tenant.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    }

    let request_id_header = parsed_id?;
    let contract = negotiated?;
    if let Some(required_contract) = binding.required_contract_version {
        let downgrade_or_missing = if has_explicit_contract_header {
            contract != required_contract
        } else {
            !is_capabilities_route && contract != required_contract
        };
        if downgrade_or_missing {
            return Err(error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::UnsupportedContractVersion,
                "Rétrogradation de version GuardPort refusée : ce pair requiert unleash.guard.v1.1.",
                false,
                None,
                required_contract,
                request_id_header.as_deref(),
                None,
                None,
                None,
            ));
        }
    }
    let mapping_profile =
        parse_mapping_profile_header(headers, contract, request_id_header.as_deref())?;
    let client_timeout_ms = parse_timeout_header(headers, contract, request_id_header.as_deref())?;
    Ok(GuardCallContext {
        started_at,
        contract,
        mapping_profile,
        request_id_header,
        client_timeout_ms,
        tenant_index: binding.tenant_index,
        tenant,
    })
}

fn check_json_content_type(
    headers: &HeaderMap,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<(), Box<Response>> {
    let ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            media == "application/json"
                || media.split_once('/').is_some_and(|(kind, subtype)| {
                    !kind.contains('*')
                        && !subtype.contains('*')
                        && HeaderName::from_bytes(kind.as_bytes()).is_ok()
                        && HeaderName::from_bytes(subtype.as_bytes()).is_ok()
                        && subtype
                            .strip_suffix("+json")
                            .is_some_and(|base| !base.is_empty())
                })
        });
    if ok && headers.get_all(header::CONTENT_TYPE).iter().count() == 1 {
        Ok(())
    } else {
        Err(error_box(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            GuardErrorCodeV1::UnsupportedMediaType,
            "Content-Type application/json requis.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ))
    }
}

async fn read_strict_json_value(
    body: Body,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    redactor: &crate::redaction::Redactor,
) -> Result<Value, Box<Response>> {
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(body, MAX_GUARD_REQUEST_BYTES),
    )
    .await
    .map_err(|_| {
        error_box(
            StatusCode::REQUEST_TIMEOUT,
            GuardErrorCodeV1::RequestTimeout,
            "Délai maximal de lecture du corps JSON dépassé (10s).",
            true,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        )
    })?
    .map_err(|error| {
        if std::error::Error::source(&error)
            .is_some_and(|cause| cause.is::<http_body_util::LengthLimitError>())
        {
            return error_box(
                StatusCode::PAYLOAD_TOO_LARGE,
                GuardErrorCodeV1::PayloadTooLarge,
                "Corps de requête supérieur à la limite de 256 KiB.",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            );
        }
        Box::new(map_validation_error(
            WireValidationError::InvalidRequest("Lecture du corps JSON interrompue."),
            contract,
            request_id_header,
            None,
        ))
    })?;
    if std::str::from_utf8(&bytes).is_err() {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "Corps JSON non UTF-8.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    }
    let value: Value = crate::json::decode_unique(&bytes, 32).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("duplicate JSON field") {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::DuplicateJsonKey,
                "Clé JSON dupliquée refusée.",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        } else {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::InvalidRequest,
                "JSON malformé ou profondeur excessive.",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        }
    })?;
    if let Some(version) = value.get("schema_version").and_then(Value::as_str)
        && version != contract.as_str()
    {
        return Err(Box::new(map_validation_error(
            WireValidationError::UnsupportedContract,
            contract,
            request_id_header,
            None,
        )));
    }
    if !jcs::has_only_safe_integers(&value) {
        return Err(Box::new(map_validation_error(
            WireValidationError::InvalidRequest("Entier hors de la plage interopérable I-JSON."),
            contract,
            request_id_header,
            None,
        )));
    }
    check_document_text(&value, redactor)
        .map_err(|err| Box::new(map_validation_error(err, contract, request_id_header, None)))?;
    Ok(value)
}

fn deserialize_strict<T: serde::de::DeserializeOwned>(
    value: Value,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<T, Box<Response>> {
    serde_json::from_value(value).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("unknown field") {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::UnknownField,
                "Champ JSON inconnu refusé (schéma fermé).",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        } else {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::InvalidRequest,
                "Charge utile non conforme au schéma GuardPort.",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        }
    })
}

fn map_validation_error(
    err: WireValidationError,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    body_request_id: Option<String>,
) -> Response {
    let (code, message) = match err {
        WireValidationError::InvalidRequest(m) => (GuardErrorCodeV1::InvalidRequest, m),
        WireValidationError::SecretRejected(m) => (GuardErrorCodeV1::SecretRejected, m),
        WireValidationError::UnsupportedContract => (
            GuardErrorCodeV1::UnsupportedContractVersion,
            "schema_version non supporté ou incompatible avec x-unleash-guard-contract.",
        ),
        WireValidationError::InvalidDeadline(m) => (GuardErrorCodeV1::InvalidDeadline, m),
    };
    error_response(
        StatusCode::BAD_REQUEST,
        code,
        message,
        false,
        None,
        contract,
        request_id_header,
        body_request_id,
        None,
        None,
    )
}

async fn run_guard_store<T, F>(
    state: &GatewayState,
    ctx: &GuardCallContext,
    _write: bool,
    op: F,
) -> Result<T, Box<Response>>
where
    T: Send + 'static,
    F: FnOnce(&Store, Option<&HumanSourceAccess<'_>>) -> anyhow::Result<T> + Send + 'static,
{
    let store = ctx
        .tenant
        .store
        .sqlite()
        .map_err(|_| {
            error_box(
                StatusCode::SERVICE_UNAVAILABLE,
                GuardErrorCodeV1::ServiceUnavailable,
                "GuardPort v1 requiert un stockage SQLite configuré pour ce tenant.",
                true,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
                None,
                None,
            )
        })?
        .clone();
    let owned = state.owned_human.clone();
    let tenant_index = ctx.tenant_index;
    let contract = ctx.contract;
    let req_hdr = ctx.request_id_header.clone();
    let usage = match &owned {
        Some(gw) => Some(gw.admit().map_err(|_| {
            error_box(
                StatusCode::SERVICE_UNAVAILABLE,
                GuardErrorCodeV1::ServiceUnavailable,
                "Source d'audit momentanément indisponible.",
                true,
                None,
                contract,
                req_hdr.as_deref(),
                None,
                None,
                None,
            )
        })?),
        None => None,
    };

    tokio::task::spawn_blocking(move || {
        let _usage = usage;
        if let Some(owned) = &owned {
            owned.with_guard_store_access(tenant_index, &store, |access| op(&store, Some(access)))
        } else {
            op(&store, None)
        }
    })
    .await
    .map_err(|_| {
        error_box(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Tâche d'audit interrompue.",
            true,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        )
    })?
    .map_err(|err| {
        if let Some(refusal) = err.downcast_ref::<GuardAllowRefusal>() {
            let (request_id, status, code, message) = match refusal {
                GuardAllowRefusal::Budget(id) => (id, StatusCode::SERVICE_UNAVAILABLE, GuardErrorCodeV1::BudgetExhausted,
                    "Budget de l’autorisation épuisé avant sa validation durable."),
                GuardAllowRefusal::Policy(id) => (id, StatusCode::CONFLICT, GuardErrorCodeV1::RevisionConflict,
                    "La politique active a changé ou sa révision est indisponible. Réévaluer l’action."),
            };
            return error_box(
                status,
                code,
                message,
                true,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(request_id.clone()),
                None,
                None,
            );
        }
        error_box(
            StatusCode::SERVICE_UNAVAILABLE,
            GuardErrorCodeV1::ServiceUnavailable,
            "Audit SQLite indisponible ou erreur de persistance.",
            true,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        )
    })
}

fn capabilities_body(supports_suspend_resume: bool) -> GuardCapabilitiesBodyV1 {
    GuardCapabilitiesBodyV1 {
        protocol_version: GUARD_PORT_PROTOCOL_VERSION.to_owned(),
        contract_versions: vec![CONTRACT_V1.to_owned(), CONTRACT_V1_1.to_owned()],
        mapping_profiles: vec![
            NONE_ACCEPTED_PROFILE_ID.to_owned(),
            APPROVAL_V1_PROFILE_ID.to_owned(),
        ],
        default_mapping_profile: NONE_ACCEPTED_PROFILE_ID.to_owned(),
        supports_revocation: true,
        supports_suspend_resume,
        supports_execute_authorized_action: false,
        supports_remote_approval: true,
        supports_remote_policy_write: false,
        supports_policy_summary: true,
        supports_audit_reference: true,
        supported_obligations: Vec::new(),
        supported_effect_classes: SUPPORTED_EFFECT_CLASSES
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        max_timeout_ms: 60_000,
        recommended_timeout_ms: 5_000,
    }
}

async fn health(State(state): State<GatewayState>, ctx: GuardCallContext) -> Response {
    let store_ok = if ctx.tenant.store.sqlite().is_ok() {
        run_guard_store(&state, &ctx, false, |store, access| {
            Ok(store.guard_v1_health_check(access))
        })
        .await
        .unwrap_or(false)
    } else {
        let tenant_store = ctx.tenant.store.clone();
        tokio::task::spawn_blocking(move || {
            tenant_store
                .integrity()
                .map(|integrity| integrity.valid)
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    };

    let guard_live = state.guard_v1.current_live();
    let tenant_cfg = guard_live.config.for_tenant(&ctx.tenant.tenant_id);
    let rules = &tenant_cfg.rules;
    let status = if store_ok {
        if state
            .guard_v1
            .has_pending_revocation_debt(&ctx.tenant.tenant_id)
        {
            flush_pending_revocation_debt(&state, &ctx.tenant.tenant_id).await;
        }
        if state
            .guard_v1
            .has_pending_revocation_debt(&ctx.tenant.tenant_id)
        {
            WireHealthStatus::Degraded
        } else {
            WireHealthStatus::Healthy
        }
    } else {
        WireHealthStatus::Unavailable
    };
    let checked_at_ms = now_unix_ms();
    let policy_version = rules.policy_revision.to_string();

    match ctx.contract {
        ContractVersion::V1 => {
            let mut resp = GuardHealthResponseV1 {
                schema_version: CONTRACT_V1.to_owned(),
                status,
                contract_version: CONTRACT_V1.to_owned(),
                policy_version,
                checked_at_ms,
                signature_sha256: None,
            };
            if let Some(key) = &tenant_cfg.hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse health.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            }
            attach_approval_authority_headers(
                ok_signed_json_response(
                    &resp,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    tenant_cfg.hmac_key_id.as_deref(),
                ),
                tenant_cfg.require_local_human_approval,
            )
        }
        ContractVersion::V1_1 => {
            let Ok(policy_digest) = rules.policy_digest() else {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Calcul du digest de politique impossible.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            };
            let mut resp = GuardHealthResponseV1_1 {
                schema_version: CONTRACT_V1_1.to_owned(),
                status,
                contract_version: CONTRACT_V1_1.to_owned(),
                policy_version,
                policy_revision: rules.policy_revision,
                policy_digest,
                capabilities: capabilities_body(state.aifm.is_some()),
                checked_at_ms,
                signature_sha256: None,
            };
            if let Some(key) = &tenant_cfg.hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse health v1.1.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            }
            attach_approval_authority_headers(
                ok_signed_json_response(
                    &resp,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    tenant_cfg.hmac_key_id.as_deref(),
                ),
                tenant_cfg.require_local_human_approval,
            )
        }
    }
}

async fn capabilities(State(state): State<GatewayState>, ctx: GuardCallContext) -> Response {
    let guard_live = state.guard_v1.current_live();
    let tenant_cfg = guard_live.config.for_tenant(&ctx.tenant.tenant_id);
    let body = capabilities_body(state.aifm.is_some());
    let mut resp = GuardCapabilitiesResponseV1 {
        schema_version: ctx.contract.as_str().to_owned(),
        protocol_version: body.protocol_version,
        contract_versions: body.contract_versions,
        mapping_profiles: body.mapping_profiles,
        default_mapping_profile: body.default_mapping_profile,
        supports_revocation: body.supports_revocation,
        supports_suspend_resume: body.supports_suspend_resume,
        supports_execute_authorized_action: body.supports_execute_authorized_action,
        supports_remote_approval: body.supports_remote_approval,
        supports_remote_policy_write: body.supports_remote_policy_write,
        supports_policy_summary: body.supports_policy_summary,
        supports_audit_reference: body.supports_audit_reference,
        supported_obligations: body.supported_obligations,
        supported_effect_classes: body.supported_effect_classes,
        max_timeout_ms: body.max_timeout_ms,
        recommended_timeout_ms: body.recommended_timeout_ms,
        checked_at_ms: now_unix_ms(),
        signature_sha256: None,
    };
    if let Some(key) = &tenant_cfg.hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC capabilities.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }
    attach_approval_authority_headers(
        ok_signed_json_response(
            &resp,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            tenant_cfg.hmac_key_id.as_deref(),
        ),
        tenant_cfg.require_local_human_approval,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_evaluate_response_from_row(
    row: &StoredGuardEvaluation,
    revocation: Option<&StoredGuardRevocation>,
    tenant_id: &str,
    incoming_request_id: &str,
    contract: ContractVersion,
    hmac_key: Option<&[u8]>,
    hmac_key_id: Option<&str>,
    require_local_human_approval: bool,
    request_id_header: Option<&str>,
) -> Response {
    // Historical receipts remain observable via /audit. An evaluation replay
    // cannot renew an expired authorization or issue one for a revoked subject.
    let active_revocation = revocation.filter(|_| row.decision != WireGuardDecision::Deny);
    let (decision, reason_code, reason_message, expires_at_ms, audit_seq) =
        if let Some(rev) = active_revocation {
            (
                WireGuardDecision::Deny,
                "SUBJECT_REVOKED",
                SUBJECT_REVOKED_MESSAGE,
                None,
                rev.audit_seq,
            )
        } else {
            (
                row.decision,
                row.reason_code.as_str(),
                row.reason_message.as_str(),
                row.expires_at_ms,
                row.audit_seq,
            )
        };
    if decision == WireGuardDecision::Allow && expires_at_ms.is_none_or(|exp| exp <= now_unix_ms())
    {
        return error_response(
            StatusCode::CONFLICT,
            GuardErrorCodeV1::InvalidDeadline,
            "La décision enregistrée a expiré. Une nouvelle évaluation est requise.",
            false,
            None,
            contract,
            request_id_header,
            Some(incoming_request_id.to_owned()),
            Some(format!("audit:{tenant_id}:seq:{audit_seq}")),
            None,
        );
    }
    match contract {
        ContractVersion::V1 => {
            let constraints = if active_revocation.is_some() || row.response_json.is_empty() {
                Vec::new()
            } else {
                serde_json::from_str::<GuardEvaluateResponseV1>(&row.response_json)
                    .map(|saved| saved.constraints)
                    .unwrap_or_default()
            };
            let mut resp = GuardEvaluateResponseV1 {
                schema_version: CONTRACT_V1.to_owned(),
                request_id: incoming_request_id.to_owned(),
                decision,
                evaluation_id: row.evaluation_id.clone(),
                policy_version: row.policy_version.clone(),
                reason_code: reason_code.to_owned(),
                reason_message: reason_message.to_owned(),
                expires_at_ms,
                constraints,
                signature_sha256: None,
            };
            if let Some(key) = hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse evaluate.",
                    false,
                    None,
                    contract,
                    request_id_header,
                    Some(incoming_request_id.to_owned()),
                    None,
                    None,
                );
            }
            attach_approval_authority_headers(
                ok_signed_json_response(&resp, contract, request_id_header, hmac_key_id),
                require_local_human_approval,
            )
        }
        ContractVersion::V1_1 => {
            let policy_revision = row.policy_version.parse::<u64>().unwrap_or(1);
            let (reasons, constraints) = if active_revocation.is_some() {
                (
                    vec![ReasonEntryV1_1 {
                        code: reason_code.to_owned(),
                        message: reason_message.to_owned(),
                        source: "revocation".to_owned(),
                    }],
                    Vec::new(),
                )
            } else if row.response_json.is_empty() {
                // Older audit events bind only the primary code and message.
                (Vec::new(), Vec::new())
            } else {
                let Ok(saved) =
                    serde_json::from_str::<GuardEvaluateResponseV1_1>(&row.response_json)
                else {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        GuardErrorCodeV1::AuditIntegrityError,
                        "La réponse d’évaluation conservée est illisible.",
                        false,
                        None,
                        contract,
                        request_id_header,
                        Some(incoming_request_id.to_owned()),
                        Some(format!("audit:{tenant_id}:seq:{audit_seq}")),
                        None,
                    );
                };
                (saved.reasons, saved.constraints)
            };
            let mut resp = GuardEvaluateResponseV1_1 {
                schema_version: CONTRACT_V1_1.to_owned(),
                request_id: incoming_request_id.to_owned(),
                authorization_evaluation_id: row.evaluation_id.clone(),
                decision,
                evaluation_id: row.evaluation_id.clone(),
                policy_version: row.policy_version.clone(),
                policy_revision,
                reason_code: reason_code.to_owned(),
                reason_message: reason_message.to_owned(),
                reasons,
                expires_at_ms,
                constraints,
                audit_ref: format!("audit:{tenant_id}:seq:{audit_seq}"),
                request_hash: row.request_hash.clone(),
                signature_sha256: None,
            };
            if let Some(key) = hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse evaluate v1.1.",
                    false,
                    None,
                    contract,
                    request_id_header,
                    Some(incoming_request_id.to_owned()),
                    None,
                    None,
                );
            }
            attach_approval_authority_headers(
                ok_signed_json_response(&resp, contract, request_id_header, hmac_key_id),
                require_local_human_approval,
            )
        }
    }
}

fn compute_allow_expiry(
    now_ms: i64,
    action_deadline_ms: i64,
    default_allow_ttl_ms: u64,
) -> Option<i64> {
    if action_deadline_ms <= now_ms {
        return None;
    }
    let ttl_cap = default_allow_ttl_ms.min(MAX_ALLOW_TTL_MS) as i64;
    let exp = action_deadline_ms.min(now_ms.saturating_add(ttl_cap));
    (exp > now_ms).then_some(exp)
}

fn compute_approval_expiry(
    now_ms: i64,
    action_deadline_ms: i64,
    default_approval_ttl_ms: u64,
) -> Option<i64> {
    if action_deadline_ms <= now_ms {
        return None;
    }
    let ttl = i64::try_from(default_approval_ttl_ms).unwrap_or(i64::MAX);
    let exp = action_deadline_ms
        .min(now_ms.saturating_add(ttl))
        .min(jcs::MAX_SAFE_INTEGER as i64);
    (exp > now_ms).then_some(exp)
}

fn remaining_server_budget_ms(server_deadline: Instant, action_cutoff_ms: i64) -> u64 {
    let request_ms = server_deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    let action_ms = action_cutoff_ms.saturating_sub(now_unix_ms()).max(0) as u64;
    request_ms.min(action_ms)
}

#[derive(Debug)]
enum GuardAllowRefusal {
    Budget(String),
    Policy(String),
}

impl std::fmt::Display for GuardAllowRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("guard authorization precondition no longer holds")
    }
}

impl std::error::Error for GuardAllowRefusal {}

async fn evaluate(
    State(state): State<GatewayState>,
    ctx: GuardCallContext,
    request: Request,
) -> Response {
    let started_at = ctx.started_at;
    let mut dws_hdr_iter = request
        .headers()
        .get_all(crate::observability::HEADER_DATA_WORKSPACE_ID)
        .iter();
    let header_data_workspace_id = match dws_hdr_iter.next() {
        Some(val) => {
            if dws_hdr_iter.next().is_some() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    GuardErrorCodeV1::InvalidRequest,
                    "En-tête X-AIGuard-Data-Workspace-Id dupliqué.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            }
            let Ok(raw) = val.to_str().map(str::trim) else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    GuardErrorCodeV1::InvalidRequest,
                    "En-tête X-AIGuard-Data-Workspace-Id invalide.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            };
            match uuid::Uuid::parse_str(raw)
                .ok()
                .filter(|id| !id.is_nil() && id.to_string() == raw)
            {
                Some(parsed) => Some(parsed),
                None => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        GuardErrorCodeV1::InvalidRequest,
                        "En-tête X-AIGuard-Data-Workspace-Id doit être un UUID canonique non nul.",
                        false,
                        None,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        None,
                        None,
                        None,
                    );
                }
            }
        }
        None => None,
    };
    let body = request.into_body();

    let tenant_cfg = state
        .guard_v1
        .current_live()
        .config
        .for_tenant(&ctx.tenant.tenant_id)
        .clone();
    let rules = &tenant_cfg.rules;

    if let Err(retry_after_s) = state
        .guard_v1
        .check_rate_limit(&ctx.tenant.tenant_id, rules.max_requests_per_second)
    {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            GuardErrorCodeV1::RateLimited,
            "Quota de requêtes GuardPort v1 dépassé pour ce tenant.",
            true,
            Some(retry_after_s),
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }

    let raw_value = match read_strict_json_value(
        body,
        ctx.contract,
        ctx.request_id_header.as_deref(),
        &state.redactor,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    let mut input = match ctx.contract {
        ContractVersion::V1 => {
            let req: GuardEvaluateRequestV1 =
                match deserialize_strict(raw_value, ctx.contract, ctx.request_id_header.as_deref())
                {
                    Ok(r) => r,
                    Err(resp) => return *resp,
                };
            let body_req_id = req.request_id.clone();
            match NormalizedEvaluateInput::from_v1(&req, &state.redactor) {
                Ok(i) => i,
                Err(err) => {
                    return map_validation_error(
                        err,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(body_req_id),
                    );
                }
            }
        }
        ContractVersion::V1_1 => {
            let req: GuardEvaluateRequestV1_1 =
                match deserialize_strict(raw_value, ctx.contract, ctx.request_id_header.as_deref())
                {
                    Ok(r) => r,
                    Err(resp) => return *resp,
                };
            let body_req_id = req.request_id.clone();
            match NormalizedEvaluateInput::from_v1_1(&req, &state.redactor) {
                Ok(i) => i,
                Err(err) => {
                    return map_validation_error(
                        err,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(body_req_id),
                    );
                }
            }
        }
    };
    if let Some(hdr_dws) = header_data_workspace_id {
        if let Some(body_dws) = input.data_workspace_id
            && body_dws != hdr_dws
        {
            return error_response(
                StatusCode::FORBIDDEN,
                GuardErrorCodeV1::TenantMismatch,
                "Conflit de périmètre data_workspace_id entre en-tête et requête.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(input.request_id.clone()),
                None,
                None,
            );
        }
        // AUD-P5-AIGUARD-006: Bind header-supplied data_workspace_id into
        // `canonical_request_hash` so replaying the same request_id + body
        // under a different X-AIGuard-Data-Workspace-Id fails closed with
        // 409 IDEMPOTENCY_CONFLICT instead of leaking a cached Allow verdict.
        if input.data_workspace_id.is_none() {
            let bound = format!("{}:hdr_dws:{hdr_dws}", input.canonical_request_hash);
            input.canonical_request_hash = hex::encode(Sha256::digest(bound.as_bytes()));
        }
        input.data_workspace_id = Some(hdr_dws);
    }

    if state
        .guard_v1
        .has_pending_revocation_debt(&ctx.tenant.tenant_id)
    {
        flush_pending_revocation_debt(&state, &ctx.tenant.tenant_id).await;
    }

    // 1. Pre-check dual idempotency on (request_id) and (evaluation_id) BEFORE Jev/Phase-2 work.
    //    For deterministic single-phase evaluations that do not need Jev or Phase-2 approval
    //    lookup, `guard_v1_record_evaluation` performs the exact same idempotency, secondary-alias,
    //    conflict, and revocation checks atomically inside its single checked transaction — cutting
    //    SQLite turnstile round-trips in half under high concurrency.
    let mut subject_keys = input.subject_keys_for_revocation();
    subject_keys.push(format!("tenant:{}", ctx.tenant.tenant_id));
    let live_revoked = state
        .kill_switch()
        .is_subject_revoked_in_project(
            &ctx.tenant.tenant_id,
            &subject_keys,
            input.project_id.as_deref(),
        )
        .or_else(|| {
            input.data_workspace_id.and_then(|dws_id| {
                state
                    .kill_switch()
                    .is_data_workspace_revoked(&ctx.tenant.tenant_id, dws_id)
            })
        });
    let synthetic_live_rev = live_revoked.as_ref().map(|rec| StoredGuardRevocation {
        revocation_id: rec.revocation_id.clone(),
        request_id: rec.revocation_id.clone(),
        remote_ref: bounded_revocation_ref(format!("aig-rev-{}", rec.revocation_id)),
        request_hash: String::new(),
        subject_kind: "kill_switch".into(),
        subject_key: String::new(),
        scope: "global".into(),
        project_id: None,
        reason: rec.reason.clone(),
        revision: 1,
        actor_id: rec.actor_id.clone(),
        revoked_at_ms: rec.revoked_at_ms,
        audit_seq: 0,
        audit_hash: String::new(),
    });
    let active_policy = state.policy.load_full();
    let needs_precheck = input.approval_resolution.is_some()
        || live_revoked.is_some()
        || (state.jev.is_some()
            && evaluate_static(&input, rules, &active_policy.policy, now_unix_ms()).consult_jev);
    let precheck = if needs_precheck {
        let req_id_check = input.request_id.clone();
        let eval_id_check = input.authorization_evaluation_id.clone();
        let req_hash_check = input.canonical_request_hash.clone();
        let subjects_check = subject_keys.clone();
        let project_check = input.project_id.clone();
        match run_guard_store(&state, &ctx, false, move |store, access| {
            store.guard_v1_check_evaluation_idempotency(
                access,
                &req_id_check,
                &eval_id_check,
                &req_hash_check,
                &subjects_check,
                project_check.as_deref(),
            )
        })
        .await
        {
            Ok(check) => check,
            Err(resp) => return *resp,
        }
    } else {
        crate::audit::guard_v1::GuardEvaluationSnapshot {
            idempotency: GuardIdempotencyCheck::New,
            revocation: None,
        }
    };
    let effective_precheck_rev = precheck.revocation.as_ref().or(synthetic_live_rev.as_ref());

    match precheck.idempotency {
        GuardIdempotencyCheck::Replay(existing) => {
            let active_rev =
                effective_precheck_rev.filter(|_| existing.decision != WireGuardDecision::Deny);
            let expired_allow = active_rev.is_none()
                && existing.decision == WireGuardDecision::Allow
                && existing
                    .expires_at_ms
                    .is_none_or(|exp| exp <= now_unix_ms());
            if !expired_allow && existing.request_id != input.request_id {
                let req_id_bind = input.request_id.clone();
                let eval_id_bind = input.authorization_evaluation_id.clone();
                let req_hash_bind = input.canonical_request_hash.clone();
                let subjects_bind = subject_keys.clone();
                let project_bind = input.project_id.clone();
                let bind_now_ms = now_unix_ms();
                let bound = match run_guard_store(&state, &ctx, true, move |store, access| {
                    store.guard_v1_bind_evaluation_replay_request(
                        access,
                        &req_id_bind,
                        &eval_id_bind,
                        &req_hash_bind,
                        &subjects_bind,
                        project_bind.as_deref(),
                        bind_now_ms,
                    )
                })
                .await
                {
                    Ok(snapshot) => snapshot,
                    Err(resp) => return *resp,
                };
                return match bound.idempotency {
                    GuardIdempotencyCheck::Replay(row) => build_evaluate_response_from_row(
                        &row,
                        bound.revocation.as_ref().or(synthetic_live_rev.as_ref()),
                        &ctx.tenant.tenant_id,
                        &input.request_id,
                        ctx.contract,
                        tenant_cfg.hmac_key.as_deref(),
                        tenant_cfg.hmac_key_id.as_deref(),
                        tenant_cfg.require_local_human_approval,
                        ctx.request_id_header.as_deref(),
                    ),
                    GuardIdempotencyCheck::Conflict {
                        existing_request_hash,
                        audit_ref,
                    } => error_response(
                        StatusCode::CONFLICT,
                        GuardErrorCodeV1::IdempotencyConflict,
                        "request_id ou evaluation_id déjà engagé avec un payload canonique différent.",
                        false,
                        None,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(input.request_id),
                        Some(audit_ref),
                        Some(existing_request_hash),
                    ),
                    GuardIdempotencyCheck::New => error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        GuardErrorCodeV1::InternalError,
                        "État de rejeu d'évaluation inattendu.",
                        false,
                        None,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(input.request_id),
                        None,
                        None,
                    ),
                };
            }
            return build_evaluate_response_from_row(
                &existing,
                effective_precheck_rev,
                &ctx.tenant.tenant_id,
                &input.request_id,
                ctx.contract,
                tenant_cfg.hmac_key.as_deref(),
                tenant_cfg.hmac_key_id.as_deref(),
                tenant_cfg.require_local_human_approval,
                ctx.request_id_header.as_deref(),
            );
        }
        GuardIdempotencyCheck::Conflict {
            existing_request_hash,
            audit_ref,
        } => {
            return error_response(
                StatusCode::CONFLICT,
                GuardErrorCodeV1::IdempotencyConflict,
                "request_id ou evaluation_id déjà engagé avec un payload canonique différent.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(input.request_id),
                Some(audit_ref),
                Some(existing_request_hash),
            );
        }
        GuardIdempotencyCheck::New => {}
    }

    let now_ms = now_unix_ms();
    let budget_ms = ctx
        .client_timeout_ms
        .map(|ms| ms.saturating_sub(200))
        .unwrap_or(rules.default_server_budget_ms);
    let server_deadline = started_at + Duration::from_millis(budget_ms);
    let action_cutoff_ms = input.action_deadline_ms.saturating_sub(100);
    let context_hash = || {
        crate::guard_v1::approval::context_hash(&input, rules, &active_policy).map_err(|_| {
            error_box(
                StatusCode::INTERNAL_SERVER_ERROR,
                GuardErrorCodeV1::InternalError,
                "Calcul de l’empreinte du contexte d’approbation indisponible.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(input.request_id.clone()),
                None,
                None,
            )
        })
    };

    let mut consumed_approval_claim: Option<String> = None;
    let mut durable_consumed_approval_prev_id: Option<String> = None;
    let (decision, reason_code, reason_message, reasons, expires_at_ms) = if effective_precheck_rev
        .is_some()
    {
        let msg = SUBJECT_REVOKED_MESSAGE.to_owned();
        (
            WireGuardDecision::Deny,
            "SUBJECT_REVOKED".to_owned(),
            msg.clone(),
            vec![ReasonEntryV1_1 {
                code: "SUBJECT_REVOKED".to_owned(),
                message: msg,
                source: "revocation".to_owned(),
            }],
            None,
        )
    } else if let Some(approval) = &input.approval_resolution {
        // 3. Phase 2 human approval resolution check.
        let prev_id = approval.previous_evaluation_id.clone();
        let (prior, human_decision) =
            match run_guard_store(&state, &ctx, false, move |store, access| {
                let prior = store.guard_v1_get_evaluation(access, &prev_id)?;
                let decision = store.guard_v1_lookup_human_approval_decision(access, &prev_id)?;
                Ok((prior, decision))
            })
            .await
            {
                Ok(p) => p,
                Err(resp) => return *resp,
            };
        let human_denied_record = human_decision.as_ref().filter(|d| {
            d.record.decision == "deny" && d.record.evaluation_id == approval.previous_evaluation_id
        });
        let human_approved_record = human_decision.as_ref().filter(|d| {
            d.record.decision == "approve"
                && d.record.evaluation_id == approval.previous_evaluation_id
        });
        let human_denied = human_denied_record.is_some();
        match prior {
            None => {
                if ctx.mapping_profile == MappingProfile::ApprovalV1 {
                    let msg = "Évaluation phase 1 introuvable pour ce tenant.".to_owned();
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_STATE_CONFLICT".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_STATE_CONFLICT".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else {
                    return error_response(
                        StatusCode::CONFLICT,
                        GuardErrorCodeV1::ApprovalStateConflict,
                        "Évaluation phase 1 introuvable pour ce tenant.",
                        false,
                        None,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(input.request_id),
                        None,
                        None,
                    );
                }
            }
            Some(prior) if prior.decision != WireGuardDecision::RequireApproval => {
                if ctx.mapping_profile == MappingProfile::ApprovalV1 {
                    let msg =
                        "L'évaluation référencée n'était pas en état require_approval.".to_owned();
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_STATE_CONFLICT".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_STATE_CONFLICT".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else {
                    return error_response(
                        StatusCode::CONFLICT,
                        GuardErrorCodeV1::ApprovalStateConflict,
                        "L'évaluation référencée n'était pas en état require_approval.",
                        false,
                        None,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(input.request_id),
                        Some(format!(
                            "audit:{}:seq:{}",
                            ctx.tenant.tenant_id, prior.audit_seq
                        )),
                        None,
                    );
                }
            }
            Some(prior)
                if ctx.mapping_profile == MappingProfile::ApprovalV1
                    || ApprovalV1Correlation::from_constraints(&extract_saved_constraints(
                        &prior.response_json,
                    ))
                    .is_some() =>
            {
                // Strict GuardPort v1.1 `approval_v1` verification (also enforced if Phase 1
                // emitted an `approval_v1` correlation, closing any profile-downgrade bypass):
                // non-expiration, non-revocation, exact canonical digest equality,
                // and at-most-once consumption -> any mismatch fails closed with `deny`.
                let now_ms = now_unix_ms();
                let current = evaluate_static(&input, rules, &active_policy.policy, now_ms);
                if prior.expires_at_ms.is_none_or(|exp| exp <= now_ms)
                    || input.action_deadline_ms <= now_ms
                {
                    let msg = "La fenêtre d'approbation phase 1 a expiré.".to_owned();
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_EXPIRED".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_EXPIRED".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else if approval.decision == "denied" || human_denied {
                    let denying_actor = human_denied_record
                        .map(|d| format_verified_human_principal(&d.record.actor_principal))
                        .unwrap_or_else(|| approval.actor_id.clone());
                    let msg = sanitize_response_text(
                        &format!("Action refusée par l'approbateur ({denying_actor})."),
                        &state.redactor,
                    );
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_DENIED".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_DENIED".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else if tenant_cfg.require_local_human_approval && human_approved_record.is_none()
                {
                    // AUD-GUARD-001 (A1=A): Runner cannot self-approve Phase 2; an explicit local
                    // human `approve` recorded via /api/v1/human/approvals/{id}/decide is required.
                    let msg =
                        "Approbation humaine locale obligatoire dans ai-guard avant exécution (aucune décision approve enregistrée)."
                            .to_owned();
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_PENDING_LOCAL_HUMAN".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_PENDING_LOCAL_HUMAN".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else if current.decision == WireGuardDecision::Deny {
                    let message = sanitize_response_text(&current.reason_message, &state.redactor);
                    let mut reasons = current.reasons;
                    for entry in &mut reasons {
                        entry.message = sanitize_response_text(&entry.message, &state.redactor);
                    }
                    (
                        WireGuardDecision::Deny,
                        current.reason_code.to_owned(),
                        message,
                        reasons,
                        None,
                    )
                } else {
                    let binding = match context_hash() {
                        Ok(hash) => hash,
                        Err(response) => return *response,
                    };
                    let prior_expires = prior.expires_at_ms.unwrap_or(0);
                    let expected_digest = canonical_action_approval_digest(
                        &ctx.tenant.tenant_id,
                        &input,
                        rules,
                        &active_policy,
                        prior_expires,
                    );
                    let expected_request_id = expected_digest.as_ref().ok().and_then(|digest| {
                        deterministic_approval_request_id(
                            &ctx.tenant.tenant_id,
                            &approval.previous_evaluation_id,
                            digest,
                        )
                        .ok()
                    });
                    let prior_constraints = extract_saved_constraints(&prior.response_json);
                    let prior_corr = ApprovalV1Correlation::from_constraints(&prior_constraints);
                    let digest_ok = expected_digest.as_ref().is_ok_and(|expected_digest| {
                        prior.action_id == input.action_id
                            && prior.intent_digest == input.intent_digest
                            && prior.target_scope == input.target_scope
                            && prior.approval_context_hash.as_deref() == Some(binding.as_str())
                            && prior_corr.as_ref().is_some_and(|saved| {
                                saved.tenant_id == ctx.tenant.tenant_id
                                    && saved.evaluation_id == approval.previous_evaluation_id
                                    && saved.approval_digest == *expected_digest
                                    && expected_request_id.as_deref()
                                        == Some(saved.approval_request_id.as_str())
                            })
                            && crate::audit::constant_time_eq(
                                approval.approval_digest.as_bytes(),
                                expected_digest.as_bytes(),
                            )
                    });
                    if !digest_ok {
                        let msg = "Divergence de digest canonique ou de contexte d'approbation (approval_v1).".to_owned();
                        (
                            WireGuardDecision::Deny,
                            "APPROVAL_DIGEST_MISMATCH".to_owned(),
                            msg.clone(),
                            vec![ReasonEntryV1_1 {
                                code: "APPROVAL_DIGEST_MISMATCH".to_owned(),
                                message: msg,
                                source: "approval".to_owned(),
                            }],
                            None,
                        )
                    } else {
                        match state.guard_v1.try_consume_approval(
                            &ctx.tenant.tenant_id,
                            &approval.previous_evaluation_id,
                            &input.authorization_evaluation_id,
                        ) {
                            Ok(newly_claimed) => {
                                if newly_claimed {
                                    consumed_approval_claim =
                                        Some(approval.previous_evaluation_id.clone());
                                }
                                durable_consumed_approval_prev_id =
                                    Some(approval.previous_evaluation_id.clone());
                                let approval_deadline = input.action_deadline_ms.min(prior_expires);
                                match compute_allow_expiry(
                                    now_ms,
                                    approval_deadline,
                                    rules.default_allow_ttl_ms,
                                ) {
                                    Some(exp) => {
                                        let msg = if let Some(human) = human_approved_record {
                                            sanitize_response_text(
                                                &format!(
                                                    "Approbation opérateur validée ({}, réf. {}).",
                                                    format_verified_human_principal(
                                                        &human.record.actor_principal
                                                    ),
                                                    human.record.operation_id
                                                ),
                                                &state.redactor,
                                            )
                                        } else {
                                            sanitize_response_text(
                                                &format!(
                                                    "Approbation distante déclarée ({}, réf. {} — non vérifiée par ai-guard).",
                                                    approval.actor_id, approval.approval_id
                                                ),
                                                &state.redactor,
                                            )
                                        };
                                        (
                                            WireGuardDecision::Allow,
                                            "APPROVAL_GRANTED".to_owned(),
                                            msg.clone(),
                                            vec![ReasonEntryV1_1 {
                                                code: "APPROVAL_GRANTED".to_owned(),
                                                message: msg,
                                                source: "approval".to_owned(),
                                            }],
                                            Some(exp),
                                        )
                                    }
                                    None => {
                                        let msg =
                                        "Échéance de l'action dépassée lors de la validation phase 2."
                                            .to_owned();
                                        (
                                            WireGuardDecision::Deny,
                                            "DEADLINE_EXPIRED".to_owned(),
                                            msg.clone(),
                                            vec![ReasonEntryV1_1 {
                                                code: "DEADLINE_EXPIRED".to_owned(),
                                                message: msg,
                                                source: "deadline".to_owned(),
                                            }],
                                            None,
                                        )
                                    }
                                }
                            }
                            Err(_) => {
                                let msg =
                                "Cette demande d'approbation a déjà été consommée (at-most-once)."
                                    .to_owned();
                                (
                                    WireGuardDecision::Deny,
                                    "APPROVAL_ALREADY_CONSUMED".to_owned(),
                                    msg.clone(),
                                    vec![ReasonEntryV1_1 {
                                        code: "APPROVAL_ALREADY_CONSUMED".to_owned(),
                                        message: msg,
                                        source: "approval".to_owned(),
                                    }],
                                    None,
                                )
                            }
                        }
                    }
                }
            }
            Some(prior) => {
                if prior.action_id != input.action_id
                    || prior.intent_digest != input.intent_digest
                    || prior.target_scope != input.target_scope
                {
                    return error_response(
                        StatusCode::CONFLICT,
                        GuardErrorCodeV1::ApprovalStateConflict,
                        "Dérive détectée entre la phase 1 et la phase 2 (action_id, intent_digest ou target_scope).",
                        false,
                        None,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(input.request_id),
                        Some(format!(
                            "audit:{}:seq:{}",
                            ctx.tenant.tenant_id, prior.audit_seq
                        )),
                        None,
                    );
                }
                let now_ms = now_unix_ms();
                let current = evaluate_static(&input, rules, &active_policy.policy, now_ms);
                let digest_syntax_ok = approval
                    .approval_digest
                    .strip_prefix("sha256:")
                    .is_some_and(|hex_part| crate::control::hash(hex_part).is_ok());
                if prior.expires_at_ms.is_none_or(|exp| exp <= now_ms)
                    || input.action_deadline_ms <= now_ms
                {
                    let msg = "La fenêtre d'approbation phase 1 a expiré.".to_owned();
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_EXPIRED".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_EXPIRED".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else if approval.decision == "denied" || human_denied {
                    let denying_actor = human_denied_record
                        .map(|d| format_verified_human_principal(&d.record.actor_principal))
                        .unwrap_or_else(|| approval.actor_id.clone());
                    let msg = sanitize_response_text(
                        &format!("Action refusée par l'approbateur ({denying_actor})."),
                        &state.redactor,
                    );
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_DENIED".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_DENIED".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else if tenant_cfg.require_local_human_approval && human_approved_record.is_none()
                {
                    // AUD-GUARD-001 (A1=A): Runner cannot self-approve Phase 2; an explicit local
                    // human `approve` recorded via /api/v1/human/approvals/{id}/decide is required.
                    let msg =
                        "Approbation humaine locale obligatoire dans ai-guard avant exécution (aucune décision approve enregistrée)."
                            .to_owned();
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_PENDING_LOCAL_HUMAN".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_PENDING_LOCAL_HUMAN".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else if current.decision == WireGuardDecision::Deny {
                    let message = sanitize_response_text(&current.reason_message, &state.redactor);
                    let mut reasons = current.reasons;
                    for entry in &mut reasons {
                        entry.message = sanitize_response_text(&entry.message, &state.redactor);
                    }
                    (
                        WireGuardDecision::Deny,
                        current.reason_code.to_owned(),
                        message,
                        reasons,
                        None,
                    )
                } else if !digest_syntax_ok {
                    let msg =
                        "Empreinte approval_digest invalide ou non canonique (sha256:<64hex> requis)."
                            .to_owned();
                    (
                        WireGuardDecision::Deny,
                        "APPROVAL_DIGEST_MISMATCH".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_DIGEST_MISMATCH".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        None,
                    )
                } else {
                    let binding = match context_hash() {
                        Ok(hash) => hash,
                        Err(response) => return *response,
                    };
                    if prior.approval_context_hash.as_deref() != Some(binding.as_str()) {
                        return error_response(
                            StatusCode::CONFLICT,
                            GuardErrorCodeV1::ApprovalStateConflict,
                            "Le contexte d’approbation n’est pas confirmé pour cette action. Recommencer la phase 1.",
                            false,
                            None,
                            ctx.contract,
                            ctx.request_id_header.as_deref(),
                            Some(input.request_id),
                            Some(format!(
                                "audit:{}:seq:{}",
                                ctx.tenant.tenant_id, prior.audit_seq
                            )),
                            None,
                        );
                    }
                    // Unconditional atomic durable at-most-once consumption across ALL Phase 2
                    // approval paths (including `none_accepted` used by real Unleash).
                    match state.guard_v1.try_consume_approval(
                        &ctx.tenant.tenant_id,
                        &approval.previous_evaluation_id,
                        &input.authorization_evaluation_id,
                    ) {
                        Ok(newly_claimed) => {
                            if newly_claimed {
                                consumed_approval_claim =
                                    Some(approval.previous_evaluation_id.clone());
                            }
                            durable_consumed_approval_prev_id =
                                Some(approval.previous_evaluation_id.clone());
                            // A resolution consumes the remaining validity of the original request.
                            let approval_deadline = input
                                .action_deadline_ms
                                .min(prior.expires_at_ms.unwrap_or(now_ms));
                            match compute_allow_expiry(
                                now_ms,
                                approval_deadline,
                                rules.default_allow_ttl_ms,
                            ) {
                                Some(exp) => {
                                    let msg = if let Some(human) = human_approved_record {
                                        sanitize_response_text(
                                            &format!(
                                                "Approbation opérateur validée ({}, réf. {}).",
                                                format_verified_human_principal(
                                                    &human.record.actor_principal
                                                ),
                                                human.record.operation_id
                                            ),
                                            &state.redactor,
                                        )
                                    } else {
                                        sanitize_response_text(
                                            &format!(
                                                "Approbation distante déclarée ({}, réf. {} — non vérifiée par ai-guard).",
                                                approval.actor_id, approval.approval_id
                                            ),
                                            &state.redactor,
                                        )
                                    };
                                    (
                                        WireGuardDecision::Allow,
                                        "APPROVAL_GRANTED".to_owned(),
                                        msg.clone(),
                                        vec![ReasonEntryV1_1 {
                                            code: "APPROVAL_GRANTED".to_owned(),
                                            message: msg,
                                            source: "approval".to_owned(),
                                        }],
                                        Some(exp),
                                    )
                                }
                                None => {
                                    let msg =
                                        "Échéance de l'action dépassée lors de la validation phase 2."
                                            .to_owned();
                                    (
                                        WireGuardDecision::Deny,
                                        "DEADLINE_EXPIRED".to_owned(),
                                        msg.clone(),
                                        vec![ReasonEntryV1_1 {
                                            code: "DEADLINE_EXPIRED".to_owned(),
                                            message: msg,
                                            source: "deadline".to_owned(),
                                        }],
                                        None,
                                    )
                                }
                            }
                        }
                        Err(_) => {
                            let msg =
                                "Cette demande d'approbation a déjà été consommée (at-most-once)."
                                    .to_owned();
                            (
                                WireGuardDecision::Deny,
                                "APPROVAL_ALREADY_CONSUMED".to_owned(),
                                msg.clone(),
                                vec![ReasonEntryV1_1 {
                                    code: "APPROVAL_ALREADY_CONSUMED".to_owned(),
                                    message: msg,
                                    source: "approval".to_owned(),
                                }],
                                None,
                            )
                        }
                    }
                }
            }
        }
    } else {
        // 4. Static multi-effect policy + optional budget-bounded Jev arbitration.
        let static_out = evaluate_static(&input, rules, &active_policy.policy, now_ms);
        let mut final_decision = static_out.decision;
        let mut final_code = static_out.reason_code.to_owned();
        let mut final_msg = sanitize_response_text(&static_out.reason_message, &state.redactor);
        let mut final_reasons = static_out.reasons;
        for reason in &mut final_reasons {
            reason.message = sanitize_response_text(&reason.message, &state.redactor);
        }

        if static_out.consult_jev
            && let Some(jev) = &state.jev
        {
            let remaining_ms = remaining_server_budget_ms(server_deadline, action_cutoff_ms);
            let jev_timeout_ms = rules
                .jev_max_timeout_ms
                .min(remaining_ms.saturating_sub(150));

            if jev_timeout_ms < 200 {
                match rules.jev_fail_mode {
                    JevFailurePolicy::Unavailable => {
                        return error_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            GuardErrorCodeV1::BudgetExhausted,
                            "Budget temporel restant insuffisant pour consulter Jev avant l'échéance client.",
                            true,
                            None,
                            ctx.contract,
                            ctx.request_id_header.as_deref(),
                            Some(input.request_id),
                            None,
                            None,
                        );
                    }
                    JevFailurePolicy::RequireApproval => {
                        final_decision = WireGuardDecision::RequireApproval;
                        final_code = "JEV_REVIEW_REQUIRED".to_owned();
                        final_msg =
                            "Budget Jev insuffisant : approbation opérateur requise.".to_owned();
                        final_reasons.push(ReasonEntryV1_1 {
                            code: final_code.clone(),
                            message: final_msg.clone(),
                            source: "jev".to_owned(),
                        });
                    }
                }
            } else {
                let guard_state = json!({
                    "action_kind": input.action_kind,
                    "verb": input.verb,
                    "subject_kind": input.subject_kind,
                    "target_scope": input.target_scope,
                    "resources": input.resources,
                    "isolation_mode": input.isolation_mode,
                    "policy_profile": rules.profile.as_str(),
                });
                match jev
                    .evaluate_guard_with_timeout(
                        guard_state,
                        &state.redactor,
                        Duration::from_millis(jev_timeout_ms),
                    )
                    .await
                {
                    Ok(eval) => match eval.outcome {
                        Outcome::Allow => {
                            final_decision = WireGuardDecision::Allow;
                            final_code = "JEV_ALLOW".to_owned();
                            final_msg = "Action autorisée après arbitrage Jev.".to_owned();
                            final_reasons.push(ReasonEntryV1_1 {
                                code: final_code.clone(),
                                message: final_msg.clone(),
                                source: "jev".to_owned(),
                            });
                        }
                        Outcome::Deny => {
                            final_decision = WireGuardDecision::Deny;
                            final_code = "JEV_DENY".to_owned();
                            final_msg = "Action refusée par l'arbitre Jev.".to_owned();
                            final_reasons.push(ReasonEntryV1_1 {
                                code: final_code.clone(),
                                message: final_msg.clone(),
                                source: "jev".to_owned(),
                            });
                        }
                        Outcome::Review => {
                            final_decision = WireGuardDecision::RequireApproval;
                            final_code = "JEV_REVIEW_REQUIRED".to_owned();
                            final_msg = "L'arbitre Jev demande une validation humaine.".to_owned();
                            final_reasons.push(ReasonEntryV1_1 {
                                code: final_code.clone(),
                                message: final_msg.clone(),
                                source: "jev".to_owned(),
                            });
                        }
                    },
                    Err(err) => {
                        let is_timeout = err.is_timeout();
                        match rules.jev_fail_mode {
                            JevFailurePolicy::Unavailable => {
                                return error_response(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    if is_timeout {
                                        GuardErrorCodeV1::BudgetExhausted
                                    } else {
                                        GuardErrorCodeV1::UpstreamJevUnavailable
                                    },
                                    if is_timeout {
                                        "Délai Jev dépassé dans le budget serveur imparti."
                                    } else {
                                        "Arbitre Jev indisponible."
                                    },
                                    true,
                                    None,
                                    ctx.contract,
                                    ctx.request_id_header.as_deref(),
                                    Some(input.request_id),
                                    None,
                                    None,
                                );
                            }
                            JevFailurePolicy::RequireApproval => {
                                final_decision = WireGuardDecision::RequireApproval;
                                final_code = "JEV_REVIEW_REQUIRED".to_owned();
                                final_msg =
                                    "Jev indisponible ou expiré : approbation opérateur requise."
                                        .to_owned();
                                final_reasons.push(ReasonEntryV1_1 {
                                    code: final_code.clone(),
                                    message: final_msg.clone(),
                                    source: "jev".to_owned(),
                                });
                            }
                        }
                    }
                }
            }
        }

        let post_now_ms = now_unix_ms();
        let expiry = match final_decision {
            WireGuardDecision::Allow => compute_allow_expiry(
                post_now_ms,
                input.action_deadline_ms,
                rules.default_allow_ttl_ms,
            ),
            WireGuardDecision::RequireApproval => compute_approval_expiry(
                post_now_ms,
                input.action_deadline_ms,
                rules.default_approval_ttl_ms,
            ),
            WireGuardDecision::Deny => None,
        };
        if final_decision != WireGuardDecision::Deny && expiry.is_none() {
            final_decision = WireGuardDecision::Deny;
            final_code = "DEADLINE_EXPIRED".to_owned();
            final_msg = "Échéance dépassée avant finalisation de la décision.".to_owned();
            final_reasons.push(ReasonEntryV1_1 {
                code: final_code.clone(),
                message: final_msg.clone(),
                source: "deadline".to_owned(),
            });
        }
        (final_decision, final_code, final_msg, final_reasons, expiry)
    };

    // 5. Serialize the effective decision after the transactional revocation check.
    let contract = ctx.contract;
    let policy_revision = rules.policy_revision;
    let policy_version = policy_revision.to_string();
    let observed_at_ms = now_unix_ms();
    let request_id = input.request_id.clone();
    let evaluation_id_for_claim = input.authorization_evaluation_id.clone();
    let approval_context_hash = if decision == WireGuardDecision::RequireApproval {
        match context_hash() {
            Ok(hash) => Some(hash),
            Err(resp) => return *resp,
        }
    } else {
        None
    };
    let response_constraints: Vec<GuardConstraintV1> = if decision
        == WireGuardDecision::RequireApproval
        && ctx.mapping_profile == MappingProfile::ApprovalV1
    {
        let exp = expires_at_ms.unwrap_or(input.action_deadline_ms);
        match ApprovalV1Correlation::compute(
            &ctx.tenant.tenant_id,
            &input,
            rules,
            &active_policy,
            exp,
        ) {
            Ok(corr) => vec![corr.to_guard_constraint()],
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Calcul de la corrélation approval_v1 impossible.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    Some(request_id),
                    None,
                    None,
                );
            }
        }
    } else {
        Vec::new()
    };
    let live_policy = state.policy.clone();
    let eval_dws_id_str = input.data_workspace_id.map(|id| id.to_string());
    let eval_dws_id_for_log = eval_dws_id_str.clone();
    let eval_dws_slug = input.data_workspace_slug.clone();
    let eval_duration_us = u64::try_from(ctx.started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
    let committed = match run_guard_store(&state, &ctx, true, move |store, access| {
        store.guard_v1_record_evaluation(
            access,
            NewGuardEvaluation {
                request_id: &input.request_id,
                evaluation_id: &input.authorization_evaluation_id,
                action_id: &input.action_id,
                request_hash: &input.canonical_request_hash,
                decision,
                reason_code: &reason_code,
                reason_message: &reason_message,
                policy_version: &policy_version,
                expires_at_ms,
                reasons,
                subject_keys: &subject_keys,
                approval_context_hash: approval_context_hash.as_deref(),
                consumed_approval_evaluation_id: durable_consumed_approval_prev_id.as_deref(),
                require_local_human_approval: tenant_cfg.require_local_human_approval,
                intent_digest: &input.intent_digest,
                target_scope: &input.target_scope,
                project_id: input.project_id.as_deref(),
                agent_id: input.agent_id.as_deref(),
                data_workspace_id: eval_dws_id_str.as_deref(),
                data_workspace_slug: eval_dws_slug.as_deref(),
                observed_at_ms,
                duration_us: Some(eval_duration_us),
            },
            |effective| {
                let effective_constraints = if effective.decision == WireGuardDecision::Deny {
                    &[][..]
                } else {
                    response_constraints.as_slice()
                };
                serialize_evaluation(contract, policy_revision, effective_constraints, effective)
            },
            || {
                let wall_now = now_unix_ms();
                anyhow::ensure!(
                    Instant::now() < server_deadline
                        && wall_now < action_cutoff_ms
                        && expires_at_ms.is_some_and(|exp| wall_now < exp),
                    GuardAllowRefusal::Budget(input.request_id.clone())
                );
                anyhow::ensure!(
                    live_policy
                        .load_checked()
                        .is_ok_and(|current| current.generation == active_policy.generation
                            && current.content_sha256 == active_policy.content_sha256
                            && current.revision == active_policy.revision
                            && current.installation_id == active_policy.installation_id),
                    GuardAllowRefusal::Policy(input.request_id.clone())
                );
                Ok(())
            },
        )
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => {
            if let Some(prev_id) = consumed_approval_claim.as_deref() {
                state.guard_v1.release_consumed_approval(
                    &ctx.tenant.tenant_id,
                    prev_id,
                    &evaluation_id_for_claim,
                );
            }
            return *resp;
        }
    };

    match committed.idempotency {
        GuardIdempotencyCheck::Replay(row) => {
            if row.decision == WireGuardDecision::Deny
                && let Some(prev_id) = consumed_approval_claim.as_deref()
            {
                state.guard_v1.release_consumed_approval(
                    &ctx.tenant.tenant_id,
                    prev_id,
                    &evaluation_id_for_claim,
                );
            }
            let mut resp = build_evaluate_response_from_row(
                &row,
                committed
                    .revocation
                    .as_ref()
                    .or(synthetic_live_rev.as_ref()),
                &ctx.tenant.tenant_id,
                &request_id,
                ctx.contract,
                tenant_cfg.hmac_key.as_deref(),
                tenant_cfg.hmac_key_id.as_deref(),
                tenant_cfg.require_local_human_approval,
                ctx.request_id_header.as_deref(),
            );
            resp.extensions_mut()
                .insert(crate::observability::ResponseLogMeta {
                    tenant_id: Some(ctx.tenant.tenant_id.clone()),
                    data_workspace_id: eval_dws_id_for_log,
                    actor_type: Some("service"),
                    error_code: None,
                });
            resp
        }
        GuardIdempotencyCheck::Conflict {
            existing_request_hash,
            audit_ref,
        } => {
            if let Some(prev_id) = consumed_approval_claim.as_deref() {
                state.guard_v1.release_consumed_approval(
                    &ctx.tenant.tenant_id,
                    prev_id,
                    &evaluation_id_for_claim,
                );
            }
            error_response(
                StatusCode::CONFLICT,
                GuardErrorCodeV1::IdempotencyConflict,
                "Conflit d'idempotence concurrent sur request_id ou evaluation_id.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(request_id),
                Some(audit_ref),
                Some(existing_request_hash),
            )
        }
        GuardIdempotencyCheck::New => {
            if let Some(prev_id) = consumed_approval_claim.as_deref() {
                state.guard_v1.release_consumed_approval(
                    &ctx.tenant.tenant_id,
                    prev_id,
                    &evaluation_id_for_claim,
                );
            }
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                GuardErrorCodeV1::InternalError,
                "État de persistance inattendu.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(request_id),
                None,
                None,
            )
        }
    }
}

fn extract_saved_constraints(response_json: &str) -> Vec<GuardConstraintV1> {
    if response_json.is_empty() {
        return Vec::new();
    }
    if let Ok(saved) = serde_json::from_str::<GuardEvaluateResponseV1_1>(response_json) {
        return saved.constraints;
    }
    if let Ok(saved) = serde_json::from_str::<GuardEvaluateResponseV1>(response_json) {
        return saved.constraints;
    }
    Vec::new()
}

fn serialize_evaluation(
    contract: ContractVersion,
    policy_revision: u64,
    constraints: &[GuardConstraintV1],
    evaluation: &NewGuardEvaluation<'_>,
) -> serde_json::Result<String> {
    match contract {
        ContractVersion::V1 => serde_json::to_string(&GuardEvaluateResponseV1 {
            schema_version: CONTRACT_V1.to_owned(),
            request_id: evaluation.request_id.to_owned(),
            decision: evaluation.decision,
            evaluation_id: evaluation.evaluation_id.to_owned(),
            policy_version: evaluation.policy_version.to_owned(),
            reason_code: evaluation.reason_code.to_owned(),
            reason_message: evaluation.reason_message.to_owned(),
            expires_at_ms: evaluation.expires_at_ms,
            constraints: constraints.to_vec(),
            signature_sha256: None,
        }),
        ContractVersion::V1_1 => serde_json::to_string(&GuardEvaluateResponseV1_1 {
            schema_version: CONTRACT_V1_1.to_owned(),
            request_id: evaluation.request_id.to_owned(),
            authorization_evaluation_id: evaluation.evaluation_id.to_owned(),
            decision: evaluation.decision,
            evaluation_id: evaluation.evaluation_id.to_owned(),
            policy_version: evaluation.policy_version.to_owned(),
            policy_revision,
            reason_code: evaluation.reason_code.to_owned(),
            reason_message: evaluation.reason_message.to_owned(),
            reasons: evaluation.reasons.clone(),
            expires_at_ms: evaluation.expires_at_ms,
            constraints: constraints.to_vec(),
            audit_ref: String::new(),
            request_hash: evaluation.request_hash.to_owned(),
            signature_sha256: None,
        }),
    }
}

fn synthetic_revocation_from_debt(debt: &PendingRevocationDebt) -> StoredGuardRevocation {
    StoredGuardRevocation {
        revocation_id: debt.req.revocation_id.clone(),
        request_id: debt.req.request_id.clone(),
        remote_ref: bounded_revocation_ref(format!("aig-rev-{}", debt.req.revocation_id)),
        request_hash: debt.request_hash.clone(),
        subject_kind: debt.req.subject_kind.clone(),
        subject_key: debt.req.subject_key.clone(),
        scope: debt.req.scope.clone(),
        project_id: debt.req.project_id.clone(),
        reason: debt.req.reason.clone(),
        revision: debt.req.revision,
        actor_id: debt.req.actor_id.clone(),
        revoked_at_ms: debt.revoked_at_ms,
        audit_seq: 0,
        audit_hash: String::new(),
    }
}

pub async fn drain_all_revocation_debt(state: &GatewayState) {
    let tenant_ids: Vec<String> = state.tenants.iter().map(|t| t.tenant_id.clone()).collect();
    for tenant_id in tenant_ids {
        if state.guard_v1.has_pending_revocation_debt(&tenant_id) {
            flush_pending_revocation_debt(state, &tenant_id).await;
        }
    }
}

async fn flush_pending_revocation_debt(state: &GatewayState, tenant_id: &str) {
    // AUD-P5-AIGUARD-024: Drain both in-memory queue and any rows spilled to
    // `guard_v1_revocation_debt.sqlite` without requiring a cold gateway restart.
    loop {
        let mut pending = state.guard_v1.take_revocation_debt_for_tenant(tenant_id);
        if pending.is_empty() {
            let saturated = state
                .guard_v1
                .revocation_debt_saturated
                .lock()
                .is_ok_and(|sat| sat.contains(tenant_id));
            if !saturated {
                return;
            }
            if let Some((tenant_index, _)) = state
                .tenants
                .iter()
                .enumerate()
                .find(|(_, t)| t.tenant_id == tenant_id)
                && let Some(dir) = state
                    .guard_v1
                    .revocation_debt_spool_dirs
                    .lock()
                    .ok()
                    .and_then(|dirs| dirs.get(tenant_id).cloned())
            {
                state
                    .guard_v1
                    .hydrate_revocation_debt_spool(tenant_index, tenant_id, dir);
                pending = state.guard_v1.take_revocation_debt_for_tenant(tenant_id);
            }
            if pending.is_empty() {
                if let Ok(mut sat) = state.guard_v1.revocation_debt_saturated.lock() {
                    sat.remove(tenant_id);
                }
                return;
            }
        }
        let mut any_failed = false;
        for debt in pending {
            let Some(tenant) = state.tenants.get(debt.tenant_index).cloned() else {
                continue;
            };
            let Ok(store) = tenant.store.sqlite().cloned() else {
                any_failed = true;
                state.guard_v1.enqueue_revocation_debt(debt);
                continue;
            };
            let owned = state.owned_human.clone();
            let debt_for_task = debt.clone();
            let res = tokio::task::spawn_blocking(move || {
                if let Some(owned) = &owned {
                    let _usage = owned
                        .admit()
                        .map_err(|_| anyhow::anyhow!("owned gateway admission unavailable"))?;
                    owned.with_guard_store_access(debt_for_task.tenant_index, &store, |access| {
                        store.guard_v1_record_revocation(
                            Some(access),
                            &debt_for_task.req,
                            &debt_for_task.request_hash,
                            debt_for_task.revoked_at_ms,
                        )
                    })
                } else {
                    store.guard_v1_record_revocation(
                        None,
                        &debt_for_task.req,
                        &debt_for_task.request_hash,
                        debt_for_task.revoked_at_ms,
                    )
                }
            })
            .await;
            match res {
                Ok(Ok(_)) => {
                    state
                        .guard_v1
                        .clear_persisted_revocation_debt(&debt.tenant_id, &debt.req.revocation_id);
                }
                Ok(Err(_)) | Err(_) => {
                    any_failed = true;
                    let dws_id = (debt.req.subject_kind == "data_workspace")
                        .then(|| {
                            debt.req
                                .subject_key
                                .strip_prefix("data_workspace:")
                                .and_then(|raw| uuid::Uuid::parse_str(raw).ok())
                                .filter(|id| !id.is_nil())
                        })
                        .flatten();
                    crate::observability::gateway_warn_with(
                        &format!(
                            "guard_v1 revocation catch-up audit write still unavailable for tenant={} revocation_id={}; re-queued",
                            debt.tenant_id, debt.req.revocation_id
                        ),
                        Some(&debt.tenant_id),
                        dws_id,
                    );
                    state.guard_v1.enqueue_revocation_debt(debt);
                }
            }
        }
        if any_failed {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_revocation_response(
    row: &StoredGuardRevocation,
    tenant_id: &str,
    response_request_id: &str,
    contract: ContractVersion,
    hmac_key: Option<&[u8]>,
    hmac_key_id: Option<&str>,
    request_id_header: Option<&str>,
    audit_unavailable: bool,
) -> Response {
    let mut resp = GuardRevocationResponseV1 {
        schema_version: contract.as_str().to_owned(),
        request_id: response_request_id.to_owned(),
        revocation_id: row.revocation_id.clone(),
        remote_ref: bounded_revocation_ref(row.remote_ref.clone()),
        status: "revoked".to_owned(),
        subject_kind: row.subject_kind.clone(),
        subject_key: row.subject_key.clone(),
        scope: row.scope.clone(),
        project_id: row.project_id.clone(),
        reason: row.reason.clone(),
        revision: row.revision,
        revoked_at_ms: row.revoked_at_ms,
        audit_ref: if audit_unavailable {
            "audit:unavailable".to_owned()
        } else {
            format!("audit:{tenant_id}:seq:{}", row.audit_seq)
        },
        audit: audit_unavailable.then(|| "unavailable".to_owned()),
        signature_sha256: None,
    };
    if let Some(key) = hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC de la réponse revocation.",
            false,
            None,
            contract,
            request_id_header,
            Some(response_request_id.to_owned()),
            None,
            None,
        );
    }
    let mut response = ok_signed_json_response(&resp, contract, request_id_header, hmac_key_id);
    if audit_unavailable {
        response.headers_mut().insert(
            HeaderName::from_static("x-aiguard-audit"),
            HeaderValue::from_static("unavailable"),
        );
    }
    response
}

async fn create_revocation(
    State(state): State<GatewayState>,
    ctx: GuardCallContext,
    request: Request,
) -> Response {
    let body = request.into_body();

    let tenant_cfg = state
        .guard_v1
        .current_live()
        .config
        .for_tenant(&ctx.tenant.tenant_id)
        .clone();
    if let Err(retry_after_s) = state.guard_v1.check_rate_limit(
        &ctx.tenant.tenant_id,
        tenant_cfg.rules.max_requests_per_second,
    ) {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            GuardErrorCodeV1::RateLimited,
            "Quota de requêtes GuardPort v1 dépassé pour ce tenant.",
            true,
            Some(retry_after_s),
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }

    let raw_value = match read_strict_json_value(
        body,
        ctx.contract,
        ctx.request_id_header.as_deref(),
        &state.redactor,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: GuardRevocationRequestV1 =
        match deserialize_strict(raw_value, ctx.contract, ctx.request_id_header.as_deref()) {
            Ok(r) => r,
            Err(resp) => return *resp,
        };

    let body_req_id = req.request_id.clone();
    let validate_result = (|| -> Result<(), WireValidationError> {
        validate_non_empty_wire_field(&req.request_id, 512)?;
        validate_non_empty_wire_field(&req.revocation_id, 512)?;
        validate_non_empty_wire_field(&req.subject_kind, 64)?;
        validate_non_empty_wire_field(&req.subject_key, 512)?;
        validate_non_empty_wire_field(&req.reason, 512)?;
        validate_non_empty_wire_field(&req.actor_id, 256)?;
        validate_revocation_subject(&req.subject_kind, &req.subject_key)?;
        match req.scope.as_str() {
            "global" => {
                if req.project_id.is_some() {
                    return Err(WireValidationError::InvalidRequest(
                        "project_id must be null when scope is global",
                    ));
                }
            }
            "project" => {
                let Some(pid) = req.project_id.as_deref() else {
                    return Err(WireValidationError::InvalidRequest(
                        "project_id is required when scope is project",
                    ));
                };
                validate_scope_project_id(pid)?;
                check_no_sensitive_text(pid, &state.redactor)?;
            }
            _ => {
                return Err(WireValidationError::InvalidRequest(
                    "scope must be global or project",
                ));
            }
        }
        if req.revision < 1 {
            return Err(WireValidationError::InvalidRequest("revision must be >= 1"));
        }
        check_no_sensitive_text(&req.subject_key, &state.redactor)?;
        check_no_sensitive_text(&req.reason, &state.redactor)?;
        check_no_sensitive_text(&req.actor_id, &state.redactor)?;
        Ok(())
    })();

    if let Err(err) = validate_result {
        return map_validation_error(
            err,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
        );
    }

    if req.subject_kind == "tenant" && req.subject_key != format!("tenant:{}", ctx.tenant.tenant_id)
    {
        return error_response(
            StatusCode::FORBIDDEN,
            GuardErrorCodeV1::TenantMismatch,
            "La révocation de tenant doit viser exactement le tenant authentifié.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
            None,
            None,
        );
    }

    let semantic = json!({
        "revocation_id": req.revocation_id,
        "subject_kind": req.subject_kind,
        "subject_key": req.subject_key,
        "scope": req.scope,
        "project_id": req.project_id,
        "reason": req.reason,
        "revision": req.revision,
        "actor_id": req.actor_id,
    });
    let Ok(request_hash) =
        jcs::domain_jcs_sha256_prefixed(DOMAIN_CANONICAL_REVOCATION_V1, &semantic)
    else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Calcul du hash canonique de révocation échoué.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
            None,
            None,
        );
    };

    let revoked_at_ms = now_unix_ms();
    let req_for_store = req.clone();
    let hash_for_store = request_hash.clone();
    let committed = run_guard_store(&state, &ctx, true, move |store, access| {
        store.guard_v1_record_revocation(access, &req_for_store, &hash_for_store, revoked_at_ms)
    })
    .await;

    let committed = match committed {
        Ok(res) => res,
        Err(_) => {
            // AGENTS.md §Invariants de sûreté: an action that withdraws access
            // (revocation / kill-switch) is NEVER blocked by an unavailable audit store.
            // Activate KillSwitchCoordinator immediately, enqueue durable catch-up debt,
            // and return 200 OK with explicit `audit: "unavailable"`.
            let debt = PendingRevocationDebt {
                tenant_index: ctx.tenant_index,
                tenant_id: ctx.tenant.tenant_id.clone(),
                req,
                request_hash,
                revoked_at_ms,
            };
            let synthetic = synthetic_revocation_from_debt(&debt);
            activate_kill_switch_from_revocation(&state, &ctx.tenant.tenant_id, &synthetic).await;
            state.guard_v1.enqueue_revocation_debt(debt);
            return build_revocation_response(
                &synthetic,
                &ctx.tenant.tenant_id,
                &body_req_id,
                ctx.contract,
                tenant_cfg.hmac_key.as_deref(),
                tenant_cfg.hmac_key_id.as_deref(),
                ctx.request_id_header.as_deref(),
                true,
            );
        }
    };

    match committed {
        GuardIdempotencyCheck::Replay(row) => {
            activate_kill_switch_from_revocation(&state, &ctx.tenant.tenant_id, &row).await;
            flush_pending_revocation_debt(&state, &ctx.tenant.tenant_id).await;
            build_revocation_response(
                &row,
                &ctx.tenant.tenant_id,
                &body_req_id,
                ctx.contract,
                tenant_cfg.hmac_key.as_deref(),
                tenant_cfg.hmac_key_id.as_deref(),
                ctx.request_id_header.as_deref(),
                false,
            )
        }
        GuardIdempotencyCheck::Conflict {
            existing_request_hash,
            audit_ref,
        } => error_response(
            StatusCode::CONFLICT,
            GuardErrorCodeV1::IdempotencyConflict,
            "revocation_id ou request_id déjà engagé avec un payload canonique différent.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
            Some(audit_ref),
            Some(existing_request_hash),
        ),
        GuardIdempotencyCheck::New => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "État de persistance de révocation inattendu.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
            None,
            None,
        ),
    }
}

/// Convert a durably stored GuardPort revocation row into its exact tenant-scoped
/// `KillSwitchRecord` (respecting `scope == "project"` strictly).
pub(super) fn stored_revocation_to_kill_switch_record(
    tenant_id: &str,
    row: &StoredGuardRevocation,
) -> KillSwitchRecord {
    let scope = if row.scope == "project"
        && let Some(project_id) = row.project_id.as_deref()
    {
        KillSwitchScope::ProjectSubject {
            tenant_id: tenant_id.to_owned(),
            project_id: project_id.to_owned(),
            subject_kind: row.subject_kind.clone(),
            subject_key: row.subject_key.clone(),
        }
    } else {
        match row.subject_kind.as_str() {
            "tenant" if row.subject_key == format!("tenant:{tenant_id}") => {
                KillSwitchScope::Tenant {
                    tenant_id: tenant_id.to_owned(),
                }
            }
            "mission" => row
                .subject_key
                .strip_prefix("mission:")
                .and_then(|raw| uuid::Uuid::parse_str(raw).ok())
                .map_or_else(
                    || KillSwitchScope::Subject {
                        tenant_id: tenant_id.to_owned(),
                        subject_kind: row.subject_kind.clone(),
                        subject_key: row.subject_key.clone(),
                    },
                    |mission_id| KillSwitchScope::Mission {
                        tenant_id: tenant_id.to_owned(),
                        mission_id,
                    },
                ),
            "data_workspace" => row
                .subject_key
                .strip_prefix("data_workspace:")
                .and_then(|raw| uuid::Uuid::parse_str(raw).ok())
                .filter(|id| !id.is_nil())
                .map_or_else(
                    || KillSwitchScope::Subject {
                        tenant_id: tenant_id.to_owned(),
                        subject_kind: row.subject_kind.clone(),
                        subject_key: row.subject_key.clone(),
                    },
                    |data_workspace_id| KillSwitchScope::DataWorkspace {
                        tenant_id: tenant_id.to_owned(),
                        data_workspace_id,
                    },
                ),
            _ => KillSwitchScope::Subject {
                tenant_id: tenant_id.to_owned(),
                subject_kind: row.subject_kind.clone(),
                subject_key: row.subject_key.clone(),
            },
        }
    };

    KillSwitchRecord {
        revocation_id: row.revocation_id.clone(),
        scope,
        reason: row.reason.clone(),
        actor_id: row.actor_id.clone(),
        revoked_at_ms: row.revoked_at_ms,
    }
}

/// Rehydrate a single durably committed GuardPort revocation into the live
/// kill-switch coordinator (used both on live `/v1/revocations` and on cold
/// gateway startup). Respects `scope == "project"` strictly so project-scoped
/// revocations never escalate into tenant-wide kill-switches.
pub(super) fn hydrate_kill_switch_from_revocation(
    kill_switch: &KillSwitchCoordinator,
    tenant_id: &str,
    row: &StoredGuardRevocation,
) {
    kill_switch.activate(stored_revocation_to_kill_switch_record(tenant_id, row));
}

/// Propagate a committed GuardPort revocation into the live kill-switch coordinator,
/// immediately revoking active egress `connect-permits` and actively stopping/deleting
/// matching live AIFM Kubernetes Jobs/Pods for the same tenant.
async fn activate_kill_switch_from_revocation(
    state: &GatewayState,
    tenant_id: &str,
    row: &StoredGuardRevocation,
) {
    hydrate_kill_switch_from_revocation(state.kill_switch(), tenant_id, row);

    // Project-scoped revocations must not kill unrelated AIFM missions across the tenant.
    if row.scope == "project" {
        return;
    }

    let Some(aifm) = state.aifm.as_ref() else {
        return;
    };
    let Some(tenant_uuid) = aifm.resolve_human_tenant_uuid(tenant_id) else {
        crate::observability::gateway_warn_with(
            &format!(
                "ai-guard kill-switch warning: guard_v1 tenant={} has no mapped AIFM UUID; revocation_id={} remains active in GuardPort kill-switch only",
                tenant_id, row.revocation_id
            ),
            Some(tenant_id),
            None,
        );
        return;
    };
    let tenant_uuid_str = tenant_uuid.to_string();
    if tenant_uuid_str != tenant_id {
        hydrate_kill_switch_from_revocation(state.kill_switch(), &tenant_uuid_str, row);
    }

    let report = match row.subject_kind.as_str() {
        "mission" => {
            if let Some(mid) = row
                .subject_key
                .strip_prefix("mission:")
                .and_then(|raw| uuid::Uuid::parse_str(raw).ok())
            {
                match aifm
                    .kill_switch_revoke_mission_for_tenant(
                        tenant_uuid,
                        mid,
                        &row.revocation_id,
                        &row.actor_id,
                        &row.reason,
                    )
                    .await
                {
                    Ok(rep) => Some(rep),
                    Err(err) => {
                        // PNC-G5: Never silently swallow K8s/store errors during kill-switch;
                        // log non-secret diagnostic and keep live Mission/WorkerEgress kill-switch active.
                        crate::observability::gateway_warn_with(
                            &format!(
                                "ai-guard kill-switch warning: AIFM mission revocation propagation failed for revocation_id={} code={:?}; live kill-switch remains active",
                                row.revocation_id, err.code
                            ),
                            Some(tenant_id),
                            None,
                        );
                        None
                    }
                }
            } else {
                None
            }
        }
        "data_workspace" => {
            if let Some(dws_id) = row
                .subject_key
                .strip_prefix("data_workspace:")
                .and_then(|raw| uuid::Uuid::parse_str(raw).ok())
                .filter(|id| !id.is_nil())
            {
                match aifm
                    .kill_switch_revoke_data_workspace_for_tenant(
                        tenant_uuid,
                        dws_id,
                        &row.revocation_id,
                        &row.actor_id,
                        &row.reason,
                        false,
                        state.kill_switch(),
                    )
                    .await
                {
                    Ok(rep) => Some(crate::aifm::KillSwitchMissionReport {
                        revoked_mission_ids: rep.revoked_mission_ids,
                        affected_operation_ids: rep.affected_operation_ids,
                        deleted_job_names: Vec::new(),
                        pod_uids: Vec::new(),
                        cleanup_confirmed: rep.cleanup_confirmed,
                    }),
                    Err(err) => {
                        crate::observability::gateway_warn_with(
                            &format!(
                                "ai-guard kill-switch warning: AIFM data_workspace revocation propagation failed for revocation_id={} code={:?}; live data_workspace kill-switch remains active",
                                row.revocation_id, err.code
                            ),
                            Some(tenant_id),
                            Some(dws_id),
                        );
                        None
                    }
                }
            } else {
                None
            }
        }
        "tenant" => match aifm
            .kill_switch_revoke_all_active_for_tenant(
                tenant_uuid,
                &row.revocation_id,
                &row.actor_id,
                &row.reason,
            )
            .await
        {
            Ok(rep) => Some(rep),
            Err(err) => {
                crate::observability::gateway_warn_with(
                    &format!(
                        "ai-guard kill-switch warning: AIFM tenant-wide revocation propagation failed for revocation_id={} code={:?}; live tenant kill-switch remains active",
                        row.revocation_id, err.code
                    ),
                    Some(tenant_id),
                    None,
                );
                None
            }
        },
        _ => {
            if let Some((_, raw_id)) = row.subject_key.split_once(':') {
                // PNC-G5: Always activate WorkerEgress for the revoked identifier even if K8s Job cleanup fails.
                state.kill_switch().activate(KillSwitchRecord {
                    revocation_id: row.revocation_id.clone(),
                    scope: KillSwitchScope::WorkerEgress {
                        tenant_id: tenant_id.to_owned(),
                        session_id: raw_id.to_owned(),
                        worker_id: raw_id.to_owned(),
                    },
                    reason: row.reason.clone(),
                    actor_id: row.actor_id.clone(),
                    revoked_at_ms: row.revoked_at_ms,
                });
                match aifm
                    .kill_switch_revoke_by_identifier_for_tenant(
                        tenant_uuid,
                        raw_id,
                        &row.revocation_id,
                        &row.actor_id,
                        &row.reason,
                    )
                    .await
                {
                    Ok(rep) => Some(rep),
                    Err(err) => {
                        crate::observability::gateway_warn_with(
                            &format!(
                                "ai-guard kill-switch warning: AIFM identifier revocation propagation failed for revocation_id={} code={:?}; live WorkerEgress kill-switch remains active",
                                row.revocation_id, err.code
                            ),
                            Some(tenant_id),
                            None,
                        );
                        None
                    }
                }
            } else {
                None
            }
        }
    };

    if let Some(report) = report {
        let mut target_tenants = vec![tenant_id.to_owned()];
        if tenant_uuid_str != tenant_id {
            target_tenants.push(tenant_uuid_str);
        }
        for target_tid in &target_tenants {
            for op_id in &report.affected_operation_ids {
                state.kill_switch().activate(KillSwitchRecord {
                    revocation_id: row.revocation_id.clone(),
                    scope: KillSwitchScope::WorkerEgress {
                        tenant_id: target_tid.clone(),
                        session_id: op_id.to_string(),
                        worker_id: String::new(),
                    },
                    reason: row.reason.clone(),
                    actor_id: row.actor_id.clone(),
                    revoked_at_ms: row.revoked_at_ms,
                });
            }
            for pod_uid in &report.pod_uids {
                state.kill_switch().activate(KillSwitchRecord {
                    revocation_id: row.revocation_id.clone(),
                    scope: KillSwitchScope::WorkerEgress {
                        tenant_id: target_tid.clone(),
                        session_id: String::new(),
                        worker_id: pod_uid.clone(),
                    },
                    reason: row.reason.clone(),
                    actor_id: row.actor_id.clone(),
                    revoked_at_ms: row.revoked_at_ms,
                });
            }
        }
    }
}

/// Durably record a mission-scoped GuardPort revocation in every matching tenant's
/// SQLite audit store (direct match + any human tenant slug aliases bound to the
/// AIFM tenant UUID) when AIFM cancels/revokes a mission, so every late
/// `/v1/evaluate` fails closed even across gateway restarts.
pub(super) async fn record_durable_mission_revocation(
    state: &GatewayState,
    tenant_id: &str,
    mission_id: uuid::Uuid,
    revocation_id: String,
    actor_id: String,
    reason: String,
) {
    let mut candidate_tenant_ids = vec![tenant_id.to_owned()];
    if let Some(aifm) = state.aifm.as_ref()
        && let Ok(tenant_uuid) = uuid::Uuid::parse_str(tenant_id)
    {
        for slug in aifm.human_tenant_ids_for_uuid(tenant_uuid) {
            if !candidate_tenant_ids.contains(&slug) {
                candidate_tenant_ids.push(slug);
            }
        }
    }
    let mut matched_tenants = Vec::new();
    for cand in &candidate_tenant_ids {
        if let Some((idx, tenant)) = state
            .tenants
            .iter()
            .enumerate()
            .find(|(_, t)| t.tenant_id == *cand)
            && !matched_tenants.iter().any(|(i, _)| *i == idx)
        {
            matched_tenants.push((idx, tenant.clone()));
        }
    }
    if matched_tenants.is_empty() {
        return;
    }

    let sanitized_reason = sanitize_response_text(&reason, &state.redactor);
    let sanitized_actor = sanitize_response_text(&actor_id, &state.redactor);
    let revoked_at_ms = now_unix_ms();

    for (tenant_index, tenant) in matched_tenants {
        if tenant.tenant_id != tenant_id {
            state.kill_switch().activate(KillSwitchRecord {
                revocation_id: revocation_id.clone(),
                scope: KillSwitchScope::Mission {
                    tenant_id: tenant.tenant_id.clone(),
                    mission_id,
                },
                reason: sanitized_reason.clone(),
                actor_id: sanitized_actor.clone(),
                revoked_at_ms,
            });
        }
        let Ok(store) = tenant.store.sqlite().cloned() else {
            continue;
        };
        let req = GuardRevocationRequestV1 {
            schema_version: CONTRACT_V1.to_owned(),
            request_id: format!("aifm-ks-req-{revocation_id}"),
            revocation_id: revocation_id.clone(),
            subject_kind: "mission".to_owned(),
            subject_key: format!("mission:{mission_id}"),
            scope: "global".to_owned(),
            project_id: None,
            reason: sanitized_reason.clone(),
            revision: 1,
            actor_id: sanitized_actor.clone(),
        };
        let semantic = json!({
            "revocation_id": req.revocation_id,
            "subject_kind": req.subject_kind,
            "subject_key": req.subject_key,
            "scope": req.scope,
            "project_id": req.project_id,
            "reason": req.reason,
            "revision": req.revision,
            "actor_id": req.actor_id,
        });
        let Ok(request_hash) =
            jcs::domain_jcs_sha256_prefixed(DOMAIN_CANONICAL_REVOCATION_V1, &semantic)
        else {
            continue;
        };
        let debt = PendingRevocationDebt {
            tenant_index,
            tenant_id: tenant.tenant_id.clone(),
            req: req.clone(),
            request_hash: request_hash.clone(),
            revoked_at_ms,
        };
        let owned = state.owned_human.clone();
        let write_res = tokio::task::spawn_blocking(move || {
            if let Some(owned) = &owned {
                let _usage = owned
                    .admit()
                    .map_err(|_| anyhow::anyhow!("owned gateway admission unavailable"))?;
                owned.with_guard_store_access(tenant_index, &store, |access| {
                    store.guard_v1_record_revocation(
                        Some(access),
                        &req,
                        &request_hash,
                        revoked_at_ms,
                    )
                })
            } else {
                store.guard_v1_record_revocation(None, &req, &request_hash, revoked_at_ms)
            }
        })
        .await;
        match write_res {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => {
                crate::observability::gateway_warn_with(
                    &format!(
                        "failed to durably mirror AIFM mission revocation to GuardPort SQLite for tenant={} mission_id={}; queued for catch-up",
                        tenant.tenant_id, mission_id
                    ),
                    Some(&tenant.tenant_id),
                    None,
                );
                state.guard_v1.enqueue_revocation_debt(debt);
            }
        }
    }
}

async fn get_revocation(
    State(state): State<GatewayState>,
    ctx: GuardCallContext,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    // Axum decoded one URI segment. The lookup binds it as an opaque SQL identifier.
    let Some(Path(revocation_id)) = id
        .ok()
        .filter(|Path(id)| validate_non_empty_wire_field(id, 512).is_ok())
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "Identifiant revocation_id invalide.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    };

    flush_pending_revocation_debt(&state, &ctx.tenant.tenant_id).await;
    let lookup_id = revocation_id.clone();
    let found = run_guard_store(&state, &ctx, false, move |store, access| {
        store.guard_v1_get_revocation(access, &lookup_id)
    })
    .await;

    let guard_live = state.guard_v1.current_live();
    let tenant_cfg = guard_live.config.for_tenant(&ctx.tenant.tenant_id);
    let (row, audit_unavailable) = match found {
        Ok(Some(row)) => (row, false),
        Ok(None) => {
            if let Some(pending) = state
                .guard_v1
                .find_pending_revocation(&ctx.tenant.tenant_id, &revocation_id)
            {
                (pending, true)
            } else {
                return error_response(
                    StatusCode::NOT_FOUND,
                    GuardErrorCodeV1::NotFound,
                    "Révocation introuvable pour ce tenant.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            }
        }
        Err(resp) => {
            if let Some(pending) = state
                .guard_v1
                .find_pending_revocation(&ctx.tenant.tenant_id, &revocation_id)
            {
                (pending, true)
            } else {
                return *resp;
            }
        }
    };

    build_revocation_response(
        &row,
        &ctx.tenant.tenant_id,
        &row.request_id,
        ctx.contract,
        tenant_cfg.hmac_key.as_deref(),
        tenant_cfg.hmac_key_id.as_deref(),
        ctx.request_id_header.as_deref(),
        audit_unavailable,
    )
}

async fn policy_summary(State(state): State<GatewayState>, ctx: GuardCallContext) -> Response {
    let active_revocations_count = match run_guard_store(&state, &ctx, false, |store, access| {
        store.guard_v1_active_revocations_count(access)
    })
    .await
    {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    let guard_live = state.guard_v1.current_live();
    let tenant_cfg = guard_live.config.for_tenant(&ctx.tenant.tenant_id);
    let rules = &tenant_cfg.rules;
    let Ok(policy_digest) = rules.policy_digest() else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Calcul du digest de politique impossible.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    };
    let jev_enabled = state.jev.is_some();
    let summary = format!(
        "Politique {} active (10 classes d'effets, Jev {}, {} révocation(s) active(s)).",
        rules.profile.as_str(),
        if jev_enabled {
            format!("borné {}ms", rules.jev_max_timeout_ms)
        } else {
            "désactivé".to_owned()
        },
        active_revocations_count
    );

    let mut resp = GuardPolicySummaryResponseV1 {
        schema_version: ctx.contract.as_str().to_owned(),
        policy_version: rules.policy_revision.to_string(),
        policy_revision: rules.policy_revision,
        policy_digest,
        profile: rules.profile.as_str().to_owned(),
        remote_write_supported: false,
        external_admin_url: rules.external_admin_url.clone(),
        summary,
        jev_enabled,
        active_revocations_count,
        checked_at_ms: now_unix_ms(),
        signature_sha256: None,
    };
    if let Some(key) = &tenant_cfg.hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC policy summary.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }
    attach_approval_authority_headers(
        ok_signed_json_response(
            &resp,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            tenant_cfg.hmac_key_id.as_deref(),
        ),
        tenant_cfg.require_local_human_approval,
    )
}

async fn get_audit_reference(
    State(state): State<GatewayState>,
    ctx: GuardCallContext,
    reference: Result<Path<String>, PathRejection>,
) -> Response {
    // "eval:" is the longest lookup prefix and a GuardPort identifier is at most 512 bytes.
    let Some(Path(audit_ref)) = reference
        .ok()
        .filter(|Path(id)| validate_non_empty_wire_field(id, 517).is_ok())
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "Référence d'audit audit_ref invalide.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    };

    let lookup_ref = audit_ref.clone();
    let lookup = match run_guard_store(&state, &ctx, false, move |store, access| {
        store.guard_v1_get_audit_reference(access, &lookup_ref)
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return *resp,
    };

    let now_ms = now_unix_ms();
    let mut resp = match lookup {
        GuardAuditLookup::Ambiguous => {
            return error_response(
                StatusCode::CONFLICT,
                GuardErrorCodeV1::IdempotencyConflict,
                "Plusieurs opérations historiques ont ce request_id. Utiliser une référence eval: ou rev:.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
                None,
                None,
            );
        }
        GuardAuditLookup::NotFound => {
            return error_response(
                StatusCode::NOT_FOUND,
                GuardErrorCodeV1::NotFound,
                "Référence d'audit introuvable pour ce tenant.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
                None,
                None,
            );
        }
        GuardAuditLookup::IntegrityError => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                GuardErrorCodeV1::AuditIntegrityError,
                "Incohérence détectée dans la chaîne d'audit SQLite.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
                None,
                None,
            );
        }
        GuardAuditLookup::Evaluate(ev) => {
            let status = if ev.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                "expired"
            } else {
                "committed"
            };
            GuardAuditReferenceResponseV1 {
                schema_version: ctx.contract.as_str().to_owned(),
                audit_id: format!("audit:{}:seq:{}", ctx.tenant.tenant_id, ev.audit_seq),
                kind: "evaluate".to_owned(),
                status: status.to_owned(),
                observed_at_ms: ev.observed_at_ms,
                audit_seq: ev.audit_seq,
                audit_hash: format_audit_hash(&ev.audit_hash),
                request_id: ev.request_id,
                evaluation_id: Some(ev.evaluation_id),
                revocation_id: None,
                request_hash: ev.request_hash,
                decision: Some(ev.decision),
                reason_code: Some(ev.reason_code),
                policy_version: Some(ev.policy_version),
                expires_at_ms: ev.expires_at_ms,
                signature_sha256: None,
            }
        }
        GuardAuditLookup::Revocation(rev) => GuardAuditReferenceResponseV1 {
            schema_version: ctx.contract.as_str().to_owned(),
            audit_id: format!("audit:{}:seq:{}", ctx.tenant.tenant_id, rev.audit_seq),
            kind: "revocation".to_owned(),
            status: "committed".to_owned(),
            observed_at_ms: rev.revoked_at_ms,
            audit_seq: rev.audit_seq,
            audit_hash: format_audit_hash(&rev.audit_hash),
            request_id: rev.request_id,
            evaluation_id: None,
            revocation_id: Some(rev.revocation_id),
            request_hash: rev.request_hash,
            decision: None,
            reason_code: None,
            policy_version: None,
            expires_at_ms: None,
            signature_sha256: None,
        },
    };

    let guard_live = state.guard_v1.current_live();
    let tenant_cfg = guard_live.config.for_tenant(&ctx.tenant.tenant_id);
    if let Some(key) = &tenant_cfg.hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC audit reference.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }
    ok_signed_json_response(
        &resp,
        ctx.contract,
        ctx.request_id_header.as_deref(),
        tenant_cfg.hmac_key_id.as_deref(),
    )
}

#[cfg(test)]
mod historical_receipt_tests {
    use super::*;

    #[tokio::test]
    async fn stored_revocation_uses_the_same_integer_range_with_or_without_hmac() {
        let mut row = StoredGuardRevocation {
            revocation_id: "rev-old".into(),
            request_id: "req-old".into(),
            remote_ref: "aig-rev-old".into(),
            request_hash: format!("sha256:{}", "0".repeat(64)),
            subject_kind: "principal".into(),
            subject_key: "principal:sample".into(),
            scope: "global".into(),
            project_id: None,
            reason: "Maintenance".into(),
            revision: jcs::MAX_SAFE_INTEGER,
            actor_id: "operator".into(),
            revoked_at_ms: 1000,
            audit_seq: 2,
            audit_hash: "0".repeat(64),
        };
        for revision in [jcs::MAX_SAFE_INTEGER, jcs::MAX_SAFE_INTEGER + 1] {
            row.revision = revision;
            for key in [None, Some(b"fixture".as_slice())] {
                let response = build_revocation_response(
                    &row,
                    "sample",
                    &row.request_id,
                    ContractVersion::V1,
                    key,
                    key.map(|_| "kid-test-1"),
                    Some(&row.request_id),
                    false,
                );
                let status = response.status();
                let bytes = to_bytes(response.into_body(), MAX_GUARD_RESPONSE_BYTES)
                    .await
                    .unwrap();
                if revision == jcs::MAX_SAFE_INTEGER {
                    assert_eq!(status, StatusCode::OK);
                    let receipt: GuardRevocationResponseV1 =
                        serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(receipt.revision, revision);
                    assert_eq!(receipt.signature_sha256.is_some(), key.is_some());
                } else {
                    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                    let error: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(error.error.code, GuardErrorCodeV1::InternalError);
                    assert_eq!(error.error.request_id.as_deref(), Some("req-old"));
                }
            }
        }
    }

    #[test]
    fn revocation_debt_spool_rejects_symlink_and_enforces_0600_atomic_open() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

            // 1. Pre-existing symlink at guard_v1_revocation_debt.sqlite MUST be rejected fail-closed
            //    without mutating or chmodding the target!
            let victim = dir.path().join("victim.txt");
            std::fs::write(&victim, "untouched").unwrap();
            std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
            let spool_path = dir.path().join(REVOCATION_DEBT_SPOOL_FILE);
            symlink(&victim, &spool_path).unwrap();
            let err = open_revocation_debt_spool(dir.path())
                .expect_err("BUG-SIGKILL-03: symlinked revocation debt spool MUST fail closed");
            assert!(
                err.to_string().to_lowercase().contains("symlink"),
                "expected symlink refusal, got: {err:#}"
            );
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
            assert_eq!(
                std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
                0o644,
                "symlink target permissions must never be modified"
            );
            std::fs::remove_file(&spool_path).unwrap();

            // 2. Fresh atomic open must produce 0600 regular file and survive aborted .tmp-init-* debris.
            let stale_tmp = dir.path().join(".tmp-init-aborted.sqlite");
            std::fs::write(&stale_tmp, b"partial").unwrap();
            let conn = open_revocation_debt_spool(dir.path()).unwrap();
            drop(conn);
            let mode = std::fs::symlink_metadata(&spool_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "fresh revocation debt spool must be 0600");

            // 3. Overly permissive 0644 existing spool must be rejected fail-closed on reopen.
            std::fs::set_permissions(&spool_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                open_revocation_debt_spool(dir.path()).is_err(),
                "BUG-SIGKILL-03: world/group-readable revocation debt spool MUST be rejected"
            );
        }
    }
}
