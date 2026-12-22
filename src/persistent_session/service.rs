//! Authenticated HTTP / control-plane service adapter for persistent sessions.
//!
//! Binds every request strictly to a server-verified [`AuthenticatedPersistentCallerV1`]
//! derived from Rust authentication (never from headers, query params, or JSON bodies).
//! All request DTOs use `#[serde(deny_unknown_fields)]` and omit `tenant_id` /
//! `owner_principal_id` so clients cannot spoof tenant or ownership fields.

use super::{
    PersistentContainerHardeningV1, PersistentEgressModeV1, PersistentSessionCheckpointV1,
    PersistentSessionCreateRequestV1, PersistentSessionError, PersistentSessionExecResultV1,
    PersistentSessionManager, PersistentSessionPageRequestV2, PersistentSessionPagesSnapshotV2,
    PersistentSessionRecordV1, PersistentSessionRevocationOutcomeV1, default_idle_timeout_secs,
    default_ttl_secs,
};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

/// Server-verified caller identity constructed exclusively by the gateway's Rust
/// authentication layer (OIDC / local nominative / mTLS-bound operator).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPersistentCallerV1 {
    pub tenant_id: String,
    pub principal_id: String,
    pub can_launch_session: bool,
    pub can_exec_session: bool,
    pub can_stop_session: bool,
    pub can_revoke_tenant_sessions: bool,
}

/// Closed-schema HTTP request body to create a persistent session.
/// `tenant_id` and `owner_principal_id` are strictly derived from [`AuthenticatedPersistentCallerV1`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpCreatePersistentSessionRequestV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<Uuid>,
    pub image_ref: String,
    #[serde(default)]
    pub hardening: PersistentContainerHardeningV1,
    #[serde(default)]
    pub egress: PersistentEgressModeV1,
    #[serde(default = "default_ttl_secs")]
    pub absolute_ttl_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_creds_volume: Option<String>,
}

/// Closed-schema HTTP request body to execute a structured argv inside a persistent session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpExecPersistentSessionRequestV1 {
    pub argv: Vec<String>,
    #[serde(default = "default_exec_workdir")]
    pub workdir: String,
    #[serde(default = "default_exec_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_exec_workdir() -> String {
    "/workspace".to_owned()
}

const fn default_exec_timeout_secs() -> u64 {
    60
}

/// Closed-schema HTTP request body to stop a persistent session.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpStopPersistentSessionRequestV1 {
    #[serde(default)]
    pub remove_workspace_volume: bool,
}

/// Closed-schema HTTP request body to immediately revoke a persistent session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRevokePersistentSessionRequestV1 {
    pub reason: String,
    #[serde(default)]
    pub remove_workspace_volume: bool,
}

/// Authenticated control-plane service facade over [`PersistentSessionManager`].
#[derive(Clone)]
pub struct PersistentSessionHttpService {
    manager: Arc<PersistentSessionManager>,
}

impl PersistentSessionHttpService {
    pub fn new(manager: Arc<PersistentSessionManager>) -> Self {
        Self { manager }
    }

    pub fn manager(&self) -> &Arc<PersistentSessionManager> {
        &self.manager
    }

    pub fn create(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        req: HttpCreatePersistentSessionRequestV1,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        if !caller.can_launch_session {
            return Err(PersistentSessionError::PermissionDenied(
                "missing launch_session capability".into(),
            ));
        }
        let full_req = PersistentSessionCreateRequestV1 {
            tenant_id: caller.tenant_id.clone(),
            owner_principal_id: caller.principal_id.clone(),
            mission_id: req.mission_id,
            image_ref: req.image_ref,
            hardening: req.hardening,
            egress: req.egress,
            absolute_ttl_secs: req.absolute_ttl_secs,
            idle_timeout_secs: req.idle_timeout_secs,
            env: req.env,
            guard_creds_volume: req.guard_creds_volume,
        };
        self.manager.create_session(full_req, now_ms)
    }

    pub fn exec(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        session_id: Uuid,
        req: HttpExecPersistentSessionRequestV1,
        now_ms: i64,
    ) -> Result<PersistentSessionExecResultV1, PersistentSessionError> {
        if !caller.can_exec_session {
            return Err(PersistentSessionError::PermissionDenied(
                "missing send_session_message / exec capability".into(),
            ));
        }
        self.manager.exec_in_session(
            session_id,
            &caller.tenant_id,
            &caller.principal_id,
            &req.argv,
            &req.workdir,
            req.timeout_secs,
            now_ms,
        )
    }

    pub fn checkpoint(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        session_id: Uuid,
        now_ms: i64,
    ) -> Result<PersistentSessionCheckpointV1, PersistentSessionError> {
        if !caller.can_exec_session {
            return Err(PersistentSessionError::PermissionDenied(
                "missing session execution capability for checkpoint".into(),
            ));
        }
        self.manager
            .checkpoint_session(session_id, &caller.tenant_id, &caller.principal_id, now_ms)
    }

    pub fn detach(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        session_id: Uuid,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        self.manager
            .detach_session(session_id, &caller.tenant_id, &caller.principal_id, now_ms)
    }

    pub fn attach(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        session_id: Uuid,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        if !caller.can_exec_session {
            return Err(PersistentSessionError::PermissionDenied(
                "missing session execution capability for attach".into(),
            ));
        }
        self.manager
            .attach_session(session_id, &caller.tenant_id, &caller.principal_id, now_ms)
    }

    pub fn status(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        session_id: Uuid,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        self.manager
            .get_session_status(session_id, &caller.tenant_id, &caller.principal_id, now_ms)
    }

    pub fn list(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        let all = self.manager.list_tenant_sessions(&caller.tenant_id)?;
        if caller.can_revoke_tenant_sessions {
            Ok(all)
        } else {
            Ok(all
                .into_iter()
                .filter(|s| s.owner_principal_id == caller.principal_id)
                .collect())
        }
    }

    /// Keyset-paginated consistent snapshot read authorized strictly for `caller` (`FIAB-046`).
    pub fn list_page(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        mut req: PersistentSessionPageRequestV2,
    ) -> Result<PersistentSessionPagesSnapshotV2, PersistentSessionError> {
        req.owner_filter = if caller.can_revoke_tenant_sessions {
            None
        } else {
            Some(caller.principal_id.clone())
        };
        self.manager
            .list_tenant_sessions_page(&caller.tenant_id, &req)
    }

    pub fn stop(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        session_id: Uuid,
        req: HttpStopPersistentSessionRequestV1,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        if !caller.can_stop_session {
            return Err(PersistentSessionError::PermissionDenied(
                "missing stop_session capability".into(),
            ));
        }
        self.manager.stop_session(
            session_id,
            &caller.tenant_id,
            &caller.principal_id,
            req.remove_workspace_volume,
            now_ms,
        )
    }

    /// Immediately revoke a persistent session within `caller.tenant_id`.
    /// Tenant administrators (`can_revoke_tenant_sessions`) may revoke any session in their
    /// own tenant; non-admin owners with `can_stop_session` may revoke only their own session.
    /// Both paths honor the revocation-under-audit-outage invariant (never blocked by SQLite
    /// outage when session metadata is present in `active_cache`), and cross-tenant lookups
    /// always return uniform [`PersistentSessionError::NotFound`].
    pub fn revoke(
        &self,
        caller: &AuthenticatedPersistentCallerV1,
        session_id: Uuid,
        req: HttpRevokePersistentSessionRequestV1,
        now_ms: i64,
    ) -> Result<PersistentSessionRevocationOutcomeV1, PersistentSessionError> {
        let reason = req.reason.trim();
        if reason.is_empty() || reason.len() > 256 {
            return Err(PersistentSessionError::InvalidConfig(
                "revocation reason must be 1..=256 characters".into(),
            ));
        }
        if caller.can_revoke_tenant_sessions {
            return self.manager.revoke_session_with_audit_status(
                session_id,
                Some(&caller.tenant_id),
                &caller.principal_id,
                reason,
                req.remove_workspace_volume,
                now_ms,
            );
        }
        if !caller.can_stop_session {
            return Err(PersistentSessionError::PermissionDenied(
                "missing stop_session or tenant revocation capability".into(),
            ));
        }
        self.manager.revoke_owned_session_with_audit_status(
            session_id,
            &caller.tenant_id,
            &caller.principal_id,
            &caller.principal_id,
            reason,
            req.remove_workspace_volume,
            now_ms,
        )
    }

    /// Map [`PersistentSessionError`] to canonical HTTP status + machine error code.
    pub fn error_to_http_status(err: &PersistentSessionError) -> (StatusCode, &'static str) {
        match err {
            PersistentSessionError::InvalidConfig(_) => {
                (StatusCode::BAD_REQUEST, "invalid_request")
            }
            PersistentSessionError::ForbiddenSecretEnv(_) => {
                (StatusCode::BAD_REQUEST, "forbidden_secret_env")
            }
            PersistentSessionError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            PersistentSessionError::CrossOwnerAccessDenied { .. }
            | PersistentSessionError::PermissionDenied(_) => (StatusCode::FORBIDDEN, "forbidden"),
            PersistentSessionError::QuotaExceeded(_) => {
                (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded")
            }
            PersistentSessionError::InvalidState { .. } => (StatusCode::CONFLICT, "invalid_state"),
            PersistentSessionError::SessionRevoked(_) => (StatusCode::FORBIDDEN, "session_revoked"),
            PersistentSessionError::SessionExpired(_) => (StatusCode::GONE, "session_expired"),
            PersistentSessionError::Runtime(_) => (StatusCode::BAD_GATEWAY, "runtime_error"),
            PersistentSessionError::Store(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, "audit_unavailable")
            }
        }
    }
}
