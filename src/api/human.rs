//! Human-only authentication, bounded capabilities and opaque pagination.
use super::human_state::{
    CONTEXT_TTL, CURSOR_HEX_BYTES, ContextBinding, ContextRegistry, CursorState,
    MAX_OWNER_CONTEXTS, RegisteredContext, StateFailure,
};
use super::*;
use crate::{
    audit::{HumanEventFilterV1, HumanEventPollV1, HumanStorePageV1},
    identity::*,
};
use axum::extract::{FromRequest, FromRequestParts};
use axum::http::request::Parts;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
mod admin;
mod brokers;
/// Proposed owned (formats 14/15) human broker registry projection, served on
/// its own path because its page shape is not the legacy page's.
mod brokers_owned;
pub(super) mod ephemeral_sandboxes;
#[cfg(test)]
pub(super) mod event_read_test_hook;
pub(super) mod guard_telemetry;
pub(super) mod owned_session_actions;
pub(super) mod persistent_sessions;
pub(super) mod persistent_workspaces;
pub(super) mod policy_tools;
mod recent;
mod session_targets;
mod summary;
mod trends;
mod workers;

const CONTEXT_HEADER: &str = "x-aiguard-context";
pub(super) struct HumanAccessState {
    contexts: ContextRegistry,
    #[cfg(test)]
    broker_publication_pause: std::sync::Mutex<Option<BrokerPublicationPause>>,
    #[cfg(test)]
    event_publication_pause: std::sync::Mutex<Option<event_read_test_hook::Pause>>,
    /// Test-only: runs once inside the session effect's pre-COMMIT check.
    #[cfg(test)]
    pub(super) before_session_commit: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Test-only: runs once before identity_sync re-checks its generations.
    #[cfg(test)]
    pub(super) before_identity_generation_check: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
#[cfg(test)]
struct BrokerPublicationPause {
    reached: std::sync::mpsc::SyncSender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}
impl HumanAccessState {
    pub(super) fn close_contexts(&self) {
        self.contexts.close();
    }
    /// Test-only: live contexts registered for this OIDC session.
    #[cfg(test)]
    pub(super) fn live_oidc_contexts(&self, proof: &oidc::OidcHumanProof) -> usize {
        self.contexts.live_for_credential(&proof.digest)
    }
    pub(super) fn retire_oidc_contexts(&self, proof: &oidc::OidcHumanProof) {
        self.contexts.retire_credential(
            &proof.digest,
            &proof.authentication_id,
            u64::from(proof.generation),
        );
    }
    pub(super) fn for_tenants<'a>(
        tenants: impl IntoIterator<Item = &'a str>,
    ) -> anyhow::Result<Self> {
        Ok(Self::from_contexts(ContextRegistry::for_tenants(tenants)?))
    }
    pub(super) fn disabled() -> Self {
        Self::from_contexts(ContextRegistry::disabled())
    }
    fn from_contexts(contexts: ContextRegistry) -> Self {
        Self {
            contexts,
            #[cfg(test)]
            broker_publication_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            event_publication_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_session_commit: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_identity_generation_check: std::sync::Mutex::new(None),
        }
    }
    #[cfg(test)]
    fn pause_broker_publication(&self) -> ApiResult<()> {
        let pause = self
            .broker_publication_pause
            .lock()
            .map_err(|_| cursor_unavailable())?
            .take();
        if let Some(pause) = pause {
            pause.reached.send(()).map_err(|_| cursor_unavailable())?;
            pause
                .resume
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| cursor_unavailable())?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod brokers_tests;
#[cfg(test)]
pub(super) use brokers_tests::install_registry_publication_pause;
#[cfg(test)]
mod context_fairness_controls;
#[cfg(test)]
mod context_fairness_tests;
#[cfg(test)]
mod epoch_error_tests;

pub(super) fn failure(
    status: StatusCode,
    code: &str,
    message: &str,
    retry: &str,
) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"error":{"code":code,"message":message,"retry_action":retry}})),
    )
}
/// An admitted OIDC session left the registry (logout) before this operation
/// committed. Distinct from a revoked local identity.
#[derive(Debug)]
pub(super) struct OidcSessionClosed;
impl std::fmt::Display for OidcSessionClosed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the OIDC session was closed before commit")
    }
}
impl std::error::Error for OidcSessionClosed {}

pub(super) fn store_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    if let Some(response) = super::audit_capacity_failure(&error) {
        return response;
    }
    if error.is::<crate::audit::human::ArchivedExport>() {
        return failure(
            StatusCode::CONFLICT,
            "archived_selection",
            "The live Store cannot provide a complete export after offline retention. Contact the operator for the archives.",
            "contact_operator",
        );
    }
    if error.downcast_ref::<OidcSessionClosed>().is_some() {
        return failure(
            StatusCode::UNAUTHORIZED,
            "oidc_session_closed",
            "The OIDC session was closed before this operation committed; nothing was recorded.",
            "authenticate",
        );
    }
    match error.downcast_ref::<IdentityFailureV1>() {
        Some(IdentityFailureV1::MigrationRequired) => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "migration_required",
            "Explicit human access audit migration is required before reading.",
            "contact_operator",
        ),
        Some(IdentityFailureV1::CredentialExpired) => failure(
            StatusCode::UNAUTHORIZED,
            "credential_expired",
            "The local credential has expired.",
            "authenticate",
        ),
        Some(IdentityFailureV1::IdentityRevoked) => failure(
            StatusCode::UNAUTHORIZED,
            "identity_revoked",
            "The local identity or credential has been revoked.",
            "authenticate",
        ),
        Some(IdentityFailureV1::ContextRevoked) => context_failure("context_revoked"),
        Some(IdentityFailureV1::PermissionDenied) => failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "This context does not permit this read.",
            "review_permissions",
        ),
        Some(IdentityFailureV1::NotFound) => failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "The resource is not available in this context.",
            "review_permissions",
        ),
        Some(IdentityFailureV1::InvalidRequest) => invalid_request(),
        _ if matches!(
            error.downcast_ref::<crate::human_authority::HumanAuthorityFailure>(),
            Some(crate::human_authority::HumanAuthorityFailure::EpochExpired)
        ) =>
        {
            failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity_unavailable",
                "The human access check expired. Refresh identity, then retry the refused read explicitly.",
                "retry",
            )
        }
        _ if crate::audit::is_in_process_busy(&error) => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_unavailable",
            "The retained source is busy. Retry the same request.",
            "retry",
        ),
        _ => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "The required identity or audit store is unavailable.",
            "contact_operator",
        ),
    }
}
/// Failures of a delegated identity change. A conflict (stale revision, or
/// an operation identifier reused for another change) asks for a re-read; a
/// refusal names the change, not a read. Everything else maps like a read.
fn identity_change_failure(
    error: anyhow::Error,
    conflict: &str,
    invalid: fn() -> (StatusCode, Json<Value>),
) -> (StatusCode, Json<Value>) {
    match error.downcast_ref::<IdentityFailureV1>() {
        Some(IdentityFailureV1::Conflict) => {
            failure(StatusCode::CONFLICT, "conflict", conflict, "reread")
        }
        Some(IdentityFailureV1::PermissionDenied) => failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "This context does not permit this change.",
            "review_permissions",
        ),
        Some(IdentityFailureV1::InvalidRequest) => invalid(),
        _ => store_failure(error),
    }
}
pub(super) fn membership_change_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    identity_change_failure(
        error,
        "The membership changed since it was read, or this operation identifier was used for another change. Re-read it before deciding again.",
        invalid_membership_request,
    )
}

pub(super) fn grant_change_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    identity_change_failure(
        error,
        "The shares changed since they were read, or this operation identifier was used for another change. Re-read the shares before deciding again.",
        invalid_grant_request,
    )
}

fn conversation_negotiation_failure(
    error: &crate::audit::conversation_capability::ConversationNegotiationError,
) -> (StatusCode, Json<Value>) {
    use crate::audit::conversation_capability::ConversationNegotiationError::*;
    let (code, message) = match error {
        BrokerUnavailable => (
            "conversation_unavailable",
            "The designated broker has no current compatible conversation adapter. Read the launch targets again.",
        ),
        SelectionMismatch => (
            "conversation_incompatible",
            "The selected conversation protocol or client revision differs from this target. Read the launch targets again.",
        ),
    };
    failure(StatusCode::CONFLICT, code, message, "reread")
}

/// Failures of a nominative launch preparation. A conflict (a divergent intent
/// reused under one operation, or a stale target revision) asks for a re-read;
/// a missing capability asks for the explicit migration. Everything else maps
/// like a read. Prepare confers no grant, reservation or start claim.
pub(super) fn session_prepare_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    if let Some(reason) =
        error.downcast_ref::<crate::audit::conversation_capability::ConversationNegotiationError>()
    {
        return conversation_negotiation_failure(reason);
    }
    match error.downcast_ref::<IdentityFailureV1>() {
        Some(IdentityFailureV1::Conflict) => failure(
            StatusCode::CONFLICT,
            "conflict",
            "The preparation intent differs from the one already retained under this operation, or the target revision changed. Re-read it before deciding again.",
            "reread",
        ),
        Some(IdentityFailureV1::PermissionDenied) => failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "This context does not permit preparing this launch.",
            "review_permissions",
        ),
        Some(IdentityFailureV1::InvalidRequest) => invalid_session_prepare_request(),
        _ => store_failure(error),
    }
}

pub(super) fn invalid_session_prepare_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the launch preparation fields, then try again.",
        "retry",
    )
}

/// Failures of a nominative session launch. A conflict (a divergent intent reused
/// under one operation, a consumed preparation, or a changed target revision)
/// asks for a re-read; a missing capability asks for the explicit migration.
/// Launch creates the real grant; it never elevates from a read or admin context.
pub(super) fn session_launch_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    if let Some(reason) =
        error.downcast_ref::<crate::audit::conversation_capability::ConversationNegotiationError>()
    {
        return conversation_negotiation_failure(reason);
    }
    match error.downcast_ref::<IdentityFailureV1>() {
        Some(IdentityFailureV1::Conflict) => failure(
            StatusCode::CONFLICT,
            "conflict",
            "The launch intent differs from the one already retained under this operation, the preparation was already consumed, or the target revision changed. Re-read it before deciding again.",
            "reread",
        ),
        Some(IdentityFailureV1::PermissionDenied) => failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "This context does not permit launching this session.",
            "review_permissions",
        ),
        Some(IdentityFailureV1::InvalidRequest) => invalid_session_launch_request(),
        _ => store_failure(error),
    }
}

pub(super) fn invalid_session_launch_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the session launch fields, then try again.",
        "retry",
    )
}

/// Failures of one SendSessionMessage enqueue. The closed control-plane states
/// are named distinctly (unsupported channel, STOP, changed binding, expiry,
/// already-issued delivery, masking refusal, bounded queue); a divergent intent
/// under one operation is a conflict. The body is never echoed in an error.
pub(super) fn session_message_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    use crate::audit::session_message::SessionMessageFailureV1 as M;
    if let Some(reason) = error.downcast_ref::<M>() {
        let (status, code, message, retry) = match reason {
            M::ChannelNotAdmitted => (
                StatusCode::CONFLICT,
                "channel_not_admitted",
                "The session has no resolved conversation channel; input is unsupported until the trusted control binds one.",
                "retry",
            ),
            M::SessionClosed => (
                StatusCode::CONFLICT,
                "session_closed",
                "The session conversation is closed; a message never reopens it.",
                "reread",
            ),
            M::BindingChanged => (
                StatusCode::CONFLICT,
                "binding_changed",
                "The conversation binding changed since it was read. Re-read it before sending again.",
                "reread",
            ),
            M::BindingExpired => (
                StatusCode::CONFLICT,
                "binding_expired",
                "The session's original deadline passed; it keeps priority over new input.",
                "reread",
            ),
            M::EmissionAlreadyIssued => (
                StatusCode::CONFLICT,
                "delivery_unknown",
                "An emission was already issued for this operation; delivery uncertainty is retained, never resent.",
                "reread",
            ),
            M::ContentRequiresRedaction => (
                StatusCode::BAD_REQUEST,
                "content_requires_redaction",
                "The instruction cannot be masked safely without changing its meaning; it is refused before enqueue.",
                "retry",
            ),
            M::CapacityExhausted => (
                StatusCode::TOO_MANY_REQUESTS,
                "capacity_exhausted",
                "The bounded unresolved message queue for this session or principal is full.",
                "retry",
            ),
        };
        return failure(status, code, message, retry);
    }
    match error.downcast_ref::<IdentityFailureV1>() {
        Some(IdentityFailureV1::Conflict) => failure(
            StatusCode::CONFLICT,
            "conflict",
            "The instruction differs from the one already retained under this operation. Re-read it before deciding again.",
            "reread",
        ),
        Some(IdentityFailureV1::PermissionDenied) => failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "This context does not permit sending a message to this session.",
            "review_permissions",
        ),
        Some(IdentityFailureV1::InvalidRequest) => invalid_session_message_request(),
        _ => store_failure(error),
    }
}

pub(super) fn invalid_session_message_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the session message fields, then try again.",
        "retry",
    )
}

fn context_failure(code: &str) -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::FORBIDDEN,
        code,
        "Select a current authorized context.",
        "select_context",
    )
}
pub(super) fn invalid_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "The human read request is invalid or exceeds its bounds.",
        "reduce_page",
    )
}

pub(super) fn invalid_membership_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the membership change fields, then try again.",
        "retry",
    )
}

pub(super) fn invalid_grant_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the share change fields, then try again.",
        "retry",
    )
}

pub(super) fn invalid_settlement_request() -> (StatusCode, Json<Value>) {
    admin::invalid_settlement_request()
}

/// Read the delegated membership request on either HTTP entry point. Keep the
/// original bytes for the dashboard relay and let the gateway use the typed body.
pub(super) async fn membership_change_body(
    request: Request,
) -> ApiResult<(axum::body::Bytes, HumanMembershipChangeV1)> {
    let (bytes, change) = delegated_change_body::<HumanMembershipChangeV1>(
        request,
        MEMBERSHIP_CHANGE_BODY_MAX_BYTES,
        invalid_membership_request,
    )
    .await?;
    crate::control::uuid(&change.operation_id).map_err(|_| invalid_membership_request())?;
    Ok((bytes, change))
}

pub(super) async fn grant_change_body(
    request: Request,
) -> ApiResult<(axum::body::Bytes, HumanGrantChangeV1)> {
    let (bytes, change) = delegated_change_body::<HumanGrantChangeV1>(
        request,
        GRANT_CHANGE_BODY_MAX_BYTES,
        invalid_grant_request,
    )
    .await?;
    crate::control::uuid(&change.operation_id).map_err(|_| invalid_grant_request())?;
    Ok((bytes, change))
}

pub(super) async fn delegated_change_body<T: DeserializeOwned>(
    request: Request,
    max_bytes: usize,
    invalid: impl Fn() -> (StatusCode, Json<Value>),
) -> ApiResult<(axum::body::Bytes, T)> {
    let (parts, body) = request.into_parts();
    if parts.headers.get_all(header::CONTENT_TYPE).iter().count() != 1 {
        return Err(invalid());
    }
    let bytes = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(body, max_bytes),
    )
    .await
    .map_err(|_| invalid())?
    .map_err(|_| invalid())?;
    // Serde's struct visitor also accepts sequences. The HTTP contract is an
    // object, with the typed parse still checking duplicate and unknown keys.
    if bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(b'{')
    {
        return Err(invalid());
    }
    let buffered = Request::from_parts(parts, Body::from(bytes.clone()));
    let Json(change) = Json::<T>::from_request(buffered, &())
        .await
        .map_err(|_| invalid())?;
    Ok((bytes, change))
}

fn invalid_cursor() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_cursor",
        "The cursor is invalid, expired or belongs to another selection.",
        "select_context",
    )
}
fn cursor_unavailable() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_unavailable",
        "The cursor control is unavailable.",
        "retry",
    )
}

#[derive(Clone)]
pub(super) struct VerifiedHuman {
    credential: HumanAuthenticationProof,
    pub(super) source: HumanProofSource,
    digest: [u8; 32],
    pub(super) redactor: Redactor,
    _owned_usage: Option<Arc<super::human_sources::HumanOwnedUsage>>,
}
#[derive(Clone)]
struct HumanAuthenticationProof {
    principal: PrincipalRefV1,
    credential_id: String,
    revision: u64,
    expires_at: Option<String>,
}
#[derive(Clone)]
pub(super) enum HumanProofSource {
    Local(usize),
    Oidc(Box<super::oidc::OidcHumanProof>),
}
impl VerifiedHuman {
    fn method(&self) -> &'static str {
        match self.source {
            HumanProofSource::Local(_) => "local_credential",
            HumanProofSource::Oidc(_) => "oidc_access_token",
        }
    }
    fn ceiling(&self) -> Option<&std::collections::BTreeSet<HumanCapabilityV1>> {
        match &self.source {
            HumanProofSource::Local(_) => None,
            HumanProofSource::Oidc(proof) => Some(&proof.ceiling),
        }
    }
    fn mapping_revision(&self) -> Option<String> {
        match &self.source {
            HumanProofSource::Local(_) => None,
            HumanProofSource::Oidc(proof) => Some(proof.mapping_revision.clone()),
        }
    }
    pub(super) fn authorized_data_workspaces(
        &self,
    ) -> Option<&super::oidc::AuthorizedDataWorkspacesV1> {
        match &self.source {
            HumanProofSource::Local(_) => None,
            HumanProofSource::Oidc(proof) => proof.authorized_data_workspaces.as_ref(),
        }
    }
}
fn identity_config_unavailable() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_unavailable",
        "Identity configuration is unavailable.",
        "contact_operator",
    )
}
fn not_local_human_credential() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::UNAUTHORIZED,
        "credential_invalid",
        "The credential is not a local human credential.",
        "authenticate",
    )
}
impl VerifiedHuman {
    fn owned_bearer(parts: &Parts) -> OwnedBearer {
        if parts
            .extensions
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|path| owned_oidc_route(&parts.method, path.as_str()))
        {
            OwnedBearer::LocalOrAdmittedOidc
        } else {
            OwnedBearer::LocalOnly
        }
    }
    fn preflight_owned_local_bearer(
        state: &GatewayState,
        headers: &HeaderMap,
        bearer: OwnedBearer,
    ) -> ApiResult<()> {
        if !state.valid_credentials {
            return Err(identity_config_unavailable());
        }
        let Some(owned) = &state.owned_human else {
            let Some(token) = super::oidc::human_bearer(headers) else {
                return Err(failure(
                    StatusCode::UNAUTHORIZED,
                    "authentication_required",
                    "A human bearer proof is required.",
                    "authenticate",
                ));
            };
            if !crate::identity::local_credential_format(token) {
                let Some(oidc) = &state.oidc else {
                    return Err(failure(
                        StatusCode::UNAUTHORIZED,
                        "credential_invalid",
                        "No admitted human proof matches this bearer.",
                        "authenticate",
                    ));
                };
                if state.credential_index.lookup(token).is_some() {
                    return Err(failure(
                        StatusCode::UNAUTHORIZED,
                        "credential_invalid",
                        "A control credential is not a human proof.",
                        "authenticate",
                    ));
                }
                let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
                if !oidc.has_fresh_session_digest(&digest)? {
                    return Err(super::oidc::credential_invalid());
                }
            }
            return Ok(());
        };
        owned.check()?;
        let Some(token) = super::oidc::human_bearer(headers) else {
            return Err(failure(
                StatusCode::UNAUTHORIZED,
                "authentication_required",
                "A human bearer proof is required.",
                "authenticate",
            ));
        };
        if !crate::identity::local_credential_format(token) {
            if bearer != OwnedBearer::LocalOrAdmittedOidc {
                return Err(if owned.owner.closure().configuration.oidc.is_some() {
                    super::human_sources::unavailable()
                } else {
                    not_local_human_credential()
                });
            }
            let Some(oidc) = &state.oidc else {
                return Err(if owned.owner.closure().configuration.oidc.is_some() {
                    super::human_sources::unavailable()
                } else {
                    failure(
                        StatusCode::UNAUTHORIZED,
                        "credential_invalid",
                        "No admitted human proof matches this bearer.",
                        "authenticate",
                    )
                });
            };
            if state.credential_index.lookup(token).is_some() {
                return Err(super::human_sources::unavailable());
            }
            let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            if !oidc.has_fresh_session_digest(&digest)? || owned.credential_collision(&digest) {
                return Err(super::oidc::credential_invalid());
            }
            return Ok(());
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if owned.source(&digest)?.is_none() {
            return Err(not_local_human_credential());
        }
        Ok(())
    }
    pub(super) async fn from_request_parts_for_writer(
        parts: &mut Parts,
        state: &GatewayState,
    ) -> ApiResult<Self> {
        Self::verify_request(parts, state, HumanWork::Write).await
    }

    async fn verify_request(
        parts: &mut Parts,
        state: &GatewayState,
        work: HumanWork,
    ) -> ApiResult<Self> {
        let bearer = Self::owned_bearer(parts);
        Self::preflight_owned_local_bearer(state, &parts.headers, bearer)?;
        let headers = parts.headers.clone();
        let authenticate = move |state: GatewayState| {
            authenticate_request(&state, &headers, bearer, work.wait_for_busy())
        };
        let proof = if matches!(work, HumanWork::Stop) {
            let owned = state
                .owned_human
                .as_ref()
                .ok_or_else(human_sources::unavailable)?;
            let shared = Arc::clone(&state.io);
            let usage = owned.admit()?;
            let state = state.scoped(Arc::default());
            store_io::run_retaining(shared, None, work.lane(), false, usage, move || {
                authenticate(state)
            })
            .await?
        } else {
            state.blocking_identity(authenticate).await?
        };
        if super::has_forbidden_identity_header(&parts.headers) {
            return Err(invalid_request());
        }
        Ok(proof)
    }
}
struct VerifiedWriterHuman(VerifiedHuman);
impl FromRequestParts<GatewayState> for VerifiedWriterHuman {
    type Rejection = (StatusCode, Json<Value>);
    async fn from_request_parts(parts: &mut Parts, state: &GatewayState) -> ApiResult<Self> {
        VerifiedHuman::from_request_parts_for_writer(parts, state)
            .await
            .map(Self)
    }
}
impl FromRequestParts<GatewayState> for VerifiedHuman {
    type Rejection = (StatusCode, Json<Value>);
    async fn from_request_parts(parts: &mut Parts, state: &GatewayState) -> ApiResult<Self> {
        Self::verify_request(parts, state, HumanWork::Read).await
    }
}
/// Which bearer kinds an owned route admits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnedBearer {
    LocalOnly,
    LocalOrAdmittedOidc,
}
const IDENTITY_ROUTE: &str = "/human/identity";
const RESOURCES_ROUTE: &str = "/human/resources";
const EVENTS_ROUTE: &str = "/human/events";
const EVENTS_RECENT_ROUTE: &str = "/human/events/recent";
const JOURNAL_TRENDS_ROUTE: &str = "/human/journal/trends";
const EVENT_DETAIL_ROUTE: &str = "/human/events/{id}";
const STREAM_ROUTE: &str = "/human/stream";
const SESSION_TARGETS_ROUTE: &str = "/human/owned/sessions/targets";
const SESSION_PREPARE_ROUTE: &str = "/human/owned/sessions/prepare";
const SESSION_LAUNCH_ROUTE: &str = "/human/owned/sessions/launch";
const SESSION_PREPARATION_ROUTE: &str = "/human/owned/sessions/preparations/{operation_id}";
const SESSION_MESSAGE_SEND_ROUTE: &str = "/human/owned/sessions/messages";
const SESSION_MESSAGE_RECEIPT_ROUTE: &str = "/human/owned/sessions/messages/{operation_id}";
const SESSION_CONVERSATION_ROUTE: &str = "/human/owned/sessions/{session_id}/conversation";
const SESSION_STOP_ROUTE: &str = "/human/owned/sessions/{session_id}/stop";
const SUMMARY_ROUTE: &str = "/human/summary";
const WORKERS_ROUTE: &str = "/human/workers";
const OWNED_BROKERS_ROUTE: &str = "/human/owned/brokers";
const ADMIN_QUOTA_ROUTE: &str = "/human/admin/quota";
const ADMIN_USAGE_ROUTE: &str = "/human/admin/usage";
const ADMIN_MEMBERSHIPS_ROUTE: &str = "/human/admin/memberships";
const ADMIN_GRANTS_ROUTE: &str = "/human/admin/grants";
const ADMIN_CONFIGURATION_ROUTE: &str = "/human/admin/configuration";
const ADMIN_INTEGRITY_ROUTE: &str = "/human/admin/integrity";
/// The closed allowlist of owned routes that admit an OIDC session proof, as
/// (method, path under the `/api/v1` mount), registered by `routes()`. Their
/// handlers bind the proof to its registered context and that context's own
/// tenant source, then still require the current membership, the mapped claim
/// ceiling and, for session effects, the target/session ACL and pre-commit
/// session revalidation. HEAD and local-only admin mutations stay refused.
const GUARD_TELEMETRY_ROUTE: &str = "/human/guard/telemetry";
const APPROVALS_ROUTE: &str = "/human/approvals";
const APPROVAL_DECIDE_ROUTE: &str = "/human/approvals/{approval_id}/decide";
const EGRESS_POLICIES_ROUTE: &str = "/human/egress/policies";
const EGRESS_ATTEMPTS_ROUTE: &str = "/human/egress/attempts";
const EGRESS_ATTEMPT_KEEP_DENIED_ROUTE: &str = "/human/egress/attempts/{attempt_id}/keep-denied";
const EGRESS_GRANTS_ROUTE: &str = "/human/egress/grants";
const EGRESS_COVERAGE_ROUTE: &str = "/human/egress/coverage";
const EGRESS_SUMMARY_ROUTE: &str = "/human/egress/summary";
const EGRESS_SIMULATE_ROUTE: &str = "/human/egress/simulate";
const EGRESS_POLICY_INSPECT_ROUTE: &str = "/egress/policies/inspect";
const EGRESS_POLICY_REPLACE_ROUTE: &str = "/egress/policies/replace";
const EGRESS_POLICY_REVOKE_ROUTE: &str = "/egress/policies/revoke";

pub(super) const OWNED_OIDC_ROUTES: [(axum::http::Method, &str); 58] = [
    (axum::http::Method::GET, IDENTITY_ROUTE),
    (axum::http::Method::GET, RESOURCES_ROUTE),
    (axum::http::Method::GET, EVENTS_ROUTE),
    (axum::http::Method::GET, "/human/export"),
    (axum::http::Method::GET, EVENTS_RECENT_ROUTE),
    (axum::http::Method::GET, JOURNAL_TRENDS_ROUTE),
    (axum::http::Method::GET, EVENT_DETAIL_ROUTE),
    (axum::http::Method::GET, STREAM_ROUTE),
    (axum::http::Method::GET, SUMMARY_ROUTE),
    (axum::http::Method::GET, WORKERS_ROUTE),
    (axum::http::Method::GET, OWNED_BROKERS_ROUTE),
    (axum::http::Method::GET, ADMIN_QUOTA_ROUTE),
    (axum::http::Method::GET, ADMIN_USAGE_ROUTE),
    (axum::http::Method::GET, ADMIN_MEMBERSHIPS_ROUTE),
    (axum::http::Method::GET, ADMIN_GRANTS_ROUTE),
    (axum::http::Method::GET, ADMIN_CONFIGURATION_ROUTE),
    (axum::http::Method::GET, ADMIN_INTEGRITY_ROUTE),
    (axum::http::Method::GET, SESSION_TARGETS_ROUTE),
    (axum::http::Method::GET, SESSION_PREPARATION_ROUTE),
    (axum::http::Method::POST, SESSION_PREPARE_ROUTE),
    (axum::http::Method::POST, SESSION_LAUNCH_ROUTE),
    (axum::http::Method::POST, SESSION_MESSAGE_SEND_ROUTE),
    (axum::http::Method::GET, SESSION_MESSAGE_RECEIPT_ROUTE),
    (axum::http::Method::GET, SESSION_CONVERSATION_ROUTE),
    (axum::http::Method::POST, SESSION_STOP_ROUTE),
    (axum::http::Method::GET, GUARD_TELEMETRY_ROUTE),
    (axum::http::Method::GET, APPROVALS_ROUTE),
    (axum::http::Method::POST, APPROVAL_DECIDE_ROUTE),
    (axum::http::Method::GET, EGRESS_POLICIES_ROUTE),
    (axum::http::Method::GET, EGRESS_ATTEMPTS_ROUTE),
    (axum::http::Method::POST, EGRESS_ATTEMPT_KEEP_DENIED_ROUTE),
    (axum::http::Method::GET, EGRESS_GRANTS_ROUTE),
    (axum::http::Method::GET, EGRESS_COVERAGE_ROUTE),
    (axum::http::Method::GET, EGRESS_SUMMARY_ROUTE),
    (axum::http::Method::POST, EGRESS_SIMULATE_ROUTE),
    (axum::http::Method::POST, EGRESS_POLICY_INSPECT_ROUTE),
    (axum::http::Method::POST, EGRESS_POLICY_REPLACE_ROUTE),
    (axum::http::Method::POST, EGRESS_POLICY_REVOKE_ROUTE),
    (axum::http::Method::GET, policy_tools::CAPABILITIES_ROUTE),
    (
        axum::http::Method::POST,
        policy_tools::POLICY_SIMULATE_ROUTE,
    ),
    (axum::http::Method::POST, policy_tools::POLICY_EXPLAIN_ROUTE),
    (
        axum::http::Method::GET,
        persistent_sessions::PERSISTENT_SESSIONS_ROUTE,
    ),
    (
        axum::http::Method::GET,
        persistent_sessions::PERSISTENT_SESSIONS_PAGES_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_sessions::PERSISTENT_SESSIONS_ROUTE,
    ),
    (
        axum::http::Method::GET,
        persistent_sessions::PERSISTENT_SESSION_ITEM_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_sessions::PERSISTENT_SESSION_EXEC_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_sessions::PERSISTENT_SESSION_CHECKPOINT_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_sessions::PERSISTENT_SESSION_DETACH_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_sessions::PERSISTENT_SESSION_ATTACH_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_sessions::PERSISTENT_SESSION_STOP_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_sessions::PERSISTENT_SESSION_REVOKE_ROUTE,
    ),
    (
        axum::http::Method::GET,
        ephemeral_sandboxes::EPHEMERAL_SANDBOXES_ROUTE,
    ),
    (
        axum::http::Method::POST,
        ephemeral_sandboxes::EPHEMERAL_SANDBOX_KILL_ROUTE,
    ),
    (
        axum::http::Method::GET,
        persistent_workspaces::PERSISTENT_WORKSPACES_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_workspaces::PERSISTENT_WORKSPACE_PAUSE_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_workspaces::PERSISTENT_WORKSPACE_KILL_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_workspaces::PERSISTENT_WORKSPACE_UI_TICKET_ROUTE,
    ),
    (
        axum::http::Method::POST,
        persistent_workspaces::DATA_WORKSPACE_KILL_SWITCH_ROUTE,
    ),
];
fn owned_oidc_route(method: &axum::http::Method, matched: &str) -> bool {
    matched.strip_prefix(super::API_PREFIX).is_some_and(|path| {
        OWNED_OIDC_ROUTES
            .iter()
            .any(|(allowed, route)| allowed == method && *route == path)
    })
}
#[cfg(test)]
fn authenticate(state: &GatewayState, headers: &HeaderMap) -> ApiResult<VerifiedHuman> {
    authenticate_request(state, headers, OwnedBearer::LocalOnly, false)
}

fn authenticate_request(
    state: &GatewayState,
    headers: &HeaderMap,
    bearer: OwnedBearer,
    wait_for_busy: bool,
) -> ApiResult<VerifiedHuman> {
    if !state.valid_credentials {
        return Err(identity_config_unavailable());
    }
    let token = super::oidc::human_bearer(headers).ok_or_else(|| {
        failure(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "A human bearer proof is required.",
            "authenticate",
        )
    })?;
    if let Some(owned) = &state.owned_human {
        if !crate::identity::local_credential_format(token) {
            if bearer != OwnedBearer::LocalOrAdmittedOidc {
                if owned.owner.closure().configuration.oidc.is_some() {
                    return Err(super::human_sources::unavailable());
                }
                return Err(failure(
                    StatusCode::UNAUTHORIZED,
                    "credential_invalid",
                    "The credential is not a local human credential.",
                    "authenticate",
                ));
            }
            return authenticate_oidc(state, token);
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let source = owned
            .source(&digest)?
            .ok_or_else(not_local_human_credential)?;
        let usage = owned.admit()?;
        let credential = owned
            .authenticate_tenant(source, &state.tenants[source].store, &digest, wait_for_busy)?
            .ok_or_else(super::human_sources::unavailable)?;
        return Ok(VerifiedHuman {
            credential: HumanAuthenticationProof {
                principal: credential.principal,
                credential_id: credential.credential_id,
                revision: credential.revision,
                expires_at: credential.expires_at,
            },
            source: HumanProofSource::Local(source),
            digest,
            redactor: state.redactor.union(&Redactor::new(vec![token.to_owned()])),
            _owned_usage: Some(usage),
        });
    }
    if !crate::identity::local_credential_format(token) {
        return authenticate_oidc(state, token);
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut matches = Vec::new();
    let mut unavailable = None;
    for (index, tenant) in state.tenants.iter().enumerate() {
        match credential_binding(state, tenant, &digest, None) {
            Ok(Some(_)) => matches.push(index),
            Ok(None) => {}
            Err(error) => {
                // The source is not known until a readable binding matches.
                // Keep an error for an unresolved proof, without allowing an
                // unrelated unavailable store to deny a verified source.
                if unavailable.is_none() {
                    unavailable = Some(error);
                }
            }
        }
    }
    let control_credential = state.credential_index.lookup(token).is_some();
    if !control_credential
        && matches.is_empty()
        && let Some(error) = unavailable
    {
        return Err(error.into_api());
    }
    if control_credential || matches.is_empty() {
        return Err(failure(
            StatusCode::UNAUTHORIZED,
            "credential_invalid",
            "The credential is not a local human credential.",
            "authenticate",
        ));
    }
    if matches.len() != 1 {
        return Err(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_unavailable",
            "A credential binding is ambiguous.",
            "contact_operator",
        ));
    }
    let source = matches[0];
    let credential = state
        .io_scope
        .with_store(
            &state.tenants[source],
            store_io::Lane::Read,
            true,
            |store| store.authenticate_local_digest(&digest),
        )?
        .map_err(store_failure)?
        .ok_or_else(|| {
            failure(
                StatusCode::UNAUTHORIZED,
                "credential_invalid",
                "The credential is invalid.",
                "authenticate",
            )
        })?;
    let proof = VerifiedHuman {
        credential: HumanAuthenticationProof {
            principal: credential.principal,
            credential_id: credential.credential_id,
            revision: credential.revision,
            expires_at: credential.expires_at,
        },
        source: HumanProofSource::Local(source),
        digest,
        redactor: state.redactor.union(&Redactor::new(vec![token.to_owned()])),
        _owned_usage: None,
    };
    check_legacy_human_collision(state, &proof)?;
    Ok(proof)
}
// Unavailable metadata is not an absent binding. A neighboring failure may be
// tolerated only with the separate, freshly verified source proof (policy B).
enum MetadataUnavailable {
    Admission((StatusCode, Json<Value>)),
    Storage(anyhow::Error),
}
impl MetadataUnavailable {
    fn into_api(self) -> (StatusCode, Json<Value>) {
        match self {
            Self::Admission(error) => error,
            Self::Storage(error) => store_failure(error),
        }
    }
}
fn credential_binding(
    state: &GatewayState,
    tenant: &TenantState,
    digest: &[u8; 32],
    own_lane: Option<store_io::Lane>,
) -> Result<Option<LocalCredentialV1>, MetadataUnavailable> {
    let Some(lane) = own_lane else {
        return tenant
            .store
            .sqlite()
            .map_err(|refusal| MetadataUnavailable::Storage(refusal.into()))?
            .try_local_credential_binding(digest)
            .into_result()
            .map_err(MetadataUnavailable::Storage);
    };
    state
        .io_scope
        .with_store(tenant, lane, lane == store_io::Lane::Read, |store| {
            store.local_credential_binding(digest)
        })
        .map_err(MetadataUnavailable::Admission)?
        .map_err(MetadataUnavailable::Storage)
}
pub(super) fn reject_control_collision(
    state: &GatewayState,
    token: &str,
    own: Option<(usize, store_io::Lane)>,
) -> ApiResult<()> {
    if state.owned_human.is_some() {
        return Err(super::human_sources::unavailable());
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    for (index, tenant) in state.tenants.iter().enumerate() {
        // MySQL tenants are checked once, with the workload family, from a
        // single verified snapshot (see workload::reject_control_collision).
        #[cfg(feature = "mysql-storage")]
        if tenant.store.mysql().is_some() {
            continue;
        }
        let lane = own
            .filter(|(source, _)| *source == index)
            .map(|(_, lane)| lane);
        match credential_binding(state, tenant, &digest, lane) {
            Ok(Some(_)) => {
                return Err(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Classes d'identité ambiguës : accès refusé.",
                ));
            }
            Ok(None) => {}
            Err(unavailable) if own.is_some_and(|(source, _)| source == index) => {
                return Err(match unavailable {
                    MetadataUnavailable::Admission(error) => error,
                    MetadataUnavailable::Storage(_) => super::error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Configuration d'identité indisponible.",
                    ),
                });
            }
            // An unavailable sibling cannot authenticate its local bindings.
            // Readable collisions are still checked on every request, including
            // bindings provisioned after the gateway was constructed.
            Err(_) => {}
        }
    }
    Ok(())
}
#[cfg(test)]
pub(super) fn authenticate_oidc_for_test(
    state: &GatewayState,
    token: &str,
) -> ApiResult<VerifiedHuman> {
    authenticate_oidc(state, token)
}

fn authenticate_oidc(state: &GatewayState, token: &str) -> ApiResult<VerifiedHuman> {
    let owned = state.owned_human.as_ref();
    let oidc = state.oidc.as_ref().ok_or_else(|| {
        if owned.is_some_and(|gateway| gateway.owner.closure().configuration.oidc.is_some()) {
            human_sources::unavailable()
        } else {
            failure(
                StatusCode::UNAUTHORIZED,
                "credential_invalid",
                "No admitted human proof matches this bearer.",
                "authenticate",
            )
        }
    })?;
    if state.credential_index.lookup(token).is_some() {
        if owned.is_some() {
            return Err(human_sources::unavailable());
        }
        return Err(failure(
            StatusCode::UNAUTHORIZED,
            "credential_invalid",
            "A control credential is not a human proof.",
            "authenticate",
        ));
    }
    let usage = owned.map(|gateway| gateway.admit()).transpose()?;
    let proof = match owned {
        Some(gateway) => oidc.authenticate_owned(token, gateway)?,
        None => {
            let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            if !oidc.has_fresh_session_digest(&digest)? {
                return Err(super::oidc::credential_invalid());
            }
            reject_control_collision(state, token, None)?;
            oidc.authenticate(token)?
        }
    };
    let expiry = chrono::DateTime::from_timestamp(proof.expires_at, 0)
        .ok_or_else(invalid_request)?
        .to_rfc3339();
    let proof = VerifiedHuman {
        credential: HumanAuthenticationProof {
            principal: proof.principal.clone(),
            credential_id: proof.authentication_id.clone(),
            revision: u64::from(proof.generation),
            expires_at: Some(expiry),
        },
        digest: proof.digest,
        source: HumanProofSource::Oidc(Box::new(proof)),
        redactor: state.redactor.union(&Redactor::new(vec![token.to_owned()])),
        _owned_usage: usage,
    };
    if owned.is_none() {
        check_legacy_human_collision(state, &proof)?;
    }
    Ok(proof)
}

pub(super) fn reauthenticate(state: &GatewayState, proof: &VerifiedHuman) -> ApiResult<()> {
    reauthenticate_with_wait(state, proof, false)
}
pub(super) fn reauthenticate_for_writer(
    state: &GatewayState,
    proof: &VerifiedHuman,
) -> ApiResult<()> {
    reauthenticate_with_wait(state, proof, true)
}
fn reauthenticate_with_wait(
    state: &GatewayState,
    proof: &VerifiedHuman,
    wait_for_busy: bool,
) -> ApiResult<()> {
    if let Some(owned) = &state.owned_human {
        let source = match &proof.source {
            HumanProofSource::Local(source) => *source,
            HumanProofSource::Oidc(session) => {
                let result = state
                    .oidc
                    .as_ref()
                    .ok_or_else(human_sources::unavailable)?
                    .reauthenticate_owned(session, owned);
                // P2-CONC-01: only retire live OIDC contexts on actual authentication/authorization
                // refusal (401/403). Transient 503 contention (e.g. another operator's concurrent
                // `/auth/oidc/callback` write-epoch on NFSv4.1) still fails closed for this request
                // without invalidating unrelated valid contexts.
                if let Err((status, _)) = &result
                    && matches!(*status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
                {
                    state.human.retire_oidc_contexts(session);
                }
                return result;
            }
        };
        let verified = owned
            .authenticate_tenant(
                source,
                &state.tenants[source].store,
                &proof.digest,
                wait_for_busy,
            )?
            .ok_or_else(super::human_sources::unavailable)?;
        if verified.principal != proof.credential.principal
            || verified.credential_id != proof.credential.credential_id
            || verified.revision != proof.credential.revision
        {
            owned.require_rebuild();
            return Err(super::human_sources::unavailable());
        }
        return Ok(());
    }
    if let HumanProofSource::Local(source) = proof.source {
        let mut count = 0usize;
        for (index, tenant) in state.tenants.iter().enumerate() {
            let lane = (index == source).then_some(store_io::Lane::Read);
            match credential_binding(state, tenant, &proof.digest, lane) {
                Ok(binding) => count += usize::from(binding.is_some()),
                Err(error) if index == source => return Err(error.into_api()),
                Err(_) => {}
            }
        }
        if count != 1 {
            return Err(failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity_unavailable",
                "A credential binding changed or is ambiguous.",
                "contact_operator",
            ));
        }
    }
    validate_legacy_human_proof(state, proof)?;
    check_legacy_human_collision(state, proof)
}

fn check_legacy_human_collision(state: &GatewayState, proof: &VerifiedHuman) -> ApiResult<()> {
    let source = match &proof.source {
        HumanProofSource::Local(source) => Some(*source),
        HumanProofSource::Oidc(_) => None,
    };
    super::workload::reject_human_collision(state, &proof.digest, source)?;
    // A verified peer lookup can consume its network budget. Check the same
    // source and proof again before proceeding, without another peer lookup.
    #[cfg(feature = "mysql-storage")]
    if state
        .tenants
        .iter()
        .any(|tenant| tenant.store.mysql().is_some())
    {
        validate_legacy_human_proof(state, proof)?;
    }
    Ok(())
}

fn validate_legacy_human_proof(state: &GatewayState, proof: &VerifiedHuman) -> ApiResult<()> {
    let source = match &proof.source {
        HumanProofSource::Oidc(oidc_proof) => {
            return state
                .oidc
                .as_ref()
                .ok_or_else(|| context_failure("context_revoked"))?
                .reauthenticate(oidc_proof);
        }
        HumanProofSource::Local(source) => *source,
    };
    let verified = state
        .io_scope
        .with_store(
            &state.tenants[source],
            store_io::Lane::Read,
            true,
            |store| store.authenticate_local_digest(&proof.digest),
        )?
        .map_err(store_failure)?
        .ok_or_else(|| {
            failure(
                StatusCode::UNAUTHORIZED,
                "credential_invalid",
                "The credential is no longer available.",
                "authenticate",
            )
        })?;
    if verified.principal != proof.credential.principal
        || verified.credential_id != proof.credential.credential_id
    {
        return Err(failure(
            StatusCode::UNAUTHORIZED,
            "credential_invalid",
            "The credential identity changed.",
            "authenticate",
        ));
    }
    if verified.revision != proof.credential.revision {
        return Err(context_failure("context_revoked"));
    }
    Ok(())
}

fn state_failure(error: StateFailure) -> (StatusCode, Json<Value>) {
    match error {
        StateFailure::InvalidCursor => invalid_cursor(),
        StateFailure::InvalidContext => context_failure("context_invalid"),
        StateFailure::Expired => context_failure("context_expired"),
        StateFailure::Revoked => context_failure("context_revoked"),
        StateFailure::Unavailable => cursor_unavailable(),
        StateFailure::Capacity => failure(
            StatusCode::TOO_MANY_REQUESTS,
            "capacity_exhausted",
            "Live context capacity is full; wait for expiry or reduce authorized contexts.",
            "retry",
        ),
    }
}
pub(super) fn registered_context(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
) -> ApiResult<(Arc<RegisteredContext>, TenantState)> {
    let mut values = headers.get_all(CONTEXT_HEADER).iter();
    let value = values
        .next()
        .ok_or_else(|| context_failure("context_required"))?;
    if values.next().is_some() {
        return Err(context_failure("context_invalid"));
    }
    let id = value
        .to_str()
        .map_err(|_| context_failure("context_invalid"))?;
    let principal = proof.credential.principal.key().map_err(store_failure)?;
    let context = state
        .human
        .contexts
        .lookup(
            id,
            &proof.digest,
            &principal,
            &proof.credential.credential_id,
            proof.credential.revision,
        )
        .map_err(state_failure)?;
    let binding = &context.binding;
    let tenant = state
        .tenants
        .iter()
        .find(|tenant| tenant.tenant_id == binding.tenant_id)
        .ok_or_else(|| context_failure("context_revoked"))?
        .clone();
    context.ensure_valid().map_err(state_failure)?;
    Ok((context, tenant))
}
/// The opaque context was already matched to this proof by the registry.
pub(super) fn owned_context_source(
    state: &GatewayState,
    proof: &VerifiedHuman,
    tenant: &TenantState,
) -> ApiResult<usize> {
    let source = state
        .tenants
        .iter()
        .position(|configured| configured.tenant_id == tenant.tenant_id)
        .ok_or_else(human_sources::unavailable)?;
    if matches!(proof.source, HumanProofSource::Local(local) if local!=source) {
        return Err(human_sources::unavailable());
    }
    Ok(source)
}

/// Re-prove, immediately before a session effect commits, that the caller's
/// registered context is still live and, for an OIDC proof, that its exact
/// admitted session is still registered. A logout landing after the handler's
/// checks therefore rolls the effect back instead of committing it.
pub(super) fn session_still_authorized(
    state: &GatewayState,
    proof: &VerifiedHuman,
    context: &RegisteredContext,
) -> anyhow::Result<()> {
    #[cfg(test)]
    if let Some(hook) = state
        .human
        .before_session_commit
        .lock()
        .ok()
        .and_then(|mut hook| hook.take())
    {
        hook();
    }
    context
        .ensure_valid()
        .map_err(|_| IdentityFailureV1::ContextRevoked)?;
    // Linearization point: the registry is re-checked immediately before
    // COMMIT. A logout that removes the session after this check, while the
    // COMMIT itself runs, does not undo this one committed operation; it closes
    // every later one.
    if let HumanProofSource::Oidc(session) = &proof.source
        && !state
            .oidc
            .as_ref()
            .is_some_and(|oidc| oidc.owned_session_admitted(session))
    {
        return Err(OidcSessionClosed.into());
    }
    Ok(())
}

pub(super) fn selected_context(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
) -> ApiResult<(Arc<RegisteredContext>, TenantState, AuthorizedScopeV1)> {
    selected_context_with_wait(state, proof, headers, false)
}
pub(super) fn selected_context_for_writer(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
) -> ApiResult<(Arc<RegisteredContext>, TenantState, AuthorizedScopeV1)> {
    selected_context_with_wait(state, proof, headers, true)
}
fn selected_context_with_wait(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    wait_for_busy: bool,
) -> ApiResult<(Arc<RegisteredContext>, TenantState, AuthorizedScopeV1)> {
    let (context, tenant) = registered_context(state, proof, headers)?;
    let binding = &context.binding;
    let mut scope = if let Some(owned) = &state.owned_human {
        let source = owned_context_source(state, proof, &tenant)?;
        owned.authorize_tenant(
            source,
            &tenant.store,
            &proof.credential.principal,
            &binding.membership_id,
            binding.membership_revision,
            binding.mode,
            wait_for_busy,
        )?
    } else {
        tenant
            .store
            .sqlite_api()?
            .authorize_human_context(
                &proof.credential.principal,
                &binding.membership_id,
                binding.membership_revision,
                binding.mode,
            )
            .map_err(store_failure)?
    };
    if let Some(ceiling) = proof.ceiling() {
        scope = scope
            .restrict_capabilities(ceiling.clone())
            .map_err(|error| store_failure(error.into()))?;
    }
    if binding.authentication_method != proof.method()
        || binding.mapping_revision != proof.mapping_revision()
    {
        return Err(context_failure("context_revoked"));
    }
    if scope.authorization_revision() != binding.authorization_revision {
        return Err(context_failure("context_revoked"));
    }
    if scope.organization_scope() != binding.organization_scope {
        return Err(context_failure("context_revoked"));
    }
    context.ensure_valid().map_err(state_failure)?;
    Ok((context, tenant, scope))
}

#[derive(Clone, Copy)]
enum HumanWork {
    Read,
    Write,
    Stop,
}

impl HumanWork {
    fn wait_for_busy(self) -> bool {
        !matches!(self, Self::Read)
    }

    fn lane(self) -> store_io::Lane {
        match self {
            Self::Read | Self::Write => store_io::Lane::Read,
            Self::Stop => store_io::Lane::SessionStop,
        }
    }
}

async fn run_human<T, F>(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: Option<&HeaderMap>,
    operation: F,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(GatewayState, VerifiedHuman) -> ApiResult<T> + Send + 'static,
{
    run_human_work(state, proof, headers, HumanWork::Read, operation).await
}

async fn run_human_writer<T, F>(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: Option<&HeaderMap>,
    operation: F,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(GatewayState, VerifiedHuman) -> ApiResult<T> + Send + 'static,
{
    run_human_work(state, proof, headers, HumanWork::Write, operation).await
}

async fn run_human_work<T, F>(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: Option<&HeaderMap>,
    work: HumanWork,
    operation: F,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(GatewayState, VerifiedHuman) -> ApiResult<T> + Send + 'static,
{
    let usage = state
        .owned_human
        .as_ref()
        .map(|owned| owned.admit())
        .transpose()?;
    // Header/context lookup is memory-only. It cannot select an arbitrary
    // tenant: the registry binds this selection to the authenticated proof.
    let mut scope = store_io::Scope::default();
    if let HumanProofSource::Local(source) = proof.source {
        scope.hold(&state.tenants[source], work.lane(), true)?;
    }
    if let Some(headers) = headers {
        scope.hold(
            &registered_context(state, proof, headers)?.1,
            work.lane(),
            true,
        )?;
    }
    let state = state.scoped(Arc::new(scope));
    let proof = proof.clone();
    store_io::run(Arc::clone(&state.io), None, work.lane(), true, move || {
        let _usage = usage;
        reauthenticate_with_wait(&state, &proof, work.wait_for_busy())?;
        operation(state, proof)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RegistryQuery {
    limit: Option<usize>,
    cursor: Option<String>,
    q: Option<RegistrySearch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DataWorkspaceFilterQuery {
    #[serde(default)]
    data_workspace_id: Option<String>,
}

pub(super) fn parse_optional_data_workspace_query(
    uri: &axum::http::Uri,
) -> ApiResult<Option<uuid::Uuid>> {
    let Some(raw_q) = uri.query() else {
        return Ok(None);
    };
    if raw_q.is_empty() {
        return Err(invalid_request());
    }
    let parsed: DataWorkspaceFilterQuery =
        serde_urlencoded::from_str(raw_q).map_err(|_| invalid_request())?;
    let Some(raw_id) = parsed.data_workspace_id else {
        return Err(invalid_request());
    };
    uuid::Uuid::parse_str(&raw_id)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == raw_id)
        .map(Some)
        .ok_or_else(invalid_request)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<usize>,
    view: Option<HumanReadViewV1>,
    resource_kind: Option<ResourceKindV1>,
    resource_id: Option<String>,
    #[serde(default)]
    data_workspace_id: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Traversal {
    Resources,
    Events,
    Export,
    Stream,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
struct QueryKey {
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<RegistrySearch>,
    traversal: Traversal,
    limit: usize,
    view: HumanReadViewV1,
    resource: Option<ResourceRefV1>,
}
impl PageQuery {
    fn has_event_detail_filters(&self) -> bool {
        self.cursor.is_some()
            || self.resource_id.is_some()
            || self.resource_kind.is_some()
            || self.data_workspace_id.is_some()
    }

    fn parsed_data_workspace_id(&self) -> ApiResult<Option<uuid::Uuid>> {
        match self.data_workspace_id.as_deref() {
            None => Ok(None),
            Some(raw) => uuid::Uuid::parse_str(raw)
                .ok()
                .filter(|id| !id.is_nil() && id.to_string() == raw)
                .map(Some)
                .ok_or_else(invalid_request),
        }
    }

    fn key(&self, traversal: Traversal) -> ApiResult<QueryKey> {
        let limit = self.limit.unwrap_or(25);
        if !(1..=HUMAN_MAX_PAGE_ITEMS).contains(&limit) {
            return Err(invalid_request());
        }
        let resource = match (&self.resource_kind, &self.resource_id) {
            (None, None) => None,
            (Some(kind), Some(id)) => {
                let resource = ResourceRefV1 {
                    kind: *kind,
                    resource_id: id.clone(),
                };
                resource.validate().map_err(|_| invalid_request())?;
                Some(resource)
            }
            _ => return Err(invalid_request()),
        };
        if traversal == Traversal::Resources && (resource.is_some() || self.view.is_some()) {
            return Err(invalid_request());
        }
        Ok(QueryKey {
            q: None,
            traversal,
            limit,
            view: self.view.unwrap_or(HumanReadViewV1::Metadata),
            resource,
        })
    }
}
fn advance_budget(
    context: &RegisteredContext,
    state: CursorState,
    bytes: usize,
) -> ApiResult<CursorState> {
    context.advance(state, bytes).map_err(|error| {
        if error == StateFailure::Capacity {
            failure(
                StatusCode::TOO_MANY_REQUESTS,
                "capacity_exhausted",
                "The traversal page, byte or lifetime limit has been reached.",
                "select_context",
            )
        } else {
            state_failure(error)
        }
    })
}
fn envelope<T>(
    context: &RegisteredContext,
    page: HumanStorePageV1<T>,
    view: Option<HumanReadViewV1>,
    export: bool,
) -> HumanPageV1<T> {
    HumanPageV1 {
        version: 1,
        context_id: context.id.clone(),
        authorization_version: context.authorization_version.clone(),
        items: page.items,
        next_cursor: None,
        has_more: page.has_more,
        coverage: "authorized_selection".into(),
        read_receipt: page.receipt,
        view,
        selection_complete: export.then_some(!page.has_more),
        archived_through_seq: None,
        count_scope: None,
        evaluated_at: page.evaluated_at,
    }
}
fn finish_page<T: Serialize>(
    context: &RegisteredContext,
    query: &QueryKey,
    cursor: CursorState,
    mut page: HumanPageV1<T>,
) -> ApiResult<Json<HumanPageV1<T>>> {
    // The placeholder has exactly the fixed hex-token size and is never
    // published. Count the complete envelope before authenticating its budget.
    if page.has_more {
        page.next_cursor = Some("0".repeat(CURSOR_HEX_BYTES));
    }
    let size = serde_json::to_vec(&page)
        .map_err(|_| invalid_request())?
        .len();
    if size > HUMAN_MAX_PAGE_BYTES {
        return Err(invalid_request());
    }
    let cursor = advance_budget(context, cursor, size)?;
    context.ensure_valid().map_err(state_failure)?;
    if page.has_more {
        page.next_cursor = Some(context.seal(query, &cursor).map_err(state_failure)?);
    }
    if serde_json::to_vec(&page)
        .map_err(|_| invalid_request())?
        .len()
        > HUMAN_MAX_PAGE_BYTES
    {
        return Err(invalid_request());
    }
    Ok(Json(page))
}

/// Upper bound of one retained launch-preparation intent. It names an opaque
/// target, its revision, an operation id and a deadline; it carries no argv,
/// host path, credential or free provider choice.
pub(super) const SESSION_PREPARE_BODY_MAX_BYTES: usize = 4_096;

async fn session_prepare_body(
    request: Request,
) -> ApiResult<crate::control::session_control::SessionLaunchPrepareRequestV1> {
    let (_, request) =
        delegated_change_body::<crate::control::session_control::SessionLaunchPrepareRequestV1>(
            request,
            SESSION_PREPARE_BODY_MAX_BYTES,
            invalid_session_prepare_request,
        )
        .await?;
    request.validate().map_err(|_| {
        if request.conversation.as_ref().is_some_and(|choice| choice.validate().is_err()) {
            conversation_negotiation_failure(
                &crate::audit::conversation_capability::ConversationNegotiationError::SelectionMismatch,
            )
        } else {
            invalid_session_prepare_request()
        }
    })?;
    Ok(request)
}

/// The launch initiator of a proof: an admitted OIDC session names itself by
/// its authentication id and generation, and a preparation made from it never
/// outlives the earlier of its context expiry and its session deadline. A
/// local proof names no session and keeps the caller's deadline.
fn launch_initiator(
    proof: &VerifiedHuman,
    context: Option<&RegisteredContext>,
) -> ApiResult<crate::audit::session_prepare::LaunchInitiator> {
    let HumanProofSource::Oidc(session) = &proof.source else {
        return Ok(crate::audit::session_prepare::LaunchInitiator::LOCAL);
    };
    let authentication_id = uuid::Uuid::parse_str(&session.authentication_id)
        .map_err(|_| invalid_session_prepare_request())?;
    let deadline = chrono::DateTime::from_timestamp(session.expires_at, 0)
        .ok_or_else(invalid_session_prepare_request)?;
    let not_after = match context {
        Some(context) => {
            let context = chrono::DateTime::parse_from_rfc3339(&context.expires_at)
                .map_err(|_| invalid_session_prepare_request())?
                .with_timezone(&chrono::Utc);
            Some(deadline.min(context))
        }
        None => None,
    };
    Ok(crate::audit::session_prepare::LaunchInitiator {
        oidc_session: Some(crate::control::session_control::OidcInitiatorSessionV1 {
            authentication_id,
            generation: session.generation,
        }),
        not_after,
    })
}

/// `POST /api/v1/human/owned/sessions/prepare`: retain one nominative launch
/// preparation on the caller's own owned source. The personal launch context is
/// revalidated inside the transaction; the mandatory audit receipt and the
/// preparation row commit together before the receipt is returned. Prepare
/// creates no grant, reservation or start claim. An exact replay returns the
/// original receipt to a still-authorized caller; a divergent intent under the
/// same operation is a conflict; revocation closes it.
pub(super) async fn session_launch_prepare(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<crate::control::session_control::SessionPrepareReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(super::human_sources::unavailable());
    }
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let headers = parts.headers.clone();
    let prepare = session_prepare_body(Request::from_parts(parts, body)).await?;
    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&headers), move |state, proof| {
        let (context, tenant, scope) = selected_context_for_writer(&state, &proof, &selected)?;
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(super::human_sources::unavailable)?;
        // A local proof keeps its own source; an admitted OIDC proof uses the
        // registered context's tenant, already matched to this proof.
        let source = owned_context_source(&state, &proof, &tenant)?;
        let initiator = launch_initiator(&proof, Some(context.as_ref()))?;
        let receipt =
            owned.session_launch_prepare(source, store, &scope, &prepare, &initiator, &|| {
                session_still_authorized(&state, &proof, &context)
            })?;
        Ok(Json(receipt))
    })
    .await
}

/// Upper bound of one session-launch commit. It names the launch operation, the
/// opaque target and revision, and the consumed preparation by reference and
/// exact fingerprint; it carries no argv, host path, image, credential or free
/// provider choice.
pub(super) const SESSION_LAUNCH_BODY_MAX_BYTES: usize = 4_096;

async fn session_launch_body(
    request: Request,
) -> ApiResult<crate::control::session_control::SessionLaunchRequestV1> {
    let (_, request) =
        delegated_change_body::<crate::control::session_control::SessionLaunchRequestV1>(
            request,
            SESSION_LAUNCH_BODY_MAX_BYTES,
            invalid_session_launch_request,
        )
        .await?;
    request
        .validate()
        .map_err(|_| invalid_session_launch_request())?;
    Ok(request)
}

/// `POST /api/v1/human/owned/sessions/launch`: commit one retained preparation as
/// a real nominative session launch on the caller's own owned source. The personal
/// launch context is revalidated inside the identity-authority transaction; the
/// mandatory launch audit, the nominative session grant and the retained
/// conversation binding commit together before the receipt is returned. An exact
/// replay returns the original receipt to a still-authorized caller; a divergent
/// intent under the same operation, a consumed preparation or a changed target is
/// a conflict; revocation closes it. The supervised worker admission and the
/// runtime-observed start remain the broker's separate effect.
pub(super) async fn session_launch(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<crate::control::session_control::SessionLaunchReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(super::human_sources::unavailable());
    }
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let headers = parts.headers.clone();
    let launch = session_launch_body(Request::from_parts(parts, body)).await?;
    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&headers), move |state, proof| {
        let (context, tenant, scope) = selected_context_for_writer(&state, &proof, &selected)?;
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(super::human_sources::unavailable)?;
        // A local proof keeps its own source; an admitted OIDC proof uses the
        // registered context's tenant, already matched to this proof.
        let source = owned_context_source(&state, &proof, &tenant)?;
        let initiator = launch_initiator(&proof, None)?;
        let receipt = owned.session_launch(source, store, &scope, &launch, &initiator, &|| {
            session_still_authorized(&state, &proof, &context)
        })?;
        Ok(Json(receipt))
    })
    .await
}

/// `GET /api/v1/human/owned/sessions/preparations/{operation_id}`: read one
/// retained preparation receipt for a still-authorized caller. Revocation of
/// the identity, membership or context closes the read.
pub(super) async fn session_preparation(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> ApiResult<Json<crate::control::session_control::SessionPrepareReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(super::human_sources::unavailable());
    }
    let Path(operation_id) = path.map_err(|_| invalid_session_prepare_request())?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&headers), move |state, proof| {
        let (_, tenant, scope) = selected_context(&state, &proof, &selected)?;
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(super::human_sources::unavailable)?;
        // A local proof keeps its own source; an admitted OIDC proof uses the
        // registered context's tenant, already matched to this proof.
        let source = owned_context_source(&state, &proof, &tenant)?;
        let initiator = launch_initiator(&proof, None)?;
        let receipt =
            owned.session_preparation(source, store, &scope, &operation_id, &initiator)?;
        Ok(Json(receipt))
    })
    .await
}

/// Upper bound of one short-instruction body. It names the session, the pinned
/// input epoch, the operation id and the instruction; it carries no argv, host
/// path, credential or provider choice. The body is tenant business data.
// One decoded byte can occupy six JSON bytes as a Unicode escape. Reserve
// bounded room for the named envelope while enforcing the text limit after decoding.
pub(super) const SESSION_MESSAGE_BODY_MAX_BYTES: usize =
    6 * crate::control::session_control::SESSION_MESSAGE_MAX_CONTENT_BYTES + 1024;

async fn session_message_body(
    request: Request,
) -> ApiResult<crate::control::session_control::SessionMessageRequestV1> {
    let (_, request) =
        delegated_change_body::<crate::control::session_control::SessionMessageRequestV1>(
            request,
            SESSION_MESSAGE_BODY_MAX_BYTES,
            invalid_session_message_request,
        )
        .await?;
    request
        .validate()
        .map_err(|_| invalid_session_message_request())?;
    Ok(request)
}

/// `POST /api/v1/human/owned/sessions/messages`: durably enqueue one short
/// instruction to an existing session on the caller's own owned source. The
/// personal SendSessionMessage context and the session's owner ACL are
/// revalidated inside the transaction; the mandatory audit receipt and the
/// message row commit together before the receipt is returned. The body is
/// never duplicated into the audit. An exact replay returns the retained result
/// to a still-authorized caller; divergent content is a conflict; STOP, expiry,
/// a changed binding or revocation closes it. Emission on the resolved channel
/// remains the trusted control's separate effect.
pub(super) async fn session_message_send(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<crate::control::session_control::SessionMessageReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(super::human_sources::unavailable());
    }
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let headers = parts.headers.clone();
    let message = session_message_body(Request::from_parts(parts, body)).await?;
    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&headers), move |state, proof| {
        let (context, tenant, scope) = selected_context_for_writer(&state, &proof, &selected)?;
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(super::human_sources::unavailable)?;
        let source = owned_context_source(&state, &proof, &tenant)?;
        let sender = launch_initiator(&proof, None)?.oidc_session;
        // The caller already proved this possibly opaque bearer. The Store
        // checks its remaining dictionary only after authorizing the session.
        if super::oidc::human_bearer(&selected)
            .is_some_and(|presented| message.content.contains(presented))
            || !state.redactor.preserves_session_message(&message.content)
        {
            return Err(session_message_failure(
                crate::audit::session_message::SessionMessageFailureV1::ContentRequiresRedaction
                    .into(),
            ));
        }
        let receipt =
            owned.session_message_send(source, store, &scope, &message, sender, &|| {
                session_still_authorized(&state, &proof, &context)
            })?;
        Ok(Json(receipt))
    })
    .await
}

/// `GET /api/v1/human/owned/sessions/messages/{operation_id}`: read one retained
/// message receipt (metadata and delivery status only, never the body) for a
/// still-authorized owner. Revocation closes the read.
pub(super) async fn session_message_receipt(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> ApiResult<Json<crate::control::session_control::SessionMessageReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(super::human_sources::unavailable());
    }
    let Path(operation_id) = path.map_err(|_| invalid_session_message_request())?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&headers), move |state, proof| {
        let (_, tenant, scope) = selected_context(&state, &proof, &selected)?;
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(super::human_sources::unavailable)?;
        let source = owned_context_source(&state, &proof, &tenant)?;
        let receipt = owned.session_message_receipt(source, store, &scope, &operation_id)?;
        Ok(Json(receipt))
    })
    .await
}

/// Read the current destination for the still-authorized owner of a session.
async fn session_conversation(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> ApiResult<Json<crate::control::session_control::SessionConversationViewV1>> {
    if state.owned_human.is_none() {
        return Err(super::human_sources::unavailable());
    }
    let Path(session_id) = path.map_err(|_| invalid_request())?;
    if uri.query().is_some()
        || uri
            .path()
            .strip_suffix("/conversation")
            .and_then(|prefix| prefix.rsplit('/').next())
            != Some(session_id.as_str())
    {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&headers), move |state, proof| {
        let (_, tenant, scope) = selected_context(&state, &proof, &selected)?;
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(super::human_sources::unavailable)?;
        let source = owned_context_source(&state, &proof, &tenant)?;
        Ok(Json(owned.session_conversation(
            source,
            store,
            &scope,
            &session_id,
        )?))
    })
    .await
}

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route(IDENTITY_ROUTE, get(identity))
        .route(
            SESSION_PREPARE_ROUTE,
            post(session_launch_prepare).layer(axum::extract::DefaultBodyLimit::max(
                SESSION_PREPARE_BODY_MAX_BYTES,
            )),
        )
        .route(
            SESSION_LAUNCH_ROUTE,
            post(session_launch).layer(axum::extract::DefaultBodyLimit::max(
                SESSION_LAUNCH_BODY_MAX_BYTES,
            )),
        )
        .route(SESSION_PREPARATION_ROUTE, get(session_preparation))
        .route(SESSION_TARGETS_ROUTE, get(session_targets::list))
        .route(
            "/human/owned/sessions/messages",
            post(session_message_send).layer(axum::extract::DefaultBodyLimit::max(
                SESSION_MESSAGE_BODY_MAX_BYTES,
            )),
        )
        .route(
            "/human/owned/sessions/messages/{operation_id}",
            get(session_message_receipt),
        )
        .route(
            "/human/owned/sessions/{session_id}/conversation",
            get(session_conversation),
        )
        .route(
            "/human/owned/sessions/{session_id}/stop",
            post(owned_session_actions::session_stop).layer(axum::extract::DefaultBodyLimit::max(
                owned_session_actions::SESSION_STOP_BODY_MAX_BYTES,
            )),
        )
        .route(
            "/human/owned/admin/workers/{id}/settle",
            post(admin::owned_operator_settle).layer(axum::extract::DefaultBodyLimit::max(
                admin::OPERATOR_SETTLE_BODY_MAX_BYTES,
            )),
        )
        .route("/human/brokers", get(brokers::brokers))
        .route("/human/owned/brokers", get(brokers_owned::brokers))
        .merge(ephemeral_sandboxes::routes())
        .merge(persistent_workspaces::routes())
        .route("/human/workers", get(workers::workers))
        .route(
            "/human/federation/workers",
            get(workers::federation_workers),
        )
        .route("/human/summary", get(summary::summary))
        .route("/human/admin/quota", get(admin::quota))
        .route("/human/admin/usage", get(admin::usage))
        .route("/human/admin/memberships", get(admin::memberships))
        .route(
            "/human/admin/grants",
            get(admin::grant).post(admin::change_grant).layer(
                axum::extract::DefaultBodyLimit::max(GRANT_CHANGE_BODY_MAX_BYTES),
            ),
        )
        .route(
            "/human/admin/memberships/{membership_id}",
            post(admin::change_membership),
        )
        .route(
            "/human/owned/admin/memberships/{membership_id}",
            post(admin::change_owned_membership),
        )
        .route("/human/owned/admin/grants", post(admin::change_owned_grant))
        .route("/human/admin/configuration", get(admin::configuration))
        .route("/human/admin/integrity", get(admin::integrity))
        .route(RESOURCES_ROUTE, get(resources))
        .route("/human/events", get(events))
        .route("/human/events/recent", get(recent::recent))
        .route(JOURNAL_TRENDS_ROUTE, get(trends::trends))
        .route(GUARD_TELEMETRY_ROUTE, get(guard_telemetry::guard_telemetry))
        .route(APPROVALS_ROUTE, get(guard_telemetry::approvals_list))
        .route(
            APPROVAL_DECIDE_ROUTE,
            post(guard_telemetry::approval_decide).layer(axum::extract::DefaultBodyLimit::max(
                guard_telemetry::APPROVAL_DECIDE_BODY_MAX_BYTES,
            )),
        )
        .route(
            EGRESS_POLICIES_ROUTE,
            get(guard_telemetry::egress_policies_list),
        )
        .route(
            EGRESS_ATTEMPTS_ROUTE,
            get(guard_telemetry::egress_attempts_list),
        )
        .route(
            EGRESS_ATTEMPT_KEEP_DENIED_ROUTE,
            post(guard_telemetry::egress_attempt_keep_denied).layer(
                axum::extract::DefaultBodyLimit::max(
                    guard_telemetry::APPROVAL_DECIDE_BODY_MAX_BYTES,
                ),
            ),
        )
        .route(
            EGRESS_GRANTS_ROUTE,
            get(guard_telemetry::egress_grants_list),
        )
        .route(
            EGRESS_COVERAGE_ROUTE,
            get(guard_telemetry::egress_coverage_get),
        )
        .route(
            EGRESS_SUMMARY_ROUTE,
            get(guard_telemetry::egress_summary_get),
        )
        .route(
            EGRESS_SIMULATE_ROUTE,
            post(guard_telemetry::egress_simulate_post).layer(
                axum::extract::DefaultBodyLimit::max(
                    guard_telemetry::EGRESS_SIMULATE_BODY_MAX_BYTES,
                ),
            ),
        )
        .route(
            policy_tools::CAPABILITIES_ROUTE,
            get(policy_tools::capabilities),
        )
        .route(
            policy_tools::POLICY_SIMULATE_ROUTE,
            post(policy_tools::simulate).layer(axum::extract::DefaultBodyLimit::max(
                policy_tools::POLICY_TOOL_BODY_MAX_BYTES,
            )),
        )
        .route(
            policy_tools::POLICY_EXPLAIN_ROUTE,
            post(policy_tools::explain).layer(axum::extract::DefaultBodyLimit::max(
                policy_tools::POLICY_TOOL_BODY_MAX_BYTES,
            )),
        )
        .route("/human/events/{id}", get(event))
        .route("/human/export", get(export))
        .route("/human/stream", get(stream))
}
async fn identity(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanIdentityV1>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    run_human(&state, &proof, None, |state, proof| {
        identity_sync(proof, State(state))
    })
    .await
}
fn identity_sync(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
) -> ApiResult<Json<HumanIdentityV1>> {
    let mut contexts = Vec::new();
    let mut contexts_complete = true;
    let mut capacity_exhausted = false;
    let mut display_name = None;
    let principal_key = proof.credential.principal.key().map_err(store_failure)?;
    let mut remaining = proof
        .credential
        .expires_at
        .as_ref()
        .map(|expiry| {
            chrono::DateTime::parse_from_rfc3339(expiry).map(|expiry| {
                expiry
                    .with_timezone(&chrono::Utc)
                    .signed_duration_since(chrono::Utc::now())
                    .to_std()
                    .unwrap_or(Duration::ZERO)
            })
        })
        .transpose()
        .map_err(|_| invalid_request())?
        .unwrap_or(CONTEXT_TTL)
        .min(CONTEXT_TTL);
    if let HumanProofSource::Oidc(oidc) = &proof.source {
        remaining = remaining.min(oidc.deadline.saturating_duration_since(Instant::now()));
    }
    let oidc_tenants = match (&state.owned_human, &proof.source) {
        (Some(_), HumanProofSource::Oidc(session)) => Some(
            state
                .oidc
                .as_ref()
                .ok_or_else(human_sources::unavailable)?
                .owned_identity_candidates(session)?,
        ),
        _ => None,
    };
    let mut oidc_generations = Vec::new();
    for (index, tenant) in state.tenants.iter().enumerate() {
        if state.owned_human.is_some()
            && (matches!(proof.source,HumanProofSource::Local(source) if source!=index)
                || oidc_tenants
                    .as_ref()
                    .is_some_and(|tenants| !tenants.contains(&tenant.tenant_id)))
        {
            contexts_complete = false;
            continue;
        }
        let snapshot = if let Some(owned) = &state.owned_human {
            if oidc_tenants.is_some() {
                let generation = owned
                    .discovery_generation(index)
                    .ok_or_else(human_sources::unavailable)?;
                oidc_generations.push((index, generation));
            }
            // Preserve typed API status/code/retry action from the real own
            // source, especially cumulative audit-budget refusals.
            state
                .io_scope
                .with_tenant_store(tenant, store_io::Lane::Read, true, |store| {
                    owned.profile_tenant(index, store, &proof.credential.principal, &proof.redactor)
                })??
        } else {
            let snapshot = match state.io_scope.with_store(
                tenant,
                store_io::Lane::Read,
                true,
                |store| store.human_profile(&proof.credential.principal, &proof.redactor),
            ) {
                Ok(snapshot) => snapshot,
                Err(error) if matches!(proof.source, HumanProofSource::Local(source) if source == index) =>
                {
                    return Err(error);
                }
                Err(_) => {
                    contexts_complete = false;
                    continue;
                }
            };
            match snapshot {
                Ok(snapshot) => snapshot,
                Err(error) if matches!(&proof.source, HumanProofSource::Local(source) if index == *source) =>
                {
                    return Err(store_failure(error));
                }
                Err(_) => {
                    // Do not reconcile an unreadable profile as an empty one: its
                    // existing contexts remain unknown and are revalidated against
                    // their own store before any use.
                    contexts_complete = false;
                    continue;
                }
            }
        };
        state
            .human
            .contexts
            .reconcile(
                &proof.digest,
                &principal_key,
                proof.credential.revision,
                &tenant.tenant_id,
                snapshot.authorization_revision,
                &snapshot.memberships,
            )
            .map_err(state_failure)?;
        let Some(account) = snapshot.account else {
            continue;
        };
        if matches!(proof.source, HumanProofSource::Local(source) if index == source)
            || matches!(proof.source, HumanProofSource::Oidc(_)) && display_name.is_none()
        {
            display_name = Some(account.display_name);
        }
        let revision = snapshot
            .authorization_revision
            .ok_or_else(|| context_failure("context_revoked"))?;
        #[cfg(feature = "mysql-storage")]
        let is_owned_mysql = state.owned_human.is_some() && tenant.store.mysql().is_some();
        #[cfg(not(feature = "mysql-storage"))]
        let is_owned_mysql = false;
        let facts = OperationFactsV1 {
            native_event_content: snapshot.native_event_content,
            owned_profile: state.owned_human.is_some(),
            human_rights_marker: snapshot.human_rights_marker || is_owned_mysql,
        };
        for mut member in snapshot.memberships {
            if let Some(ceiling) = proof.ceiling() {
                member.capabilities = member.capabilities.intersection(ceiling).copied().collect();
            }
            if member.capabilities.is_empty() {
                continue;
            }
            let mut modes = vec![ContextModeV1::Personal];
            if member
                .capabilities
                .iter()
                .any(|cap| cap.opens_administration_context())
            {
                modes.push(ContextModeV1::Administration);
            }
            for mode in modes {
                if contexts.len() >= MAX_OWNER_CONTEXTS {
                    return Err(failure(
                        StatusCode::TOO_MANY_REQUESTS,
                        "capacity_exhausted",
                        "The authorized context list exceeds its bound.",
                        "contact_operator",
                    ));
                }
                let binding = ContextBinding {
                    digest: proof.digest,
                    principal_key: principal_key.clone(),
                    credential_id: proof.credential.credential_id.clone(),
                    credential_revision: proof.credential.revision,
                    authentication_method: proof.method().into(),
                    mapping_revision: proof.mapping_revision(),
                    tenant_id: tenant.tenant_id.clone(),
                    organization_scope: member.organization_scope.clone(),
                    membership_id: member.membership_id.clone(),
                    mode,
                    membership_revision: member.revision,
                    authorization_revision: revision,
                };
                let expires = chrono::Utc::now()
                    + chrono::Duration::from_std(remaining).map_err(|_| invalid_request())?;
                let context =
                    match state
                        .human
                        .contexts
                        .obtain(binding, remaining, expires.to_rfc3339())
                    {
                        Ok(context) => context,
                        Err(StateFailure::Capacity) => {
                            contexts_complete = false;
                            capacity_exhausted = true;
                            continue;
                        }
                        Err(error) => return Err(state_failure(error)),
                    };
                let capabilities: Vec<HumanCapabilityV1> = member
                    .capabilities
                    .iter()
                    .copied()
                    .filter(|cap| mode == ContextModeV1::Administration || !cap.is_administration())
                    .collect();
                let mut operations = context_operations(
                    mode,
                    &capabilities.iter().copied().collect(),
                    &member.capabilities,
                    facts,
                );
                #[cfg(feature = "mysql-storage")]
                if state.owned_human.is_some() && tenant.store.mysql().is_some() {
                    // Only the routes backed by real verified MySQL projections
                    // and audited `control.identity.access` receipts are
                    // advertised on owned MySQL tenants; SQLite-only families
                    // stay explicitly ProfileUnavailable (never faked).
                    for entry in &mut operations {
                        if !matches!(
                            entry.operation,
                            HumanOperationV1::ResourcesRead
                                | HumanOperationV1::EventsReadMetadata
                                | HumanOperationV1::SummaryRead
                                | HumanOperationV1::ConfigurationRead
                                | HumanOperationV1::QuotaRead
                        ) && entry.availability == OperationAvailabilityV1::Available
                        {
                            entry.availability = OperationAvailabilityV1::ProfileUnavailable;
                        }
                    }
                }
                if oidc_tenants.is_some() {
                    // Only the routes admitted by owned_oidc_route serve an
                    // OIDC proof; every other operation stays unavailable.
                    for entry in &mut operations {
                        if !matches!(
                            entry.operation,
                            HumanOperationV1::ResourcesRead
                                | HumanOperationV1::EventsReadMetadata
                                | HumanOperationV1::EventsReadContent
                                | HumanOperationV1::EventsExport
                                | HumanOperationV1::EventsStream
                                | HumanOperationV1::JournalTrendsRead
                                | HumanOperationV1::SummaryRead
                                | HumanOperationV1::WorkersRead
                                | HumanOperationV1::BrokersRead
                                | HumanOperationV1::QuotaRead
                                | HumanOperationV1::UsageRead
                                | HumanOperationV1::MembershipsRead
                                | HumanOperationV1::ConfigurationRead
                                | HumanOperationV1::LaunchApprove
                                | HumanOperationV1::SessionLaunchPrepare
                                | HumanOperationV1::SessionLaunch
                                | HumanOperationV1::SessionMessageSend
                                | HumanOperationV1::EgressPoliciesRead
                                | HumanOperationV1::EgressAttemptsRead
                                | HumanOperationV1::EgressGrantsRead
                                | HumanOperationV1::EgressCoverageRead
                                | HumanOperationV1::EgressSummaryRead
                                | HumanOperationV1::EgressGrantApprove
                                | HumanOperationV1::EgressGrantRevoke
                        ) && entry.availability == OperationAvailabilityV1::Available
                        {
                            entry.availability = OperationAvailabilityV1::ProfileUnavailable;
                        }
                    }
                }
                contexts.push(HumanContextV1 {
                    id: context.id.clone(),
                    tenant_id: tenant.tenant_id.clone(),
                    tenant_display_name: Some(format_tenant_display_name(&tenant.tenant_id)),
                    organization_scope: member.organization_scope.clone(),
                    mode,
                    capabilities,
                    membership_revision: member.revision.to_string(),
                    authorization_version: context.authorization_version.clone(),
                    expires_at: context.expires_at.clone(),
                    operations,
                });
            }
        }
    }
    if oidc_tenants.is_some()
        && !capacity_exhausted
        && display_name.is_some()
        && contexts.is_empty()
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "membership_required",
            "The verified account has no approved membership and mapped capability.",
            "contact_operator",
        ));
    }
    if oidc_tenants.is_none() {
        reauthenticate(&state, &proof)?;
    }
    let read_profiles = state.owned_human.as_ref().map(|_| {
        let sqlite_available = match &proof.source {
            HumanProofSource::Local(index) => state
                .tenants
                .get(*index)
                .is_some_and(|tenant| tenant.store.sqlite().is_ok()),
            HumanProofSource::Oidc(_) => contexts.iter().any(|ctx| {
                state.tenants.iter().any(|tenant| {
                    tenant.tenant_id == ctx.tenant_id && tenant.store.sqlite().is_ok()
                })
            }),
        };
        if !sqlite_available {
            HumanReadProfilesV1 {
                broker_registry: HumanBrokerRegistryReadProfileV1::Unavailable,
                worker_registry: HumanWorkerRegistryReadProfileV1::Unavailable,
            }
        } else {
            HumanReadProfilesV1 {
                broker_registry: HumanBrokerRegistryReadProfileV1::OwnedV1,
                worker_registry: HumanWorkerRegistryReadProfileV1::OwnedV1,
            }
        }
    });
    let identity = HumanIdentityV1 {
        version: 1,
        principal: proof.credential.principal.clone(),
        display_name: display_name.ok_or_else(|| {
            if !contexts_complete {
                return failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "audit_unavailable",
                    "The required identity or audit store is unavailable.",
                    "contact_operator",
                );
            }
            failure(
                StatusCode::UNAUTHORIZED,
                "identity_revoked",
                "The authenticated account is unavailable.",
                "authenticate",
            )
        })?,
        authentication: HumanAuthenticationV1 {
            method: proof.method().into(),
            credential_id: proof.credential.credential_id.clone(),
            expires_at: proof.credential.expires_at.clone(),
        },
        contexts_complete,
        contexts,
        read_profiles,
    };
    if capacity_exhausted && identity.contexts.is_empty() {
        return Err(state_failure(StateFailure::Capacity));
    }
    let value = proof
        .redactor
        .value(&serde_json::to_value(identity).map_err(|_| invalid_request())?);
    if serde_json::to_vec(&value)
        .map_err(|_| invalid_request())?
        .len()
        > HUMAN_MAX_PAGE_BYTES
    {
        return Err(failure(
            StatusCode::TOO_MANY_REQUESTS,
            "capacity_exhausted",
            "The authorized identity projection exceeds its byte bound.",
            "contact_operator",
        ));
    }
    if let Some(owned) = &state.owned_human
        && oidc_tenants.is_some()
    {
        reauthenticate(&state, &proof)?;
        #[cfg(test)]
        if let Some(hook) = state
            .human
            .before_identity_generation_check
            .lock()
            .ok()
            .and_then(|mut hook| hook.take())
        {
            hook();
        }
        if oidc_generations
            .iter()
            .any(|(index, observed)| owned.discovery_generation(*index) != Some(*observed))
        {
            // The contexts just registered no longer describe the source.
            if let HumanProofSource::Oidc(session) = &proof.source {
                state.human.retire_oidc_contexts(session);
            }
            return Err(context_failure("context_revoked"));
        }
    }
    Ok(Json(
        serde_json::from_value(value).map_err(|_| invalid_request())?,
    ))
}
async fn resources(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<RegistryQuery>, QueryRejection>,
) -> ApiResult<Json<HumanPageV1<HumanResourceItemV1>>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        resources_sync(proof, State(state), headers, Ok(Query(query)))
    })
    .await
}
fn resources_sync(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<RegistryQuery>, QueryRejection>,
) -> ApiResult<Json<HumanPageV1<HumanResourceItemV1>>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
    let limit = query.limit.unwrap_or(25);
    if !(1..=HUMAN_MAX_PAGE_ITEMS).contains(&limit)
        || (query.q.is_some() && state.owned_human.is_none())
    {
        return Err(invalid_request());
    }
    let key = QueryKey {
        traversal: Traversal::Resources,
        limit,
        view: HumanReadViewV1::Metadata,
        resource: None,
        q: query.q,
    };
    let mut cursor = context
        .start(&key, query.cursor.as_deref())
        .map_err(state_failure)?;
    let page = if let Some(owned) = &state.owned_human {
        let source = owned_context_source(&state, &proof, &tenant)?;
        owned.resources_tenant(
            source,
            &tenant.store,
            &scope,
            &cursor.after_resource,
            RegistryWindow {
                limit,
                search: key.q.as_ref(),
            },
            &proof.redactor,
        )?
    } else {
        tenant
            .store
            .sqlite_api()?
            .human_resources(&scope, &cursor.after_resource, key.limit, &proof.redactor)
            .map_err(store_failure)?
    };
    let owned_oidc =
        state.owned_human.is_some() && matches!(proof.source, HumanProofSource::Oidc(_));
    if !owned_oidc {
        reauthenticate(&state, &proof)?;
    }
    cursor.after_resource = page.after_resource.clone();
    if state.owned_human.is_some() {
        selected_context(&state, &proof, &headers)?;
    }
    let mut page = envelope(&context, page, None, false);
    if key.q.is_some() {
        page.count_scope = Some("page".into());
    }
    let response = finish_page(&context, &key, cursor, page)?;
    if owned_oidc {
        reauthenticate(&state, &proof)?;
    }
    Ok(response)
}
async fn events(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> ApiResult<Json<HumanPageV1<HumanEventItemV1>>> {
    event_page(proof, state, headers, query, None, false).await
}
async fn export(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> ApiResult<Json<HumanPageV1<HumanEventItemV1>>> {
    event_page(proof, state, headers, query, None, true).await
}
/// The owned stream admits the metadata view only. A content (or unreadable)
/// stream query closes before authentication, context or any Store read.
pub(super) fn owned_stream_query(uri: &axum::http::Uri) -> bool {
    Query::<PageQuery>::try_from_uri(uri)
        .is_ok_and(|Query(query)| matches!(query.view, None | Some(HumanReadViewV1::Metadata)))
}
pub(super) fn owned_event_detail_query(uri: &axum::http::Uri) -> bool {
    Query::<PageQuery>::try_from_uri(uri)
        .is_ok_and(|Query(query)| !query.has_event_detail_filters())
}

async fn event(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path(id): Path<String>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> ApiResult<Json<HumanPageV1<HumanEventItemV1>>> {
    let valid_id = uuid::Uuid::parse_str(&id).is_ok_and(|uuid| {
        state.owned_human.is_none()
            || (uuid.to_string() == id && uri.path().rsplit('/').next() == Some(id.as_str()))
    });
    if !valid_id {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "The event is not available in this context.",
            "review_permissions",
        ));
    }
    event_page(proof, state, headers, query, Some(id), false).await
}
async fn event_page(
    proof: VerifiedHuman,
    state: GatewayState,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
    id: Option<String>,
    is_export: bool,
) -> ApiResult<Json<HumanPageV1<HumanEventItemV1>>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        event_page_sync(proof, state, headers, Ok(Query(query)), id, is_export)
    })
    .await
}
/// M54: scope event items to the OIDC data workspaces, like `/events/recent`.
fn scope_event_items(
    proof: &VerifiedHuman,
    requested: Option<uuid::Uuid>,
    items: &mut Vec<HumanEventItemV1>,
) -> ApiResult<()> {
    let Some(allowed) = proof.authorized_data_workspaces() else {
        return Ok(());
    };
    if requested.is_some_and(|id| !allowed.allows_workspace_id(id)) {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "You are not authorized to inspect events for this workspace.",
            "review_permissions",
        ));
    }
    let wanted = requested.map(|id| id.to_string());
    items.retain(|item| {
        let m = &item.metadata;
        allowed.allows_str(
            m.data_workspace_id.as_deref(),
            m.data_workspace_slug.as_deref(),
        ) && wanted
            .as_deref()
            .is_none_or(|id| m.data_workspace_id.as_deref() == Some(id))
    });
    Ok(())
}
fn event_page_sync(
    proof: VerifiedHuman,
    state: GatewayState,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
    id: Option<String>,
    is_export: bool,
) -> ApiResult<Json<HumanPageV1<HumanEventItemV1>>> {
    let Query(mut query) = query.map_err(|_| invalid_request())?;
    let requested_dws = query.parsed_data_workspace_id()?;
    let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
    scope_event_items(&proof, requested_dws, &mut Vec::new())?;
    if id.is_some() {
        if query.has_event_detail_filters() {
            return Err(invalid_request());
        }
        query.limit = Some(1);
    }
    let key = query.key(if is_export {
        Traversal::Export
    } else {
        Traversal::Events
    })?;
    if state.owned_human.is_some()
        && tenant.store.sqlite().is_err()
        && (is_export || key.view != HumanReadViewV1::Metadata)
    {
        return Err(super::human_sources::unavailable());
    }
    let mut cursor = context
        .start(&key, query.cursor.as_deref())
        .map_err(state_failure)?;
    let filter = HumanEventFilterV1 {
        view: key.view,
        resource: key.resource.clone(),
        event_id: id.clone(),
        export: is_export,
        stream: false,
    };
    let poll: HumanEventPollV1 = if let Some(owned) = &state.owned_human {
        let source = owned_context_source(&state, &proof, &tenant)?;
        owned.events_tenant(
            source,
            &tenant.store,
            &scope,
            &filter,
            cursor.after_event,
            cursor.upper_event,
            key.limit,
            &proof.redactor,
        )?
    } else {
        tenant
            .store
            .sqlite_api()?
            .human_events(
                &scope,
                &filter,
                cursor.after_event,
                cursor.upper_event,
                key.limit,
                &proof.redactor,
            )
            .map_err(store_failure)?
    };
    let mut page = poll.page.ok_or_else(invalid_request)?;
    scope_event_items(&proof, requested_dws, &mut page.items)?;
    #[cfg(test)]
    event_read_test_hook::pause(&state.human)?;
    if id.is_some() && page.items.is_empty() {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "The event is not available in this context.",
            "review_permissions",
        ));
    }
    reauthenticate(&state, &proof)?;
    if state.owned_human.is_some() {
        selected_context(&state, &proof, &headers)?;
    }
    cursor.after_event = page.after_event;
    cursor.upper_event = Some(page.upper_event);
    let mut page = envelope(&context, page, Some(key.view), is_export);
    page.archived_through_seq = poll.archived_through_seq;
    finish_page(&context, &key, cursor, page)
}
async fn stream(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> ApiResult<Response> {
    if headers.contains_key("last-event-id") {
        return Err(invalid_cursor());
    }
    let Query(query) = query.map_err(|_| invalid_request())?;
    let owned = state.owned_human.is_some();
    // The owned stream starts only from a sealed position: the live start of a
    // first recent page or the last delivered frame. A start from the
    // beginning would replay the whole authorized history, batch after batch,
    // each with its own durable receipt charged to the read budgets.
    if owned && query.cursor.is_none() {
        return Err(invalid_cursor());
    }
    let selected = headers.clone();
    let (context, tenant, scope) =
        run_human(&state, &proof, Some(&headers), move |state, proof| {
            selected_context(&state, &proof, &selected)
        })
        .await?;
    scope_event_items(&proof, query.parsed_data_workspace_id()?, &mut Vec::new())?;
    let key = query.key(Traversal::Stream)?;
    // Defense in depth: the owned route gate already refused a content stream
    // before authentication.
    if owned && key.view != HumanReadViewV1::Metadata {
        return Err(super::human_sources::unavailable());
    }
    let mut cursor = context
        .start(&key, query.cursor.as_deref())
        .map_err(state_failure)?;
    let lease = tenant
        .human_streams
        .try_acquire(Arc::clone(&tenant.streams), &proof.credential.principal)
        .map_err(|error| match error {
            human_streams::AdmissionFailure::Capacity => failure(
                StatusCode::TOO_MANY_REQUESTS,
                "capacity_exhausted",
                "Concurrent stream capacity is full. Close unused streams before reconnecting.",
                "close_unused_streams",
            ),
            human_streams::AdmissionFailure::Unavailable => failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "stream_admission_unavailable",
                "Stream admission is unavailable.",
                "contact_operator",
            ),
        })?;
    let events = async_stream::stream! {
        let mut busy = 0u32;
        loop {
            let poll_context = Arc::clone(&context);
            let poll_scope = scope.clone();
            let poll_key = key.clone();
            let poll_cursor = cursor.clone();
            let poll_headers = headers.clone();
            let result = run_human(&state,&proof,Some(&headers),move |state,proof|
                stream_poll(&state,&proof,&poll_headers,&poll_context,&poll_scope,&poll_key,poll_cursor)).await;
            let mut dense = false;
            match result {
                Ok((Some((event,has_more)),next)) => {busy = 0;cursor = next;dense = has_more;yield Ok::<_,Infallible>(event);},
                Ok((None,next)) => {busy = 0;cursor = next;},
                // Owned reads never wait for the owner lock or the Store
                // connection. While the gateway stays healthy, a poll refused
                // 503 publishes nothing and moves no position; the next one
                // repeats every check. A refusal (401/403) is never skipped, a
                // closing gateway ends at once, and after the bound the last
                // refusal ends the stream with its own class: `retry` for a busy
                // owner lock, `contact_operator` for a persistent fault.
                Err((status, _)) if owned && status == StatusCode::SERVICE_UNAVAILABLE && busy < OWNED_STREAM_BUSY_POLLS
                    && state.owned_human.as_ref().is_some_and(|owned| owned.healthy()) => {
                    busy += 1;
                },
                Err((_,Json(error))) => {
                    yield Ok(SseEvent::default().event("error").json_data(error).expect("bounded serializable human error"));
                    break;
                },
            }
            if dense {tokio::task::yield_now().await;} else {tokio::time::sleep(Duration::from_secs(1)).await;}
        }
    };
    let tenant_tag = super::stream_tenant_header_value(&tenant.tenant_id);
    let mut response = Sse::new(lease.bind(events))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(10))
                .text("heartbeat"),
        )
        .into_response();
    response.headers_mut().insert(
        header::HeaderName::from_static(super::STREAM_TENANT_HEADER),
        tenant_tag,
    );
    Ok(response)
}

/// Consecutive owned polls refused 503, about one second apart, before the
/// stream ends with the last refusal.
const OWNED_STREAM_BUSY_POLLS: u32 = 10;

fn stream_poll(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    context: &Arc<RegisteredContext>,
    scope: &AuthorizedScopeV1,
    key: &QueryKey,
    mut cursor: CursorState,
) -> ApiResult<(Option<(SseEvent, bool)>, CursorState)> {
    if let Some(owned) = &state.owned_human {
        return owned_stream_poll(owned, state, proof, headers, context, scope, key, cursor);
    }
    let (current_context, tenant, current) = selected_context(state, proof, headers)?;
    if !Arc::ptr_eq(context, &current_context)
        || current.authorization_revision() != scope.authorization_revision()
    {
        return Err(context_failure("context_revoked"));
    }
    let filter = HumanEventFilterV1 {
        view: key.view,
        resource: key.resource.clone(),
        event_id: None,
        export: false,
        stream: true,
    };
    let poll = tenant
        .store
        .sqlite_api()?
        .human_events(
            scope,
            &filter,
            cursor.after_event,
            cursor.upper_event,
            key.limit,
            &proof.redactor,
        )
        .map_err(store_failure)?;
    reauthenticate(state, proof)?;
    let Some(mut page) = poll.page else {
        cursor.after_event = poll.after_event;
        cursor.upper_event = None;
        return Ok((None, cursor));
    };
    scope_event_items(proof, None, &mut page.items)?;
    stream_frame(context, key, cursor, page)
}

/// One owned metadata poll, on the proof's own retained source under its
/// scoped read. The context and its revision are checked before the read; the
/// checked transaction revalidates membership, revision and every resource
/// ACL, and writes the `stream` receipt of a non-empty batch before it
/// returns. A batch is published only after the proof and the context are
/// checked again; an empty poll publishes nothing, and the next poll starts
/// with the same checks.
// Each argument is a distinct input of the same poll; keep the explicit signature.
#[allow(clippy::too_many_arguments)]
fn owned_stream_poll(
    owned: &super::human_sources::OwnedHumanGateway,
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    context: &Arc<RegisteredContext>,
    scope: &AuthorizedScopeV1,
    key: &QueryKey,
    mut cursor: CursorState,
) -> ApiResult<(Option<(SseEvent, bool)>, CursorState)> {
    if key.view != HumanReadViewV1::Metadata {
        return Err(super::human_sources::unavailable());
    }
    let standing = |state: &GatewayState| -> ApiResult<TenantState> {
        let (current_context, tenant, current) = selected_context(state, proof, headers)?;
        if !Arc::ptr_eq(context, &current_context)
            || current.authorization_revision() != scope.authorization_revision()
        {
            return Err(context_failure("context_revoked"));
        }
        Ok(tenant)
    };
    let tenant = standing(state)?;
    let source = owned_context_source(state, proof, &tenant)?;
    let filter = HumanEventFilterV1 {
        view: key.view,
        resource: key.resource.clone(),
        event_id: None,
        export: false,
        stream: true,
    };
    let poll = owned.events(
        source,
        tenant.store.sqlite_api()?,
        scope,
        &filter,
        cursor.after_event,
        cursor.upper_event,
        key.limit,
        &proof.redactor,
    )?;
    let Some(mut page) = poll.page else {
        cursor.after_event = poll.after_event;
        cursor.upper_event = None;
        return Ok((None, cursor));
    };
    scope_event_items(proof, None, &mut page.items)?;
    #[cfg(test)]
    event_read_test_hook::pause(&state.human)?;
    // A credential, membership, context or revision changed while the read
    // ran: the batch already has its receipt and is not published.
    reauthenticate(state, proof)?;
    standing(state)?;
    stream_frame(context, key, cursor, page)
}

/// The SSE frame of one authorized batch, sealed after the traversal budget.
fn stream_frame(
    context: &Arc<RegisteredContext>,
    key: &QueryKey,
    mut cursor: CursorState,
    page: HumanStorePageV1<HumanEventItemV1>,
) -> ApiResult<(Option<(SseEvent, bool)>, CursorState)> {
    cursor.after_event = page.after_event;
    cursor.upper_event = if page.has_more {
        Some(page.upper_event)
    } else {
        None
    };
    let has_more = page.has_more;
    let page = envelope(context, page, Some(key.view), false);
    let frame_bytes = serde_json::to_vec(&page)
        .map_err(|_| invalid_request())?
        .len()
        .checked_add(CURSOR_HEX_BYTES + 64)
        .ok_or_else(invalid_request)?;
    if frame_bytes > HUMAN_MAX_PAGE_BYTES {
        return Err(invalid_request());
    }
    cursor = advance_budget(context, cursor, frame_bytes)?;
    let resume = context.seal(key, &cursor).map_err(state_failure)?;
    let event = SseEvent::default()
        .event("human_audit")
        .id(resume)
        .json_data(page)
        .map_err(|_| invalid_request())?;
    Ok((Some((event, has_more)), cursor))
}

#[cfg(test)]
#[path = "human_cld040_tests.rs"]
mod cld040_tests;

#[cfg(test)]
#[path = "human_workload_tests.rs"]
mod workload_collision_tests;

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::api::read_execution_tests::{human_get, local_identity_state};
    use crate::audit::read_test_observer::{Call, observe};
    use axum::http::Request;

    #[tokio::test]
    async fn message_transport_accepts_a_full_instruction_with_json_escaping() {
        let limit = crate::control::session_control::SESSION_MESSAGE_MAX_CONTENT_BYTES;
        for size in [limit, limit + 1] {
            let content = "\t".repeat(size);
            let body = serde_json::to_string(&json!({
                "version":1,"operation_id":uuid::Uuid::new_v4(),"session_id":uuid::Uuid::new_v4(),
                "expected_input_epoch":1,"content":content
            }))
            .unwrap()
            .replace("\\t", "\\u0009");
            assert!(body.len() <= crate::api::DashboardSessionChange::Message.max_body_bytes());
            let request = Request::post(crate::api::HUMAN_SESSION_MESSAGE_PATH)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let result = session_message_body(request).await;
            if size == limit {
                assert_eq!(result.unwrap().content, content);
            } else {
                assert!(matches!(result, Err((StatusCode::BAD_REQUEST, _))));
            }
        }
    }

    async fn resources_from_verified_proof(
        state: &GatewayState,
        proof: &VerifiedHuman,
        context: &str,
    ) -> ApiResult<Json<HumanPageV1<HumanResourceItemV1>>> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTEXT_HEADER, HeaderValue::from_str(context).unwrap());
        let selected = headers.clone();
        run_human(state, proof, Some(&selected), move |state, proof| {
            resources_sync(
                proof,
                State(state),
                headers,
                Ok(Query(RegistryQuery {
                    cursor: None,
                    limit: Some(1),
                    q: None,
                })),
            )
        })
        .await
    }

    #[tokio::test]
    async fn context_a_revalidation_cannot_open_saturated_credential_source_b() {
        let (_directory, state, token) = local_identity_state();
        let router = gateway_router(state.clone());
        let (status, identity) = human_get(&router, &token, "/api/v1/human/identity", None).await;
        assert_eq!(status, StatusCode::OK);
        let contexts = identity["contexts"].as_array().unwrap();
        let context_id = |tenant| {
            contexts
                .iter()
                .find(|context| context["tenant_id"] == tenant)
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let context_a = context_id("tenant-a");
        let context_b = context_id("tenant-b");
        let (mut parts, _) = Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
            .into_parts();
        // Use the real extractor before saturation. The retained proof lets
        // this test isolate revalidation from the initial authentication I/O.
        let proof = VerifiedHuman::from_request_parts(&mut parts, &state)
            .await
            .unwrap();
        let observations = observe(state.tenants[1].store.sqlite_api().unwrap());
        let _other_source_slots: Vec<_> = (0..(store_io::TENANT_READ_CONCURRENCY - 1))
            .map(|_| {
                state.tenants[1]
                    .io
                    .admit(store_io::Lane::Read, false)
                    .unwrap()
            })
            .collect();
        // Source == context needs one remaining slot, not a double acquisition.
        let _ = resources_from_verified_proof(&state, &proof, &context_b)
            .await
            .unwrap();
        let baseline_transactions = observations
            .try_iter()
            .filter(|sample| sample.call == Call::BeginChecked)
            .count();
        assert!(baseline_transactions > 0);

        let _fourth_source_slot = state.tenants[1]
            .io
            .admit(store_io::Lane::Read, false)
            .unwrap();
        let result = resources_from_verified_proof(&state, &proof, &context_a).await;
        let status = result
            .as_ref()
            .err()
            .map_or(StatusCode::OK, |error| error.0);
        let transactions = observations
            .try_iter()
            .filter(|sample| sample.call == Call::BeginChecked)
            .count();
        assert_eq!(
            transactions, 0,
            "context A bypassed the source B admission during revalidation; status={status}"
        );
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn unknown_owned_local_bearer_fast_rejects_without_blocking_identity_or_discovery_slots() {
        use tower::ServiceExt;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (_fixture, state) = crate::api::human_sources::tests::fixture();
            assert!(state.owned_human.is_some());
            let observers: Vec<_> = state
                .tenants
                .iter()
                .map(|tenant| observe(tenant.store.sqlite_api().unwrap()))
                .collect();

            // Exhaust EVERY shared discovery slot so any path calling `blocking_identity`
            // would immediately fail with 429 capacity_exhausted.
            let mut held_discovery = Vec::new();
            while let Ok(permit) = state.io.admit(store_io::Lane::Discovery, false) {
                held_discovery.push(permit);
            }
            assert!(!held_discovery.is_empty());
            assert_eq!(
                state
                    .io
                    .admit(store_io::Lane::Discovery, false)
                    .err()
                    .unwrap()
                    .0,
                StatusCode::TOO_MANY_REQUESTS
            );

            // Also park the sole blocking thread to prove zero spawn_blocking use.
            let (ready, ready_rx) = std::sync::mpsc::channel();
            let (release, release_rx) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                ready.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            ready_rx.recv().unwrap();

            let unknown_token = crate::identity::generate_local_credential().unwrap();
            assert!(crate::identity::local_credential_format(&unknown_token));

            let (mut read_parts, _) = Request::builder()
                .uri("/api/v1/human/identity")
                .header(header::AUTHORIZATION, format!("Bearer {unknown_token}"))
                .body(Body::empty())
                .unwrap()
                .into_parts();
            let read_err = tokio::time::timeout(
                Duration::from_secs(2),
                VerifiedHuman::from_request_parts(&mut read_parts, &state),
            )
            .await
            .expect("unknown local bearer must not wait on blocked thread pool")
            .err()
            .expect("unknown local bearer must be rejected");
            assert_eq!(read_err.0, StatusCode::UNAUTHORIZED);
            assert_eq!(read_err.1.0["error"]["code"], "credential_invalid");
            assert_eq!(read_err.1.0["error"]["retry_action"], "authenticate");
            assert!(!read_err.1.0.to_string().contains(&unknown_token));

            let (mut write_parts, _) = Request::builder()
                .method(axum::http::Method::POST)
                .uri("/api/v1/human/owned/admin/grants")
                .header(header::AUTHORIZATION, format!("Bearer {unknown_token}"))
                .body(Body::empty())
                .unwrap()
                .into_parts();
            let write_err = tokio::time::timeout(
                Duration::from_secs(2),
                VerifiedHuman::from_request_parts_for_writer(&mut write_parts, &state),
            )
            .await
            .expect("writer unknown local bearer must not wait on blocked thread pool")
            .err()
            .expect("writer unknown local bearer must be rejected");
            assert_eq!(write_err.0, StatusCode::UNAUTHORIZED);
            assert_eq!(write_err.1.0["error"]["code"], "credential_invalid");

            let router = gateway_router(state.clone());
            let http_response = tokio::time::timeout(
                Duration::from_secs(2),
                router.oneshot(
                    Request::get("/api/v1/human/identity")
                        .header(header::AUTHORIZATION, format!("Bearer {unknown_token}"))
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .await
            .expect("HTTP unknown local bearer must not wait on blocked thread pool")
            .unwrap();
            assert_eq!(http_response.status(), StatusCode::UNAUTHORIZED);
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(http_response.into_body(), 4096)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(body["error"]["code"], "credential_invalid");
            assert!(!body.to_string().contains(&unknown_token));
            for observer in &observers {
                assert!(
                    observer.try_recv().is_err(),
                    "fast-rejected unknown local bearer must never open a tenant store"
                );
            }

            // Unhealthy owned source still preserves exact 503 identity_unavailable.
            state.owned_human.as_ref().unwrap().require_rebuild();
            let (mut unhealthy_parts, _) = Request::builder()
                .uri("/api/v1/human/identity")
                .header(header::AUTHORIZATION, format!("Bearer {unknown_token}"))
                .body(Body::empty())
                .unwrap()
                .into_parts();
            let unhealthy_err = tokio::time::timeout(
                Duration::from_secs(2),
                VerifiedHuman::from_request_parts(&mut unhealthy_parts, &state),
            )
            .await
            .expect("unhealthy fast-reject must not block")
            .err()
            .expect("unhealthy owned source must refuse");
            assert_eq!(unhealthy_err.0, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(unhealthy_err.1.0["error"]["code"], "identity_unavailable");

            release.send(()).unwrap();
            blocker.await.unwrap();
            drop(held_discovery);
        });
    }
}
