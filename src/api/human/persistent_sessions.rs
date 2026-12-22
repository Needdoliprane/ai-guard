//! Authenticated human HTTP routes for managed long-lived persistent container sessions:
//! - `GET  /api/v1/human/persistent-sessions`
//! - `POST /api/v1/human/persistent-sessions`
//! - `GET  /api/v1/human/persistent-sessions/{session_id}`
//! - `POST /api/v1/human/persistent-sessions/{session_id}/exec`
//! - `POST /api/v1/human/persistent-sessions/{session_id}/checkpoint`
//! - `POST /api/v1/human/persistent-sessions/{session_id}/detach`
//! - `POST /api/v1/human/persistent-sessions/{session_id}/attach`
//! - `POST /api/v1/human/persistent-sessions/{session_id}/stop`
//! - `POST /api/v1/human/persistent-sessions/{session_id}/revoke`
//!
//! Mounted ONLY when the gateway is explicitly configured with `--persistent-sessions-dir`.
//! When disabled, every method returns opaque empty `404 Not Found` with no `Allow` header.
//! Caller tenant, principal, and capabilities are derived strictly from verified Rust
//! human authentication + `X-AI-Guard-Context` (never headers, query params, or JSON bodies).

use super::*;
use crate::persistent_session::{
    AuditWriteStatusV1, AuthenticatedPersistentCallerV1, HttpCreatePersistentSessionRequestV1,
    HttpExecPersistentSessionRequestV1, HttpRevokePersistentSessionRequestV1,
    HttpStopPersistentSessionRequestV1, PERSISTENT_SESSIONS_DEFAULT_PAGE_ITEMS,
    PERSISTENT_SESSIONS_MAX_PAGE_BYTES, PERSISTENT_SESSIONS_MAX_PAGE_ITEMS,
    PERSISTENT_SESSIONS_MIN_PAGE_BYTES, PersistentSessionError, PersistentSessionHttpService,
    PersistentSessionPageKeyV2, PersistentSessionPageRequestV2, PersistentSessionRecordV1,
    pack_persistent_session_page_v2,
};
use axum::http::HeaderName;
use chrono::Utc;
use uuid::Uuid;

pub(crate) const PERSISTENT_SESSIONS_ROUTE: &str = "/human/persistent-sessions";
pub(crate) const PERSISTENT_SESSIONS_PAGES_ROUTE: &str = "/human/persistent-sessions/pages";
pub(crate) const PERSISTENT_SESSION_ITEM_ROUTE: &str = "/human/persistent-sessions/{session_id}";
pub(crate) const PERSISTENT_SESSION_EXEC_ROUTE: &str =
    "/human/persistent-sessions/{session_id}/exec";
pub(crate) const PERSISTENT_SESSION_CHECKPOINT_ROUTE: &str =
    "/human/persistent-sessions/{session_id}/checkpoint";
pub(crate) const PERSISTENT_SESSION_DETACH_ROUTE: &str =
    "/human/persistent-sessions/{session_id}/detach";
pub(crate) const PERSISTENT_SESSION_ATTACH_ROUTE: &str =
    "/human/persistent-sessions/{session_id}/attach";
pub(crate) const PERSISTENT_SESSION_STOP_ROUTE: &str =
    "/human/persistent-sessions/{session_id}/stop";
pub(crate) const PERSISTENT_SESSION_REVOKE_ROUTE: &str =
    "/human/persistent-sessions/{session_id}/revoke";

pub(crate) const PERSISTENT_SESSION_BODY_MAX_BYTES: usize = 64 * 1024;
pub(crate) const PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES: usize = 4 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
enum RequiredCapability {
    Read,
    Launch,
    Exec,
    Stop,
    Revoke,
}

#[derive(Serialize)]
struct HttpPersistentSessionListResponseV1 {
    version: u8,
    sessions: Vec<PersistentSessionRecordV1>,
}

/// Public HTTP checkpoint receipt omitting internal host filesystem `archive_path`.
#[derive(Serialize)]
struct HttpPersistentSessionCheckpointV1 {
    version: u8,
    checkpoint_id: Uuid,
    session_id: Uuid,
    tenant_id: String,
    created_at_ms: i64,
    sha256: String,
    size_bytes: u64,
}

pub(in crate::api) fn is_persistent_session_template(template: &str) -> bool {
    matches!(
        template.strip_prefix(super::super::API_PREFIX),
        Some(
            PERSISTENT_SESSIONS_ROUTE
                | PERSISTENT_SESSIONS_PAGES_ROUTE
                | PERSISTENT_SESSION_ITEM_ROUTE
                | PERSISTENT_SESSION_EXEC_ROUTE
                | PERSISTENT_SESSION_CHECKPOINT_ROUTE
                | PERSISTENT_SESSION_DETACH_ROUTE
                | PERSISTENT_SESSION_ATTACH_ROUTE
                | PERSISTENT_SESSION_STOP_ROUTE
                | PERSISTENT_SESSION_REVOKE_ROUTE
        )
    )
}

pub(in crate::api) fn valid_persistent_session_id(raw: &str) -> Option<Uuid> {
    let parsed = Uuid::parse_str(raw).ok()?;
    if parsed.is_nil() || parsed.to_string() != raw {
        return None;
    }
    Some(parsed)
}

pub(in crate::api) fn invalid_persistent_session_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the persistent session request fields, then try again.",
        "retry",
    )
}

pub(in crate::api) fn routes() -> Router<GatewayState> {
    Router::new()
        .route(
            PERSISTENT_SESSIONS_ROUTE,
            get(list_sessions)
                .post(create_session)
                .layer(axum::extract::DefaultBodyLimit::max(
                    PERSISTENT_SESSION_BODY_MAX_BYTES,
                )),
        )
        .route(PERSISTENT_SESSIONS_PAGES_ROUTE, get(list_sessions_pages))
        .route(PERSISTENT_SESSION_ITEM_ROUTE, get(session_status))
        .route(
            PERSISTENT_SESSION_EXEC_ROUTE,
            post(exec_session).layer(axum::extract::DefaultBodyLimit::max(
                PERSISTENT_SESSION_BODY_MAX_BYTES,
            )),
        )
        .route(
            PERSISTENT_SESSION_CHECKPOINT_ROUTE,
            post(checkpoint_session).layer(axum::extract::DefaultBodyLimit::max(
                PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
            )),
        )
        .route(
            PERSISTENT_SESSION_DETACH_ROUTE,
            post(detach_session).layer(axum::extract::DefaultBodyLimit::max(
                PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
            )),
        )
        .route(
            PERSISTENT_SESSION_ATTACH_ROUTE,
            post(attach_session).layer(axum::extract::DefaultBodyLimit::max(
                PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
            )),
        )
        .route(
            PERSISTENT_SESSION_STOP_ROUTE,
            post(stop_session).layer(axum::extract::DefaultBodyLimit::max(
                PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
            )),
        )
        .route(
            PERSISTENT_SESSION_REVOKE_ROUTE,
            post(revoke_session).layer(axum::extract::DefaultBodyLimit::max(
                PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
            )),
        )
}

fn require_service(state: &GatewayState) -> ApiResult<Arc<PersistentSessionHttpService>> {
    state.persistent_sessions.clone().ok_or_else(|| {
        failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "Persistent sessions are not enabled on this gateway.",
            "none",
        )
    })
}

fn canonical_human_principal_id(principal: &PrincipalRefV1) -> ApiResult<String> {
    match principal {
        PrincipalRefV1::HumanLocal {
            installation_id,
            account_id,
        } => Ok(format!("local:{installation_id}:{account_id}")),
        PrincipalRefV1::HumanOidc { issuer, subject } => {
            let issuer_hash = hex::encode(&Sha256::digest(issuer.as_bytes())[..16]);
            let subject_hash = hex::encode(&Sha256::digest(subject.as_bytes())[..16]);
            Ok(format!("oidc:{issuer_hash}:{subject_hash}"))
        }
        PrincipalRefV1::LegacyControl { .. } | PrincipalRefV1::TrustedControl { .. } => {
            Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "Persistent session HTTP routes require a nominative human identity.",
                "review_permissions",
            ))
        }
    }
}

fn build_caller(
    tenant_id: &str,
    scope: &AuthorizedScopeV1,
) -> ApiResult<AuthenticatedPersistentCallerV1> {
    let principal_id = canonical_human_principal_id(scope.principal())?;
    let can_stop = scope.has_capability(HumanCapabilityV1::StopSession);
    Ok(AuthenticatedPersistentCallerV1 {
        tenant_id: tenant_id.to_owned(),
        principal_id,
        can_launch_session: scope.has_capability(HumanCapabilityV1::LaunchSession),
        can_exec_session: scope.has_capability(HumanCapabilityV1::SendSessionMessage),
        can_stop_session: can_stop,
        can_revoke_tenant_sessions: scope.mode() == ContextModeV1::Administration && can_stop,
    })
}

fn check_capability(
    caller: &AuthenticatedPersistentCallerV1,
    required: RequiredCapability,
) -> ApiResult<()> {
    let permitted = match required {
        RequiredCapability::Read => true,
        RequiredCapability::Launch => caller.can_launch_session,
        RequiredCapability::Exec => caller.can_exec_session,
        RequiredCapability::Stop => caller.can_stop_session,
        RequiredCapability::Revoke => caller.can_stop_session || caller.can_revoke_tenant_sessions,
    };
    if permitted {
        Ok(())
    } else {
        Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "This context does not hold the required persistent session capability.",
            "review_permissions",
        ))
    }
}

fn map_service_error(
    redactor: &Redactor,
    err: PersistentSessionError,
) -> (StatusCode, Json<Value>) {
    let (status, code) = PersistentSessionHttpService::error_to_http_status(&err);
    let (message, retry) = match &err {
        PersistentSessionError::Store(_) => (
            "Persistent session store or audit is unavailable.".to_owned(),
            "retry",
        ),
        PersistentSessionError::Runtime(_) => {
            ("Container runtime operation failed.".to_owned(), "retry")
        }
        PersistentSessionError::NotFound(_) => (
            "Persistent session was not found in this tenant.".to_owned(),
            "none",
        ),
        PersistentSessionError::CrossOwnerAccessDenied { .. }
        | PersistentSessionError::PermissionDenied(_) => (
            "Access to this persistent session is denied.".to_owned(),
            "review_permissions",
        ),
        PersistentSessionError::ForbiddenSecretEnv(_) => (
            "Secret-bearing environment variables are forbidden in persistent sessions.".to_owned(),
            "retry",
        ),
        PersistentSessionError::SessionRevoked(_) => (
            "This persistent session has been revoked.".to_owned(),
            "none",
        ),
        PersistentSessionError::SessionExpired(_) => {
            ("This persistent session has expired.".to_owned(), "none")
        }
        PersistentSessionError::InvalidConfig(_)
        | PersistentSessionError::QuotaExceeded(_)
        | PersistentSessionError::InvalidState { .. } => (redactor.text(&err.to_string()), "retry"),
    };
    failure(status, code, &message, retry)
}

async fn resolve_caller(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    required: RequiredCapability,
    writer: bool,
) -> ApiResult<(
    Arc<RegisteredContext>,
    AuthenticatedPersistentCallerV1,
    Redactor,
)> {
    let headers_owned = headers.clone();
    let selected = headers.clone();
    let resolve = move |state: GatewayState, proof: VerifiedHuman| {
        let (context, tenant, scope) = if writer {
            selected_context_for_writer(&state, &proof, &headers_owned)?
        } else {
            selected_context(&state, &proof, &headers_owned)?
        };
        let caller = build_caller(&tenant.tenant_id, &scope)?;
        check_capability(&caller, required)?;
        let redactor = match tenant.store.sqlite() {
            Ok(store) => store.redactor_union(&proof.redactor),
            Err(_) => state.redactor.union(&proof.redactor),
        };
        Ok((context, caller, redactor))
    };
    if writer {
        run_human_writer(state, proof, Some(&selected), resolve).await
    } else {
        run_human(state, proof, Some(&selected), resolve).await
    }
}

async fn verify_still_active(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    expected: &RegisteredContext,
    writer: bool,
) -> ApiResult<()> {
    let headers_owned = headers.clone();
    let selected = headers.clone();
    let expected_id = expected.id.clone();
    let expected_ver = expected.authorization_version.clone();
    let check = move |state: GatewayState, proof: VerifiedHuman| {
        if writer {
            reauthenticate_for_writer(&state, &proof)?;
        } else {
            reauthenticate(&state, &proof)?;
        }
        let (current, _, _) = if writer {
            selected_context_for_writer(&state, &proof, &headers_owned)?
        } else {
            selected_context(&state, &proof, &headers_owned)?
        };
        if current.id != expected_id || current.authorization_version != expected_ver {
            return Err(context_failure("context_revoked"));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(())
    };
    if writer {
        run_human_writer(state, proof, Some(&selected), check).await
    } else {
        run_human(state, proof, Some(&selected), check).await
    }
}

async fn read_json_object_body<T: DeserializeOwned>(
    parts: Parts,
    body: Body,
    max_bytes: usize,
    allow_empty_default: bool,
) -> ApiResult<T> {
    let raw = tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, max_bytes))
        .await
        .map_err(|_| {
            failure(
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "Request body timed out.",
                "retry",
            )
        })?
        .map_err(|_| {
            failure(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Request body exceeds maximum allowed size.",
                "retry",
            )
        })?;
    if raw.is_empty() && allow_empty_default {
        return serde_json::from_str("{}").map_err(|_| invalid_persistent_session_request());
    }
    if parts.headers.get_all(header::CONTENT_TYPE).iter().count() != 1 {
        return Err(invalid_persistent_session_request());
    }
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    if !content_type.eq_ignore_ascii_case("application/json") {
        return Err(invalid_persistent_session_request());
    }
    if raw.iter().copied().find(|byte| !byte.is_ascii_whitespace()) != Some(b'{') {
        return Err(invalid_persistent_session_request());
    }
    serde_json::from_slice(&raw).map_err(|_| invalid_persistent_session_request())
}

async fn reject_non_empty_body(body: Body) -> ApiResult<()> {
    let raw = tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES),
    )
    .await
    .map_err(|_| {
        failure(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "Request body timed out.",
            "retry",
        )
    })?
    .map_err(|_| {
        failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Request body exceeds maximum allowed size.",
            "retry",
        )
    })?;
    if raw.iter().all(u8::is_ascii_whitespace) {
        Ok(())
    } else {
        Err(invalid_persistent_session_request())
    }
}

fn ensure_redacted_response<T: Serialize>(redactor: &Redactor, payload: &T) -> ApiResult<()> {
    let value = serde_json::to_value(payload).map_err(|_| invalid_persistent_session_request())?;
    if redactor.value(&value) != value {
        return Err(store_failure(anyhow::anyhow!(
            "persistent session response requires redaction"
        )));
    }
    Ok(())
}

async fn list_sessions(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HttpPersistentSessionListResponseV1>> {
    let service = require_service(&state)?;
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Read, false).await?;
    if request_uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let sessions = tokio::task::spawn_blocking(move || service.list(&caller))
        .await
        .map_err(|_| store_failure(anyhow::anyhow!("persistent session list task failed")))?
        .map_err(|err| map_service_error(&redactor, err))?;
    verify_still_active(&state, &proof, &headers, &context, false).await?;
    let response = HttpPersistentSessionListResponseV1 {
        version: 1,
        sessions,
    };
    ensure_redacted_response(&redactor, &response)?;
    Ok(Json(response))
}

#[derive(Default)]
struct PersistentSessionPageQuery {
    active_cursor: Option<String>,
    history_cursor: Option<String>,
    active_limit: Option<usize>,
    history_limit: Option<usize>,
    max_bytes: Option<usize>,
}

fn parse_persistent_session_page_query(
    raw_query: Option<&str>,
) -> ApiResult<PersistentSessionPageQuery> {
    let mut parsed = PersistentSessionPageQuery::default();
    let Some(raw) = raw_query else {
        return Ok(parsed);
    };
    if raw.is_empty() {
        return Ok(parsed);
    }
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_str(raw).map_err(|_| invalid_persistent_session_request())?;
    let mut seen = std::collections::BTreeSet::new();
    for (key, value) in pairs {
        if !seen.insert(key.clone()) {
            return Err(invalid_persistent_session_request());
        }
        match key.as_str() {
            "active_cursor" => {
                if value.is_empty() || value.len() != human_state::CURSOR_HEX_BYTES {
                    return Err(state_failure(human_state::StateFailure::InvalidCursor));
                }
                parsed.active_cursor = Some(value);
            }
            "history_cursor" => {
                if value.is_empty() || value.len() != human_state::CURSOR_HEX_BYTES {
                    return Err(state_failure(human_state::StateFailure::InvalidCursor));
                }
                parsed.history_cursor = Some(value);
            }
            "active_limit" => {
                let n = value
                    .parse::<usize>()
                    .map_err(|_| invalid_persistent_session_request())?;
                if n > PERSISTENT_SESSIONS_MAX_PAGE_ITEMS {
                    return Err(invalid_persistent_session_request());
                }
                parsed.active_limit = Some(n);
            }
            "history_limit" => {
                let n = value
                    .parse::<usize>()
                    .map_err(|_| invalid_persistent_session_request())?;
                if n > PERSISTENT_SESSIONS_MAX_PAGE_ITEMS {
                    return Err(invalid_persistent_session_request());
                }
                parsed.history_limit = Some(n);
            }
            "max_bytes" => {
                let n = value
                    .parse::<usize>()
                    .map_err(|_| invalid_persistent_session_request())?;
                if !(PERSISTENT_SESSIONS_MIN_PAGE_BYTES..=PERSISTENT_SESSIONS_MAX_PAGE_BYTES)
                    .contains(&n)
                {
                    return Err(invalid_persistent_session_request());
                }
                parsed.max_bytes = Some(n);
            }
            _ => return Err(invalid_persistent_session_request()),
        }
    }
    Ok(parsed)
}

async fn list_sessions_pages(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Response> {
    let service = require_service(&state)?;
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Read, false).await?;
    let query = parse_persistent_session_page_query(request_uri.query())?;
    let active_limit = query
        .active_limit
        .unwrap_or(PERSISTENT_SESSIONS_DEFAULT_PAGE_ITEMS);
    let history_limit = query
        .history_limit
        .unwrap_or(PERSISTENT_SESSIONS_DEFAULT_PAGE_ITEMS);
    let max_bytes = query
        .max_bytes
        .unwrap_or(PERSISTENT_SESSIONS_MAX_PAGE_BYTES);
    if active_limit == 0 && history_limit == 0 {
        return Err(invalid_persistent_session_request());
    }

    let tenant_id_aad = caller.tenant_id.clone();
    let scope_tag = if caller.can_revoke_tenant_sessions {
        "tenant".to_owned()
    } else {
        format!("owner:{}", caller.principal_id)
    };
    let active_aad = (tenant_id_aad.as_str(), scope_tag.as_str(), "active");
    let history_aad = (tenant_id_aad.as_str(), scope_tag.as_str(), "history");

    let active_cursor_state = context
        .start_persistent_sessions(&active_aad, query.active_cursor.as_deref())
        .map_err(state_failure)?;
    let history_cursor_state = context
        .start_persistent_sessions(&history_aad, query.history_cursor.as_deref())
        .map_err(state_failure)?;

    let decode_key = |st: &human_state::PersistentSessionCursorStateV1| -> ApiResult<Option<PersistentSessionPageKeyV2>> {
        match (st.after_created_at_ms, st.after_session_id.as_deref()) {
            (None, None) => Ok(None),
            (Some(ts), Some(raw_id)) => {
                let sid = valid_persistent_session_id(raw_id)
                    .ok_or_else(|| state_failure(human_state::StateFailure::InvalidCursor))?;
                Ok(Some(PersistentSessionPageKeyV2 {
                    created_at_ms: ts,
                    session_id: sid,
                }))
            }
            _ => Err(state_failure(human_state::StateFailure::InvalidCursor)),
        }
    };

    let page_req = PersistentSessionPageRequestV2 {
        owner_filter: None,
        active_after: decode_key(&active_cursor_state)?,
        active_limit,
        history_after: decode_key(&history_cursor_state)?,
        history_limit,
    };

    let snapshot = tokio::task::spawn_blocking(move || service.list_page(&caller, page_req))
        .await
        .map_err(|_| store_failure(anyhow::anyhow!("persistent session page task failed")))?
        .map_err(|err| map_service_error(&redactor, err))?;

    let seal_active = |key: PersistentSessionPageKeyV2,
                       approx_bytes: usize|
     -> Result<String, PersistentSessionError> {
        let mut next = context
            .advance_persistent_sessions(active_cursor_state.clone(), approx_bytes)
            .map_err(|_| PersistentSessionError::InvalidConfig("cursor budget exceeded".into()))?;
        next.after_created_at_ms = Some(key.created_at_ms);
        next.after_session_id = Some(key.session_id.to_string());
        context
            .seal_persistent_sessions(&active_aad, &next)
            .map_err(|_| PersistentSessionError::Store("seal active cursor failed".into()))
    };
    let seal_history = |key: PersistentSessionPageKeyV2,
                        approx_bytes: usize|
     -> Result<String, PersistentSessionError> {
        let mut next = context
            .advance_persistent_sessions(history_cursor_state.clone(), approx_bytes)
            .map_err(|_| PersistentSessionError::InvalidConfig("cursor budget exceeded".into()))?;
        next.after_created_at_ms = Some(key.created_at_ms);
        next.after_session_id = Some(key.session_id.to_string());
        context
            .seal_persistent_sessions(&history_aad, &next)
            .map_err(|_| PersistentSessionError::Store("seal history cursor failed".into()))
    };

    let (response, encoded_bytes) = pack_persistent_session_page_v2(
        snapshot,
        max_bytes,
        human_state::CURSOR_HEX_BYTES,
        seal_active,
        seal_history,
    )
    .map_err(|err| map_service_error(&redactor, err))?;

    verify_still_active(&state, &proof, &headers, &context, false).await?;
    ensure_redacted_response(&redactor, &response)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], encoded_bytes).into_response())
}

async fn session_status(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> ApiResult<Json<PersistentSessionRecordV1>> {
    let service = require_service(&state)?;
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Read, false).await?;
    if request_uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let Path(raw_id) = path.map_err(|_| invalid_persistent_session_request())?;
    let session_id =
        valid_persistent_session_id(&raw_id).ok_or_else(invalid_persistent_session_request)?;
    let now_ms = Utc::now().timestamp_millis();
    let record = tokio::task::spawn_blocking(move || service.status(&caller, session_id, now_ms))
        .await
        .map_err(|_| store_failure(anyhow::anyhow!("persistent session status task failed")))?
        .map_err(|err| map_service_error(&redactor, err))?;
    verify_still_active(&state, &proof, &headers, &context, false).await?;
    ensure_redacted_response(&redactor, &record)?;
    Ok(Json(record))
}

async fn create_session(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<(StatusCode, Json<PersistentSessionRecordV1>)> {
    let service = require_service(&state)?;
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let headers = parts.headers.clone();
    // Pre-body authorization check before reading/parsing body.
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Launch, true).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let req: HttpCreatePersistentSessionRequestV1 =
        read_json_object_body(parts, body, PERSISTENT_SESSION_BODY_MAX_BYTES, false).await?;
    // PNC-G4: Re-verify active human authorization immediately BEFORE container/volume mutation.
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    let now_ms = Utc::now().timestamp_millis();
    let record = tokio::task::spawn_blocking(move || service.create(&caller, req, now_ms))
        .await
        .map_err(|_| store_failure(anyhow::anyhow!("persistent session create task failed")))?
        .map_err(|err| map_service_error(&redactor, err))?;
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    ensure_redacted_response(&redactor, &record)?;
    Ok((StatusCode::CREATED, Json(record)))
}

async fn exec_session(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<crate::persistent_session::PersistentSessionExecResultV1>> {
    let service = require_service(&state)?;
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Exec, true).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let Path(raw_id) = path.map_err(|_| invalid_persistent_session_request())?;
    let session_id =
        valid_persistent_session_id(&raw_id).ok_or_else(invalid_persistent_session_request)?;
    let req: HttpExecPersistentSessionRequestV1 =
        read_json_object_body(parts, body, PERSISTENT_SESSION_BODY_MAX_BYTES, false).await?;
    // PNC-G4: Re-verify active human authorization immediately BEFORE container exec.
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    let now_ms = Utc::now().timestamp_millis();
    let mut exec_result =
        tokio::task::spawn_blocking(move || service.exec(&caller, session_id, req, now_ms))
            .await
            .map_err(|_| store_failure(anyhow::anyhow!("persistent session exec task failed")))?
            .map_err(|err| map_service_error(&redactor, err))?;
    // Mask any control secrets from container stdout/stderr before HTTP egress.
    exec_result.stdout = redactor.text(&exec_result.stdout);
    exec_result.stderr = redactor.text(&exec_result.stderr);
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    Ok(Json(exec_result))
}

async fn checkpoint_session(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<HttpPersistentSessionCheckpointV1>> {
    let service = require_service(&state)?;
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Exec, true).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let Path(raw_id) = path.map_err(|_| invalid_persistent_session_request())?;
    let session_id =
        valid_persistent_session_id(&raw_id).ok_or_else(invalid_persistent_session_request)?;
    reject_non_empty_body(body).await?;
    // PNC-G4: Re-verify active human authorization immediately BEFORE checkpoint creation.
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    let now_ms = Utc::now().timestamp_millis();
    let ckpt = tokio::task::spawn_blocking(move || service.checkpoint(&caller, session_id, now_ms))
        .await
        .map_err(|_| store_failure(anyhow::anyhow!("persistent session checkpoint task failed")))?
        .map_err(|err| map_service_error(&redactor, err))?;
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    let response = HttpPersistentSessionCheckpointV1 {
        version: 1,
        checkpoint_id: ckpt.checkpoint_id,
        session_id: ckpt.session_id,
        tenant_id: ckpt.tenant_id,
        created_at_ms: ckpt.created_at_ms,
        sha256: ckpt.sha256,
        size_bytes: ckpt.size_bytes,
    };
    ensure_redacted_response(&redactor, &response)?;
    Ok(Json(response))
}

async fn detach_session(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<PersistentSessionRecordV1>> {
    let service = require_service(&state)?;
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Exec, true).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let Path(raw_id) = path.map_err(|_| invalid_persistent_session_request())?;
    let session_id =
        valid_persistent_session_id(&raw_id).ok_or_else(invalid_persistent_session_request)?;
    reject_non_empty_body(body).await?;
    // PNC-G4: Re-verify active human authorization immediately BEFORE detach mutation.
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    let now_ms = Utc::now().timestamp_millis();
    let record = tokio::task::spawn_blocking(move || service.detach(&caller, session_id, now_ms))
        .await
        .map_err(|_| store_failure(anyhow::anyhow!("persistent session detach task failed")))?
        .map_err(|err| map_service_error(&redactor, err))?;
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    ensure_redacted_response(&redactor, &record)?;
    Ok(Json(record))
}

async fn attach_session(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<PersistentSessionRecordV1>> {
    let service = require_service(&state)?;
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Exec, true).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let Path(raw_id) = path.map_err(|_| invalid_persistent_session_request())?;
    let session_id =
        valid_persistent_session_id(&raw_id).ok_or_else(invalid_persistent_session_request)?;
    reject_non_empty_body(body).await?;
    // PNC-G4: Re-verify active human authorization immediately BEFORE attach mutation.
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    let now_ms = Utc::now().timestamp_millis();
    let record = tokio::task::spawn_blocking(move || service.attach(&caller, session_id, now_ms))
        .await
        .map_err(|_| store_failure(anyhow::anyhow!("persistent session attach task failed")))?
        .map_err(|err| map_service_error(&redactor, err))?;
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    ensure_redacted_response(&redactor, &record)?;
    Ok(Json(record))
}

async fn stop_session(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<PersistentSessionRecordV1>> {
    let service = require_service(&state)?;
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();
    let (context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Stop, true).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let Path(raw_id) = path.map_err(|_| invalid_persistent_session_request())?;
    let session_id =
        valid_persistent_session_id(&raw_id).ok_or_else(invalid_persistent_session_request)?;
    let req: HttpStopPersistentSessionRequestV1 =
        read_json_object_body(parts, body, PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES, true).await?;
    // PNC-G4: Re-verify active human authorization immediately BEFORE stop mutation.
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    let now_ms = Utc::now().timestamp_millis();
    let record =
        tokio::task::spawn_blocking(move || service.stop(&caller, session_id, req, now_ms))
            .await
            .map_err(|_| store_failure(anyhow::anyhow!("persistent session stop task failed")))?
            .map_err(|err| map_service_error(&redactor, err))?;
    verify_still_active(&state, &proof, &headers, &context, true).await?;
    ensure_redacted_response(&redactor, &record)?;
    Ok(Json(record))
}

async fn revoke_session(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Response> {
    let service = require_service(&state)?;
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();
    let (_context, caller, redactor) =
        resolve_caller(&state, &proof, &headers, RequiredCapability::Revoke, true).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_persistent_session_request());
    }
    let Path(raw_id) = path.map_err(|_| invalid_persistent_session_request())?;
    let session_id =
        valid_persistent_session_id(&raw_id).ok_or_else(invalid_persistent_session_request)?;
    let req: HttpRevokePersistentSessionRequestV1 = read_json_object_body(
        parts,
        body,
        PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
        false,
    )
    .await?;
    let now_ms = Utc::now().timestamp_millis();
    let outcome =
        tokio::task::spawn_blocking(move || service.revoke(&caller, session_id, req, now_ms))
            .await
            .map_err(|_| store_failure(anyhow::anyhow!("persistent session revoke task failed")))?
            .map_err(|err| map_service_error(&redactor, err))?;
    ensure_redacted_response(&redactor, &outcome)?;
    let audit_unavailable = outcome.audit == AuditWriteStatusV1::Unavailable;
    let mut response = (StatusCode::OK, Json(outcome)).into_response();
    if audit_unavailable {
        response.headers_mut().insert(
            HeaderName::from_static("x-aiguard-audit"),
            HeaderValue::from_static("unavailable"),
        );
    }
    Ok(response)
}
