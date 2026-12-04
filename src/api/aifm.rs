//! HTTP handlers for the Mode 2 AIFM-023 control plane under
//! `/api/v1/installations/{installation_id}/...`.
//!
//! Authentication (`AifmAuthenticated`) always runs BEFORE parsing `Path` or
//! consuming request bodies. In Mode 1 Standalone (`state.aifm == None`), all
//! routes fail closed with `404 Not Found`.
use super::GatewayState;
use crate::aifm::{
    AifmErrorCodeV1, AifmErrorEnvelopeV1, AifmMachineIdentity, AifmService, AifmServiceError,
    MissionMutationRequestV1, MissionOperationRequestV1, PolicyActivationRequestV1,
    PutPolicyRevisionRequestV1,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, FromRequestParts, Path},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::de::DeserializeOwned;
use std::{sync::Arc, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

const MAX_CONTROL_JSON_BYTES: usize = 64 * 1024;
const MAX_POLICY_REVISION_BYTES: usize = 2 * 1024 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

const AIFM_POLICY_REVISION_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-revisions/{revision}";
const AIFM_POLICY_ACTIVATIONS_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-activations";
const AIFM_POLICY_ACTIVATION_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-activations/{operation_id}";
const AIFM_POLICY_OBSERVATION_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-observation";
const AIFM_MISSION_OPERATIONS_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations";
const AIFM_MISSION_OPERATION_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}";
const AIFM_MISSION_ADMISSION_PATH: &str =
    "/api/v1/installations/{installation_id}/missions/{mission_id}/admission";
const AIFM_MISSION_CANCEL_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/cancel";
const AIFM_MISSION_REMOVE_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/remove";

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route(
            "/installations/{installation_id}/policy-revisions/{revision}",
            put(put_policy_revision)
                .get(get_policy_revision)
                .layer(DefaultBodyLimit::max(MAX_POLICY_REVISION_BYTES)),
        )
        .route(
            "/installations/{installation_id}/policy-activations",
            post(activate_policy),
        )
        .route(
            "/installations/{installation_id}/policy-activations/{operation_id}",
            get(get_policy_activation),
        )
        .route(
            "/installations/{installation_id}/policy-observation",
            get(observe_policy),
        )
        .route(
            "/installations/{installation_id}/mission-operations",
            post(submit_mission_operation),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}",
            get(get_mission_operation),
        )
        .route(
            "/installations/{installation_id}/missions/{mission_id}/admission",
            get(observe_mission_admission),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}/cancel",
            post(cancel_mission_operation),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}/remove",
            post(remove_mission_operation),
        )
}

pub(super) fn is_aifm_template(template: &str) -> bool {
    matches!(
        template,
        AIFM_POLICY_REVISION_PATH
            | AIFM_POLICY_ACTIVATIONS_PATH
            | AIFM_POLICY_ACTIVATION_DETAIL_PATH
            | AIFM_POLICY_OBSERVATION_PATH
            | AIFM_MISSION_OPERATIONS_PATH
            | AIFM_MISSION_OPERATION_DETAIL_PATH
            | AIFM_MISSION_ADMISSION_PATH
            | AIFM_MISSION_CANCEL_PATH
            | AIFM_MISSION_REMOVE_PATH
    )
}

type AifmApiResult<T> = Result<T, (StatusCode, Json<AifmErrorEnvelopeV1>)>;

fn err_response(error: AifmServiceError) -> (StatusCode, Json<AifmErrorEnvelopeV1>) {
    (error.status_code(), Json(error.envelope()))
}

fn err_code(code: AifmErrorCodeV1) -> (StatusCode, Json<AifmErrorEnvelopeV1>) {
    err_response(AifmServiceError::new(code))
}

struct AifmAuthenticated {
    service: Arc<AifmService>,
    identity: AifmMachineIdentity,
    _permit: OwnedSemaphorePermit,
}

impl FromRequestParts<GatewayState> for AifmAuthenticated {
    type Rejection = (StatusCode, Json<AifmErrorEnvelopeV1>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &GatewayState,
    ) -> Result<Self, Self::Rejection> {
        // Fail closed in Mode 1 Standalone before touching credentials, path or body.
        let Some(service) = state.aifm.as_ref().cloned() else {
            return Err(err_code(AifmErrorCodeV1::NotFound));
        };
        let identity = match service.authenticator().authenticate_headers(&parts.headers) {
            Ok(identity) => identity,
            Err(_) => {
                // 11-008: Rate-capped companion audit trail for HTTP 401 refusals.
                let audit_service = Arc::clone(&service);
                let method = parts.method.as_str().to_owned();
                let path = parts.uri.path().to_owned();
                let _ = tokio::task::spawn_blocking(move || {
                    audit_service.record_auth_refusal(
                        "auth.refused.unauthorized",
                        "unauthenticated",
                        &method,
                        &path,
                        "invalid_or_missing_bearer",
                    );
                })
                .await;
                return Err(err_code(AifmErrorCodeV1::Unauthorized));
            }
        };
        // 12B-002: Cap concurrent in-flight requests per authenticated credential.
        let Some(permit) = service.try_acquire_credential_slot(&identity.credential_id) else {
            return Err(err_code(AifmErrorCodeV1::TooManyRequests));
        };
        // 11-009: Reject unexpected query strings with 400 INVALID_REQUEST.
        if parts.uri.query().is_some() {
            return Err(err_code(AifmErrorCodeV1::InvalidRequest));
        }
        Ok(Self {
            service,
            identity,
            _permit: permit,
        })
    }
}

async fn verify_scope_async(
    service: &Arc<AifmService>,
    identity: &AifmMachineIdentity,
    installation_id: Uuid,
) -> AifmApiResult<()> {
    let service = Arc::clone(service);
    let identity = identity.clone();
    tokio::task::spawn_blocking(move || {
        service.verify_installation_scope(&identity, installation_id)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)
}

async fn audit_forbidden_role(
    service: &Arc<AifmService>,
    identity: &AifmMachineIdentity,
    method: &'static str,
    path: &'static str,
    reason: &'static str,
) {
    let service = Arc::clone(service);
    let actor = identity.credential_id.clone();
    let _ = tokio::task::spawn_blocking(move || {
        service.record_auth_refusal("auth.refused.forbidden", &actor, method, path, reason);
    })
    .await;
}

fn parse_canonical_uuid(raw: &str) -> Result<Uuid, (StatusCode, Json<AifmErrorEnvelopeV1>)> {
    Uuid::parse_str(raw)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == raw)
        .ok_or_else(|| err_code(AifmErrorCodeV1::InvalidRequest))
}

fn parse_positive_revision(raw: &str) -> Result<u64, (StatusCode, Json<AifmErrorEnvelopeV1>)> {
    if raw.is_empty()
        || raw.len() > 19
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || raw.starts_with('0')
    {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    raw.parse::<u64>()
        .ok()
        .filter(|v| (1..=i64::MAX as u64).contains(v))
        .ok_or_else(|| err_code(AifmErrorCodeV1::InvalidRequest))
}

fn is_length_limit_error(err: &dyn std::error::Error) -> bool {
    let mut current: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = current {
        if e.to_string().to_ascii_lowercase().contains("length limit") {
            return true;
        }
        current = e.source();
    }
    false
}

async fn decode_strict_json<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    max_bytes: usize,
) -> AifmApiResult<T> {
    let content_type_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        });
    if !content_type_ok {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    // 12B-002: Immediately reject declared Content-Length > max_bytes without
    // polling the request body, and reject malformed or duplicate headers.
    let mut content_lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(first) = content_lengths.next() {
        if content_lengths.next().is_some() {
            return Err(err_code(AifmErrorCodeV1::InvalidRequest));
        }
        let declared = first
            .to_str()
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .ok_or_else(|| err_code(AifmErrorCodeV1::InvalidRequest))?;
        if declared > max_bytes as u64 {
            return Err(err_code(AifmErrorCodeV1::PayloadTooLarge));
        }
    }
    // 12B-002: Bound body collection wall-clock time to defeat slow-body stalls.
    let bytes = match tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, max_bytes))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            if is_length_limit_error(&err) {
                return Err(err_code(AifmErrorCodeV1::PayloadTooLarge));
            }
            return Err(err_code(AifmErrorCodeV1::InvalidRequest));
        }
        Err(_) => return Err(err_code(AifmErrorCodeV1::RequestTimeout)),
    };
    if bytes.is_empty() {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    if bytes.len() > max_bytes {
        return Err(err_code(AifmErrorCodeV1::PayloadTooLarge));
    }
    let value = crate::json::decode_unique(&bytes, 32)
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?;
    serde_json::from_value(value).map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))
}

async fn put_policy_revision(
    auth: AifmAuthenticated,
    Path((installation_raw, revision_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let revision = parse_positive_revision(&revision_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_write_policy() {
        audit_forbidden_role(
            &service,
            &identity,
            "PUT",
            AIFM_POLICY_REVISION_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: PutPolicyRevisionRequestV1 =
        decode_strict_json(&headers, body, MAX_POLICY_REVISION_BYTES).await?;
    let (status, obs) = tokio::task::spawn_blocking(move || {
        service.put_policy_revision(&identity, installation_id, revision, request)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn get_policy_revision(
    auth: AifmAuthenticated,
    Path((installation_raw, revision_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let revision = parse_positive_revision(&revision_raw)?;
    let obs = tokio::task::spawn_blocking(move || {
        service.get_policy_revision(&identity, installation_id, revision)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn activate_policy(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_write_policy() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_POLICY_ACTIVATIONS_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: PolicyActivationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = tokio::task::spawn_blocking(move || {
        service.activate_policy(&identity, installation_id, request)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn get_policy_activation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    let obs = tokio::task::spawn_blocking(move || {
        service.get_policy_activation(&identity, installation_id, operation_id)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn observe_policy(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let obs =
        tokio::task::spawn_blocking(move || service.observe_policy(&identity, installation_id))
            .await
            .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
            .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn submit_mission_operation(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_OPERATIONS_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: MissionOperationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = service
        .submit_mission_operation(&identity, installation_id, request)
        .await
        .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn get_mission_operation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    let obs = service
        .get_mission_operation(&identity, installation_id, operation_id)
        .await
        .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn observe_mission_admission(
    auth: AifmAuthenticated,
    Path((installation_raw, mission_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let mission_id = parse_canonical_uuid(&mission_raw)?;
    let view = service
        .observe_mission_admission(&identity, installation_id, mission_id)
        .await
        .map_err(err_response)?;
    Ok((StatusCode::OK, Json(view)).into_response())
}

async fn cancel_mission_operation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_CANCEL_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: MissionMutationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = service
        .cancel_mission_operation(&identity, installation_id, operation_id, request)
        .await
        .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn remove_mission_operation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_REMOVE_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: MissionMutationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = service
        .remove_mission_operation(&identity, installation_id, operation_id, request)
        .await
        .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}
