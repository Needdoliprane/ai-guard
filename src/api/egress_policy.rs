//! E1 policy administration via nominative human identity (`ApproveEgress`).
//! No technical runner/viewer credentials or legacy writers.
use super::human::{HumanProofSource, VerifiedHuman};
use super::*;
use crate::control::egress_policy::{
    EgressPolicyAdminErrorV1 as E, EgressPolicyReceiptV1, EgressReplacePolicyRequestV1,
    EgressRevokePolicyRequestV1, REQUEST_BYTES,
};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequestParts, rejection::BytesRejection},
    http::request::Parts,
};

mod inspection;

pub(super) fn router() -> Router<GatewayState> {
    Router::new()
        .route(
            "/egress/policies/replace",
            post(replace).layer(DefaultBodyLimit::max(REQUEST_BYTES)),
        )
        .route(
            "/egress/policies/revoke",
            post(revoke).layer(DefaultBodyLimit::max(REQUEST_BYTES)),
        )
        .merge(inspection::router())
}

pub(in crate::api) fn failure(error: E) -> (StatusCode, Json<Value>) {
    let status = error
        .http_status()
        .and_then(|value| StatusCode::from_u16(value).ok())
        .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    (
        status,
        Json(
            json!({"error":{"code":error.code(),"outcome":"unresolved","retry_action":"resume_same_operation"}}),
        ),
    )
}

pub(super) fn map_human_error_kind((status, Json(body)): (StatusCode, Json<Value>)) -> E {
    match status {
        StatusCode::UNAUTHORIZED => E::Unauthenticated,
        StatusCode::FORBIDDEN => E::Forbidden,
        StatusCode::BAD_REQUEST => E::InvalidRequest,
        StatusCode::CONFLICT => E::Conflict,
        StatusCode::TOO_MANY_REQUESTS => E::Capacity,
        StatusCode::SERVICE_UNAVAILABLE
            if body.pointer("/error/retry_action").and_then(Value::as_str) == Some("retry") =>
        {
            E::Busy
        }
        _ => E::Unavailable,
    }
}

pub(super) fn map_human_error(err: (StatusCode, Json<Value>)) -> (StatusCode, Json<Value>) {
    failure(map_human_error_kind(err))
}

pub(super) fn payload_too_large() -> (StatusCode, Json<Value>) {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(
            json!({"error":{"code":E::InvalidRequest.code(),"outcome":"unresolved","retry_action":"resume_same_operation"}}),
        ),
    )
}

pub(super) fn body_rejection(err: BytesRejection) -> (StatusCode, Json<Value>) {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        payload_too_large()
    } else {
        failure(E::InvalidRequest)
    }
}

pub(super) struct NominativePolicyOperator<const MUTATE: bool> {
    pub(super) proof: VerifiedHuman,
    pub(super) headers: HeaderMap,
}

impl<const MUTATE: bool> FromRequestParts<GatewayState> for NominativePolicyOperator<MUTATE> {
    type Rejection = (StatusCode, Json<Value>);
    async fn from_request_parts(
        parts: &mut Parts,
        state: &GatewayState,
    ) -> Result<Self, Self::Rejection> {
        let Some(owned) = state.owned_human.as_ref() else {
            return Err(failure(E::Unavailable));
        };
        if !owned.healthy()
            || parts.method != axum::http::Method::POST
            || parts.uri.query().is_some()
        {
            return Err(failure(E::Unavailable));
        }
        // Authenticate BEFORE Content-Type, Content-Length, and body buffering
        // so unauthenticated callers always receive 401.
        let proof = if MUTATE {
            VerifiedHuman::from_request_parts_for_writer(parts, state).await
        } else {
            VerifiedHuman::from_request_parts(parts, state).await
        }
        .map_err(map_human_error)?;
        let (context, tenant) =
            human::registered_context(state, &proof, &parts.headers).map_err(map_human_error)?;
        if context.binding.mode != crate::identity::ContextModeV1::Administration {
            return Err(failure(E::Forbidden));
        }
        let source = resolve_owned_source(owned, &proof, &tenant.tenant_id).map_err(failure)?;
        if owned.sources[source].descriptor().required_format < 15 {
            return Err(failure(E::MigrationRequired));
        }
        // Enforce live durable capability (ApproveEgress for mutations;
        // ApproveEgress | ReadTenantMetadata for inspection) BEFORE Content-Type,
        // Content-Length (413), and request body buffering.
        let usage = owned.admit().map_err(|_| failure(E::Unavailable))?;
        let state_for_check = state.clone();
        let headers_for_check = parts.headers.clone();
        let checked: Result<VerifiedHuman, E> = store_io::run_retaining(
            state.io.clone(),
            Some(tenant.io.clone()),
            store_io::Lane::Read,
            false,
            usage,
            move || {
                Ok((|| -> Result<VerifiedHuman, E> {
                    if MUTATE {
                        human::reauthenticate_for_writer(&state_for_check, &proof)
                    } else {
                        human::reauthenticate(&state_for_check, &proof)
                    }
                    .map_err(map_human_error_kind)?;
                    let (_, _, scope) = if MUTATE {
                        human::selected_context_for_writer(
                            &state_for_check,
                            &proof,
                            &headers_for_check,
                        )
                    } else {
                        human::selected_context(&state_for_check, &proof, &headers_for_check)
                    }
                    .map_err(map_human_error_kind)?;
                    let permitted = scope.mode() == crate::identity::ContextModeV1::Administration
                        && if MUTATE {
                            scope.has_capability(crate::identity::HumanCapabilityV1::ApproveEgress)
                        } else {
                            scope.has_capability(crate::identity::HumanCapabilityV1::ApproveEgress)
                                || scope.has_capability(
                                    crate::identity::HumanCapabilityV1::ReadTenantMetadata,
                                )
                        };
                    if !permitted {
                        return Err(E::Forbidden);
                    }
                    Ok(proof)
                })())
            },
        )
        .await
        .map_err(map_human_error)?;
        let proof = checked.map_err(failure)?;
        let mut content_types = parts.headers.get_all(header::CONTENT_TYPE).iter();
        if content_types.next() != Some(&HeaderValue::from_static("application/json"))
            || content_types.next().is_some()
        {
            return Err(failure(E::InvalidRequest));
        }
        for value in parts.headers.get_all(header::CONTENT_LENGTH) {
            let length = value
                .to_str()
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok())
                .ok_or_else(|| failure(E::InvalidRequest))?;
            if length > REQUEST_BYTES as u64 {
                return Err(payload_too_large());
            }
        }
        Ok(Self {
            proof,
            headers: parts.headers.clone(),
        })
    }
}

pub(super) fn resolve_owned_source(
    owned: &human_sources::OwnedHumanGateway,
    proof: &VerifiedHuman,
    tenant_id: &str,
) -> Result<usize, E> {
    match &proof.source {
        HumanProofSource::Local(source) => {
            if owned
                .sources
                .get(*source)
                .and_then(|token| token.descriptor().tenant_id.as_deref())
                == Some(tenant_id)
            {
                Ok(*source)
            } else {
                Err(E::Unavailable)
            }
        }
        HumanProofSource::Oidc(_) => {
            let mut matched = owned.sources.iter().enumerate().filter_map(|(idx, token)| {
                (token.descriptor().tenant_id.as_deref() == Some(tenant_id)).then_some(idx)
            });
            match (matched.next(), matched.next()) {
                (Some(idx), None) => Ok(idx),
                _ => Err(E::Unavailable),
            }
        }
    }
}

pub(super) async fn run_policy_operation<const MUTATE: bool, T, F>(
    state: &GatewayState,
    operator: NominativePolicyOperator<MUTATE>,
    lane: store_io::Lane,
    operation: F,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(
            &human_sources::OwnedHumanGateway,
            usize,
            &Store,
            &crate::identity::AuthorizedScopeV1,
            &Redactor,
        ) -> Result<T, E>
        + Send
        + 'static,
{
    let owned = state
        .owned_human
        .as_ref()
        .ok_or_else(|| failure(E::Unavailable))?;
    let usage = owned.admit().map_err(|_| failure(E::Unavailable))?;
    let (_, tenant) = human::registered_context(state, &operator.proof, &operator.headers)
        .map_err(map_human_error)?;
    let tenant_io = tenant.io.clone();
    let state = state.clone();
    let owned = owned.clone();
    let outcome: Result<T, E> = store_io::run_retaining(
        state.io.clone(),
        Some(tenant_io),
        lane,
        true,
        usage,
        move || {
            Ok((|| -> Result<T, E> {
                if MUTATE {
                    human::reauthenticate_for_writer(&state, &operator.proof)
                } else {
                    human::reauthenticate(&state, &operator.proof)
                }
                .map_err(map_human_error_kind)?;
                let (context, tenant, scope) = if MUTATE {
                    human::selected_context_for_writer(&state, &operator.proof, &operator.headers)
                } else {
                    human::selected_context(&state, &operator.proof, &operator.headers)
                }
                .map_err(map_human_error_kind)?;
                let source = resolve_owned_source(&owned, &operator.proof, &tenant.tenant_id)?;
                let store = tenant.store.sqlite_api().map_err(|_| E::Unavailable)?;
                let result = operation(&owned, source, store, &scope, &operator.proof.redactor)?;
                if MUTATE {
                    human::reauthenticate_for_writer(&state, &operator.proof)
                } else {
                    human::reauthenticate(&state, &operator.proof)
                }
                .map_err(map_human_error_kind)?;
                let (current, _, _) = if MUTATE {
                    human::selected_context_for_writer(&state, &operator.proof, &operator.headers)
                } else {
                    human::selected_context(&state, &operator.proof, &operator.headers)
                }
                .map_err(map_human_error_kind)?;
                if current.id != context.id
                    || current.authorization_version != context.authorization_version
                    || !owned.healthy()
                {
                    return Err(E::Unavailable);
                }
                Ok(result)
            })())
        },
    )
    .await
    .map_err(map_human_error)?;
    outcome.map_err(failure)
}

fn response(receipt: EgressPolicyReceiptV1) -> ApiResult<Response> {
    let bytes = receipt
        .canonical_bytes()
        .map_err(|_| failure(E::Unavailable))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

async fn replace(
    State(state): State<GatewayState>,
    operator: NominativePolicyOperator<true>,
    body: Result<Bytes, BytesRejection>,
) -> ApiResult<Response> {
    let body = body.map_err(body_rejection)?;
    let request = EgressReplacePolicyRequestV1::from_json(&body).map_err(failure)?;
    let receipt = run_policy_operation(
        &state,
        operator,
        store_io::Lane::Control,
        move |owned, source, store, scope, _redactor| {
            owned.egress_replace_policy(source, store, scope, &request)
        },
    )
    .await?;
    response(receipt)
}

async fn revoke(
    State(state): State<GatewayState>,
    operator: NominativePolicyOperator<true>,
    body: Result<Bytes, BytesRejection>,
) -> ApiResult<Response> {
    let body = body.map_err(body_rejection)?;
    let request = EgressRevokePolicyRequestV1::from_json(&body).map_err(failure)?;
    let receipt = run_policy_operation(
        &state,
        operator,
        store_io::Lane::Control,
        move |owned, source, store, scope, _redactor| {
            owned.egress_revoke_policy(source, store, scope, &request)
        },
    )
    .await?;
    response(receipt)
}
