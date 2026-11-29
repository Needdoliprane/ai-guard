//! Owned broker routes of the Kubernetes V2 session operations (G11 Source17
//! port, first tranche).
//!
//! A handler serves a request only with the private route marker and the
//! retained work that the control transport gate attached after the owned
//! broker proof was authenticated for this exact operation, before any body
//! was read. Without them it refuses like any other unadopted owned target.
//! Request and response bodies are the R2 DTOs, read from bounded bytes and
//! validated as on the R2 routes. Owned proof, source and transport refusals
//! use the closed owned envelope; a refusal of the session entry itself uses
//! the session lifecycle envelope. A positive DTO is published only after its
//! Store commit and redaction screen.
use super::lifecycle::{failure, invalid};
use super::*;
use crate::{
    api::{
        auth::owned_broker_supervision::{OwnedKubernetesSessionWork, OwnedSessionRefusal},
        control_transport::OwnedKubernetesSessionRoute,
        owned_brokers::refusal,
    },
    broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2 as Code,
    control::kubernetes_session::{
        KubernetesSessionReservationFailureV2, KubernetesSessionReservationIntentV2,
        effects::{
            KubernetesSessionEffectRequestV2, KubernetesSessionEffectResultV2,
            KubernetesSessionSettlementV2, KubernetesSessionTerminalV2,
        },
        lifecycle::{
            MAX_RESPONSE_BYTES, SessionConfirmationRequestV2, SessionConfirmationResponseV2,
            SessionProtocolV2,
        },
        owned::OwnedKubernetesSessionOperationV2 as Operation,
    },
};
use serde::de::DeserializeOwned;

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route(Operation::Protocol.router_path(), get(protocol))
        .route(Operation::Reserve.router_path(), post(reserve))
        .route(Operation::Observe.router_path(), get(observe))
        .route(Operation::Confirm.router_path(), post(confirm))
        .route(
            Operation::ClaimEffect.router_path(),
            post(claim_effect).get(effect_state),
        )
        .route(Operation::EffectResult.router_path(), post(effect_result))
        .route(Operation::Terminal.router_path(), post(terminal))
        .route(Operation::Settle.router_path(), post(settle))
}

/// The admitted work, the reservation segment of the exact target and the
/// bounded body. Nothing here touches the Store.
struct Admitted {
    work: Arc<OwnedKubernetesSessionWork>,
    reservation_id: Option<String>,
    body: Vec<u8>,
}

/// The private marker and retained work of this operation, with its exact
/// method and no query; then the browser-origin screen and the body already
/// bounded by the gate. The marker carries the gate's classification of the
/// complete target: this nested handler sees the path without its `/api/v1`
/// prefix and never classifies it again. A request without them never
/// reaches a session entry.
async fn admit(operation: Operation, request: Request) -> Result<Admitted, Response> {
    let (parts, body) = request.into_parts();
    let marker = parts
        .extensions
        .get::<OwnedKubernetesSessionRoute>()
        .cloned();
    let work = parts
        .extensions
        .get::<Arc<OwnedKubernetesSessionWork>>()
        .cloned();
    let (Some(marker), Some(work)) = (marker, work) else {
        return Err(human_sources::unavailable().into_response());
    };
    if marker.operation() != operation
        || work.operation() != operation
        || parts.method.as_str() != operation.method()
        || parts.uri.query().is_some()
    {
        return Err(human_sources::unavailable().into_response());
    }
    if parts.headers.get_all(header::ORIGIN).iter().count() > 1
        || parts.headers.get_all("sec-fetch-site").iter().count() > 1
    {
        return Err(refusal(Code::Forbidden).into_response());
    }
    let body = to_bytes(body, operation.request_limit())
        .await
        .map_err(|_| invalid().into_response())?
        .to_vec();
    if operation.request_limit() == 0 && !body.is_empty() {
        return Err(invalid().into_response());
    }
    Ok(Admitted {
        work,
        reservation_id: marker.reservation_id().map(str::to_owned),
        body,
    })
}

/// A closed R2 request DTO: one JSON content type, unique keys, bounded
/// depth, then the gateway dictionary and this bearer must not appear in it.
fn input<T: DeserializeOwned + Serialize>(
    admitted: &Admitted,
    headers_json: bool,
) -> Result<T, Response> {
    if !headers_json {
        return Err(invalid().into_response());
    }
    let value =
        crate::json::decode_unique(&admitted.body, 64).map_err(|_| invalid().into_response())?;
    let parsed: T = serde_json::from_value(value).map_err(|_| invalid().into_response())?;
    let screened = serde_json::to_value(&parsed).map_err(|_| invalid().into_response())?;
    if admitted.work.redactor().value_unclipped(&screened) != screened {
        return Err(invalid().into_response());
    }
    Ok(parsed)
}

fn json_content(request: &Request) -> bool {
    let types = request.headers().get_all(header::CONTENT_TYPE);
    types.iter().count() == 1
        && types
            .iter()
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
}

/// After a mutating commit an unpublishable DTO is withheld: the broker
/// reconciles the same operation by its exact replay.
fn published<T: Serialize>(status: StatusCode, value: &T, mutating: bool) -> Response {
    let unpublishable = || {
        refusal(if mutating {
            Code::ResponseWithheld
        } else {
            Code::ResponseUnpublishable
        })
        .into_response()
    };
    let Ok(bytes) = serde_json::to_vec(value) else {
        return unpublishable();
    };
    if bytes.len() > MAX_RESPONSE_BYTES {
        return unpublishable();
    }
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response()
}

/// Owned codes keep the closed owned envelope; a session refusal returned
/// before any commit keeps the R2 lifecycle mapping of the tenant Store.
fn refused(work: &OwnedKubernetesSessionWork, refusal_value: OwnedSessionRefusal) -> Response {
    match refusal_value {
        OwnedSessionRefusal::Owned(code) => refusal(code).into_response(),
        OwnedSessionRefusal::Session(error) => failure(work.store_health(), error).into_response(),
    }
}

/// One owned operation: run its Store entry, then publish or refuse.
async fn serve<T, F>(
    admitted: Admitted,
    operation: Operation,
    status: impl FnOnce(&T) -> StatusCode,
    target: F,
) -> Response
where
    T: Serialize + Send + 'static,
    F: FnOnce(
            &crate::audit::Store,
            &crate::audit::kubernetes_session::OwnedSessionScope<'_>,
            &TenantState,
        ) -> anyhow::Result<T>
        + Send
        + 'static,
{
    let work = Arc::clone(&admitted.work);
    match admitted.work.run(operation, target).await {
        Ok(value) => published(status(&value), &value, operation.mutating()),
        Err(refusal_value) => refused(&work, refusal_value),
    }
}

fn reservation(admitted: &Admitted) -> Result<String, Response> {
    admitted
        .reservation_id
        .clone()
        .ok_or_else(|| invalid().into_response())
}

fn policy_denied() -> anyhow::Error {
    KubernetesSessionReservationFailureV2::PermissionDenied.into()
}

async fn protocol(request: Request) -> Response {
    let admitted = match admit(Operation::Protocol, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    serve(
        admitted,
        Operation::Protocol,
        |_| StatusCode::OK,
        |store, scope, tenant| {
            let (identity, effects_installed) = store.owned_kubernetes_session_protocol(scope)?;
            Ok(SessionProtocolV2 {
                version: 2,
                identity,
                reservation_policy_configured: tenant.session_reservation_policy.is_some(),
                recovery_policy_configured: tenant.session_recovery_policy.is_some(),
                effects_available: effects_installed && tenant.session_effect_policy.is_some(),
            })
        },
    )
    .await
}

async fn reserve(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::Reserve, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let intent: KubernetesSessionReservationIntentV2 = match input(&admitted, json) {
        Ok(intent) => intent,
        Err(response) => return response,
    };
    serve(
        admitted,
        Operation::Reserve,
        |response: &crate::control::kubernetes_session::KubernetesSessionReservationMutationResponseV2| {
            if response.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            }
        },
        move |store, scope, tenant| {
            let policy = tenant
                .session_reservation_policy
                .as_deref()
                .ok_or_else(policy_denied)?;
            store.owned_reserve_kubernetes_session(scope, &intent, policy, &tenant.worker_quota)
        },
    )
    .await
}

async fn observe(request: Request) -> Response {
    let admitted = match admit(Operation::Observe, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return response,
    };
    serve(
        admitted,
        Operation::Observe,
        |_| StatusCode::OK,
        move |store, scope, _| store.owned_observe_kubernetes_session(scope, &id),
    )
    .await
}

async fn confirm(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::Confirm, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let confirmation: SessionConfirmationRequestV2 = match input(&admitted, json) {
        Ok(confirmation) => confirmation,
        Err(response) => return response,
    };
    if confirmation.validate().is_err() {
        return invalid().into_response();
    }
    serve(
        admitted,
        Operation::Confirm,
        |_| StatusCode::OK,
        move |store, scope, _| {
            let (current, identity) = store.owned_confirm_kubernetes_session(
                scope,
                &id,
                &confirmation.reservation_input_hash,
            )?;
            Ok(SessionConfirmationResponseV2 {
                version: 2,
                request_id: confirmation.request_id,
                identity,
                current,
            })
        },
    )
    .await
}

async fn claim_effect(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::ClaimEffect, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let effect: KubernetesSessionEffectRequestV2 = match input(&admitted, json) {
        Ok(effect) => effect,
        Err(response) => return response,
    };
    if effect.validate().is_err() || effect.reservation_id != id {
        return invalid().into_response();
    }
    serve(
        admitted,
        Operation::ClaimEffect,
        |ack: &crate::control::kubernetes_session::effects::KubernetesSessionEffectClaimAckV2| {
            if ack.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            }
        },
        move |store, scope, tenant| {
            store.owned_claim_kubernetes_session_effect(
                scope,
                &effect,
                tenant.session_effect_policy.as_deref(),
            )
        },
    )
    .await
}

async fn effect_state(request: Request) -> Response {
    let admitted = match admit(Operation::EffectState, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return response,
    };
    serve(
        admitted,
        Operation::EffectState,
        |_| StatusCode::OK,
        move |store, scope, _| store.owned_kubernetes_session_effect_state(scope, &id),
    )
    .await
}

async fn effect_result(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::EffectResult, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let result: KubernetesSessionEffectResultV2 = match input(&admitted, json) {
        Ok(result) => result,
        Err(response) => return response,
    };
    if result.validate().is_err() || result.reservation_id != id {
        return invalid().into_response();
    }
    serve(
        admitted,
        Operation::EffectResult,
        |_| StatusCode::OK,
        move |store, scope, _| store.owned_record_kubernetes_session_effect_result(scope, &result),
    )
    .await
}

async fn terminal(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::Terminal, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let terminal: KubernetesSessionTerminalV2 = match input(&admitted, json) {
        Ok(terminal) => terminal,
        Err(response) => return response,
    };
    if terminal.validate().is_err() || terminal.reservation_id != id {
        return invalid().into_response();
    }
    serve(
        admitted,
        Operation::Terminal,
        |_| StatusCode::OK,
        move |store, scope, _| store.owned_record_kubernetes_session_terminal(scope, &terminal),
    )
    .await
}

async fn settle(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::Settle, request).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let settlement: KubernetesSessionSettlementV2 = match input(&admitted, json) {
        Ok(settlement) => settlement,
        Err(response) => return response,
    };
    if settlement.validate().is_err() || settlement.reservation_id != id {
        return invalid().into_response();
    }
    serve(
        admitted,
        Operation::Settle,
        |_| StatusCode::OK,
        move |store, scope, _| store.owned_settle_kubernetes_session(scope, &settlement),
    )
    .await
}

#[cfg(test)]
#[path = "owned_acceptance_tests.rs"]
mod acceptance_tests;
