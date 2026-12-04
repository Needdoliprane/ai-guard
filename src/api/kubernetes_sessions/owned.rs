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
        KubernetesSessionReservationCloseReasonV2, KubernetesSessionReservationCloseV2,
        KubernetesSessionReservationFailureV2, KubernetesSessionReservationIntentV2,
        effects::{
            KubernetesSessionEffectRequestV2, KubernetesSessionEffectResultV2,
            KubernetesSessionSettlementV2, KubernetesSessionTerminalV2,
            KubernetesSessionUncertainResolutionV2,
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
        .route(Operation::Abandon.router_path(), post(abandon))
        .route(
            Operation::ClaimEffect.router_path(),
            post(claim_effect).get(effect_state),
        )
        .route(Operation::EffectResult.router_path(), post(effect_result))
        .route(
            Operation::ResolveUncertain.router_path(),
            post(resolve_uncertain),
        )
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
async fn admit(operation: Operation, request: Request) -> Result<Admitted, Box<Response>> {
    let (parts, body) = request.into_parts();
    let work = parts
        .extensions
        .get::<Arc<OwnedKubernetesSessionWork>>()
        .cloned();
    let admission = admission(
        operation,
        parts.extensions.get::<OwnedKubernetesSessionRoute>(),
        work.as_ref().map(|work| work.operation()),
        parts.method.as_str(),
        parts.uri.query().is_some(),
        parts.uri.path(),
    );
    let (Some(work), Admission::Admitted { reservation_id }) = (work, admission) else {
        return Err(Box::new(human_sources::unavailable().into_response()));
    };
    if parts.headers.get_all(header::ORIGIN).iter().count() > 1
        || parts.headers.get_all("sec-fetch-site").iter().count() > 1
    {
        return Err(Box::new(refusal(Code::Forbidden).into_response()));
    }
    let body = to_bytes(body, operation.request_limit())
        .await
        .map_err(|_| Box::new(invalid().into_response()))?
        .to_vec();
    if operation.request_limit() == 0 && !body.is_empty() {
        return Err(Box::new(invalid().into_response()));
    }
    Ok(Admitted {
        work,
        reservation_id,
        body,
    })
}

/// Admission of one owned handler. Closed: only the gate's exact
/// classification of this operation admits the request.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Refused,
    /// The canonical reservation segment of the gate's classified target.
    Admitted {
        reservation_id: Option<String>,
    },
}

/// Admission from the gate's private extensions: the route marker and the
/// retained work of this exact operation, its method and no query. The
/// marker carries the gate's classification of the complete target, which
/// supplies the reservation segment. As a second check, the path this
/// handler sees inside the `/api/v1` nest, with that prefix restored, must
/// classify to the same target; it never replaces the marker. An absent or
/// different marker, work, method, query or path refuses.
fn admission(
    operation: Operation,
    marker: Option<&OwnedKubernetesSessionRoute>,
    work: Option<Operation>,
    method: &str,
    query: bool,
    nested_path: &str,
) -> Admission {
    let (Some(marker), Some(work)) = (marker, work) else {
        return Admission::Refused;
    };
    let same_target = Operation::classify(method, &format!("/api/v1{nested_path}"))
        .is_some_and(|target| &target == marker.target());
    if marker.operation() == operation
        && work == operation
        && method == operation.method()
        && !query
        && same_target
    {
        Admission::Admitted {
            reservation_id: marker.reservation_id().map(str::to_owned),
        }
    } else {
        Admission::Refused
    }
}

/// A closed R2 request DTO: one JSON content type, unique keys, bounded
/// depth, then the gateway dictionary and this bearer must not appear in it.
fn input<T: DeserializeOwned + Serialize>(
    admitted: &Admitted,
    headers_json: bool,
) -> Result<T, Box<Response>> {
    if !headers_json {
        return Err(Box::new(invalid().into_response()));
    }
    let value = crate::json::decode_unique(&admitted.body, 64)
        .map_err(|_| Box::new(invalid().into_response()))?;
    let parsed: T =
        serde_json::from_value(value).map_err(|_| Box::new(invalid().into_response()))?;
    let screened =
        serde_json::to_value(&parsed).map_err(|_| Box::new(invalid().into_response()))?;
    if admitted.work.redactor().value_unclipped(&screened) != screened {
        return Err(Box::new(invalid().into_response()));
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
    F: FnMut(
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

fn reservation(admitted: &Admitted) -> Result<String, Box<Response>> {
    admitted
        .reservation_id
        .clone()
        .ok_or_else(|| Box::new(invalid().into_response()))
}

fn policy_denied() -> anyhow::Error {
    KubernetesSessionReservationFailureV2::PermissionDenied.into()
}

async fn protocol(request: Request) -> Response {
    let admitted = match admit(Operation::Protocol, request).await {
        Ok(admitted) => admitted,
        Err(response) => return *response,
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
        Err(response) => return *response,
    };
    let intent: KubernetesSessionReservationIntentV2 = match input(&admitted, json) {
        Ok(intent) => intent,
        Err(response) => return *response,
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
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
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
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    let confirmation: SessionConfirmationRequestV2 = match input(&admitted, json) {
        Ok(confirmation) => confirmation,
        Err(response) => return *response,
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
                request_id: confirmation.request_id.clone(),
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
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    let effect: KubernetesSessionEffectRequestV2 = match input(&admitted, json) {
        Ok(effect) => effect,
        Err(response) => return *response,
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
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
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
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    let result: KubernetesSessionEffectResultV2 = match input(&admitted, json) {
        Ok(result) => result,
        Err(response) => return *response,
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
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    let terminal: KubernetesSessionTerminalV2 = match input(&admitted, json) {
        Ok(terminal) => terminal,
        Err(response) => return *response,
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
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    let settlement: KubernetesSessionSettlementV2 = match input(&admitted, json) {
        Ok(settlement) => settlement,
        Err(response) => return *response,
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

async fn abandon(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::Abandon, request).await {
        Ok(admitted) => admitted,
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    let close: KubernetesSessionReservationCloseV2 = match input(&admitted, json) {
        Ok(close) => close,
        Err(response) => return *response,
    };
    if close.validate().is_err()
        || close.reservation_id != id
        || close.reason != KubernetesSessionReservationCloseReasonV2::PreparationAbandoned
    {
        return invalid().into_response();
    }
    serve(
        admitted,
        Operation::Abandon,
        |_| StatusCode::OK,
        move |store, scope, _| store.owned_close_kubernetes_session_before_effect(scope, &close),
    )
    .await
}

async fn resolve_uncertain(request: Request) -> Response {
    let json = json_content(&request);
    let admitted = match admit(Operation::ResolveUncertain, request).await {
        Ok(admitted) => admitted,
        Err(response) => return *response,
    };
    let id = match reservation(&admitted) {
        Ok(id) => id,
        Err(response) => return *response,
    };
    let resolution: KubernetesSessionUncertainResolutionV2 = match input(&admitted, json) {
        Ok(resolution) => resolution,
        Err(response) => return *response,
    };
    if resolution.validate().is_err() || resolution.reservation_id != id {
        return invalid().into_response();
    }
    serve(
        admitted,
        Operation::ResolveUncertain,
        |_| StatusCode::OK,
        move |store, scope, _| {
            store.owned_resolve_kubernetes_session_uncertain_create(scope, &resolution)
        },
    )
    .await
}

#[cfg(test)]
#[path = "owned_acceptance_tests.rs"]
mod acceptance_tests;

#[cfg(test)]
mod admission_tests {
    use super::*;

    const ID: &str = "4f1b2a3c-5d6e-4f70-8a91-b2c3d4e5f607";
    const OTHER_ID: &str = "5a2c3b4d-6e7f-4a81-9b02-c3d4e5f60718";

    /// The complete `/api/v1` target of `operation` for `id`.
    fn full_path(operation: Operation, id: &str) -> String {
        operation.matched_path().replace("{id}", id)
    }
    /// The path a handler sees inside the `/api/v1` nest.
    fn nested(operation: Operation, id: &str) -> String {
        full_path(operation, id)
            .strip_prefix("/api/v1")
            .expect("an /api/v1 target")
            .to_owned()
    }
    /// The gate's classification of the complete target.
    fn marker(operation: Operation) -> OwnedKubernetesSessionRoute {
        OwnedKubernetesSessionRoute::classified_for_test(
            Operation::classify(operation.method(), &full_path(operation, ID))
                .expect("exact target"),
        )
    }

    #[test]
    fn a_handler_admits_only_the_gate_marker_and_work_of_its_own_operation() {
        use Admission::Refused;
        for operation in Operation::ALL {
            let expected = Admission::Admitted {
                reservation_id: (!matches!(operation, Operation::Protocol | Operation::Reserve))
                    .then(|| ID.to_owned()),
            };
            let own = marker(operation);
            let method = operation.method();
            let path = nested(operation, ID);
            assert_eq!(
                admission(operation, Some(&own), Some(operation), method, false, &path),
                expected,
                "{operation:?}"
            );
            // Absent marker or work: refused, never classified from the URI.
            assert_eq!(
                admission(operation, None, Some(operation), method, false, &path),
                Refused
            );
            assert_eq!(
                admission(operation, Some(&own), None, method, false, &path),
                Refused
            );
            // Exact method and no query.
            let other_method = if method == "GET" { "POST" } else { "GET" };
            assert_eq!(
                admission(
                    operation,
                    Some(&own),
                    Some(operation),
                    other_method,
                    false,
                    &path
                ),
                Refused
            );
            assert_eq!(
                admission(operation, Some(&own), Some(operation), "HEAD", false, &path),
                Refused
            );
            assert_eq!(
                admission(operation, Some(&own), Some(operation), method, true, &path),
                Refused
            );
            // The nested path must classify to the marker's own target: not
            // the unstripped target, another reservation or another route.
            let unstripped = full_path(operation, ID);
            assert_eq!(
                admission(
                    operation,
                    Some(&own),
                    Some(operation),
                    method,
                    false,
                    &unstripped
                ),
                Refused
            );
            if expected
                != (Admission::Admitted {
                    reservation_id: None,
                })
            {
                let other = nested(operation, OTHER_ID);
                assert_eq!(
                    admission(
                        operation,
                        Some(&own),
                        Some(operation),
                        method,
                        false,
                        &other
                    ),
                    Refused
                );
            }
            // A marker, work or path of any other operation is refused.
            for other in Operation::ALL
                .into_iter()
                .filter(|other| *other != operation)
            {
                let foreign = marker(other);
                assert_eq!(
                    admission(
                        operation,
                        Some(&foreign),
                        Some(operation),
                        method,
                        false,
                        &path
                    ),
                    Refused,
                    "{operation:?} admitted the marker of {other:?}"
                );
                assert_eq!(
                    admission(operation, Some(&own), Some(other), method, false, &path),
                    Refused,
                    "{operation:?} admitted the work of {other:?}"
                );
                if other.router_path() != operation.router_path() {
                    assert_eq!(
                        admission(
                            operation,
                            Some(&own),
                            Some(operation),
                            method,
                            false,
                            &nested(other, ID)
                        ),
                        Refused,
                        "{operation:?} admitted the path of {other:?}"
                    );
                }
            }
        }
    }
}
