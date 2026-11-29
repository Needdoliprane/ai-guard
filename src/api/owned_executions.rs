//! Owned broker-execution routes of the `broker_execution_owned_v1` profile.
//!
//! Only the closed members of `OwnedBrokerExecutionOperationV1` exist. The
//! operation and the identifiers it acts on are chosen by the exact server
//! route, never by a request field. A handler serves a request only with the
//! private route marker and the retained work that the control transport gate
//! attached after authenticating the owned broker proof for this exact
//! target. Without them it refuses before any body, Store or audit work, like
//! every other owned target the public router does not admit.
//!
//! Refusals are the closed execution envelope only. The launch and STOP
//! inboxes, the launch material and the provider activity are wired; a member
//! whose Store operation is not wired in this build answers
//! `operation_not_available`: it never falls back to a presence route, a
//! legacy runner route or another member, and it releases no quota, starts
//! nothing and records nothing.
use super::*;
use super::{
    auth::owned_broker_supervision::execution::OwnedBrokerExecutionWork,
    control_transport::OwnedExecutionRoute,
};
use crate::{
    broker_registry::owned_execution::{
        OwnedBrokerExecutionOperationV1 as Operation, OwnedExecutionChecked,
        OwnedExecutionErrorCodeV1 as Code,
    },
    control::session_execution::OwnedLaunchInboxRequestV1,
    provider_activity::wire::OwnedProviderActivityRequestV1,
};

pub(super) fn routes() -> Router<GatewayState> {
    Operation::ALL
        .into_iter()
        .fold(Router::new(), |router, operation| {
            let handler = move |request: Request| serve(operation, request);
            let method = if operation.method() == "GET" {
                get(handler)
            } else {
                post(handler)
            };
            router.route(&operation.router_path(), method)
        })
}

/// Closed execution refusal: the code fixes its HTTP status, stable wire code,
/// fixed prose and retry class together. No request value or secret is used.
pub(super) fn refusal(code: Code) -> (StatusCode, Json<Value>) {
    match StatusCode::from_u16(code.status()) {
        Ok(status) => (status, Json(code.body())),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(Code::ExecutionUnavailable.body()),
        ),
    }
}

async fn serve(route: Operation, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    // A request without the gate's marker and work for this exact target
    // (public router, non-owned gateway, other method or query) is refused
    // like any other unadopted owned target, before body, Store or audit work.
    let Some(work) = admitted(route, &parts) else {
        return super::human_sources::unavailable().into_response();
    };
    // Ambiguous browser-origin headers are refused, as for the presence
    // profile; the outer gateway policy still applies to the first.
    if parts.headers.get_all(header::ORIGIN).iter().count() > 1
        || parts.headers.get_all("sec-fetch-site").iter().count() > 1
    {
        return refusal(Code::Forbidden).into_response();
    }
    let json_body = json_content(&parts.headers);
    match operate(route, work, body, json_body).await {
        Ok(response) => response,
        Err(code) => refusal(code).into_response(),
    }
}

/// Exactly one `Content-Type: application/json`, as the broker transport
/// sends; a wired member that reads a body refuses anything else.
fn json_content(headers: &axum::http::HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    matches!(
        (values.next(), values.next()),
        (Some(value), None) if value.as_bytes() == b"application/json"
    )
}

/// Dispatch of the wired members. A member whose owner has not connected its
/// checked Store operation in this build answers `operation_not_available`.
async fn operate(
    route: Operation,
    work: Arc<OwnedBrokerExecutionWork>,
    body: Body,
    json_body: bool,
) -> OwnedExecutionChecked<Response> {
    let target = work.target();
    // The gate already buffered the bounded body; a GET admits zero bytes.
    let bytes = axum::body::to_bytes(body, route.request_limit())
        .await
        .map_err(|_| Code::InvalidRequest)?;
    match route {
        Operation::LaunchInbox => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let request: OwnedLaunchInboxRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            let page = work
                .run(move |store, access, window, facts, broker| {
                    store.owned_launch_inbox(access, window, facts, broker, &request)
                })
                .await?;
            published(route, &page)
        }
        Operation::StopInbox => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let request: crate::control::session_stop::OwnedStopInboxRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            let page = work
                .run(move |store, access, window, facts, broker| {
                    store.owned_stop_inbox(access, window, facts, broker, &request)
                })
                .await?;
            published(route, &page)
        }
        Operation::LaunchMaterial => {
            let launch = target.launch_operation_id().ok_or(Code::InvalidRequest)?;
            let material = work
                .run(move |store, access, window, facts, broker| {
                    store.owned_launch_material(access, window, facts, broker, launch)
                })
                .await?;
            published(route, &material)
        }
        Operation::ProviderActivity => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: OwnedProviderActivityRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            // Pure validation for the routed worker, then the request screen
            // and the tenant ingestion budget, all before any Store work.
            request
                .validate(&worker_id)
                .map_err(|_| Code::InvalidRequest)?;
            if !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_ingestion(request.events.len())?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_provider_activity(
                            access, window, facts, broker, &worker_id, &request,
                        )
                        .map(Ok)
                })
                .await?;
            published(route, &result)
        }
        Operation::InitialDecision
        | Operation::SupervisedReservation
        | Operation::WorkerTransition
        | Operation::Arm
        | Operation::ArmRead
        | Operation::WorkerClaim
        | Operation::HelperClaim
        | Operation::HelperObservation
        | Operation::HelperCleanup
        | Operation::ExportRequest
        | Operation::ExecutionEvents => Err(Code::OperationNotAvailable),
    }
}

/// Bounded JSON publication of a committed, screened positive DTO, exactly as
/// produced; an unpublishable value is refused, never truncated or masked.
fn published<T: serde::Serialize>(route: Operation, value: &T) -> OwnedExecutionChecked<Response> {
    let unpublishable = Code::ResponseUnpublishable;
    let bytes = serde_json::to_vec(value).map_err(|_| unpublishable)?;
    if bytes.len() > route.response_limit() {
        return Err(unpublishable);
    }
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// The private route marker and the retained work attached by the transport
/// gate, both for this handler's operation and the same target, with its
/// exact method and no query. Neither can be produced by a client header or
/// wire field.
fn admitted(
    route: Operation,
    parts: &axum::http::request::Parts,
) -> Option<Arc<OwnedBrokerExecutionWork>> {
    let marker = parts.extensions.get::<OwnedExecutionRoute>().copied()?;
    let work = parts
        .extensions
        .get::<Arc<OwnedBrokerExecutionWork>>()
        .cloned()?;
    (marker.target().operation() == route
        && work.target() == marker.target()
        && parts.method.as_str() == route.method()
        && parts.uri.query().is_none())
    .then_some(work)
}

#[cfg(test)]
#[path = "owned_executions_fixture.rs"]
pub(super) mod fixture;
#[cfg(all(test, unix))]
#[path = "owned_session_stop_tests.rs"]
mod stop_tests;
#[cfg(test)]
#[path = "owned_executions_tests.rs"]
mod tests;
