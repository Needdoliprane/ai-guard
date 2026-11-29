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
//! Refusals are the closed execution envelope only. A member whose Store
//! operation is not wired in this build answers `operation_not_available`:
//! it never falls back to a presence route, a legacy runner route or another
//! member, and it releases no quota, starts nothing and records nothing.
use super::*;
use super::{
    auth::owned_broker_supervision::execution::OwnedBrokerExecutionWork,
    control_transport::OwnedExecutionRoute,
};
use crate::broker_registry::owned_execution::{
    OwnedBrokerExecutionOperationV1 as Operation, OwnedExecutionErrorCodeV1 as Code,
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
    let (parts, _body) = request.into_parts();
    // A request without the gate's marker and work for this exact target
    // (public router, non-owned gateway, other method or query) is refused
    // like any other unadopted owned target, before body, Store or audit work.
    let Some(_work) = admitted(route, &parts) else {
        return super::human_sources::unavailable().into_response();
    };
    // Ambiguous browser-origin headers are refused, as for the presence
    // profile; the outer gateway policy still applies to the first.
    if parts.headers.get_all(header::ORIGIN).iter().count() > 1
        || parts.headers.get_all("sec-fetch-site").iter().count() > 1
    {
        return refusal(Code::Forbidden).into_response();
    }
    // No member is wired in this build: each owner connects its own checked
    // Store operation behind this exact classification.
    refusal(Code::OperationNotAvailable).into_response()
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
#[cfg(test)]
#[path = "owned_executions_tests.rs"]
mod tests;
