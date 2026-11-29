//! Authentication precedes both reserved operation admission and body polling.
//! Existing handlers authenticate/revalidate again at their normal boundaries.
use super::*;
use crate::{
    broker_registry::{
        owned_execution::OwnedExecutionTargetV1, owned_supervision::OwnedBrokerOperationV2,
    },
    control::kubernetes_session::owned::{
        OwnedKubernetesSessionOperationV2, OwnedKubernetesSessionTargetV2,
    },
    control::session_control::LEGACY_NAMED_ADMISSION_REQUEST_BYTES,
    control::{MutationResultV1, WorkerMutationV1},
    control_transport::{
        ControlRouteIdentity, SOURCE15_CLEANUP_ROUTE, control_query, control_route,
        source15_cleanup_route,
    },
};
use axum::{
    body::HttpBody,
    extract::{FromRequest, FromRequestParts},
    http::Method,
    routing::MethodRouter,
};
use tokio::sync::Semaphore;

const RUNNER_OPERATIONS: usize = 16;
const BROKER_PRESENCE: usize = 4;
const BROKER_SESSION_OPERATIONS: usize = 4;
const BROKER_EXECUTION_OPERATIONS: usize = 8;
const WORKER_RELAY_OPERATIONS: usize = 8;
const MAX_BODY: usize = 262_144;
const MAX_SOURCE15_CLEANUP_BODY: usize = 8_192;
const UPLOAD_TOTAL: Duration = Duration::from_secs(5);
const UPLOAD_IDLE: Duration = Duration::from_secs(2);

/// Constructor is private to this transport. Neither a wire field nor a
/// client header can put this marker into request extensions.
#[derive(Clone)]
pub(super) struct ReservedProtocol(());
/// Present only on requests admitted by the private control transport gate.
#[derive(Clone, Copy)]
pub(super) struct ControlTransportRequest(());
#[derive(Clone)]
pub(super) struct ReservedPolicy(());
#[derive(Clone)]
pub(super) struct ReservedPolicyInspection(());
#[derive(Clone)]
struct ReservedSource15Cleanup;

pub(super) fn owned_policy_inspection_request(request: &Request) -> bool {
    request.method() == axum::http::Method::POST
        && request.uri().query().is_none()
        && matches!(
            request.uri().path(),
            "/api/v1/egress/policies/inspect" | "/egress/policies/inspect"
        )
        && request
            .extensions()
            .get::<ReservedPolicyInspection>()
            .is_some()
        && request
            .extensions()
            .get::<Arc<auth::owned_control::OwnedPolicyInspection>>()
            .is_some()
}

pub(super) fn owned_policy_request(request: &Request) -> bool {
    request.method() == axum::http::Method::POST
        && request.uri().query().is_none()
        && request.extensions().get::<ReservedPolicy>().is_some()
        && request
            .extensions()
            .get::<Arc<auth::owned_control::OwnedPolicyWriter>>()
            .is_some()
}

pub(super) fn owned_protocol_request(request: &Request) -> bool {
    // Nested routers may strip their prefix. Only this gate can produce the
    // marker, after checking the complete exact reserved target below.
    request.method() == axum::http::Method::GET
        && request.uri().query().is_none()
        && request.extensions().get::<ReservedProtocol>().is_some()
        && request
            .extensions()
            .get::<Arc<auth::owned_control::OwnedProtocol>>()
            .is_some()
}

/// Produced only here after owned authentication and presence admission.
#[derive(Clone, Copy)]
pub(super) struct OwnedBrokerRoute(OwnedBrokerOperationV2);
impl OwnedBrokerRoute {
    pub(super) fn operation(self) -> OwnedBrokerOperationV2 {
        self.0
    }
}

/// Produced only here after owned authentication of a Kubernetes session
/// target classified by its exact method and complete `/api/v1` path. The
/// handler reads this classification: inside the `/api/v1` nest it sees the
/// target with its prefix stripped.
#[derive(Clone)]
pub(super) struct OwnedKubernetesSessionRoute(OwnedKubernetesSessionTargetV2);
impl OwnedKubernetesSessionRoute {
    pub(super) fn operation(&self) -> OwnedKubernetesSessionOperationV2 {
        self.0.operation
    }
    /// Canonical reservation segment of the exact classified target.
    pub(super) fn reservation_id(&self) -> Option<&str> {
        self.0.reservation_id.as_deref()
    }
    /// The exact classified target, for the handler's second path check.
    pub(super) fn target(&self) -> &OwnedKubernetesSessionTargetV2 {
        &self.0
    }
    /// Test-only marker of one classified target, for the handler's
    /// admission unit test; production markers come from the gate only.
    #[cfg(test)]
    pub(super) fn classified_for_test(target: OwnedKubernetesSessionTargetV2) -> Self {
        Self(target)
    }
}

pub(super) fn owned_kubernetes_session_request(request: &Request) -> bool {
    let Some(route) = request.extensions().get::<OwnedKubernetesSessionRoute>() else {
        return false;
    };
    let operation = route.operation();
    request.method().as_str() == operation.method()
        && request.uri().query().is_none()
        && OwnedKubernetesSessionOperationV2::classify(
            request.method().as_str(),
            request.uri().path(),
        )
        .is_some_and(|target| target == route.0)
        && request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|path| path.as_str() == operation.matched_path())
        && request
            .extensions()
            .get::<Arc<auth::owned_broker_supervision::OwnedKubernetesSessionWork>>()
            .is_some_and(|work| work.operation() == operation)
}

pub(super) fn owned_broker_request(request: &Request) -> bool {
    let Some(route) = request.extensions().get::<OwnedBrokerRoute>().copied() else {
        return false;
    };
    let operation = route.operation();
    request.method().as_str() == operation.method()
        && request.uri().query().is_none()
        && request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|path| path.as_str() == operation.path())
        && request
            .extensions()
            .get::<Arc<auth::owned_broker_supervision::OwnedBrokerSupervisionWork>>()
            .is_some_and(|work| work.operation() == operation)
}

/// Produced only here after owned execution authentication and admission to
/// the tenant's execution capacity, for the exactly classified target.
#[derive(Clone, Copy)]
pub(super) struct OwnedExecutionRoute(OwnedExecutionTargetV1);
impl OwnedExecutionRoute {
    pub(super) fn target(self) -> OwnedExecutionTargetV1 {
        self.0
    }
}

/// The private marker and retained work of the gate, for the exact matched
/// execution route template, method and target; never a client claim.
pub(super) fn owned_execution_request(request: &Request) -> bool {
    let Some(route) = request.extensions().get::<OwnedExecutionRoute>().copied() else {
        return false;
    };
    let target = route.target();
    let operation = target.operation();
    request.method().as_str() == operation.method()
        && request.uri().query().is_none()
        && request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|path| path.as_str() == operation.gateway_template())
        && request
            .extensions()
            .get::<Arc<auth::owned_broker_supervision::execution::OwnedBrokerExecutionWork>>()
            .is_some_and(|work| work.target() == target)
}

pub(super) struct ControlCapacity {
    runner: Arc<Semaphore>,
    presence: Arc<Semaphore>,
    broker_sessions: Arc<Semaphore>,
    broker_executions: Arc<Semaphore>,
    worker_relay: Arc<Semaphore>,
}
impl ControlCapacity {
    pub(super) fn new() -> Self {
        Self {
            runner: Arc::new(Semaphore::new(RUNNER_OPERATIONS)),
            presence: Arc::new(Semaphore::new(BROKER_PRESENCE)),
            broker_sessions: Arc::new(Semaphore::new(BROKER_SESSION_OPERATIONS)),
            broker_executions: Arc::new(Semaphore::new(BROKER_EXECUTION_OPERATIONS)),
            worker_relay: Arc::new(Semaphore::new(WORKER_RELAY_OPERATIONS)),
        }
    }
}

#[derive(Clone, Copy)]
enum Mount {
    PublicNest,
    DedicatedListener,
}

impl Mount {
    fn identity(self, method: &Method, path: &str) -> Option<ControlRouteIdentity> {
        if source15_cleanup_route(method, path) {
            return matches!(self, Self::DedicatedListener).then_some(ControlRouteIdentity::Runner);
        }
        control_route(method, path)
    }
}

pub(super) fn nested_router(state: GatewayState) -> Router {
    control_router(state, Mount::PublicNest)
}

pub(super) fn router(state: GatewayState) -> Router {
    control_router(state, Mount::DedicatedListener)
}

fn control_router(state: GatewayState, mount: Mount) -> Router {
    let cleanup = match mount {
        Mount::DedicatedListener => post(publish_source15_cleanup),
        // Axum skips the default fallback when nesting. Match this exact path
        // so the gate can refuse it before upload, without a public handler.
        Mount::PublicNest => MethodRouter::new(),
    };
    super::gateway_base_router(state.clone())
        .route(SOURCE15_CLEANUP_ROUTE, cleanup)
        .layer(middleware::from_fn_with_state((state.clone(), mount), gate))
        .layer(middleware::from_fn_with_state(
            state,
            gateway_security_headers,
        ))
}

async fn publish_source15_cleanup(request: Request) -> ApiResult<Json<MutationResultV1>> {
    let work = request
        .extensions()
        .get::<ReservedSource15Cleanup>()
        .and_then(|_| {
            request
                .extensions()
                .get::<Arc<auth::owned_control::OwnedProtocol>>()
        })
        .cloned()
        .ok_or_else(human_sources::unavailable)?;
    let Json(mutation) = Json::<WorkerMutationV1>::from_request(request, &())
        .await
        .map_err(|_| control_error(ControlFailure::InvalidRequest.into()))?;
    work.publish_source15_cleanup(mutation).await.map(Json)
}

fn refused(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    let mut response = (
        status,
        Json(json!({"error": {
            "code": code,
            "message": message,
            "phase": "control_admission",
            "outcome": "not_dispatched"
        }})),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// axum Response is the standard body-rejection error type.
#[allow(clippy::result_large_err)]
async fn read_body(body: Body, max_body: usize) -> Result<Vec<u8>, Response> {
    let deadline = tokio::time::Instant::now() + UPLOAD_TOTAL;
    let mut input = body.into_data_stream();
    let mut bytes = Vec::new();
    loop {
        let next =
            tokio::time::timeout_at(deadline, tokio::time::timeout(UPLOAD_IDLE, input.next()))
                .await;
        let chunk = match next {
            Err(_) | Ok(Err(_)) => {
                return Err(refused(
                    StatusCode::REQUEST_TIMEOUT,
                    "control_body_timeout",
                    "Control request body deadline exceeded.",
                ));
            }
            Ok(Ok(Some(Err(_)))) => {
                return Err(refused(
                    StatusCode::BAD_REQUEST,
                    "control_body_incomplete",
                    "Control request body is incomplete.",
                ));
            }
            Ok(Ok(None)) => return Ok(bytes),
            Ok(Ok(Some(Ok(chunk)))) => chunk,
        };
        if chunk.len() > max_body - bytes.len() {
            return Err(refused(
                StatusCode::PAYLOAD_TOO_LARGE,
                "control_body_too_large",
                "Control request body exceeds its bound.",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
}

async fn gate(
    State((state, mount)): State<(GatewayState, Mount)>,
    request: Request,
    next: Next,
) -> Response {
    let owned_broker =
        OwnedBrokerOperationV2::classify(request.method().as_str(), request.uri().path());
    let owned_session_target = OwnedKubernetesSessionOperationV2::classify(
        request.method().as_str(),
        request.uri().path(),
    );
    let owned_session = owned_session_target.as_ref().map(|target| target.operation);
    let owned_execution =
        OwnedExecutionTargetV1::classify(request.method().as_str(), request.uri().path());
    let source15_cleanup = source15_cleanup_route(request.method(), request.uri().path());
    if source15_cleanup && matches!(mount, Mount::PublicNest)
        || state.owned_human.is_none()
            && (owned_broker.is_some()
                || owned_session.is_some()
                || owned_execution.is_some()
                || source15_cleanup)
    {
        return refused(
            StatusCode::NOT_FOUND,
            "unknown_control_route",
            "Unknown control transport route.",
        );
    }
    let inspection_route = crate::control_transport::owned_policy_inspection_route(
        request.method(),
        request.uri().path(),
    );
    let policy_route = inspection_route
        || crate::control_transport::owned_policy_route(request.method(), request.uri().path());
    if policy_route && state.owned_human.is_none() {
        return super::egress_policy::failure(
            crate::control::egress_policy::EgressPolicyAdminErrorV1::Unavailable,
        )
        .into_response();
    }
    if state.owned_human.is_some()
        && !(crate::control_transport::owned_protocol_route(request.method(), request.uri().path())
            || source15_cleanup
            || policy_route
            || owned_broker.is_some()
            || owned_session.is_some()
            || owned_execution.is_some())
    {
        let method = if request.method() == "HEAD" {
            &axum::http::Method::GET
        } else {
            request.method()
        };
        if mount.identity(method, request.uri().path()).is_some() {
            return super::human_sources::unavailable().into_response();
        }
        if [axum::http::Method::GET, axum::http::Method::POST]
            .iter()
            .any(|method| mount.identity(method, request.uri().path()).is_some())
        {
            return refused(
                StatusCode::METHOD_NOT_ALLOWED,
                "control_method_not_allowed",
                "Method not registered for this control transport route.",
            );
        }
        // Unknown routes/methods still use the closed transport classifier;
        // no legacy extractor or body reader is reached in this branch.
        return refused(
            StatusCode::NOT_FOUND,
            "unknown_control_route",
            "Unknown control transport route.",
        );
    }
    if request.uri().to_string().len() > 4096
        || request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || control_query(
            request.method(),
            request.uri().path(),
            request.uri().query(),
        )
        .is_err()
    {
        return refused(
            StatusCode::BAD_REQUEST,
            "invalid_control_target",
            "Invalid control request target.",
        );
    }
    let Some(identity) = mount.identity(request.method(), request.uri().path()) else {
        return refused(
            StatusCode::NOT_FOUND,
            "unknown_control_route",
            "Unknown control transport route.",
        );
    };
    let max_body = if policy_route {
        crate::control::egress_policy::REQUEST_BYTES
    } else if source15_cleanup {
        MAX_SOURCE15_CLEANUP_BODY
    } else if let Some(operation) = owned_broker {
        operation.request_limit()
    } else if let Some(operation) = owned_session {
        operation.request_limit()
    } else if let Some(target) = owned_execution {
        target.operation().request_limit()
    } else if identity == ControlRouteIdentity::BrokerSession {
        LEGACY_NAMED_ADMISSION_REQUEST_BYTES
    } else {
        MAX_BODY
    };
    let (mut parts, body) = request.into_parts();
    parts.extensions.insert(ControlTransportRequest(()));
    let mut owned_identity = None;
    let mut owned_policy_identity = None;
    let mut owned_broker_identity = None;
    let mut owned_session_identity = None;
    let mut owned_execution_identity = None;
    let semaphore = match identity {
        ControlRouteIdentity::Runner => {
            if state.owned_human.is_some() && policy_route {
                let identity =
                    match auth::owned_control::authenticate_policy(&state, &parts.headers).await {
                        Ok(identity) => identity,
                        Err(rejection) => return rejection.into_response(),
                    };
                let capacity = identity.tenant().control_capacity.runner.clone();
                owned_policy_identity = Some(identity);
                capacity
            } else if state.owned_human.is_some() {
                let identity = match auth::owned_control::authenticate(&state, &parts.headers).await
                {
                    Ok(identity) => identity,
                    Err(rejection) => return rejection.into_response(),
                };
                let capacity = identity.tenant().control_capacity.runner.clone();
                owned_identity = Some(identity);
                capacity
            } else {
                match RunnerIdentity::from_request_parts(&mut parts, &state).await {
                    Ok(RunnerIdentity(tenant)) => tenant.control_capacity.runner.clone(),
                    Err(rejection) => return rejection.into_response(),
                }
            }
        }
        ControlRouteIdentity::BrokerPresence if owned_broker.is_some() => {
            let identity =
                match auth::owned_broker_supervision::authenticate(&state, &parts.headers).await {
                    Ok(identity) => identity,
                    Err(rejection) => return rejection.into_response(),
                };
            let capacity = identity.tenant().control_capacity.presence.clone();
            owned_broker_identity = Some(identity);
            capacity
        }
        ControlRouteIdentity::BrokerSession if owned_session.is_some() => {
            let identity =
                match auth::owned_broker_supervision::authenticate(&state, &parts.headers).await {
                    Ok(identity) => identity,
                    Err(rejection) => return rejection.into_response(),
                };
            let capacity = identity.tenant().control_capacity.broker_sessions.clone();
            owned_session_identity = Some(identity);
            capacity
        }
        ControlRouteIdentity::BrokerExecution => {
            // The classification is the same exact target; any divergence is
            // refused before authentication, capacity or body polling.
            if owned_execution.is_none() {
                return refused(
                    StatusCode::NOT_FOUND,
                    "unknown_control_route",
                    "Unknown control transport route.",
                );
            }
            let identity = match auth::owned_broker_supervision::execution::authenticate(
                &state,
                &parts.headers,
            )
            .await
            {
                Ok(identity) => identity,
                Err(code) => return super::owned_executions::refusal(code).into_response(),
            };
            let capacity = identity.tenant().control_capacity.broker_executions.clone();
            owned_execution_identity = Some(identity);
            capacity
        }
        ControlRouteIdentity::BrokerPresence | ControlRouteIdentity::BrokerSession => {
            let broker =
                match workload::VerifiedBroker::from_request_parts(&mut parts, &state).await {
                    Ok(broker) => broker,
                    Err(rejection) => return rejection.into_response(),
                };
            match broker.control_capacity() {
                Ok(capacity) if identity == ControlRouteIdentity::BrokerSession => {
                    capacity.broker_sessions.clone()
                }
                Ok(capacity) => capacity.presence.clone(),
                Err(rejection) => return rejection.into_response(),
            }
        }
        ControlRouteIdentity::WorkerRelay => {
            let worker =
                match workload::VerifiedWorker::from_request_parts(&mut parts, &state).await {
                    Ok(worker) => worker,
                    Err(rejection) => return rejection.into_response(),
                };
            match worker.control_capacity() {
                Ok(capacity) => capacity.worker_relay.clone(),
                Err(rejection) => return rejection.into_response(),
            }
        }
    };
    let operation = match semaphore.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return refused(
                StatusCode::TOO_MANY_REQUESTS,
                "control_operation_capacity_exhausted",
                "This tenant's control operation capacity is occupied.",
            );
        }
    };
    let _operation = if let Some(identity) = owned_policy_identity {
        if inspection_route {
            parts.extensions.insert(ReservedPolicyInspection(()));
            parts
                .extensions
                .insert(Arc::new(identity.accept_inspection(operation)));
        } else {
            let action = match parts.uri.path() {
                "/api/v1/egress/policies/replace" => {
                    auth::owned_control::PolicyWriteAction::Replace
                }
                "/api/v1/egress/policies/revoke" => auth::owned_control::PolicyWriteAction::Revoke,
                _ => return super::human_sources::unavailable().into_response(),
            };
            parts.extensions.insert(ReservedPolicy(()));
            parts
                .extensions
                .insert(Arc::new(identity.accept(operation, action)));
        }
        None
    } else if let Some(identity) = owned_identity {
        if source15_cleanup {
            parts.extensions.insert(ReservedSource15Cleanup);
        } else {
            parts.extensions.insert(ReservedProtocol(()));
        }
        parts
            .extensions
            .insert(Arc::new(identity.accept(operation)));
        None
    } else if let (Some(route), Some(identity)) = (owned_broker, owned_broker_identity) {
        parts.extensions.insert(OwnedBrokerRoute(route));
        parts
            .extensions
            .insert(Arc::new(identity.accept(route, operation)));
        None
    } else if let (Some(target), Some(identity)) = (owned_session_target, owned_session_identity) {
        let route = target.operation;
        parts.extensions.insert(OwnedKubernetesSessionRoute(target));
        parts.extensions.insert(Arc::new(
            identity.accept_kubernetes_session(route, operation),
        ));
        None
    } else if let (Some(target), Some(identity)) = (owned_execution, owned_execution_identity) {
        parts.extensions.insert(OwnedExecutionRoute(target));
        parts
            .extensions
            .insert(Arc::new(identity.accept(target, operation)));
        None
    } else {
        Some(operation)
    };
    // Header/framing errors are screened after the required identity, without
    // letting a malformed declaration or over-limit stream reach a handler.
    let mut lengths = parts.headers.get_all(header::CONTENT_LENGTH).iter();
    let expected = match lengths.next() {
        None => None,
        Some(length) => match length
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
        {
            Some(length) if length <= max_body as u64 && lengths.next().is_none() => {
                Some(length as usize)
            }
            Some(length) if length > max_body as u64 => {
                return refused(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "control_body_too_large",
                    "Control request body exceeds its bound.",
                );
            }
            _ => {
                return refused(
                    StatusCode::BAD_REQUEST,
                    "control_body_incomplete",
                    "Invalid control body framing.",
                );
            }
        },
    };
    if expected.is_some() && parts.headers.contains_key(header::TRANSFER_ENCODING) {
        return refused(
            StatusCode::BAD_REQUEST,
            "control_body_incomplete",
            "Ambiguous control body framing.",
        );
    }
    let bytes = if body.is_end_stream() {
        Vec::new()
    } else {
        match read_body(body, max_body).await {
            Ok(bytes) => bytes,
            Err(response) => return response,
        }
    };
    if expected.is_some_and(|length| length != bytes.len()) {
        return refused(
            StatusCode::BAD_REQUEST,
            "control_body_incomplete",
            "Control request body is incomplete.",
        );
    }
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts.headers.remove(header::CONTENT_LENGTH);
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

#[cfg(test)]
mod tests;

// Test-only observation of the actual reserved-operation semaphore.
#[cfg(test)]
impl ControlCapacity {
    pub(super) fn runner_semaphore_for_test(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.runner)
    }
}
