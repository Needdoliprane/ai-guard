//! Authentication precedes both reserved operation admission and body polling.
//! Existing handlers authenticate/revalidate again at their normal boundaries.
use super::*;
use crate::{
    broker_registry::{
        owned_execution::conversation::ExecutionTarget, owned_supervision::OwnedBrokerOperationV2,
    },
    control::kubernetes_session::owned::{
        OwnedKubernetesSessionOperationV2, OwnedKubernetesSessionTargetV2,
    },
    control_transport::{ControlRouteIdentity, control_query, control_route},
};
use axum::{body::HttpBody, extract::FromRequestParts};
use tokio::sync::Semaphore;

const RUNNER_OPERATIONS: usize = 16;
const BROKER_PRESENCE: usize = 4;
const BROKER_SESSION_OPERATIONS: usize = 4;
const BROKER_EXECUTION_OPERATIONS: usize = 8;
const WORKER_RELAY_OPERATIONS: usize = 8;
const MAX_BODY: usize = 262_144;
const UPLOAD_TOTAL: Duration = Duration::from_secs(5);
const UPLOAD_IDLE: Duration = Duration::from_secs(2);

/// Present only on requests admitted by the private control transport gate.
#[derive(Clone, Copy)]
pub(super) struct ControlTransportRequest(());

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

/// Route template relative to the gateway root, stripping the single `/control`
/// nest prefix only for requests admitted through `control_transport::gate`.
pub(super) fn matched_template(request: &Request) -> Option<&str> {
    let path = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(axum::extract::MatchedPath::as_str)?;
    if request
        .extensions()
        .get::<ControlTransportRequest>()
        .is_some()
    {
        Some(path.strip_prefix("/control").unwrap_or(path))
    } else {
        Some(path)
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
        && matched_template(request).is_some_and(|path| path == operation.matched_path())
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
        && matched_template(request).is_some_and(|path| path == operation.path())
        && request
            .extensions()
            .get::<Arc<auth::owned_broker_supervision::OwnedBrokerSupervisionWork>>()
            .is_some_and(|work| work.operation() == operation)
}

/// Produced only here after owned execution authentication and admission to
/// the tenant's execution capacity, for the exactly classified target.
#[derive(Clone, Copy)]
pub(super) struct OwnedExecutionRoute(ExecutionTarget);
impl OwnedExecutionRoute {
    pub(super) fn target(self) -> ExecutionTarget {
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
    request.method().as_str() == target.method()
        && request.uri().query().is_none()
        && matched_template(request).is_some_and(|path| path == target.gateway_template())
        && request
            .extensions()
            .get::<Arc<auth::owned_broker_supervision::execution::OwnedBrokerExecutionWork>>()
            .is_some_and(|work| work.target() == target)
}

/// Produced only here after owned worker-relay authentication on the control
/// transport. Never constructible from a client header or public router.
#[derive(Clone, Copy)]
pub(super) struct OwnedWorkerRelayRoute(());

/// Whether `request` was admitted by the control transport gate for an owned
/// native R5 worker relay route.
pub(super) fn owned_worker_relay_request(request: &Request) -> bool {
    request
        .extensions()
        .get::<OwnedWorkerRelayRoute>()
        .is_some()
        && crate::control_transport::control_route(request.method(), request.uri().path())
            == Some(ControlRouteIdentity::WorkerRelay)
}

pub(super) struct ControlCapacity {
    runner: Arc<Semaphore>,
    presence: Arc<Semaphore>,
    broker_sessions: Arc<Semaphore>,
    broker_executions: Arc<Semaphore>,
    conversations: Arc<Semaphore>,
    worker_relay: Arc<Semaphore>,
}
impl ControlCapacity {
    pub(super) fn new() -> Self {
        Self {
            runner: Arc::new(Semaphore::new(RUNNER_OPERATIONS)),
            presence: Arc::new(Semaphore::new(BROKER_PRESENCE)),
            broker_sessions: Arc::new(Semaphore::new(BROKER_SESSION_OPERATIONS)),
            broker_executions: Arc::new(Semaphore::new(BROKER_EXECUTION_OPERATIONS)),
            // Conversation polls never occupy the broker STOP inbox budget.
            conversations: Arc::new(Semaphore::new(2)),
            worker_relay: Arc::new(Semaphore::new(WORKER_RELAY_OPERATIONS)),
        }
    }
}

pub(super) fn nested_router(state: GatewayState) -> Router {
    control_router(state)
}

pub(super) fn router(state: GatewayState) -> Router {
    control_router(state)
}

fn control_router(state: GatewayState) -> Router {
    super::gateway_base_router(state.clone())
        .layer(middleware::from_fn_with_state(state.clone(), gate))
        .layer(middleware::from_fn_with_state(
            state,
            gateway_security_headers,
        ))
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

async fn gate(State(state): State<GatewayState>, request: Request, next: Next) -> Response {
    let owned_broker =
        OwnedBrokerOperationV2::classify(request.method().as_str(), request.uri().path());
    let owned_session_target = OwnedKubernetesSessionOperationV2::classify(
        request.method().as_str(),
        request.uri().path(),
    );
    let owned_session = owned_session_target.as_ref().map(|target| target.operation);
    let owned_execution =
        ExecutionTarget::classify(request.method().as_str(), request.uri().path());
    if state.owned_human.is_none()
        && (owned_broker.is_some() || owned_session.is_some() || owned_execution.is_some())
    {
        return refused(
            StatusCode::NOT_FOUND,
            "unknown_control_route",
            "Unknown control transport route.",
        );
    }
    let owned_worker_relay = state.owned_human.is_some()
        && control_route(request.method(), request.uri().path())
            == Some(ControlRouteIdentity::WorkerRelay);
    if state.owned_human.is_some()
        && !(owned_broker.is_some()
            || owned_session.is_some()
            || owned_execution.is_some()
            || owned_worker_relay)
    {
        let method = if request.method() == "HEAD" {
            &axum::http::Method::GET
        } else {
            request.method()
        };
        if control_route(method, request.uri().path()).is_some() {
            return super::human_sources::unavailable().into_response();
        }
        if [axum::http::Method::GET, axum::http::Method::POST]
            .iter()
            .any(|method| control_route(method, request.uri().path()).is_some())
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
    let Some(identity) = control_route(request.method(), request.uri().path()) else {
        return refused(
            StatusCode::NOT_FOUND,
            "unknown_control_route",
            "Unknown control transport route.",
        );
    };
    let max_body = if let Some(operation) = owned_broker {
        operation.request_limit()
    } else if let Some(operation) = owned_session {
        operation.request_limit()
    } else if let Some(target) = owned_execution {
        target.request_limit()
    } else {
        MAX_BODY
    };
    let (mut parts, body) = request.into_parts();
    parts.extensions.insert(ControlTransportRequest(()));
    let mut owned_broker_identity = None;
    let mut owned_session_identity = None;
    let mut owned_execution_identity = None;
    let semaphore = match identity {
        ControlRouteIdentity::Runner => {
            if state.owned_human.is_some() {
                return super::human_sources::unavailable().into_response();
            }
            match RunnerIdentity::from_request_parts(&mut parts, &state).await {
                Ok(RunnerIdentity(tenant)) => tenant.control_capacity.runner.clone(),
                Err(rejection) => return rejection.into_response(),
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
            let Some(target) = owned_execution else {
                return refused(
                    StatusCode::NOT_FOUND,
                    "unknown_control_route",
                    "Unknown control transport route.",
                );
            };
            let identity = match auth::owned_broker_supervision::execution::authenticate(
                &state,
                &parts.headers,
                target,
            )
            .await
            {
                Ok(identity) => identity,
                Err(code) => {
                    return super::owned_executions::refusal_for(code, target.profile())
                        .into_response();
                }
            };
            let limits = &identity.tenant().control_capacity;
            let capacity = match target {
                ExecutionTarget::Conversation { .. } => limits.conversations.clone(),
                ExecutionTarget::V1(_) => limits.broker_executions.clone(),
            };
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
            if state.owned_human.is_some() {
                parts.extensions.insert(OwnedWorkerRelayRoute(()));
            }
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
    let _operation = if let (Some(route), Some(identity)) = (owned_broker, owned_broker_identity) {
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
