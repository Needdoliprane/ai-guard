//! Workload-only HTTP authentication. Metadata discovery is not an authority proof.
use super::*;
use crate::{
    broker_registry::BrokerIdentityV1,
    relay::{RelayFailure, WorkerRelayIdentity},
    workload::{
        AuthenticatedWorkload, WorkloadBindingIssueV1, WorkloadBindingReceiptV1,
        WorkloadBindingRevocationV1, WorkloadFailureV1,
    },
};
use axum::{extract::FromRequestParts, http::request::Parts};

// Single-process serialization of HTTP issue preflight and durable installation.
// This is not a claim of cross-process or multi-gateway uniqueness/availability.
static ISSUANCE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route("/workload-bindings", post(issue))
        .route("/workload-bindings/{id}/revoke", post(revoke))
        .layer(middleware::from_fn(request_guard))
}

pub(super) fn response(status: StatusCode, code: &str, message: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"error":{"code":code,"message":message}})),
    )
}
fn unauthorized() -> (StatusCode, Json<Value>) {
    response(
        StatusCode::UNAUTHORIZED,
        "authentication_required",
        "A current workload bearer proof is required.",
    )
}
pub(super) fn forbidden() -> (StatusCode, Json<Value>) {
    response(
        StatusCode::FORBIDDEN,
        "workload_forbidden",
        "This workload proof does not authorize this operation.",
    )
}
fn ambiguous() -> (StatusCode, Json<Value>) {
    response(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_unavailable",
        "Credential ownership is ambiguous; contact the operator.",
    )
}
pub(super) fn invalid() -> (StatusCode, Json<Value>) {
    response(
        StatusCode::BAD_REQUEST,
        "invalid_workload_request",
        "The request does not match the closed workload contract.",
    )
}
fn clock_failure(error: &anyhow::Error) -> Option<(StatusCode, Json<Value>)> {
    let uncertain = error.downcast_ref::<WorkloadFailureV1>()
        == Some(&WorkloadFailureV1::ClockRegression)
        || error.downcast_ref::<crate::broker_registry::BrokerRegistryFailureV1>()
            == Some(&crate::broker_registry::BrokerRegistryFailureV1::ClockRegression);
    uncertain.then(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":{
                "code":"control_clock_uncertain",
                "message":"The control clock precedes its durable authorization evidence. Preserve the state and contact the operator.",
                "retry_action":"contact_operator"
            }})),
        )
    })
}
pub(super) fn failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    if let Some(response) = clock_failure(&error) {
        return response;
    }
    if let Some(response) = audit_capacity_failure(&error) {
        return response;
    }
    if error.downcast_ref::<ControlFailure>().is_some() {
        return control_error(error);
    }
    if let Some(failure) = error.downcast_ref::<crate::broker_registry::BrokerRegistryFailureV1>() {
        use crate::broker_registry::BrokerRegistryFailureV1 as B;
        return match failure {
            B::InvalidRequest => invalid(),
            B::Conflict => response(
                StatusCode::CONFLICT,
                "broker_conflict",
                "The broker operation conflicts with durable state.",
            ),
            B::NotFound => response(
                StatusCode::NOT_FOUND,
                "broker_not_found",
                "The broker resource was not found in the authorized scope.",
            ),
            B::PermissionDenied => forbidden(),
            B::MigrationRequired | B::ClockRegression => unavailable(error),
        };
    }
    match error.downcast_ref::<WorkloadFailureV1>() {
        Some(WorkloadFailureV1::InvalidRequest) => invalid(),
        Some(WorkloadFailureV1::Conflict) => response(
            StatusCode::CONFLICT,
            "workload_conflict",
            "The credential or operation conflicts with durable state.",
        ),
        Some(WorkloadFailureV1::Unauthorized) => forbidden(),
        _ if error.downcast_ref::<RelayFailure>() == Some(&RelayFailure::Forbidden) => forbidden(),
        _ => unavailable(error),
    }
}
fn authentication_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    if let Some(response) = clock_failure(&error) {
        return response;
    }
    if error.downcast_ref::<WorkloadFailureV1>() == Some(&WorkloadFailureV1::Unauthorized) {
        unauthorized()
    } else if error.downcast_ref::<RelayFailure>() == Some(&RelayFailure::Forbidden)
        || error.downcast_ref::<crate::broker_registry::BrokerRegistryFailureV1>()
            == Some(&crate::broker_registry::BrokerRegistryFailureV1::PermissionDenied)
    {
        forbidden()
    } else {
        unavailable(error)
    }
}
pub(super) fn store_failure(
    store: &impl crate::tenant_store::StoreHealth,
    error: anyhow::Error,
) -> (StatusCode, Json<Value>) {
    if store.store_healthy() {
        failure(error)
    } else {
        unavailable(error)
    }
}
pub(super) fn parse_json<T>(body: Result<Json<T>, JsonRejection>) -> ApiResult<T> {
    body.map(|Json(value)| value).map_err(|_| invalid())
}
pub(super) fn match_path(path: &str, field: &str) -> ApiResult<()> {
    if path == field {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Header ambiguity is rejected without polling a body. The outer gateway also
/// applies the origin/fetch-site policy and security headers to these routes.
pub(super) async fn request_guard(request: Request, next: Next) -> Response {
    if bearer(request.headers()).is_none() {
        return unauthorized().into_response();
    }
    if request.headers().get_all(header::ORIGIN).iter().count() > 1
        || request.headers().get_all("sec-fetch-site").iter().count() > 1
    {
        return forbidden().into_response();
    }
    next.run(request).await
}

fn resolve_sync(state: &GatewayState, token: &str) -> ApiResult<(usize, AuthenticatedWorkload)> {
    if let Some(owned) = &state.owned_human {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let source = owned.worker_source(&digest)?.ok_or_else(unauthorized)?;
        let tenant = state.tenants.get(source).ok_or_else(ambiguous)?;
        let identity = state
            .io_scope
            .with_store(tenant, store_io::Lane::ControlAuth, true, |store| {
                owned.authenticate_worker(source, store, token)
            })??
            .ok_or_else(unauthorized)?;
        // Only worker relay bindings authenticate through this seam on owned gateways;
        // broker proofs must use the owned broker profiles exclusively.
        if !matches!(identity, AuthenticatedWorkload::Worker(_)) {
            return Err(forbidden());
        }
        return Ok((source, identity));
    }
    if !state.valid_credentials {
        return Err(ambiguous());
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let control = state.credential_index.lookup(token).is_some();
    let mut sources = Vec::new();
    let mut human = false;
    let mut unavailable_source = None;
    for (index, tenant) in state.tenants.iter().enumerate() {
        #[cfg(feature = "mysql-storage")]
        if tenant.store.mysql().is_some() {
            continue;
        }
        match tenant
            .store
            .sqlite_api()?
            .try_workload_digest_binding(&digest)
            .into_result()
        {
            Ok(Some(_)) => sources.push(index),
            Ok(None) => (),
            Err(error) => {
                if unavailable_source.is_none() {
                    unavailable_source = Some(unavailable(error));
                }
            }
        }
        match tenant
            .store
            .sqlite_api()?
            .try_local_credential_binding(&digest)
            .into_result()
        {
            Ok(Some(_)) => human = true,
            Ok(None) => (),
            Err(error) => {
                if unavailable_source.is_none() {
                    unavailable_source = Some(unavailable(error));
                }
            }
        }
    }
    if sources.len() > 1 || (!sources.is_empty() && (control || human)) || (control && human) {
        return Err(ambiguous());
    }
    let Some(source) = sources.first().copied() else {
        if control || human {
            return Err(forbidden());
        }
        #[cfg(feature = "mysql-storage")]
        if state
            .tenants
            .iter()
            .any(|tenant| tenant.store.mysql().is_some())
        {
            return Err(unavailable(anyhow::anyhow!(
                "MySQL workload source was not verified"
            )));
        }
        return Err(unavailable_source.unwrap_or_else(unauthorized));
    };
    // Only a workload with a candidate local source needs remote discovery.
    #[cfg(feature = "mysql-storage")]
    require_mysql_neighbor_absence(state, &digest)?;
    // Policy B: a readable, independently authenticated source wins over an
    // unavailable SQLite neighbor. No unavailable source is treated as absent.
    let local_collision = state
        .io_scope
        .with_store(
            &state.tenants[source],
            store_io::Lane::ControlAuth,
            true,
            |store| store.local_credential_binding(&digest),
        )?
        .map_err(authentication_failure)?
        .is_some();
    if local_collision {
        return Err(ambiguous());
    }
    let identity = state
        .io_scope
        .with_store(
            &state.tenants[source],
            store_io::Lane::ControlAuth,
            true,
            |store| store.authenticate_workload_token(token),
        )?
        .map_err(authentication_failure)?
        .ok_or_else(unauthorized)?;
    Ok((source, identity))
}

struct Proof {
    state: GatewayState,
    source: usize,
    identity: AuthenticatedWorkload,
    token: String,
    redactor: Redactor,
}
impl Proof {
    async fn extract(parts: &Parts, state: &GatewayState) -> ApiResult<Arc<Self>> {
        let token = bearer(&parts.headers).ok_or_else(unauthorized)?;
        if !(32..=512).contains(&token.len()) {
            return Err(unauthorized());
        }
        let token = token.to_owned();
        let state = state.scoped(Arc::default());
        store_io::run(
            Arc::clone(&state.io),
            None,
            store_io::Lane::ControlAuth,
            false,
            move || {
                let (source, identity) = resolve_sync(&state, &token)?;
                let redactor = state.redactor.union(&Redactor::new(vec![token.clone()]));
                Ok(Arc::new(Self {
                    state: state.scoped(Arc::default()),
                    source,
                    identity,
                    token,
                    redactor,
                }))
            },
        )
        .await
    }
    async fn blocking<T: Send + 'static>(
        self: Arc<Self>,
        lane: store_io::Lane,
        operation: impl FnOnce(TenantState, AuthenticatedWorkload, Redactor) -> ApiResult<T>
        + Send
        + 'static,
    ) -> ApiResult<T> {
        let tenant = self
            .state
            .tenants
            .get(self.source)
            .cloned()
            .ok_or_else(ambiguous)?;
        let shared = Arc::clone(&self.state.io);
        store_io::run(shared, None, lane, false, move || {
            let mut scope = store_io::Scope::default();
            scope.hold(&tenant, store_io::Lane::ControlAuth, true)?;
            let state = self.state.scoped(Arc::new(scope));
            let (source, current) = resolve_sync(&state, &self.token)?;
            if source != self.source || !same_identity(&self.identity, &current) {
                return Err(forbidden());
            }
            let _control = if lane == store_io::Lane::Control {
                // The authentication leases end before the checked control work.
                drop(state);
                Some(tenant.io.admit(lane, false)?)
            } else {
                None
            };
            operation(tenant, current, self.redactor.clone())
        })
        .await
    }
}
fn same_identity(first: &AuthenticatedWorkload, second: &AuthenticatedWorkload) -> bool {
    match (first, second) {
        (AuthenticatedWorkload::Worker(a), AuthenticatedWorkload::Worker(b)) => {
            a.tenant_id() == b.tenant_id()
                && a.worker_id() == b.worker_id()
                && a.attempt_id() == b.attempt_id()
                && a.generation() == b.generation()
                && a.credential_id() == b.credential_id()
                && a.binding_revision() == b.binding_revision()
        }
        (AuthenticatedWorkload::Broker(a), AuthenticatedWorkload::Broker(b)) => {
            a.tenant_id() == b.tenant_id()
                && a.broker_id() == b.broker_id()
                && a.credential_id() == b.credential_id()
                && a.binding_revision() == b.binding_revision()
                && a.grant_revision() == b.grant_revision()
        }
        _ => false,
    }
}
pub(super) struct VerifiedWorker(Arc<Proof>);
#[derive(Clone)]
pub(super) struct VerifiedBroker(Arc<Proof>);
impl FromRequestParts<GatewayState> for VerifiedWorker {
    type Rejection = (StatusCode, Json<Value>);
    async fn from_request_parts(parts: &mut Parts, state: &GatewayState) -> ApiResult<Self> {
        let proof = Proof::extract(parts, state).await?;
        if super::has_forbidden_identity_header(&parts.headers) {
            return Err(response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Forbidden tenant or role override header.",
            ));
        }
        if !matches!(&proof.identity, AuthenticatedWorkload::Worker(_)) {
            return Err(forbidden());
        }
        Ok(Self(proof))
    }
}
impl FromRequestParts<GatewayState> for VerifiedBroker {
    type Rejection = (StatusCode, Json<Value>);
    async fn from_request_parts(parts: &mut Parts, state: &GatewayState) -> ApiResult<Self> {
        let proof = Proof::extract(parts, state).await?;
        if super::has_forbidden_identity_header(&parts.headers) {
            return Err(response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Forbidden tenant or role override header.",
            ));
        }
        if !matches!(&proof.identity, AuthenticatedWorkload::Broker(_)) {
            return Err(forbidden());
        }
        Ok(Self(proof))
    }
}
impl VerifiedWorker {
    /// Select capacity from the authenticated source; a route or worker ID
    /// never chooses a tenant or replaces the handler's later revalidation.
    pub(super) fn control_capacity(
        &self,
    ) -> ApiResult<Arc<super::control_transport::ControlCapacity>> {
        self.0
            .state
            .tenants
            .get(self.0.source)
            .map(|tenant| Arc::clone(&tenant.control_capacity))
            .ok_or_else(ambiguous)
    }

    /// Scoped-aware worker relay execution: on an owned gateway, executes
    /// inside a verified read epoch and discovery-generation window on the
    /// worker's retained SQLite source; on legacy gateways, uses unscoped access.
    pub(super) async fn blocking_relay<T: Send + 'static>(
        self,
        owned_op: impl FnOnce(
            &Store,
            &crate::audit::HumanSourceAccess<'_>,
            WorkerRelayIdentity,
            Redactor,
        ) -> anyhow::Result<T>
        + Send
        + 'static,
        legacy_op: impl FnOnce(TenantState, WorkerRelayIdentity, Redactor) -> ApiResult<T>
        + Send
        + 'static,
    ) -> ApiResult<T> {
        let source = self.0.source;
        let owned = self.0.state.owned_human.clone();
        self.0
            .blocking(
                store_io::Lane::Read,
                move |tenant, identity, redactor| match identity {
                    AuthenticatedWorkload::Worker(identity) => match owned {
                        Some(owned) => {
                            let store = tenant.store.sqlite_api()?;
                            owned.worker_relay(source, store, |access| {
                                owned_op(store, access, identity, redactor)
                            })
                        }
                        None => legacy_op(tenant, identity, redactor),
                    },
                    _ => Err(forbidden()),
                },
            )
            .await
    }
}
impl VerifiedBroker {
    /// Capacity is selected only from the server's already authenticated proof.
    /// This does not turn a broker proof into runner authority or skip rechecks.
    pub(super) fn control_capacity(
        &self,
    ) -> ApiResult<Arc<super::control_transport::ControlCapacity>> {
        self.0
            .state
            .tenants
            .get(self.0.source)
            .map(|tenant| Arc::clone(&tenant.control_capacity))
            .ok_or_else(ambiguous)
    }

    pub(super) async fn blocking<T: Send + 'static>(
        self,
        operation: impl FnOnce(TenantState, BrokerIdentityV1, Redactor) -> ApiResult<T> + Send + 'static,
    ) -> ApiResult<T> {
        self.blocking_on(store_io::Lane::Read, operation).await
    }

    pub(super) async fn blocking_on<T: Send + 'static>(
        self,
        lane: store_io::Lane,
        operation: impl FnOnce(TenantState, BrokerIdentityV1, Redactor) -> ApiResult<T> + Send + 'static,
    ) -> ApiResult<T> {
        self.0
            .blocking(lane, move |tenant, identity, redactor| match identity {
                AuthenticatedWorkload::Broker(identity) => operation(tenant, identity, redactor),
                _ => Err(forbidden()),
            })
            .await
    }
}

/// Hook for legacy control auth. A readable workload binding cannot shadow a
/// runner/viewer; a source failure is fatal, an unrelated failure follows B.
pub(super) fn reject_control_collision(
    state: &GatewayState,
    token: &str,
    own: Option<(usize, store_io::Lane)>,
) -> ApiResult<()> {
    if state.owned_human.is_some() {
        return Err(super::human_sources::unavailable());
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    #[cfg(feature = "mysql-storage")]
    let peer_deadline = tokio::time::Instant::now() + crate::mysql_storage::audit::DEADLINE;
    for (index, tenant) in state.tenants.iter().enumerate() {
        let own_lane = own
            .filter(|(source, _)| *source == index)
            .map(|(_, lane)| lane);
        #[cfg(feature = "mysql-storage")]
        if let Some(mysql) = tenant.store.mysql() {
            if known_mysql_collision(mysql, &digest) {
                return Err(ambiguous());
            }
            // The selected store keeps its own check and its existing budget.
            // Sibling reads share the discovery budget and admission limits.
            let present = if own_lane.is_some() {
                mysql
                    .control_presence(&digest)
                    .map(|presence| presence.is_some())
                    .map_err(unavailable)
            } else {
                read_mysql_peer_presence(state, tenant, &digest, peer_deadline)
            };
            match present {
                Ok(true) => return Err(ambiguous()),
                Err(response) if own_lane.is_some() => return Err(response),
                // Policy B permits an independently selected source when a
                // sibling's metadata is unavailable. Known positives still refuse.
                _ => continue,
            }
        }
        let lookup = if let Some(lane) = own_lane {
            state
                .io_scope
                .with_store(tenant, lane, lane == store_io::Lane::Read, |store| {
                    store.workload_digest_binding(&digest)
                })?
        } else {
            tenant
                .store
                .sqlite_api()?
                .try_workload_digest_binding(&digest)
                .into_result()
        };
        match lookup {
            Ok(Some(_)) => return Err(ambiguous()),
            Ok(None) => (),
            Err(error) if own_lane.is_some() => {
                return Err(unavailable(error));
            }
            _ => (),
        }
    }
    // A concurrent verified read may have published a positive while this
    // scan was waiting for another store.
    #[cfg(feature = "mysql-storage")]
    if state
        .tenants
        .iter()
        .filter_map(|tenant| tenant.store.mysql())
        .any(|mysql| known_mysql_collision(mysql, &digest))
    {
        return Err(ambiguous());
    }
    Ok(())
}

#[cfg(feature = "mysql-storage")]
fn known_mysql_collision(mysql: &crate::tenant_store::MysqlTenant, digest: &[u8; 32]) -> bool {
    matches!(
        mysql.known_control_collision(digest),
        crate::mysql_storage::audit::KnownControlCollision::Known(_)
    )
}

#[cfg(feature = "mysql-storage")]
fn read_mysql_peer_presence(
    state: &GatewayState,
    tenant: &TenantState,
    digest: &[u8; 32],
    deadline: tokio::time::Instant,
) -> ApiResult<bool> {
    let _metadata_slots = state.io_scope.admit_peer_discovery(&state.io, tenant)?;
    tenant
        .store
        .neighboring_credential_present(digest, deadline)
        .map_err(unavailable)
}

/// A MySQL peer can deny a Legacy proof, but cannot authenticate it here.
/// A cache miss is unknown. Require fresh verified absence because the cache
/// retains positives for technical credentials only.
#[cfg(feature = "mysql-storage")]
fn require_mysql_neighbor_absence(state: &GatewayState, digest: &[u8; 32]) -> ApiResult<()> {
    let deadline = tokio::time::Instant::now() + crate::mysql_storage::audit::DEADLINE;
    for tenant in state.tenants.iter() {
        let Some(mysql) = tenant.store.mysql() else {
            continue;
        };
        if known_mysql_collision(mysql, digest)
            || read_mysql_peer_presence(state, tenant, digest, deadline)?
        {
            return Err(ambiguous());
        }
    }
    Ok(())
}

/// Negative class guard for an independently verified human proof. The caller
/// must verify its local source/OIDC session before applying policy B here.
/// This reads historical ownership, including rotated and revoked digests;
/// it neither creates a proof nor converts an unavailable lookup into absence.
pub(super) fn reject_human_collision(
    state: &GatewayState,
    digest: &[u8; 32],
    own_source: Option<usize>,
) -> ApiResult<()> {
    // W0 uses its own checked source/candidate path. A nonadopted technical
    // caller cannot fall through into legacy neighboring SQLite discovery.
    if state.owned_human.is_some() {
        return Err(super::human_sources::unavailable());
    }
    let unavailable_identity = || {
        human::failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_unavailable",
            "Human and workload credential ownership cannot be established unambiguously. Contact the operator.",
            "contact_operator",
        )
    };
    #[cfg(feature = "mysql-storage")]
    let guard_failure = |response: (StatusCode, Json<Value>)| {
        if response.0 == StatusCode::TOO_MANY_REQUESTS {
            response
        } else {
            unavailable_identity()
        }
    };
    if own_source.is_some_and(|source| source >= state.tenants.len()) {
        return Err(unavailable_identity());
    }
    for (index, tenant) in state.tenants.iter().enumerate() {
        #[cfg(feature = "mysql-storage")]
        if own_source != Some(index) && tenant.store.mysql().is_some() {
            continue;
        }
        let lookup = if own_source == Some(index) {
            state
                .io_scope
                .with_store(tenant, store_io::Lane::Read, true, |store| {
                    store.workload_digest_binding(digest)
                })
                .map_err(|_| unavailable_identity())?
        } else {
            tenant
                .store
                .sqlite_api()?
                .try_workload_digest_binding(digest)
                .into_result()
        };
        match lookup {
            Ok(Some(_)) => return Err(unavailable_identity()),
            Ok(None) => (),
            Err(_) if own_source == Some(index) => return Err(unavailable_identity()),
            // Policy B only: the caller has freshly verified its independent
            // human source. Unknown neighbors stay unavailable, not absent.
            Err(_) => (),
        }
    }
    #[cfg(feature = "mysql-storage")]
    require_mysql_neighbor_absence(state, digest).map_err(guard_failure)?;
    Ok(())
}

async fn issue(
    RunnerIdentity(tenant): RunnerIdentity,
    State(state): State<GatewayState>,
    body: Result<Json<WorkloadBindingIssueV1>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<WorkloadBindingReceiptV1>)> {
    let input = parse_json(body)?;
    input.validate().map_err(failure)?;
    let source = state
        .tenants
        .iter()
        .position(|candidate| candidate.store.ptr_eq(&tenant.store))
        .ok_or_else(ambiguous)?;
    let digest_vec = hex::decode(&input.sha256_digest).map_err(|_| invalid())?;
    let digest: [u8; 32] = digest_vec.try_into().map_err(|_| invalid())?;
    let mut scope = store_io::Scope::default();
    scope.hold(&tenant, store_io::Lane::Control, false)?;
    let scope = Arc::new(scope);
    let state = state.scoped(Arc::clone(&scope));
    store_io::run(
        Arc::clone(&state.io),
        None,
        store_io::Lane::Control,
        false,
        move || {
            let _scope = scope;
            let _issuance = ISSUANCE.try_lock().map_err(|_| {
                response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "issuance_busy",
                    "Credential issuance is busy; retry.",
                )
            })?;
            let proof = tenant.control_proof.as_ref().ok_or_else(ambiguous)?;
            let (current, role) = proof
                .state
                .scoped(Arc::clone(&_scope))
                .authorize_sync(&proof.headers, true)?;
            if role != "runner" || !current.store.ptr_eq(&tenant.store) {
                return Err(forbidden());
            }
            tenant.write_quota()?;
            if state.credential_index.lookup_digest(&digest).is_some() {
                return Err(failure(WorkloadFailureV1::Conflict.into()));
            }
            #[cfg(feature = "mysql-storage")]
            let mysql_deadline =
                tokio::time::Instant::now() + crate::mysql_storage::audit::DEADLINE;
            for (index, candidate) in state.tenants.iter().enumerate() {
                if index != source {
                    #[cfg(feature = "mysql-storage")]
                    let _metadata_slots = candidate
                        .store
                        .mysql()
                        .map(|_| state.io_scope.admit_peer_discovery(&state.io, candidate))
                        .transpose()?;
                    if candidate
                        .store
                        .neighboring_credential_present(
                            &digest,
                            #[cfg(feature = "mysql-storage")]
                            mysql_deadline,
                        )
                        .map_err(unavailable)?
                    {
                        return Err(failure(WorkloadFailureV1::Conflict.into()));
                    }
                    continue;
                }
                let (owner, human) = state
                    .io_scope
                    .with_store(candidate, store_io::Lane::Control, false, |store| {
                        Ok::<_, anyhow::Error>((
                            store.workload_digest_binding(&digest)?,
                            store.local_credential_binding(&digest)?.is_some(),
                        ))
                    })?
                    .map_err(unavailable)?;
                if human
                    || owner.is_some_and(|owner| {
                        owner.credential_id != input.credential_id || owner.subject != input.subject
                    })
                {
                    return Err(failure(WorkloadFailureV1::Conflict.into()));
                }
            }
            let receipt = tenant
                .store
                .sqlite_api()?
                .issue_workload_binding(&input)
                .map_err(|error| store_failure(&tenant.store, error))?;
            Ok((
                if receipt.replayed {
                    StatusCode::OK
                } else {
                    StatusCode::CREATED
                },
                Json(receipt),
            ))
        },
    )
    .await
}
async fn revoke(
    RunnerIdentity(tenant): RunnerIdentity,
    Path(id): Path<String>,
    body: Result<Json<WorkloadBindingRevocationV1>, JsonRejection>,
) -> ApiResult<Json<WorkloadBindingReceiptV1>> {
    let input = parse_json(body)?;
    match_path(&id, &input.credential_id)?;
    tenant
        .blocking(false, move |tenant| {
            tenant.write_quota()?;
            Ok(Json(
                tenant
                    .store
                    .revoke_workload_binding_guarded(&input, tenant.control_guard())
                    .map_err(|error| store_failure(&tenant.store, error))?,
            ))
        })
        .await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicBool, Ordering},
    };
    use tower::ServiceExt;

    fn body(polled: Arc<AtomicBool>, payload: Vec<u8>) -> Body {
        Body::from_stream(futures_util::stream::once(async move {
            polled.store(true, Ordering::SeqCst);
            Ok::<_, std::io::Error>(axum::body::Bytes::from(payload))
        }))
    }
    async fn rejected_before_body_and_control_admitted(app: &Router, expected: StatusCode) {
        let polled = Arc::new(AtomicBool::new(false));
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/relay/messages")
            .header("authorization", format!("Bearer {}", "x".repeat(48)))
            .header("content-type", "application/json")
            .body(body(polled.clone(), b"must not be read".to_vec()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            expected
        );
        assert!(!polled.load(Ordering::SeqCst));

        let polled = Arc::new(AtomicBool::new(false));
        let input = WorkloadBindingIssueV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            credential_id: uuid::Uuid::new_v4().to_string(),
            expected_revision: 0,
            subject: crate::workload::WorkloadSubjectV1::Broker {
                broker_id: uuid::Uuid::new_v4().to_string(),
                incarnation_id: uuid::Uuid::new_v4().to_string(),
            },
            sha256_digest: "1".repeat(64),
            expires_at: (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339(),
        };
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/workload-bindings")
            .header("authorization", format!("Bearer {}", "r".repeat(48)))
            .header("content-type", "application/json")
            .body(body(polled.clone(), serde_json::to_vec(&input).unwrap()))
            .unwrap();
        // This schema2 fixture deliberately lacks migration6. The control lane
        // reaches its typed Store method and refuses the migration prerequisite;
        // it is not rejected because untrusted/read admission is occupied.
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(polled.load(Ordering::SeqCst));
    }
    #[tokio::test]
    async fn workload_discovery_uses_shared_capacity_without_spending_a_tenant_reserve() {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let store = Arc::new(
            Store::open_for_tenant(
                &directory.path().join("tenant.sqlite"),
                "tenant-a",
                Redactor::new(vec![]),
                1000,
            )
            .unwrap(),
        );
        let state = GatewayState::for_tenants(
            vec![TenantGateway {
                tenant_id: "tenant-a".into(),
                store,
                runner_token: "r".repeat(48),
                viewer_token: "v".repeat(48),
            }],
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap();
        let app = gateway_router(state.clone());
        let source: Vec<_> = (0..4)
            .map(|_| {
                state.tenants[0]
                    .io
                    .admit(store_io::Lane::Read, false)
                    .unwrap()
            })
            .collect();
        // This token is unknown and has no source tenant. Metadata discovery
        // neither consumes nor depends on this unrelated tenant's read slots.
        rejected_before_body_and_control_admitted(&app, StatusCode::UNAUTHORIZED).await;
        drop(source);
        // Saturating shared human Read slots never starves workload discovery
        // on the isolated ControlAuth lane.
        let shared_reads: Vec<_> = (0..32)
            .map(|_| state.io.admit(store_io::Lane::Read, false).unwrap())
            .collect();
        rejected_before_body_and_control_admitted(&app, StatusCode::UNAUTHORIZED).await;
        drop(shared_reads);
        let shared_auth: Vec<_> = (0..16)
            .map(|_| state.io.admit(store_io::Lane::ControlAuth, false).unwrap())
            .collect();
        rejected_before_body_and_control_admitted(&app, StatusCode::TOO_MANY_REQUESTS).await;
        drop(shared_auth);
    }

    #[test]
    fn repeated_neighbor_guards_do_not_consume_neighbor_read_frequency() {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let tenants = [('a', 'v', "tenant-a"), ('b', 'w', "tenant-b")]
            .map(|(runner, viewer, id)| TenantGateway {
                tenant_id: id.into(),
                store: Arc::new(
                    Store::open_for_tenant(
                        &directory.path().join(format!("{id}.sqlite")),
                        id,
                        Redactor::new(vec![]),
                        1000,
                    )
                    .unwrap(),
                ),
                runner_token: runner.to_string().repeat(48),
                viewer_token: viewer.to_string().repeat(48),
            })
            .to_vec();
        let state =
            GatewayState::for_tenants(tenants, Policy::default(), None, Redactor::new(vec![]))
                .unwrap();
        for _ in 0..201 {
            reject_control_collision(&state, &"b".repeat(48), Some((1, store_io::Lane::Control)))
                .unwrap();
            assert!(matches!(
                resolve_sync(&state, &"x".repeat(48)),
                Err((StatusCode::UNAUTHORIZED, _))
            ));
        }
        assert!(
            state.tenants[0]
                .io
                .admit(store_io::Lane::Read, true)
                .is_ok()
        );
        assert!(
            state.tenants[1]
                .io
                .admit(store_io::Lane::Read, true)
                .is_ok()
        );
    }
}
