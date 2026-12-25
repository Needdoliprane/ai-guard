use crate::{
    audit::{
        AuditCapacityFailureV1, BatchConflict, DecisionFailure, EventQuery, MAX_EVENT_BATCH, Store,
    },
    control::{
        AdmissionRefusalV1, AdmissionV1, ControlFailure, DecisionPhaseV1, DecisionReceiptV1,
        QuotaPolicyV1, WorkerMutationV1,
    },
    jev::{JevBackend, JevClient, SelectionSource},
    model::*,
    policy::{self, LivePolicyHandle, Policy},
    redaction::Redactor,
    tenancy::validate_tenant_id,
    tenant_store::TenantStore,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{
        DefaultBodyLimit, Path, Query, Request, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event as SseEvent, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    convert::Infallible,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) const FORBIDDEN_IDENTITY_OVERRIDE_HEADERS: [&str; 5] = [
    "tenant",
    "tenant_id",
    "x-tenant-id",
    "credential_role",
    "x-credential-role",
];

pub(super) fn has_forbidden_identity_header(headers: &HeaderMap) -> bool {
    FORBIDDEN_IDENTITY_OVERRIDE_HEADERS
        .iter()
        .any(|name| headers.contains_key(*name))
}

pub mod ai_assistant;
mod aifm;
#[cfg(test)]
mod audit_capacity_tests;
mod auth;
mod brokers;
#[cfg(test)]
#[path = "build_identity/http_tests.rs"]
mod build_identity_http_tests;
mod control_transport;
#[cfg(test)]
mod dashboard_relay_key_tests;
mod egress;
mod egress_policy;
mod guard_v1;
#[cfg(test)]
mod held_policy_tests;
mod human;
mod human_sources;
pub use human_sources::GatewayHumanRetirement;
#[cfg(test)]
pub(crate) use human_sources::tests::fixture as owned_human_fixture_for_test;
mod human_state;
mod human_streams;
mod kubernetes;
mod kubernetes_sessions;
#[cfg(test)]
mod kubernetes_tests;
mod oidc;
/// Proposed owned broker-supervision routes (`broker_supervision_owned_v2`).
mod owned_brokers;
/// Owned broker-execution routes (`broker_execution_owned_v1`).
mod owned_conversations;
mod owned_executions;
#[cfg(all(test, unix))]
pub(crate) use owned_executions::fixture::with_stopped_owned_worker_for_test;
#[cfg(test)]
mod read_execution_tests;
mod relay;
mod relay_admission;
mod store_io;
mod supervision;
mod ui_proxy;
mod workload;
pub(crate) use auth::AuthenticatedControlRecoveryV2;
pub use auth::GatewayControlRecoveryRetirementV2;
#[cfg(test)]
pub(crate) use auth::with_authenticated_control_recovery_for_test;
#[cfg(test)]
pub(crate) use auth::with_control_recovery_auth_pair_for_test;
use auth::{CredentialIndex, CredentialRole, ReadIdentity, RunnerIdentity, bearer};
pub use oidc::{OidcClaimRuleV1, OidcClaimsMappingV1, OidcGateway, OidcGatewayConfigV1};

type ApiResult<T> = Result<T, (StatusCode, Json<Value>)>;
fn error(status: StatusCode, message: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error":message})))
}
fn audit_capacity_failure(failure: &anyhow::Error) -> Option<(StatusCode, Json<Value>)> {
    let (code, message) = match failure.downcast_ref::<AuditCapacityFailureV1>()? {
        AuditCapacityFailureV1::HumanReadBudgetExhausted => (
            "audit_read_budget_exhausted",
            "The cumulative human read audit budget is exhausted. Preserve the audit and contact the operator.",
        ),
        AuditCapacityFailureV1::HumanReadDisabled => (
            "audit_read_budget_exhausted",
            "The configured capacity cannot support protected human read audit budgets. Contact the operator.",
        ),
        AuditCapacityFailureV1::OrdinaryWriteBudgetExhausted => (
            "audit_write_budget_exhausted",
            "The remaining audit capacity is protected by control or identity reserves. Preserve the audit and contact the operator.",
        ),
        AuditCapacityFailureV1::WorkloadAuditBudgetExhausted => (
            "audit_workload_budget_exhausted",
            "The cumulative workload audit budget is exhausted. Preserve the audit and contact the operator.",
        ),
        AuditCapacityFailureV1::WorkloadAuditDisabled => (
            "audit_workload_budget_exhausted",
            "The configured capacity cannot support protected workload audit budgets. Contact the operator.",
        ),
    };
    Some((
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"error":{"code":code,"message":message,"retry_action":"contact_operator"}})),
    ))
}
impl TenantStore {
    /// The SQLite-only families. A MySQL tenant is refused before any effect.
    pub(crate) fn sqlite_api(&self) -> ApiResult<&Arc<Store>> {
        self.sqlite().map_err(storage_capability_refusal)
    }
}
fn storage_capability_refusal(
    refusal: crate::tenant_store::StorageCapabilityUnavailable,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({"error":{
            "code":"storage_capability_unavailable",
            "message":"The configured storage backend does not provide this capability.",
            "capability":refusal.0,
        }})),
    )
}
fn unavailable(failure: anyhow::Error) -> (StatusCode, Json<Value>) {
    #[cfg(feature = "mysql-storage")]
    if failure
        .downcast_ref::<crate::mysql_storage::audit::ControlGuardRefused>()
        .is_some()
    {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Classes d'identité ambiguës : accès refusé.",
        );
    }
    if let Some(refusal) =
        failure.downcast_ref::<crate::tenant_store::StorageCapabilityUnavailable>()
    {
        return storage_capability_refusal(*refusal);
    }
    if let Some(response) = audit_capacity_failure(&failure) {
        return response;
    }
    if crate::audit::retention::failure::refusal(&failure).is_some_and(|refusal| {
        refusal.code == crate::audit::retention::failure::code::EVENT_PREDATES_ARCHIVE
    }) {
        return (
            StatusCode::CONFLICT,
            Json(
                json!({"error":{"code":"event_predates_archive","message":"This event is declared at or before the archived audit horizon and could repeat an archived event. Send a new event.","retry_action":"send_new_event"}}),
            ),
        );
    }
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Audit indisponible, incohérent ou plein : opération refusée.",
    )
}
fn decision_error(failure: anyhow::Error) -> (StatusCode, Json<Value>) {
    match failure.downcast_ref::<DecisionFailure>() {
        Some(DecisionFailure::Conflict | DecisionFailure::AmbiguousHistory) => error(
            StatusCode::CONFLICT,
            "Identité de demande déjà utilisée ou historique ambigu.",
        ),
        Some(DecisionFailure::ApprovalRequired) => error(
            StatusCode::FORBIDDEN,
            "Revue initiale durable et hash exact requis.",
        ),
        Some(DecisionFailure::InvalidRequest) => error(
            StatusCode::BAD_REQUEST,
            "Identité ou phase de demande invalide.",
        ),
        None => unavailable(failure),
    }
}
fn decision_response(stored: StoredEvent) -> Json<Value> {
    let receipt = stored.event.data["request_id"]
        .as_str()
        .zip(stored.event.data["request_hash"].as_str())
        .zip(stored.event.data["human_approved"].as_bool())
        .map(|((request_id, request_hash), approved)| DecisionReceiptV1 {
            version: 1,
            request_id: request_id.into(),
            request_hash: request_hash.into(),
            phase: if approved {
                DecisionPhaseV1::Approved
            } else {
                DecisionPhaseV1::Initial
            },
            audit_seq: stored.seq,
            audit_hash: stored.hash.clone(),
        });
    Json(
        json!({"decision":stored.event.decision,"request_hash":stored.event.data["request_hash"],"jev":stored.event.data["jev"],"audit_seq":stored.seq,"audit_hash":stored.hash,"receipt":receipt}),
    )
}
pub fn token_matches(received: &str, expected: &str) -> bool {
    let a = Sha256::digest(received.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    a.iter()
        .zip(b.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}
#[derive(Clone)]
pub struct TenantGateway<S = Arc<Store>> {
    pub tenant_id: String,
    pub store: S,
    pub runner_token: String,
    pub viewer_token: String,
}

#[derive(Clone)]
struct TenantState {
    tenant_id: String,
    store: TenantStore,
    streams: Arc<tokio::sync::Semaphore>,
    human_streams: Arc<human_streams::Admission>,
    rate: Arc<Mutex<(Instant, u32)>>,
    ingestion_rate: Arc<Mutex<(Instant, u32)>>,
    worker_quota: QuotaPolicyV1,
    held_create_policy:
        Option<Arc<crate::control::kubernetes_admission::KubernetesHeldCreatePolicyV1>>,
    session_reservation_policy:
        Option<Arc<crate::control::kubernetes_session::KubernetesSessionReservationPolicyV2>>,
    session_recovery_policy:
        Option<Arc<crate::control::kubernetes_session::KubernetesSessionRecoveryPolicyV2>>,
    session_control_recovery_policy:
        Option<Arc<crate::control::kubernetes_session::KubernetesSessionControlRecoveryPolicyV2>>,
    session_effect_policy:
        Option<Arc<crate::control::kubernetes_session::effects::KubernetesSessionEffectPolicyV2>>,
    io: Arc<store_io::Gate>,
    shared_io: Arc<store_io::Gate>,
    control_proof: Option<Arc<ControlProof>>,
    control_capacity: Arc<control_transport::ControlCapacity>,
}
struct ControlProof {
    state: GatewayState,
    headers: HeaderMap,
    write: bool,
    lane: store_io::Lane,
}
impl TenantState {
    fn from_gateway(tenant: TenantGateway<TenantStore>, shared_io: Arc<store_io::Gate>) -> Self {
        Self::new(tenant.tenant_id, tenant.store, shared_io)
    }

    /// The served state of one tenant. Its runner/viewer credentials, when it
    /// has any, live in the credential index; an owned MySQL tenant has none.
    fn new(tenant_id: String, store: TenantStore, shared_io: Arc<store_io::Gate>) -> Self {
        Self {
            tenant_id,
            store,
            streams: Arc::new(tokio::sync::Semaphore::new(
                human_streams::TOTAL_STREAM_LIMIT,
            )),
            human_streams: Arc::new(human_streams::Admission::new()),
            rate: Arc::new(Mutex::new((Instant::now(), 0))),
            ingestion_rate: Arc::new(Mutex::new((Instant::now(), 0))),
            worker_quota: QuotaPolicyV1::default(),
            held_create_policy: None,
            session_reservation_policy: None,
            session_recovery_policy: None,
            session_control_recovery_policy: None,
            session_effect_policy: None,
            io: Arc::new(store_io::Gate::new(false)),
            shared_io,
            control_proof: None,
            control_capacity: Arc::new(control_transport::ControlCapacity::new()),
        }
    }
}

const DEFAULT_GATEWAY_L7_RPS: u32 = 4_000;
const MAX_L7_RATE_BUCKETS: usize = 16_384;

/// PNC-G2: Bounded per-client-IP L7 rate limiter for gateway HTTP surfaces.
/// Uses socket peer IP (`ConnectInfo<SocketAddr>`) when present, never spoofable
/// `X-Forwarded-For` headers, and returns `429 Too Many Requests` + `Retry-After: 1`.
pub(super) struct L7RateLimiter {
    max_per_second: u32,
    buckets: Mutex<std::collections::HashMap<String, (Instant, u32)>>,
}

impl L7RateLimiter {
    fn new(max_per_second: u32) -> Self {
        Self {
            max_per_second: max_per_second.max(1),
            buckets: Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn check(&self, key: &str) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.buckets.lock() else {
            return false;
        };
        if guard.len() >= MAX_L7_RATE_BUCKETS && !guard.contains_key(key) {
            guard.retain(|_, (started, _)| now.duration_since(*started) < Duration::from_secs(1));
            if guard.len() >= MAX_L7_RATE_BUCKETS {
                return false;
            }
        }
        let entry = guard.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.max_per_second {
            return false;
        }
        entry.1 += 1;
        true
    }
}

async fn l7_rate_limit_middleware(
    State(state): State<GatewayState>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().path() == "/healthz" {
        return next.run(request).await;
    }
    let key = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "local".to_owned());
    if !state.l7_rate_limiter.check(&key) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "rate_limited"})),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return resp;
    }
    next.run(request).await
}

#[derive(Clone)]
pub struct GatewayState {
    tenants: Arc<Vec<TenantState>>,
    credential_index: Arc<CredentialIndex>,
    valid_credentials: bool,
    policy: Arc<LivePolicyHandle>,
    jev: Option<Arc<JevBackend>>,
    redactor: Arc<Redactor>,
    human: Arc<human::HumanAccessState>,
    oidc: Option<Arc<OidcGateway>>,
    io: Arc<store_io::Gate>,
    io_scope: Arc<store_io::Scope>,
    control_recovery_epoch: Arc<auth::ControlRecoveryAuthEpochV2>,
    owned_human: Option<Arc<human_sources::OwnedHumanGateway>>,
    aifm: Option<Arc<crate::aifm::AifmService>>,
    guard_v1: Arc<guard_v1::GuardV1Runtime>,
    persistent_sessions: Option<Arc<crate::persistent_session::PersistentSessionHttpService>>,
    explicit_deployment_mode: Option<crate::build_identity::DeploymentMode>,
    ai_assistant: Option<Arc<ai_assistant::AiAssistantClient>>,
    configured_worker_images: Arc<Vec<String>>,
    l7_rate_limiter: Arc<L7RateLimiter>,
}
impl GatewayState {
    #[cfg(test)]
    pub(crate) fn fixture_stream_slots(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.tenants[0].streams)
    }

    fn scoped(&self, scope: Arc<store_io::Scope>) -> Self {
        let mut state = self.clone();
        state.io_scope = scope;
        state
    }
    /// OIDC/discovery work with no authenticated tenant yet. Callers must move
    /// owned input into this closure and revalidate registry/session expiry
    /// inside it. Never hold a registry guard across this await.
    pub(super) async fn blocking_identity<T, F>(&self, operation: F) -> ApiResult<T>
    where
        T: Send + 'static,
        F: FnOnce(GatewayState) -> ApiResult<T> + Send + 'static,
    {
        let usage = self
            .owned_human
            .as_ref()
            .map(|owned| owned.admit())
            .transpose()?;
        let state = self.scoped(Arc::default());
        store_io::run_discovery(Arc::clone(&self.io), usage, move |scope| {
            operation(state.scoped(scope))
        })
        .await
    }
    pub fn with_oidc(mut self, oidc: OidcGateway) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.owned_human.is_none(),
            "owned human OIDC handlers are not adopted"
        );
        for tenant in self.tenants.iter() {
            oidc.audit
                .ensure_distinct_from_business(tenant.store.sqlite()?)?;
        }
        let version = oidc.audit.format_version()?;
        anyhow::ensure!(
            matches!(version, 3 | 4),
            "authentication audit requires an explicit supported-format migration"
        );
        if self.tenants.len() > 1 || version == 4 {
            let tenants = self
                .tenants
                .iter()
                .map(|tenant| tenant.tenant_id.clone())
                .collect();
            oidc.audit.validate_capacity_tenants(&tenants)?;
        }
        ensure_isolated_ui_proxy_origin(Some(&oidc), self.aifm.as_deref())?;
        self.oidc = Some(Arc::new(oidc));
        Ok(self)
    }

    /// Opt-in Mode 2 AIFM-023 control plane attachment. Mode 1 Standalone
    /// leaves `aifm` as `None` and keeps Store15/16 untouched.
    ///
    /// 11-050 / 12B-001: `self.policy` stays strictly bound to the local
    /// `--policy` file for human owned launches. `AifmService` owns and
    /// enforces its own `LivePolicyHandle` exclusively for Mode 2 missions.
    pub fn with_aifm(
        mut self,
        service: Arc<crate::aifm::AifmService>,
        redactor: Redactor,
    ) -> anyhow::Result<Self> {
        ensure_isolated_ui_proxy_origin(self.oidc.as_deref(), Some(&service))?;
        let merged = self.redactor.union(&redactor);
        if self.owned_human.is_some() {
            anyhow::ensure!(
                self.tenants
                    .iter()
                    .all(|tenant| tenant.store.owned_redaction_covers(&merged)),
                "owned source redaction must cover AIFM secrets before attachment"
            );
        } else {
            let tenants = Arc::make_mut(&mut self.tenants);
            for tenant in tenants.iter_mut() {
                tenant.store = tenant.store.clone().bind_redaction(&merged)?;
            }
        }
        self.redactor = Arc::new(merged);
        service
            .hydrate_kill_switch(self.guard_v1.kill_switch())
            .map_err(|err| anyhow::anyhow!("failed to hydrate AIFM kill-switch state: {err:?}"))?;
        let service_for_cb = Arc::clone(&service);
        self.guard_v1
            .kill_switch()
            .register_callback(Arc::new(move |record, _permits| {
                service_for_cb.on_kill_switch_record(record);
            }));
        self.aifm = Some(service);
        Ok(self)
    }

    /// Attach a managed persistent container session service (`--persistent-sessions-dir`).
    /// When omitted, `/api/v1/human/persistent-sessions*` stays unmounted and returns opaque `404`.
    pub fn with_persistent_sessions(
        mut self,
        manager: Arc<crate::persistent_session::PersistentSessionManager>,
    ) -> Self {
        self.persistent_sessions = Some(Arc::new(
            crate::persistent_session::PersistentSessionHttpService::new(manager),
        ));
        self
    }

    /// Access the managed persistent session HTTP service when configured.
    pub fn persistent_sessions(
        &self,
    ) -> Option<&Arc<crate::persistent_session::PersistentSessionHttpService>> {
        self.persistent_sessions.as_ref()
    }

    /// Access the live kill-switch coordinator shared across GuardPort, AIFM Mode 2,
    /// Persistent Sessions, and Egress `connect-permits`.
    pub fn kill_switch(&self) -> &Arc<crate::guard_v1::kill_switch::KillSwitchCoordinator> {
        self.guard_v1.kill_switch()
    }

    /// Return every active kill-switch record currently enforced across all tenants,
    /// merging the in-memory `KillSwitchCoordinator` with durable GuardPort SQLite
    /// revocation tables so cold-restart reconciliation and `PersistentRevocationSource`
    /// adapters never miss a persisted revocation.
    pub fn list_active_kill_switch_records(
        &self,
    ) -> anyhow::Result<Vec<crate::guard_v1::kill_switch::KillSwitchRecord>> {
        let _usage = match &self.owned_human {
            Some(owned) => Some(owned.admit().map_err(|(status, _)| {
                anyhow::anyhow!("owned human source unavailable during revocation read ({status})")
            })?),
            None => None,
        };
        let mut by_id: std::collections::HashMap<
            String,
            crate::guard_v1::kill_switch::KillSwitchRecord,
        > = self
            .guard_v1
            .kill_switch()
            .active_records(None)
            .into_iter()
            .map(|r| (r.revocation_id.clone(), r))
            .collect();
        for (idx, tenant) in self.tenants.iter().enumerate() {
            let Ok(store) = tenant.store.sqlite() else {
                continue;
            };
            let rows = if let Some(owned) = &self.owned_human {
                owned.with_guard_store_access(idx, store, |access| {
                    store.guard_v1_list_revocations(Some(access))
                })?
            } else {
                store.guard_v1_list_revocations(None)?
            };
            for row in rows {
                let record =
                    guard_v1::stored_revocation_to_kill_switch_record(&tenant.tenant_id, &row);
                by_id.entry(record.revocation_id.clone()).or_insert(record);
            }
        }
        let mut records: Vec<_> = by_id.into_values().collect();
        records.sort_by(|a, b| {
            b.revoked_at_ms
                .cmp(&a.revoked_at_ms)
                .then_with(|| a.revocation_id.cmp(&b.revocation_id))
        });
        Ok(records)
    }

    /// Attach explicit Unleash GuardPort v1 / v1.1 (`EXT-GUARD`) configuration.
    /// Merges configured HMAC keys and machine tokens into the gateway redactor.
    pub fn with_guard_v1(
        mut self,
        config: crate::guard_v1::policy::GuardV1Config,
    ) -> anyhow::Result<Self> {
        let tenant_order: Vec<String> = self.tenants.iter().map(|t| t.tenant_id.clone()).collect();
        let secrets = config.redaction_secrets();
        let kill_switch = Arc::clone(self.guard_v1.kill_switch());
        let runtime = guard_v1::GuardV1Runtime::new(config, &tenant_order, kill_switch)?;
        // Cold-restart hydration: reload durable GuardPort revocations into the shared
        // kill-switch coordinator AND reload consumed approval_v1 claims so neither
        // revocations nor at-most-once approvals are lost across gateway restarts.
        for (tenant_index, tenant) in self.tenants.iter().enumerate() {
            if let Ok(store) = tenant.store.sqlite() {
                let (revocations, consumed) = if let Some(owned) = &self.owned_human {
                    let _usage = owned.admit().map_err(|(status, _)| {
                        anyhow::anyhow!(
                            "owned human source unavailable during GuardPort hydration ({status})"
                        )
                    })?;
                    owned.with_guard_store_access(tenant_index, store, |access| {
                        let revs = store.guard_v1_list_revocations(Some(access))?;
                        let cons = store.guard_v1_list_consumed_approvals(Some(access))?;
                        Ok((revs, cons))
                    })?
                } else {
                    let revs = store.guard_v1_list_revocations(None)?;
                    let cons = store.guard_v1_list_consumed_approvals(None)?;
                    (revs, cons)
                };
                for row in revocations {
                    guard_v1::hydrate_kill_switch_from_revocation(
                        runtime.kill_switch(),
                        &tenant.tenant_id,
                        &row,
                    );
                }
                runtime.hydrate_consumed_approvals(&tenant.tenant_id, consumed);
                if let Some(dir) = store.sqlite_dir() {
                    runtime.hydrate_revocation_debt_spool(tenant_index, &tenant.tenant_id, dir);
                }
            }
        }
        if !secrets.is_empty() {
            let merged = self.redactor.union(&Redactor::new(secrets));
            if self.owned_human.is_some() {
                anyhow::ensure!(
                    self.tenants
                        .iter()
                        .all(|tenant| tenant.store.owned_redaction_covers(&merged)),
                    "owned source redaction must cover GuardPort v1 secrets before attachment"
                );
            } else {
                let tenants = Arc::make_mut(&mut self.tenants);
                for tenant in tenants.iter_mut() {
                    tenant.store = tenant.store.clone().bind_redaction(&merged)?;
                }
            }
            self.redactor = Arc::new(merged);
        }
        self.guard_v1 = Arc::new(runtime);
        Ok(self)
    }

    /// Force a fail-closed reload of GuardPort v1 mounted secrets (`guard-v1-config.json`,
    /// HMAC keys, and Bearer tokens). Preserves the last known-good snapshot on error.
    pub fn reload_guard_v1_secrets(&self) -> anyhow::Result<bool> {
        self.guard_v1.reload_now()
    }

    /// Explicitly pin the adaptive deployment profile (`local_compose`, `enterprise`, `kubernetes`).
    pub fn with_deployment_mode(mut self, mode: crate::build_identity::DeploymentMode) -> Self {
        self.explicit_deployment_mode = Some(mode);
        self
    }

    /// PNC-G2: Override the per-client-IP L7 request-per-second ceiling on the gateway.
    pub fn with_l7_rate_limit(mut self, max_per_second: u32) -> Self {
        self.l7_rate_limiter = Arc::new(L7RateLimiter::new(max_per_second));
        self
    }

    /// Derive the effective deployment mode from explicit config or real active runtime features.
    pub fn effective_deployment_mode(&self) -> crate::build_identity::DeploymentMode {
        if let Some(mode) = self.explicit_deployment_mode {
            return mode;
        }
        if self.kubernetes_enabled() {
            crate::build_identity::DeploymentMode::Kubernetes
        } else if self.tenants.len() > 1 || self.aifm.is_some() {
            crate::build_identity::DeploymentMode::Enterprise
        } else {
            crate::build_identity::DeploymentMode::LocalCompose
        }
    }

    /// AUD-P5-AIGUARD-003, AUD-P5-AIGUARD-010 & AUD-P5-AIGUARD-024: Run one periodic
    /// maintenance tick:
    /// (a) retry unconfirmed AIFM kill-switch K8s Job deletions,
    /// (b) reap TTL-expired and idle_sleep persistent workspaces,
    /// (c) scan/reconcile orphaned K8s `aig-pw-*` NetworkPolicies/Secrets and log orphan PVCs/Pods,
    /// (d) hot-drain GuardPort revocation catch-up debt across all tenants.
    pub async fn run_background_maintenance_tick(&self) {
        if let Some(aifm) = self.aifm.clone() {
            let _ = aifm
                .reconcile_pending_kill_switch_deletions("gateway:reconciler")
                .await;
            let _ = aifm
                .reconcile_terminal_and_orphaned_missions("gateway:reconciler")
                .await;
            let ks = Arc::clone(self.kill_switch());
            let _ = tokio::task::spawn_blocking(move || {
                aifm.reap_expired_and_idle_persistent_workspaces(&ks);
                let _ = aifm.scan_and_reconcile_orphaned_k8s_resources();
            })
            .await;
        }
        if self.guard_v1.explicit_enabled() {
            guard_v1::drain_all_revocation_debt(self).await;
        }
    }

    /// True iff Kubernetes deployment mode or an active Kubernetes runtime/policy is enabled.
    pub fn kubernetes_enabled(&self) -> bool {
        self.explicit_deployment_mode == Some(crate::build_identity::DeploymentMode::Kubernetes)
            || self.tenants.iter().any(|tenant| {
                tenant.held_create_policy.is_some()
                    || tenant.session_reservation_policy.is_some()
                    || tenant.session_recovery_policy.is_some()
                    || tenant.session_control_recovery_policy.is_some()
                    || tenant.session_effect_policy.is_some()
            })
    }

    /// Attach an opt-in AI policy explanation assistant (`--ai-assistant-url`).
    /// Merges any configured API key into the gateway redactor and verifies owned coverage.
    pub fn with_ai_assistant(
        mut self,
        client: ai_assistant::AiAssistantClient,
    ) -> anyhow::Result<Self> {
        let secrets = client.redaction_secrets();
        if !secrets.is_empty() {
            let merged = self.redactor.union(&Redactor::new(secrets));
            if self.owned_human.is_some() {
                anyhow::ensure!(
                    self.tenants
                        .iter()
                        .all(|tenant| tenant.store.owned_redaction_covers(&merged)),
                    "owned source redaction must cover AI assistant secrets before attachment"
                );
            } else {
                let tenants = Arc::make_mut(&mut self.tenants);
                for tenant in tenants.iter_mut() {
                    tenant.store = tenant.store.clone().bind_redaction(&merged)?;
                }
            }
            self.redactor = Arc::new(merged);
        }
        self.ai_assistant = Some(Arc::new(client));
        Ok(self)
    }

    /// Configure operator-advertised worker image references for the human catalog.
    pub fn with_worker_images(mut self, images: Vec<String>) -> Self {
        let cleaned = images
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
            .collect();
        self.configured_worker_images = Arc::new(cleaned);
        self
    }
    /// Quotas come only from trusted server configuration, never request data.
    pub fn with_worker_quotas(
        mut self,
        quotas: Vec<(String, QuotaPolicyV1)>,
    ) -> anyhow::Result<Self> {
        let mut configured = HashSet::new();
        let tenants = Arc::make_mut(&mut self.tenants);
        for (identity, quota) in quotas {
            quota.validate()?;
            anyhow::ensure!(
                configured.insert(identity.clone()),
                "duplicate quota identity"
            );
            let tenant = tenants
                .iter_mut()
                .find(|tenant| tenant.tenant_id == identity)
                .ok_or_else(|| anyhow::anyhow!("quota identity is not registered"))?;
            tenant.worker_quota = quota;
        }
        Ok(self)
    }
    /// Resolve operator policy data for registered identities before serving.
    pub fn with_kubernetes_held_create_policies(
        mut self,
        policies: Vec<(
            String,
            crate::control::kubernetes_admission::KubernetesHeldCreatePolicyV1,
        )>,
    ) -> anyhow::Result<Self> {
        let mut configured = HashSet::new();
        let tenants = Arc::make_mut(&mut self.tenants);
        for (identity, policy) in policies {
            let policy = policy.canonicalized()?;
            anyhow::ensure!(
                configured.insert(identity.clone()),
                "duplicate held CREATE policy identity"
            );
            let tenant = tenants
                .iter_mut()
                .find(|tenant| tenant.tenant_id == identity)
                .ok_or_else(|| anyhow::anyhow!("held CREATE policy identity is not registered"))?;
            tenant.held_create_policy = Some(Arc::new(policy));
        }
        Ok(self)
    }

    /// Trusted server configuration only; absence leaves reservation disabled.
    pub fn with_kubernetes_session_reservation_policies(
        mut self,
        policies: Vec<(
            String,
            crate::control::kubernetes_session::KubernetesSessionReservationPolicyV2,
        )>,
    ) -> anyhow::Result<Self> {
        let mut configured = HashSet::new();
        let tenants = Arc::make_mut(&mut self.tenants);
        for (identity, policy) in policies {
            let policy = policy.canonicalized()?;
            anyhow::ensure!(
                configured.insert(identity.clone()),
                "duplicate session reservation policy identity"
            );
            let tenant = tenants
                .iter_mut()
                .find(|tenant| tenant.tenant_id == identity)
                .ok_or_else(|| {
                    anyhow::anyhow!("session reservation policy identity is not registered")
                })?;
            tenant.session_reservation_policy = Some(Arc::new(policy));
        }
        Ok(self)
    }

    /// G11 effect activation per tenant. Refuses, across all tenants, two
    /// tenants that share a Kubernetes authority or namespace (R10).
    pub fn with_kubernetes_session_effect_policies(
        mut self,
        policies: Vec<(
            String,
            crate::control::kubernetes_session::effects::KubernetesSessionEffectPolicyV2,
        )>,
    ) -> anyhow::Result<Self> {
        let mut configured = HashSet::new();
        for (identity, policy) in &policies {
            policy.validate()?;
            anyhow::ensure!(
                configured.insert(identity.clone()),
                "duplicate session effect policy identity"
            );
        }
        crate::runtime::kubernetes::session_admission::refuse_shared_authorities(
            policies.iter().flat_map(|(identity, policy)| {
                policy
                    .authorities
                    .iter()
                    .map(move |authority| (identity.as_str(), authority))
            }),
        )?;
        let tenants = Arc::make_mut(&mut self.tenants);
        for (identity, policy) in policies {
            let tenant = tenants
                .iter_mut()
                .find(|tenant| tenant.tenant_id == identity)
                .ok_or_else(|| {
                    anyhow::anyhow!("session effect policy identity is not registered")
                })?;
            tenant.session_effect_policy = Some(Arc::new(policy));
        }
        Ok(self)
    }

    /// Broker recovery and control recovery are separate opt-in policies.
    pub fn with_kubernetes_session_recovery_policies(
        mut self,
        policies: Vec<(
            String,
            crate::control::kubernetes_session::KubernetesSessionRecoveryPolicyV2,
        )>,
    ) -> anyhow::Result<Self> {
        let mut configured = HashSet::new();
        let tenants = Arc::make_mut(&mut self.tenants);
        for (identity, policy) in policies {
            let policy = policy.canonicalized()?;
            anyhow::ensure!(
                configured.insert(identity.clone()),
                "duplicate session recovery policy identity"
            );
            let tenant = tenants
                .iter_mut()
                .find(|tenant| tenant.tenant_id == identity)
                .ok_or_else(|| {
                    anyhow::anyhow!("session recovery policy identity is not registered")
                })?;
            tenant.session_recovery_policy = Some(Arc::new(policy));
        }
        Ok(self)
    }

    /// Only this policy enables the shared Runner's no-effect recovery route.
    pub fn with_kubernetes_session_control_recovery_policies(
        mut self,
        policies: Vec<(
            String,
            crate::control::kubernetes_session::KubernetesSessionControlRecoveryPolicyV2,
        )>,
    ) -> anyhow::Result<Self> {
        let mut configured = HashSet::new();
        let tenants = Arc::make_mut(&mut self.tenants);
        for (identity, policy) in policies {
            let policy = policy.canonicalized()?;
            anyhow::ensure!(
                configured.insert(identity.clone()),
                "duplicate session control recovery policy identity"
            );
            let tenant = tenants
                .iter_mut()
                .find(|tenant| tenant.tenant_id == identity)
                .ok_or_else(|| {
                    anyhow::anyhow!("session control recovery policy identity is not registered")
                })?;
            tenant.session_control_recovery_policy = Some(Arc::new(policy));
        }
        Ok(self)
    }

    /// Non-production test harness constructor (legacy shared runner/viewer tokens).
    /// Production V1 gateways exclusively use [`Self::for_owned_human_sources`].
    /// Invalid identity configuration denies every authenticated route.
    #[doc(hidden)]
    pub fn new(
        store: Arc<Store>,
        runner_token: String,
        viewer_token: String,
        policy: Policy,
        jev: Option<JevClient>,
        redactor: Redactor,
    ) -> Self {
        Self::new_with_backend(
            store,
            runner_token,
            viewer_token,
            policy,
            jev.map(|client| JevBackend::typesafe(client, SelectionSource::Programmatic)),
            redactor,
        )
    }
    /// Non-production test harness constructor (legacy shared runner/viewer tokens).
    #[doc(hidden)]
    pub fn new_with_backend(
        store: Arc<Store>,
        runner_token: String,
        viewer_token: String,
        policy: Policy,
        jev: Option<JevBackend>,
        redactor: Redactor,
    ) -> Self {
        let io = Arc::new(store_io::Gate::new(true));
        let redactor = redactor.union(&Redactor::new(vec![
            runner_token.clone(),
            viewer_token.clone(),
        ]));
        let redactor = jev
            .as_ref()
            .map_or_else(|| redactor.clone(), |backend| backend.redactor(&redactor));
        let redactor = store.redactor_union(&redactor);
        let jev_separation = jev.as_ref().is_none_or(|client| {
            client
                .validate_control_credentials([runner_token.as_str(), viewer_token.as_str()])
                .is_ok()
                && client.validate_redaction(&redactor).is_ok()
        });
        let store = match store.with_additional_redaction(&redactor) {
            Ok(store) => store,
            Err(_) => {
                return Self {
                    tenants: Arc::new(Vec::new()),
                    credential_index: Arc::new(CredentialIndex::default()),
                    valid_credentials: false,
                    policy: LivePolicyHandle::static_from(policy, None),
                    jev: jev.map(Arc::new),
                    redactor: Arc::new(redactor),
                    human: Arc::new(human::HumanAccessState::disabled()),
                    oidc: None,
                    io,
                    io_scope: Arc::default(),
                    control_recovery_epoch: Arc::new(auth::ControlRecoveryAuthEpochV2::new()),
                    owned_human: None,
                    aifm: None,
                    guard_v1: Arc::new(guard_v1::GuardV1Runtime::default()),
                    persistent_sessions: None,
                    explicit_deployment_mode: None,
                    ai_assistant: None,
                    configured_worker_images: Arc::new(Vec::new()),
                    l7_rate_limiter: Arc::new(L7RateLimiter::new(DEFAULT_GATEWAY_L7_RPS)),
                };
            }
        };
        let tenants = vec![TenantGateway {
            tenant_id: store.tenant_id().into(),
            store: TenantStore::from(store),
            runner_token,
            viewer_token,
        }];
        let (credential_index, valid_credentials) = match CredentialIndex::for_tenants(&tenants) {
            Ok(index) => (index, jev_separation),
            Err(_) => (CredentialIndex::default(), false),
        };
        let (human, valid_credentials) = match human::HumanAccessState::for_tenants(
            tenants.iter().map(|tenant| tenant.tenant_id.as_str()),
        ) {
            Ok(human) => (human, valid_credentials),
            Err(_) => (human::HumanAccessState::disabled(), false),
        };
        Self {
            tenants: Arc::new(
                tenants
                    .into_iter()
                    .map(|tenant| TenantState::from_gateway(tenant, Arc::clone(&io)))
                    .collect(),
            ),
            credential_index: Arc::new(credential_index),
            valid_credentials,
            policy: LivePolicyHandle::static_from(policy, None),
            jev: jev.map(Arc::new),
            redactor: Arc::new(redactor),
            human: Arc::new(human),
            oidc: None,
            io,
            io_scope: Arc::default(),
            control_recovery_epoch: Arc::new(auth::ControlRecoveryAuthEpochV2::new()),
            owned_human: None,
            aifm: None,
            guard_v1: Arc::new(guard_v1::GuardV1Runtime::default()),
            persistent_sessions: None,
            explicit_deployment_mode: None,
            ai_assistant: None,
            configured_worker_images: Arc::new(Vec::new()),
            l7_rate_limiter: Arc::new(L7RateLimiter::new(DEFAULT_GATEWAY_L7_RPS)),
        }
    }
    /// Non-production test harness constructor (legacy shared runner/viewer tokens).
    #[doc(hidden)]
    pub fn for_tenants(
        tenants: Vec<TenantGateway>,
        policy: Policy,
        jev: Option<JevClient>,
        redactor: Redactor,
    ) -> anyhow::Result<Self> {
        Self::for_tenants_with_backend(
            tenants,
            policy,
            jev.map(|client| JevBackend::typesafe(client, SelectionSource::Programmatic)),
            redactor,
        )
    }
    /// Non-production test harness constructor (legacy shared runner/viewer tokens).
    #[doc(hidden)]
    pub fn for_tenants_with_backend(
        tenants: Vec<TenantGateway>,
        policy: Policy,
        jev: Option<JevBackend>,
        redactor: Redactor,
    ) -> anyhow::Result<Self> {
        Self::for_tenant_stores_with_backend(
            tenants
                .into_iter()
                .map(|tenant| TenantGateway {
                    tenant_id: tenant.tenant_id,
                    store: TenantStore::from(tenant.store),
                    runner_token: tenant.runner_token,
                    viewer_token: tenant.viewer_token,
                })
                .collect(),
            policy,
            jev,
            redactor,
        )
    }
    /// Non-production test harness constructor (tenants on any configured backend).
    #[doc(hidden)]
    pub fn for_tenant_stores_with_backend(
        tenants: Vec<TenantGateway<TenantStore>>,
        policy: Policy,
        jev: Option<JevBackend>,
        redactor: Redactor,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(!tenants.is_empty(), "at least one tenant is required");
        let redactor = redactor.union(&Redactor::new(
            tenants
                .iter()
                .flat_map(|tenant| [tenant.runner_token.clone(), tenant.viewer_token.clone()])
                .collect(),
        ));
        let redactor = jev
            .as_ref()
            .map_or_else(|| redactor.clone(), |backend| backend.redactor(&redactor));
        let redactor = tenants.iter().fold(redactor, |redactor, tenant| {
            tenant.store.redactor_union(&redactor)
        });
        if let Some(client) = &jev {
            client.validate_control_credentials(
                tenants.iter().flat_map(|tenant| {
                    [tenant.runner_token.as_str(), tenant.viewer_token.as_str()]
                }),
            )?;
            client.validate_redaction(&redactor)?;
        }
        let credential_index = CredentialIndex::for_tenants(&tenants)?;
        #[cfg(feature = "mysql-storage")]
        let control_collision_candidates: Vec<_> = credential_index.digests().copied().collect();
        let mut identities = HashSet::new();
        let mut bound = Vec::with_capacity(tenants.len());
        for mut tenant in tenants {
            validate_tenant_id(&tenant.tenant_id)?;
            anyhow::ensure!(
                identities.insert(tenant.tenant_id.clone()),
                "duplicate tenant identity"
            );
            anyhow::ensure!(
                tenant.store.tenant_id() == tenant.tenant_id,
                "database tenant binding mismatch"
            );
            tenant.store = tenant
                .store
                .bind_redaction(&redactor)
                .map_err(|_| anyhow::anyhow!("gateway audit redaction attachment failed"))?;
            #[cfg(feature = "mysql-storage")]
            tenant
                .store
                .bind_control_collision_candidates(&control_collision_candidates)?;
            tenant.store.verify_gateway_startup()?;
            bound.push(tenant);
        }
        let tenants = bound;
        let human = human::HumanAccessState::for_tenants(
            tenants.iter().map(|tenant| tenant.tenant_id.as_str()),
        )?;
        let io = Arc::new(store_io::Gate::new(true));
        Ok(Self {
            tenants: Arc::new(
                tenants
                    .into_iter()
                    .map(|tenant| TenantState::from_gateway(tenant, Arc::clone(&io)))
                    .collect(),
            ),
            credential_index: Arc::new(credential_index),
            valid_credentials: true,
            policy: LivePolicyHandle::static_from(policy, None),
            jev: jev.map(Arc::new),
            redactor: Arc::new(redactor),
            human: Arc::new(human),
            oidc: None,
            io,
            io_scope: Arc::default(),
            control_recovery_epoch: Arc::new(auth::ControlRecoveryAuthEpochV2::new()),
            owned_human: None,
            aifm: None,
            guard_v1: Arc::new(guard_v1::GuardV1Runtime::default()),
            persistent_sessions: None,
            explicit_deployment_mode: None,
            ai_assistant: None,
            configured_worker_images: Arc::new(Vec::new()),
            l7_rate_limiter: Arc::new(L7RateLimiter::new(DEFAULT_GATEWAY_L7_RPS)),
        })
    }
    fn control_binding(
        &self,
        headers: &HeaderMap,
        write: bool,
    ) -> ApiResult<(TenantState, auth::CredentialBinding)> {
        if self.owned_human.is_some() {
            return Err(human_sources::unavailable());
        }
        if !self.valid_credentials {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Configuration d'identité invalide.",
            ));
        }
        let token = bearer(headers)
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "Jeton Bearer requis."))?;
        let binding = self
            .credential_index
            .lookup(token)
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "Jeton invalide."))?;
        let tenant = self.tenants.get(binding.tenant_index).ok_or_else(|| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Configuration d'identité invalide.",
            )
        })?;
        if write && binding.role != CredentialRole::Runner {
            return Err(error(
                StatusCode::FORBIDDEN,
                "Cette identité est en lecture seule.",
            ));
        }
        Ok((tenant.clone(), binding))
    }
    fn authorize_sync(
        &self,
        headers: &HeaderMap,
        write: bool,
    ) -> ApiResult<(TenantState, &'static str)> {
        let (mut tenant, binding) = self.control_binding(headers, write)?;
        let token = bearer(headers)
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "Jeton Bearer requis."))?;
        let lane = if binding.role == CredentialRole::Runner {
            store_io::Lane::Control
        } else {
            store_io::Lane::Read
        };
        human::reject_control_collision(self, token, Some((binding.tenant_index, lane)))?;
        workload::reject_control_collision(self, token, Some((binding.tenant_index, lane)))?;
        let mut proof_headers = HeaderMap::new();
        if let Some(value) = headers.get(header::AUTHORIZATION) {
            proof_headers.insert(header::AUTHORIZATION, value.clone());
        }
        tenant.control_proof = Some(Arc::new(ControlProof {
            // No task admission lease may escape into a returned HTTP proof.
            state: self.scoped(Arc::default()),
            headers: proof_headers,
            write,
            lane,
        }));
        Ok((tenant, binding.role.as_str()))
    }
    async fn authorize(
        &self,
        headers: &HeaderMap,
        write: bool,
    ) -> ApiResult<(TenantState, &'static str)> {
        // Reject malformed/unrecognized credentials before admitting Store work.
        let (tenant, binding) = self.control_binding(headers, write)?;
        let lane = if binding.role == CredentialRole::Runner {
            store_io::Lane::Control
        } else {
            store_io::Lane::Read
        };
        let mut scope = store_io::Scope::default();
        scope.hold(&tenant, lane, false)?;
        let state = self.scoped(Arc::new(scope));
        let headers = headers.clone();
        store_io::run(Arc::clone(&self.io), None, lane, false, move || {
            state.authorize_sync(&headers, write)
        })
        .await
    }
}
impl TenantState {
    async fn blocking<T, F>(&self, expensive: bool, operation: F) -> ApiResult<T>
    where
        T: Send + 'static,
        F: FnOnce(TenantState) -> ApiResult<T> + Send + 'static,
    {
        let tenant = self.clone();
        let lane = self
            .control_proof
            .as_ref()
            .map_or(store_io::Lane::Read, |proof| proof.lane);
        let mut scope = store_io::Scope::default();
        scope.hold(&tenant, lane, expensive)?;
        let scope = Arc::new(scope);
        store_io::run(
            Arc::clone(&self.shared_io),
            None,
            lane,
            expensive,
            move || {
                // Queueing for a blocking worker cannot extend an authorization.
                if let Some(proof) = &tenant.control_proof {
                    proof
                        .state
                        .scoped(Arc::clone(&scope))
                        .authorize_sync(&proof.headers, proof.write)?;
                }
                // Hold the exact Store lease through all legacy/control I/O.
                let _scope = scope;
                operation(tenant)
            },
        )
        .await
    }
    /// Digest of the authenticated technical credential, for guards that must
    /// run inside the write transaction. Absent without a control proof.
    fn control_guard(&self) -> Option<[u8; 32]> {
        let proof = self.control_proof.as_ref()?;
        let token = bearer(&proof.headers)?;
        Some(Sha256::digest(token.as_bytes()).into())
    }
    fn write_quota(&self) -> ApiResult<()> {
        Self::take_write_slots(&self.rate, 1)
    }
    fn ingestion_quota(&self) -> ApiResult<()> {
        self.ingestion_quota_for(1)
    }
    /// Charge one ingestion slot per event, for the entire lot or none of it.
    fn ingestion_quota_for(&self, count: usize) -> ApiResult<()> {
        Self::take_write_slots(&self.ingestion_rate, count)
    }
    fn take_write_slots(rate: &Mutex<(Instant, u32)>, count: usize) -> ApiResult<()> {
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let mut state = rate
            .lock()
            .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "Limiteur indisponible."))?;
        if state.0.elapsed() >= Duration::from_secs(1) {
            *state = (Instant::now(), 0);
        }
        if state.1.saturating_add(count) > 200 {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(
                    json!({"error":{"code":"write_rate_limited","message":"Maximum 200 écritures par seconde."}}),
                ),
            ));
        }
        state.1 += count;
        Ok(())
    }
}

pub async fn security_headers(request: Request, next: Next) -> Response {
    security_headers_inner(request, next, false, false, false).await
}

/// OPUS-033: the workspace UI origin never shares the admin/OIDC host (cookies are
/// host-scoped, not port-scoped).
fn ensure_isolated_ui_proxy_origin(
    oidc: Option<&OidcGateway>,
    aifm: Option<&crate::aifm::AifmService>,
) -> anyhow::Result<()> {
    let host = |raw: &str| {
        reqwest::Url::parse(raw)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
    };
    let sample = aifm.and_then(|svc| svc.ui_proxy_origin_for(uuid::Uuid::nil()));
    if let (Some(oidc), Some(ws)) = (oidc, sample.as_deref()) {
        anyhow::ensure!(
            host(ws).is_some() && host(ws) != host(&oidc.config.web_origin),
            "ui_proxy_origin must use a host distinct from the OIDC web_origin"
        );
    }
    Ok(())
}

/// OPUS-033 C6: whether `req_host` targets the configured workspace UI origin,
/// matching either a fixed `host[:port]` or any subdomain under a
/// `https://{workspace}.<suffix>` template.
fn host_matches_workspace_origin(ws_origin: &str, req_host: &str) -> bool {
    if let Some(suffix) = ws_origin.strip_prefix("https://{workspace}.") {
        let sample = format!("https://w-{}.{suffix}", uuid::Uuid::nil().simple());
        let Some(parsed) = reqwest::Url::parse(&sample).ok() else {
            return false;
        };
        let Some(sample_host) = parsed.host_str() else {
            return false;
        };
        let prefix = format!("w-{}", uuid::Uuid::nil().simple());
        let Some(domain_suffix) = sample_host.strip_prefix(&prefix) else {
            return false;
        };
        let expected_suffix = match parsed.port() {
            Some(p) => format!("{domain_suffix}:{p}"),
            None => domain_suffix.to_owned(),
        };
        let actual = req_host.to_ascii_lowercase();
        let expected_suffix = expected_suffix.to_ascii_lowercase();
        return actual.len() > expected_suffix.len() && actual.ends_with(&expected_suffix);
    }
    reqwest::Url::parse(ws_origin)
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_owned(),
            })
        })
        .is_some_and(|expected| req_host.eq_ignore_ascii_case(&expected))
}
/// Strict same-origin check for `/ui-proxy/workspaces/*` HTTP/SSE/WebSocket requests
/// (`NEW-GUARD-01` & `PISTE-GUARD-04`). Unlike `oidc::same_origin`, allows browser
/// `Sec-Fetch-Mode: websocket` (and `navigate`) while strictly rejecting any foreign
/// `Origin` or non-`same-origin` `Sec-Fetch-Site`.
fn ui_proxy_same_origin(headers: &HeaderMap, expected: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin_ok = origins
        .next()
        .is_some_and(|origin| origin.as_bytes() == expected.as_bytes())
        && origins.next().is_none();
    if !origin_ok {
        return false;
    }
    let mut sfs = headers.get_all("sec-fetch-site").iter();
    let sfs_ok = sfs
        .next()
        .is_none_or(|v| v.to_str().is_ok_and(|s| s == "same-origin"))
        && sfs.next().is_none();
    let mut sfm = headers.get_all("sec-fetch-mode").iter();
    let sfm_ok = sfm.next().is_none_or(|v| {
        v.to_str()
            .is_ok_and(|s| matches!(s, "websocket" | "cors" | "same-origin" | "navigate"))
    }) && sfm.next().is_none();
    sfs_ok && sfm_ok
}

fn browser_api_path(path: &str) -> bool {
    path == "/api/v1/status"
        || path == "/api/v1/gateway/status"
        || path.starts_with("/api/v1/human/")
        || path.starts_with("/api/v1/egress/policies/")
}

fn dashboard_same_origin_path(method: &axum::http::Method, path: &str) -> bool {
    oidc::browser_post(method, path)
        || browser_api_path(path)
        || (method == axum::http::Method::GET
            && !path.starts_with("/api/")
            && !path.starts_with("/auth/")
            && !path.starts_with("/v1"))
}

async fn gateway_security_headers(
    State(state): State<GatewayState>,
    request: Request,
    next: Next,
) -> Response {
    if state.owned_human.is_some() && control_transport::matched_template(&request).is_none() {
        let path = request.uri().path();
        let within = |namespace: &str| {
            path.strip_prefix(namespace)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
        };
        // A disabled machine API has an opaque fallback, including browser requests.
        // A mounted GuardPort prefix inside the installations namespace is an active route.
        if (!state.guard_v1.explicit_enabled() && within("/v1"))
            || (state.aifm.is_none()
                && (within("/api/v1/installations") || within("/ui-proxy/workspaces")))
        {
            return apply_security_headers(StatusCode::NOT_FOUND.into_response());
        }
    }
    let configured = state.oidc.as_ref();
    let is_ui_proxy = state.aifm.is_some() && ui_proxy::is_ui_proxy_path(request.uri().path());
    // OPUS-033: each workspace UI is bound to its own origin (fixed or `{workspace}` template).
    let dedicated_ui_origin = state.aifm.as_ref().and_then(|svc| match is_ui_proxy {
        true => svc.ui_proxy_origin_for(
            ui_proxy::workspace_id_from_path(request.uri().path()).unwrap_or_default(),
        ),
        false => svc.ui_proxy_origin().map(str::to_owned),
    });
    let dedicated_ui_origin = dedicated_ui_origin.as_deref();
    // OPUS-033: without a dedicated origin, the workspace UI is not served at all.
    if is_ui_proxy && dedicated_ui_origin.is_none() {
        return apply_security_headers(StatusCode::NOT_FOUND.into_response());
    }

    // PISTE-GUARD-04 / OPUS-033: When a dedicated `ui_proxy_origin` is configured, strictly
    // isolate `/ui-proxy/workspaces/*` from the admin/OIDC origin (and reject admin/OIDC
    // routes accessed via a workspace Host, including `{workspace}` templates).
    if let Some(ws_origin) = dedicated_ui_origin {
        let ws_host = reqwest::Url::parse(ws_origin).ok().and_then(|u| {
            u.host_str().map(|h| match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_owned(),
            })
        });
        let req_host = request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::trim);
        if is_ui_proxy {
            if let Some(origin_hdr) = request.headers().get(header::ORIGIN) {
                let exact = origin_hdr
                    .to_str()
                    .ok()
                    .and_then(|s| reqwest::Url::parse(s).ok())
                    .is_some_and(|u| u.origin().ascii_serialization() == ws_origin);
                if !exact {
                    return apply_security_headers(
                        error(StatusCode::FORBIDDEN, "Origine non autorisée.").into_response(),
                    );
                }
            } else if let (Some(expected), Some(actual)) = (ws_host.as_deref(), req_host)
                && !actual.eq_ignore_ascii_case(expected)
            {
                return apply_security_headers(
                    error(StatusCode::FORBIDDEN, "Origine non autorisée.").into_response(),
                );
            }
        } else if let Some(actual) = req_host
            && host_matches_workspace_origin(ws_origin, actual)
            && (request.uri().path().starts_with("/auth/")
                || request.uri().path().starts_with("/api/v1/human/"))
        {
            return apply_security_headers(
                error(StatusCode::FORBIDDEN, "Origine non autorisée.").into_response(),
            );
        }
    }

    // PISTE-GUARD-04: `/ui-proxy/workspaces/{id}/_auth/exchange` is strictly POST-only and
    // is NEVER exempted from Origin / Sec-Fetch-Site checks.
    let callback = configured.is_some()
        && request.method() == "GET"
        && request.uri().path() == "/auth/oidc/callback";
    let ui_proxy_trusted_origin = is_ui_proxy
        && dedicated_ui_origin.is_some_and(|ws| ui_proxy_same_origin(request.headers(), ws));
    let trusted_origin = ui_proxy_trusted_origin
        || configured.is_some_and(|oidc| {
            (oidc::browser_post(request.method(), request.uri().path())
                || browser_api_path(request.uri().path()))
                && oidc::same_origin(request.headers(), &oidc.config.web_origin)
                || request.method() == "GET"
                    && request.uri().path() == "/auth/oidc/status"
                    && oidc::public_status_origin(request.headers(), &oidc.config.web_origin)
        });
    let guard_route = control_transport::matched_template(&request).is_some_and(|template| {
        guard_v1::is_guard_v1_template(template, state.guard_v1.path_prefix().as_deref())
    });
    let response =
        security_headers_inner(request, next, trusted_origin, callback, guard_route).await;
    write_rate_retry_header(response).await
}

/// Keep the existing API error tuple compatible across handlers. Only the
/// gateway's bounded, typed rate error carries a retry hint; quota and durable
/// audit-capacity refusals retain their distinct bodies and no Retry-After.
async fn write_rate_retry_header(response: Response) -> Response {
    if response.status() != StatusCode::TOO_MANY_REQUESTS
        || response.headers().get(header::CONTENT_TYPE)
            != Some(&HeaderValue::from_static("application/json"))
    {
        return response;
    }
    let (parts, body) = response.into_parts();
    let mut stream = body.into_data_stream();
    let mut chunks = Vec::new();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let inspect = match &chunk {
            Ok(chunk) => bytes.len().saturating_add(chunk.len()) <= 4096,
            Err(_) => false,
        } && chunks.len() < 16;
        if inspect && let Ok(chunk) = &chunk {
            bytes.extend_from_slice(chunk);
        }
        chunks.push(chunk);
        if !inspect {
            // A body that cannot be inspected safely is still returned intact,
            // including its original chunks/error and every remaining chunk.
            return Response::from_parts(
                parts,
                Body::from_stream(futures_util::stream::iter(chunks).chain(stream)),
            );
        }
    }
    let rate_limited = serde_json::from_slice::<Value>(&bytes).is_ok_and(|body| {
        body.pointer("/error/code").and_then(Value::as_str) == Some("write_rate_limited")
    });
    let mut response =
        Response::from_parts(parts, Body::from_stream(futures_util::stream::iter(chunks)));
    if rate_limited {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}
fn apply_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("content-security-policy",HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
    response
}

async fn security_headers_inner(
    request: Request,
    next: Next,
    trusted_origin: bool,
    oidc_navigation: bool,
    guard_route: bool,
) -> Response {
    let reject = |status, message| {
        let response = if guard_route {
            guard_v1::outer_rejection(request.headers(), status, message)
        } else {
            error(status, message).into_response()
        };
        apply_security_headers(response)
    };
    if request.uri().to_string().len() > 4096 {
        return reject(StatusCode::URI_TOO_LONG, "URI trop longue.");
    }
    if let Some(origin) = request.headers().get(header::ORIGIN) {
        let safe = origin
            .to_str()
            .ok()
            .and_then(|s| reqwest::Url::parse(s).ok())
            .is_some_and(|u| {
                ["http", "https"].contains(&u.scheme())
                    && u.host_str().is_some_and(|h| {
                        h == "localhost"
                            || h.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback())
                    })
            });
        if !safe && !trusted_origin && !oidc_navigation {
            return reject(StatusCode::FORBIDDEN, "Origine non autorisée.");
        }
    }
    if !oidc_navigation
        && request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|h| h == "cross-site")
    {
        return reject(StatusCode::FORBIDDEN, "Requête cross-site refusée.");
    }
    let is_ui_proxy = ui_proxy::is_ui_proxy_path(request.uri().path());
    let response = next.run(request).await;
    if is_ui_proxy
        && (response.status() == StatusCode::SWITCHING_PROTOCOLS
            || response.headers().contains_key("content-security-policy"))
    {
        return response;
    }
    apply_security_headers(response)
}

/// [`crate::persistent_session::PersistentRevocationSource`] backed by a live [`GatewayState`],
/// merging in-memory [`crate::guard_v1::kill_switch::KillSwitchCoordinator`] state with durable
/// GuardPort SQLite revocation tables across every configured tenant.
#[derive(Clone)]
pub struct GatewayPersistentRevocationSource {
    state: GatewayState,
}

impl GatewayPersistentRevocationSource {
    pub fn new(state: GatewayState) -> Self {
        Self { state }
    }
}

impl crate::persistent_session::PersistentRevocationSource for GatewayPersistentRevocationSource {
    fn list_active_revocations(
        &self,
    ) -> Result<
        Vec<crate::guard_v1::kill_switch::KillSwitchRecord>,
        crate::persistent_session::PersistentSessionError,
    > {
        self.state.list_active_kill_switch_records().map_err(|err| {
            crate::persistent_session::PersistentSessionError::Store(format!(
                "gateway revocation source unavailable: {err}"
            ))
        })
    }
}

/// Public API with the shared control routes under `/control`. This nest and
/// the dedicated listener use the same tenant-owned admission capacity.
pub fn gateway_router(state: GatewayState) -> Router {
    gateway_base_router(state.clone())
        .nest("/control", control_transport::nested_router(state.clone()))
        .layer(middleware::from_fn_with_state(
            state,
            l7_rate_limit_middleware,
        ))
        .layer(middleware::from_fn(|req, next| {
            crate::observability::http_observability_middleware(
                crate::observability::SERVICE_GATEWAY,
                req,
                next,
            )
        }))
}

/// Control API served at the root of the dedicated listener.
pub fn gateway_control_router(state: GatewayState) -> Router {
    control_transport::router(state).layer(middleware::from_fn(|req, next| {
        crate::observability::http_observability_middleware(
            crate::observability::SERVICE_GATEWAY,
            req,
            next,
        )
    }))
}

/// AUD-GUARD-002 / AUD-X-002: Machine-to-machine interconnect surface served on the
/// dedicated mTLS listener (`--interconnect-listen`, e.g. `:8443`).
///
/// Exposes ONLY `/healthz`, GuardPort (`/v1/*` when enabled) and AIFM Mode 2
/// (`/api/v1/installations/*` when enabled). Human, OIDC, legacy, and control-recovery
/// routes are intentionally NEVER mounted on this listener.
pub fn gateway_interconnect_router(state: GatewayState) -> Router {
    let mut router = Router::new().route("/healthz", get(gateway_health));
    if state.aifm.is_some() {
        router = router.nest(API_PREFIX, aifm::routes());
    }
    if state.owned_human.is_none() || state.guard_v1.explicit_enabled() {
        router = router.merge(guard_v1::routes());
        if let Some(prefix) = state.guard_v1.path_prefix() {
            router = router.nest(&prefix, guard_v1::routes());
        }
    }
    router
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            human_sources::route_gate,
        ))
        .layer(DefaultBodyLimit::max(262_144))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            gateway_security_headers,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            l7_rate_limit_middleware,
        ))
        .layer(middleware::from_fn(|req, next| {
            crate::observability::http_observability_middleware(
                crate::observability::SERVICE_GATEWAY,
                req,
                next,
            )
        }))
        .with_state(state)
}

async fn owned_legacy_route_refused() -> Response {
    human_sources::unavailable().into_response()
}

fn gateway_base_router(state: GatewayState) -> Router {
    let routes = if state.owned_human.is_some() {
        // Production V1 owned-source gateways never wire legacy shared-credential
        // handlers (`/decide`, `/events`, `/identity`, etc.): every withdrawn
        // legacy route returns a closed fail-closed 503 without touching body or Store.
        Router::new()
            .route(
                "/events",
                get(owned_legacy_route_refused).post(owned_legacy_route_refused),
            )
            .route("/decide", post(owned_legacy_route_refused))
            .route("/identity", get(owned_legacy_route_refused))
            .route("/overview", get(owned_legacy_route_refused))
            .route("/agents", get(owned_legacy_route_refused))
            .route("/sandboxes", get(owned_legacy_route_refused))
            .route("/stream", get(owned_legacy_route_refused))
            .route("/export", get(owned_legacy_route_refused))
            .route("/integrity", get(owned_legacy_route_refused))
            .route("/workers", get(owned_legacy_route_refused))
            .route("/workers/reservations", post(owned_legacy_route_refused))
            .route("/workers/operations/{id}", get(owned_legacy_route_refused))
            .route("/workers/{id}", get(owned_legacy_route_refused))
            .route(
                "/workers/{id}/transitions",
                post(owned_legacy_route_refused),
            )
            .route("/quota", get(owned_legacy_route_refused))
            .route("/usage", get(owned_legacy_route_refused))
    } else {
        Router::new()
            .route("/events", get(list_events).post(ingest))
            .route("/decide", post(decide))
            .route("/identity", get(identity))
            .route("/overview", get(overview))
            .route("/agents", get(agents))
            .route("/sandboxes", get(sandboxes))
            .route("/stream", get(stream))
            .route("/export", get(export))
            .route("/integrity", get(integrity))
            .route("/workers", get(workers))
            .route("/workers/reservations", post(reserve_worker))
            .route("/workers/operations/{id}", get(worker_operation))
            .route("/workers/{id}", get(worker))
            .route("/workers/{id}/transitions", post(transition_worker))
            .route("/quota", get(worker_quota))
            .route("/usage", get(worker_usage))
    };
    let mut v1_routes = if state.owned_human.is_some() {
        routes
            .clone()
            .route("/control/events", post(owned_legacy_route_refused))
            .route("/events/batch", post(owned_legacy_route_refused))
    } else {
        routes
            .clone()
            .route("/control/events", post(ingest_control_event))
            .route("/events/batch", post(ingest_batch))
    }
    .merge(supervision::routes())
    .merge(egress_policy::router())
    .merge(egress::routes())
    .merge(workload::routes())
    .merge(relay::routes())
    .merge(relay_admission::routes())
    .merge(brokers::routes())
    .merge(owned_brokers::routes())
    .merge(owned_executions::routes())
    .merge(owned_conversations::routes())
    .merge(kubernetes::routes())
    .merge(kubernetes_sessions::routes())
    .merge(human::routes());
    // 11-014: Only mount Mode 2 AIFM-023 routes when explicitly enabled so
    // Mode 1 Standalone returns uniform opaque 404 across all HTTP methods.
    if state.aifm.is_some() {
        v1_routes = v1_routes.merge(aifm::routes());
    }
    if state.persistent_sessions.is_some() {
        v1_routes = v1_routes.merge(human::persistent_sessions::routes());
    }
    let mut router = Router::new()
        .route("/healthz", get(gateway_health))
        .route("/api/v1/status", get(gateway_build_status))
        .nest("/auth/oidc", oidc::routes())
        .nest(API_PREFIX, v1_routes)
        .nest("/api", routes);
    if state.aifm.is_some() {
        router = router.merge(ui_proxy::routes());
    }
    if state.owned_human.is_none() || state.guard_v1.explicit_enabled() {
        router = router.merge(guard_v1::routes());
        if let Some(prefix) = state.guard_v1.path_prefix() {
            router = router.nest(&prefix, guard_v1::routes());
        }
    }
    router
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            human_sources::route_gate,
        ))
        .layer(DefaultBodyLimit::max(262_144))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            gateway_security_headers,
        ))
        .with_state(state)
}

async fn gateway_build_status(
    State(state): State<GatewayState>,
) -> Json<crate::build_identity::BuildStatusV1> {
    Json(
        crate::build_identity::BuildStatusV1::current(crate::build_identity::Component::Gateway)
            .with_deployment_mode(state.effective_deployment_mode()),
    )
}

/// Mount point of the versioned gateway API, shared by the human route checks.
pub(super) const API_PREFIX: &str = "/api/v1";

async fn gateway_health(State(state): State<GatewayState>) -> (StatusCode, Json<Value>) {
    let available = state.valid_credentials
        && !state.tenants.is_empty()
        && state.tenants.iter().all(|tenant| tenant.store.healthy());
    let available = available
        && state
            .owned_human
            .as_ref()
            .is_none_or(|owned| owned.healthy());
    if available {
        (
            StatusCode::OK,
            Json(json!({"status":"ok","service":"gateway","version":env!("CARGO_PKG_VERSION")})),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                json!({"status":"unavailable","service":"gateway","reason":"configuration_or_audit_unavailable","version":env!("CARGO_PKG_VERSION")}),
            ),
        )
    }
}

async fn ingest(
    RunnerIdentity(tenant): RunnerIdentity,
    Json(event): Json<Event>,
) -> ApiResult<Json<StoredEvent>> {
    tenant
        .blocking(false, move |tenant| {
            tenant.ingestion_quota()?;
            event
                .validate()
                .map_err(|_| error(StatusCode::BAD_REQUEST, "Événement invalide."))?;
            if reserved_ingestion_kind(&event.kind) {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "Ce namespace est réservé aux opérations du contrôle.",
                ));
            }
            Ok(Json(
                tenant
                    .store
                    .append_guarded(event, tenant.control_guard())
                    .map_err(unavailable)?,
            ))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventBatchRequest {
    events: Vec<Event>,
}

/// Legacy runner delivery of ordinary activity events. The selected Store
/// commits the entire batch before returning its ordered receipts.
async fn ingest_batch(
    RunnerIdentity(tenant): RunnerIdentity,
    Json(request): Json<EventBatchRequest>,
) -> ApiResult<Json<Value>> {
    tenant
        .blocking(false, move |tenant| {
            let events = request.events;
            if events.is_empty() || events.len() > MAX_EVENT_BATCH {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "Lot d'événements vide ou supérieur à 64 événements.",
                ));
            }
            for event in &events {
                event
                    .validate()
                    .map_err(|_| error(StatusCode::BAD_REQUEST, "Événement invalide."))?;
                if reserved_ingestion_kind(&event.kind) {
                    return Err(error(
                        StatusCode::FORBIDDEN,
                        "Ce namespace est réservé aux opérations du contrôle.",
                    ));
                }
            }
            let digest = tenant
                .control_guard()
                .ok_or_else(human_sources::unavailable)?;
            tenant.ingestion_quota_for(events.len())?;
            let stored = tenant
                .store
                .append_batch_guarded(events, digest)
                .map_err(|failure| {
                    if failure.is::<BatchConflict>() {
                        error(
                            StatusCode::CONFLICT,
                            "Un identifiant du lot existe déjà avec un contenu différent.",
                        )
                    } else {
                        unavailable(failure)
                    }
                })?;
            Ok(Json(json!({
                "stored": stored
                    .iter()
                    .map(|row| json!({"id": row.event.id, "seq": row.seq}))
                    .collect::<Vec<_>>()
            })))
        })
        .await
}

pub(crate) fn reserved_ingestion_kind(kind: &str) -> bool {
    crate::audit::D5_CONTROL_EVENT_KINDS.contains(&kind)
        || crate::relay::admission::reserved_kind(kind)
        || [
            "security.decision",
            "control",
            "worker",
            "usage.allocation",
            "egress",
        ]
        .iter()
        .any(|namespace| crate::model::event_kind_in_namespace(kind, namespace))
}

/// The route is the source of delivery authority. Worker-controlled Event
/// fields never promote an ordinary ingestion request to the control budget.
async fn ingest_control_event(
    RunnerIdentity(tenant): RunnerIdentity,
    Json(event): Json<Event>,
) -> ApiResult<Json<StoredEvent>> {
    tenant
        .blocking(false, move |tenant| {
            tenant.write_quota()?;
            event
                .validate()
                .map_err(|_| error(StatusCode::BAD_REQUEST, "Événement invalide."))?;
            if !crate::audit::control_delivery_kind(&event.kind) {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "Ce fait n'est pas admis sur la route d'audit du contrôle.",
                ));
            }
            Ok(Json(
                tenant
                    .store
                    .sqlite_api()?
                    .append_control_event(event)
                    .map_err(unavailable)?,
            ))
        })
        .await
}

async fn decide(
    RunnerIdentity(tenant): RunnerIdentity,
    State(s): State<GatewayState>,
    Json(request): Json<DecisionRequest>,
) -> ApiResult<Json<Value>> {
    tenant.write_quota()?;
    if !tenant.store.healthy() {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Intégrité de l'audit défaillante : exécution refusée.",
        ));
    }
    let lookup = request.clone();
    if let Some(stored) = tenant
        .blocking(false, move |tenant| {
            tenant
                .store
                .sqlite_api()?
                .decision(&lookup, None)
                .map_err(decision_error)
        })
        .await?
    {
        return Ok(decision_response(stored));
    }
    let (decision, jev) = fresh_policy(&s, &request).await;
    let stored = tenant
        .blocking(false, move |tenant| {
            tenant
                .store
                .sqlite_api()?
                .decision(&request, Some((decision, jev)))
                .map_err(decision_error)
        })
        .await?
        .ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "Décision durable absente."))?;
    Ok(decision_response(stored))
}

async fn fresh_policy(s: &GatewayState, request: &DecisionRequest) -> (Decision, Value) {
    let mut jev = s.jev.as_ref().map_or(Value::Null, |backend| {
        backend.metadata("skipped_local_policy")
    });
    let Ok(active_policy) = s.policy.load_checked() else {
        return (
            Decision::new(
                Outcome::Deny,
                "policy_divergent",
                "Politique locale divergente : exécution refusée.",
            ),
            jev,
        );
    };
    let mut decision = policy::evaluate(&active_policy.policy, request);
    if decision.outcome == Outcome::Allow
        && let Some(client) = &s.jev
    {
        match client.evaluate(request, &s.redactor).await {
            Ok(answer) => {
                if answer.outcome != Outcome::Allow {
                    decision = Decision {
                        outcome: Outcome::Deny,
                        engine: if client.id() == "typesafe" {
                            "jev"
                        } else {
                            client.id()
                        }
                        .into(),
                        rule: if client.id() == "typesafe" {
                            if answer.outcome == Outcome::Deny { "jev_deny" } else { "jev_review_fail_closed" }.into()
                        } else { format!("{}_{}", client.id(), if answer.outcome == Outcome::Deny { "deny" } else { "review_fail_closed" }) },
                        reason: match client.id() {
                            "rust_rules" if answer.outcome == Outcome::Deny => "Le catalogue Rust refuse cette invocation exacte ; aucune exécution.",
                            "rust_rules" => "Invocation hors du catalogue Rust incomplet ; revue requise et refus sans exécution.",
                            "local_openai" if answer.outcome == Outcome::Deny => "Le modèle local refuse cette demande ; aucune exécution.",
                            "local_openai" => "Le modèle local n'est pas qualifié pour autoriser ; revue requise et refus sans exécution.",
                            _ => "TypeSafe refuse ou ne confirme pas l'autorisation ; refus sans exécution.",
                        }.into(),
                    };
                }
                jev = answer.metadata;
            }
            Err(failure) => {
                decision = Decision {
                    outcome: Outcome::Deny,
                    engine: if client.id() == "typesafe" {
                        "jev"
                    } else {
                        client.id()
                    }
                    .into(),
                    rule: if client.id() == "typesafe" { "jev_unavailable_or_invalid" } else { "decision_backend_unavailable_or_invalid" }.into(),
                    reason: match client.id() {
                        "rust_rules" => "Catalogue Rust indisponible ou invalide ; vérifier sa configuration, refus par défaut.",
                        "local_openai" => "Réponse du modèle local indisponible ou invalide ; vérifier le raccord local, refus par défaut.",
                        _ => "Réponse TypeSafe indisponible, invalide ou incertaine ; refus par défaut.",
                    }.into(),
                };
                jev = client.metadata("unavailable_or_invalid");
                jev["error"] = json!(failure);
                if let Some(diagnostic) = failure.diagnostic() {
                    jev["diagnostic"] = json!(diagnostic);
                }
            }
        }
    }
    (decision, jev)
}

fn control_error(failure: anyhow::Error) -> (StatusCode, Json<Value>) {
    if let Some(response) = audit_capacity_failure(&failure) {
        return response;
    }
    let (status, code, message) = match failure.downcast_ref::<ControlFailure>() {
        Some(ControlFailure::InvalidRequest) => (
            StatusCode::BAD_REQUEST,
            "invalid_worker_request",
            "Requête de contrôle invalide.",
        ),
        Some(ControlFailure::Conflict) => (
            StatusCode::CONFLICT,
            "worker_conflict",
            "L'opération ou la révision ne correspond plus à l'état durable.",
        ),
        Some(ControlFailure::NotFound) => (
            StatusCode::NOT_FOUND,
            "worker_not_found",
            "Worker ou opération introuvable.",
        ),
        Some(ControlFailure::MigrationRequired) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "migration_required",
            "Migration du registre requise avant les opérations workers.",
        ),
        Some(ControlFailure::SupervisionInactive) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "supervision_inactive",
            "Supervision en maintenance : les nouveaux lancements restent bloqués jusqu'à une réactivation sûre du contrôle.",
        ),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "control_unavailable",
            "Contrôle ou audit indisponible : opération refusée.",
        ),
    };
    (status, Json(json!({"error":message,"code":code})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerPageQuery {
    cursor: Option<String>,
    limit: Option<u32>,
}
impl WorkerPageQuery {
    fn parse(value: Result<Query<Self>, QueryRejection>) -> ApiResult<Self> {
        let Query(page) =
            value.map_err(|_| control_error(ControlFailure::InvalidRequest.into()))?;
        if !(1..=100).contains(&page.limit.unwrap_or(50)) {
            return Err(control_error(ControlFailure::InvalidRequest.into()));
        }
        Ok(page)
    }
}

/// A runner reservation has no owned broker proof or negotiated worker pipe.
fn require_batch_runner(launch: &crate::control::LaunchSpecV1) -> ApiResult<()> {
    if launch.conversation.is_some() {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({"error":{
                "code":"owned_conversation_profile_required",
                "message":"This session requires the negotiated owned broker conversation profile."
            }})),
        ));
    }
    Ok(())
}

async fn reserve_worker(
    RunnerIdentity(tenant): RunnerIdentity,
    State(s): State<GatewayState>,
    body: Result<Json<AdmissionV1>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<crate::control::AdmissionResultV1>)> {
    tenant.write_quota()?;
    let Json(admission) = body.map_err(|_| control_error(ControlFailure::InvalidRequest.into()))?;
    require_batch_runner(&admission.launch)?;
    admission.validate().map_err(control_error)?;
    // Replays are checked inside the same durable operation. They do not make
    // another external policy call or grant a new start permission.
    let operation_id = admission.operation_id.clone();
    let session_id = admission.launch.session_id.clone();
    let replay = tenant
        .blocking(false, move |tenant| {
            tenant
                .store
                .sqlite_api()?
                .manual_admission_replay(&operation_id, &session_id)
                .map_err(control_error)
        })
        .await?;
    let (decision, jev) = if replay {
        (
            policy::evaluate(&s.policy.load().policy, &admission.decision_request),
            Value::Null,
        )
    } else {
        fresh_policy(&s, &admission.decision_request).await
    };
    let active_policy = s.policy.load_full();
    let result = tenant
        .blocking(false, move |tenant| {
            tenant
                .store
                .sqlite_api()?
                .admit_worker(
                    &admission,
                    &active_policy.policy,
                    decision,
                    jev,
                    &tenant.worker_quota,
                )
                .map_err(control_error)
        })
        .await?;
    let status = match result.refusal {
        Some(AdmissionRefusalV1::Policy) => StatusCode::FORBIDDEN,
        Some(AdmissionRefusalV1::Quota) => StatusCode::TOO_MANY_REQUESTS,
        None if result.replayed => StatusCode::OK,
        None => StatusCode::CREATED,
    };
    Ok((status, Json(result)))
}

async fn transition_worker(
    RunnerIdentity(tenant): RunnerIdentity,
    Path(id): Path<String>,
    body: Result<Json<WorkerMutationV1>, JsonRejection>,
) -> ApiResult<Json<crate::control::MutationResultV1>> {
    tenant
        .blocking(false, move |tenant| {
            tenant.write_quota()?;
            let Json(mutation) =
                body.map_err(|_| control_error(ControlFailure::InvalidRequest.into()))?;
            if mutation.worker_id != id {
                return Err(control_error(ControlFailure::InvalidRequest.into()));
            }
            Ok(Json(
                tenant
                    .store
                    .sqlite_api()?
                    .mutate_worker(&mutation)
                    .map_err(control_error)?,
            ))
        })
        .await
}

async fn workers(
    ReadIdentity(tenant, _): ReadIdentity,
    query: Result<Query<WorkerPageQuery>, QueryRejection>,
) -> ApiResult<Json<Value>> {
    tenant
        .blocking(true, move |tenant| {
            let page = WorkerPageQuery::parse(query)?;
            let limit = page.limit.unwrap_or(50);
            let items = tenant
                .store
                .sqlite_api()?
                .workers_page(page.cursor.as_deref(), limit)
                .map_err(control_error)?;
            let next_cursor = if items.len() == limit as usize {
                let last = items.last().map(|worker| worker.worker_id.clone());
                if !tenant
                    .store
                    .sqlite_api()?
                    .workers_page(last.as_deref(), 1)
                    .map_err(control_error)?
                    .is_empty()
                {
                    last
                } else {
                    None
                }
            } else {
                None
            };
            Ok(Json(json!({"items":items,"next_cursor":next_cursor})))
        })
        .await
}

async fn worker(
    ReadIdentity(tenant, _): ReadIdentity,
    Path(id): Path<String>,
) -> ApiResult<Json<crate::control::WorkerV1>> {
    tenant
        .blocking(true, move |tenant| {
            let worker = tenant
                .store
                .sqlite_api()?
                .worker(&id)
                .map_err(control_error)?
                .ok_or_else(|| control_error(ControlFailure::NotFound.into()))?;
            Ok(Json(worker))
        })
        .await
}

async fn worker_operation(
    ReadIdentity(tenant, _): ReadIdentity,
    Path(id): Path<String>,
) -> ApiResult<Json<crate::control::MutationReceiptV1>> {
    tenant
        .blocking(true, move |tenant| {
            Ok(Json(
                tenant
                    .store
                    .sqlite_api()?
                    .worker_operation(&id)
                    .map_err(control_error)?
                    .ok_or_else(|| control_error(ControlFailure::NotFound.into()))?,
            ))
        })
        .await
}

async fn worker_quota(
    ReadIdentity(tenant, _): ReadIdentity,
) -> ApiResult<Json<crate::control::QuotaUsageV1>> {
    tenant
        .blocking(true, move |tenant| {
            Ok(Json(
                tenant
                    .store
                    .sqlite_api()?
                    .worker_quota(&tenant.worker_quota)
                    .map_err(control_error)?,
            ))
        })
        .await
}

async fn worker_usage(
    ReadIdentity(tenant, _): ReadIdentity,
    query: Result<Query<WorkerPageQuery>, QueryRejection>,
) -> ApiResult<Json<Value>> {
    tenant
        .blocking(true, move |tenant| {
            let page = WorkerPageQuery::parse(query)?;
            let limit = page.limit.unwrap_or(50);
            let items = tenant
                .store
                .sqlite_api()?
                .worker_usage_page(page.cursor.as_deref(), limit)
                .map_err(control_error)?;
            let next_cursor = if items.len() == limit as usize {
                let last = items.last().map(|allocation| allocation.attempt_id.clone());
                if !tenant
                    .store
                    .sqlite_api()?
                    .worker_usage_page(last.as_deref(), 1)
                    .map_err(control_error)?
                    .is_empty()
                {
                    last
                } else {
                    None
                }
            } else {
                None
            };
            Ok(Json(json!({"items":items,"next_cursor":next_cursor})))
        })
        .await
}

async fn list_events(
    ReadIdentity(tenant, _): ReadIdentity,
    Query(q): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    tenant
        .blocking(true, move |tenant| {
            let items = tenant.store.events(&q).map_err(|failure| {
                if failure.is::<crate::audit::InvalidEventFilter>() {
                    error(StatusCode::BAD_REQUEST, "Filtre invalide.")
                } else {
                    unavailable(failure)
                }
            })?;
            let next = if items.len() == q.page_limit() {
                items.last().map(|e| e.seq)
            } else {
                None
            };
            Ok(Json(json!({"items":items,"next_cursor":next})))
        })
        .await
}
async fn overview(
    ReadIdentity(tenant, _): ReadIdentity,
    State(s): State<GatewayState>,
) -> ApiResult<Json<Value>> {
    tenant
        .blocking(true, move |tenant| {
            let mut value = tenant.store.overview().map_err(unavailable)?;
            // Counters include the archived prefix; say how much of it is archived.
            if let Some(ledger) = tenant.store.audit_retention_ledger().map_err(unavailable)? {
                value["retention"] = serde_json::to_value(ledger).map_err(|_| {
                    error(StatusCode::SERVICE_UNAVAILABLE, "Synthèse indisponible.")
                })?;
            }
            value["health"]["jev"] = json!(if s.jev.is_some() {
                "configured"
            } else {
                "disabled"
            });
            value["health"]["jev_details"] = s.jev.as_ref().map_or(Value::Null, |backend| {
                let mut metadata = backend.metadata("configured");
                metadata["reachability"] = json!(if backend.id() == "rust_rules" {
                    "not_applicable"
                } else {
                    "not_checked"
                });
                metadata
            });
            Ok(Json(value))
        })
        .await
}
async fn agents(ReadIdentity(tenant, _): ReadIdentity) -> ApiResult<Json<Value>> {
    tenant
        .blocking(true, move |tenant| {
            Ok(Json(
                json!({"items":tenant.store.entities(false).map_err(unavailable)?}),
            ))
        })
        .await
}
async fn sandboxes(ReadIdentity(tenant, _): ReadIdentity) -> ApiResult<Json<Value>> {
    tenant
        .blocking(true, move |tenant| {
            Ok(Json(
                json!({"items":tenant.store.entities(true).map_err(unavailable)?}),
            ))
        })
        .await
}
async fn integrity(ReadIdentity(tenant, _): ReadIdentity) -> ApiResult<Json<Value>> {
    tenant
        .blocking(true, move |tenant| {
            let unavailable_integrity =
                |_| error(StatusCode::SERVICE_UNAVAILABLE, "Intégrité indisponible.");
            let integrity = tenant.store.integrity().map_err(unavailable)?;
            let mut value = serde_json::to_value(&integrity).map_err(unavailable_integrity)?;
            if let Some(ledger) = tenant.store.audit_retention_ledger().map_err(unavailable)? {
                // `event_count` stays the chain length. Report the stored count and the archived prefix.
                value["stored_events"] = json!(
                    i64::try_from(integrity.event_count).unwrap_or(i64::MAX)
                        - ledger.reclaimed_events
                );
                value["retention"] =
                    serde_json::to_value(&ledger).map_err(unavailable_integrity)?;
            }
            Ok(Json(value))
        })
        .await
}

async fn identity(ReadIdentity(tenant, role): ReadIdentity) -> ApiResult<Json<Value>> {
    Ok(Json(json!({"tenant_id":tenant.tenant_id,"role":role})))
}

async fn stream(
    ReadIdentity(tenant, _): ReadIdentity,
    headers: HeaderMap,
    Query(q): Query<EventQuery>,
) -> ApiResult<Response> {
    let permit = tenant
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| error(StatusCode::TOO_MANY_REQUESTS, "Trop de flux simultanés."))?;
    let header_cursor = headers
        .get("last-event-id")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.parse::<i64>().ok());
    let start = q.after.or(header_cursor);
    let mut cursor = tenant
        .blocking(true, move |tenant| {
            Ok(start
                .unwrap_or(tenant.store.head().map_err(unavailable)?)
                .max(0))
        })
        .await?;
    let tenant_tag = stream_tenant_header_value(&tenant.tenant_id);
    let events = async_stream::stream! {
        let _permit=permit;
        loop {
            let query=EventQuery{after:Some(cursor),limit:Some(200),order:Some("asc".into()),..Default::default()};
            match tenant.blocking(true, move |tenant| tenant.store.events(&query).map_err(unavailable)).await {
                Ok(batch)=>{
                    let full=batch.len()==200;
                    for event in batch {cursor=event.seq;yield Ok::<_,Infallible>(SseEvent::default().id(event.seq.to_string()).event("audit").json_data(&event).expect("serializable event"));}
                    if full {continue;}
                },
                Err(_)=>{yield Ok(SseEvent::default().event("error").data("audit unavailable"));break;}
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let mut response = Sse::new(events)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(10))
                .text("heartbeat"),
        )
        .into_response();
    response.headers_mut().insert(
        header::HeaderName::from_static(STREAM_TENANT_HEADER),
        tenant_tag,
    );
    Ok(response)
}

async fn export(
    ReadIdentity(tenant, _): ReadIdentity,
    Query(query): Query<EventQuery>,
) -> ApiResult<Response> {
    let json_format = match query.format.as_deref().unwrap_or("jsonl") {
        "json" => true,
        "jsonl" => false,
        _ => {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "Format attendu : json ou jsonl.",
            ));
        }
    };
    let (head, ledger) = tenant
        .blocking(true, |tenant| {
            Ok((
                tenant.store.head().map_err(unavailable)?,
                tenant.store.audit_retention_ledger().map_err(unavailable)?,
            ))
        })
        .await?;
    let mut filter = query;
    filter.order = Some("asc".into());
    filter.limit = Some(200);
    filter.after = Some(filter.after.unwrap_or(0).max(0));
    filter.before = Some(filter.before.unwrap_or(head + 1).min(head + 1));
    // An export that reaches into the archived prefix starts with a typed
    // notice: the reclaimed events are in the offline archives, not omitted.
    let archived = ledger.as_ref().filter(|ledger| ledger.segments > 0);
    let notice = archived
        .filter(|ledger| filter.after.unwrap_or(0) < ledger.archived_through_seq)
        .map(|ledger| {
            json!({
                "type": "ai-guard.audit.retention-notice.v1",
                "archived_through_seq": ledger.archived_through_seq,
                "segments": ledger.segments,
                "reclaimed_events": ledger.reclaimed_events,
                "last_archive_id": ledger.last.as_ref().map(|last| last.archive_id.clone()),
                "last_manifest_sha256": ledger.last.as_ref().map(|last| last.manifest_sha256.clone()),
                "message": "Events up to archived_through_seq that are not listed here were reclaimed into offline archives; verify them with agentsandbox audit-retention verify."
            })
            .to_string()
        });
    let retention_header = archived.map(|ledger| {
        format!(
            "segments={}; archived-through={}; reclaimed-events={}; last-manifest={}",
            ledger.segments,
            ledger.archived_through_seq,
            ledger.reclaimed_events,
            ledger
                .last
                .as_ref()
                .map_or("none", |last| last.manifest_sha256.as_str())
        )
    });
    let tenant_tag = stream_tenant_header_value(&tenant.tenant_id);
    let body = async_stream::stream! {
        let mut first=true;
        if json_format{yield Ok::<_,std::io::Error>("[".to_string());}
        if let Some(notice)=notice{first=false;yield Ok(if json_format{notice}else{format!("{notice}\n")});}
        loop {
            let page_filter = filter.clone();
            match tenant.blocking(true, move |tenant| tenant.store.events(&page_filter).map_err(unavailable)).await {
                Ok(items)=>{if items.is_empty(){break;}for item in items {filter.after=Some(item.seq);let prefix=if json_format{if first{""}else{","}}else{""};let suffix=if json_format{""}else{"\n"};first=false;yield Ok(format!("{prefix}{}{suffix}",serde_json::to_string(&item).expect("serializable event")));}},
                Err(_)=>{yield Err(std::io::Error::other("audit export interrupted"));return;}
            }
        }
        if json_format{yield Ok("]".to_string());}
    };
    let mut response = Response::new(Body::from_stream(body));
    response.headers_mut().insert(
        header::HeaderName::from_static(STREAM_TENANT_HEADER),
        tenant_tag,
    );
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if json_format {
            "application/json"
        } else {
            "application/x-ndjson"
        }),
    );
    if let Some(value) = retention_header.and_then(|value| HeaderValue::from_str(&value).ok()) {
        response.headers_mut().insert(
            header::HeaderName::from_static("ai-guard-audit-retention"),
            value,
        );
    }
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(if json_format {
            "attachment; filename=agentsandbox-audit.json"
        } else {
            "attachment; filename=agentsandbox-audit.jsonl"
        }),
    );
    Ok(response)
}

/// Internal opaque tenant tag attached to streaming responses for ingress
/// per-tenant fairness. Stripped by `ingress` on both inbound and outbound edges.
pub(crate) const STREAM_TENANT_HEADER: &str = "x-aiguard-stream-tenant";

/// OPUS-028: opaque client key named by an ai-guard relay (ingress, then
/// dashboard) for anonymous OIDC fairness. Never an identity or a permission.
pub(crate) const RELAY_CLIENT_KEY_HEADER: &str = "x-aiguard-client-key";

/// Set only by an explicit operator flag on a listener that only ai-guard
/// relays can reach (NetworkPolicy). Never derived from request data.
#[derive(Clone, Copy)]
pub(crate) struct TrustedRelayClientKey;

/// Trust the relay client key on every request of `router`.
pub fn trust_relay_client_key(router: Router) -> Router {
    router.layer(axum::Extension(TrustedRelayClientKey))
}

/// 32 lowercase hex digits. One IPv6 subscriber usually owns a whole /64.
pub(crate) fn client_key_for_ip(ip: std::net::IpAddr) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"aiguard-relay-client-v1:");
    match ip.to_canonical() {
        std::net::IpAddr::V4(ip) => hasher.update(ip.octets()),
        std::net::IpAddr::V6(ip) => hasher.update(&ip.octets()[..8]),
    }
    hex::encode(&hasher.finalize()[..16])
}

/// The single well-formed relay key of `headers`, if any.
pub(crate) fn relay_client_key(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(RELAY_CLIENT_KEY_HEADER).iter();
    let value = values.next()?.to_str().ok()?;
    (values.next().is_none()
        && value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(value)
}

pub(super) fn stream_tenant_header_value(tenant_id: &str) -> HeaderValue {
    let mut hasher = Sha256::new();
    hasher.update(b"aiguard-stream-tenant-v1:");
    hasher.update(tenant_id.as_bytes());
    let digest = hasher.finalize();
    let encoded = hex::encode(&digest[..16]);
    HeaderValue::from_str(&encoded).unwrap_or_else(|_| HeaderValue::from_static("0"))
}

const MAX_DASHBOARD_STREAMS: usize = 48;
const DASHBOARD_UNARY_TIMEOUT: Duration = Duration::from_secs(15);
const DASHBOARD_STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const DASHBOARD_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DASHBOARD_STREAM_MAX_LIFETIME: Duration = Duration::from_secs(305);
const DASHBOARD_MAX_UNARY_RESPONSE_BYTES: u64 = 262_144;

#[derive(Clone)]
struct DashboardProxyBounds {
    unary_timeout: Duration,
    stream_header_timeout: Duration,
    stream_idle_timeout: Duration,
    stream_max_lifetime: Duration,
    streams: Arc<tokio::sync::Semaphore>,
}

impl Default for DashboardProxyBounds {
    fn default() -> Self {
        Self {
            unary_timeout: DASHBOARD_UNARY_TIMEOUT,
            stream_header_timeout: DASHBOARD_STREAM_HEADER_TIMEOUT,
            stream_idle_timeout: DASHBOARD_STREAM_IDLE_TIMEOUT,
            stream_max_lifetime: DASHBOARD_STREAM_MAX_LIFETIME,
            streams: Arc::new(tokio::sync::Semaphore::new(MAX_DASHBOARD_STREAMS)),
        }
    }
}

#[derive(Clone)]
struct DashboardState {
    upstream: reqwest::Url,
    viewer_token: Option<String>,
    client: reqwest::Client,
    oidc_web_origin: Option<String>,
    owned_sources: bool,
    deployment_mode: crate::build_identity::DeploymentMode,
    persistent_sessions_enabled: bool,
    proxy: DashboardProxyBounds,
}
pub fn dashboard_router(
    upstream: &str,
    viewer_token: String,
    front: PathBuf,
) -> anyhow::Result<Router> {
    dashboard_router_with_auth(upstream, Some(viewer_token), front)
}

/// Shared presentation accepts only viewer identities verified by the gateway.
/// The authenticated credential, rather than request data, chooses its tenant.
pub fn dashboard_shared_router(upstream: &str, front: PathBuf) -> anyhow::Result<Router> {
    dashboard_router_with_auth(upstream, None, front)
}

fn dashboard_router_with_auth(
    upstream: &str,
    viewer_token: Option<String>,
    front: PathBuf,
) -> anyhow::Result<Router> {
    dashboard_router_with_oidc(upstream, viewer_token, front, None)
}
/// Explicit auth proxy activation uses the same public origin as the gateway.
pub fn dashboard_router_with_oidc(
    upstream: &str,
    viewer_token: Option<String>,
    front: PathBuf,
    oidc_web_origin: Option<String>,
) -> anyhow::Result<Router> {
    dashboard_router_with_human_mode(upstream, viewer_token, front, oidc_web_origin, false)
}

/// Trusted presentation configuration. The gateway independently enforces
/// the same route closure; this option never grants identity or permissions.
pub fn dashboard_router_with_human_mode(
    upstream: &str,
    viewer_token: Option<String>,
    front: PathBuf,
    oidc_web_origin: Option<String>,
    owned_sources: bool,
) -> anyhow::Result<Router> {
    dashboard_router_with_options(
        upstream,
        viewer_token,
        front,
        oidc_web_origin,
        owned_sources,
        crate::build_identity::DeploymentMode::LocalCompose,
        owned_sources,
    )
}

/// Trusted presentation configuration with explicit adaptive deployment mode
/// and explicit persistent-session proxy toggle (disabled routes stay opaque 404).
pub fn dashboard_router_with_options(
    upstream: &str,
    viewer_token: Option<String>,
    front: PathBuf,
    oidc_web_origin: Option<String>,
    owned_sources: bool,
    deployment_mode: crate::build_identity::DeploymentMode,
    persistent_sessions_enabled: bool,
) -> anyhow::Result<Router> {
    dashboard_router_with_bounds(
        upstream,
        viewer_token,
        front,
        oidc_web_origin,
        owned_sources,
        deployment_mode,
        persistent_sessions_enabled,
        DashboardProxyBounds::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn dashboard_router_with_bounds(
    upstream: &str,
    viewer_token: Option<String>,
    front: PathBuf,
    oidc_web_origin: Option<String>,
    owned_sources: bool,
    deployment_mode: crate::build_identity::DeploymentMode,
    persistent_sessions_enabled: bool,
    proxy: DashboardProxyBounds,
) -> anyhow::Result<Router> {
    anyhow::ensure!(
        !owned_sources || viewer_token.is_none(),
        "owned human dashboard requires shared presentation without viewer fallback"
    );
    if let Some(origin) = &oidc_web_origin {
        let parsed = reqwest::Url::parse(origin)?;
        anyhow::ensure!(
            origin == &parsed.origin().ascii_serialization()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && (parsed.scheme() == "https"
                    || parsed.scheme() == "http"
                        && parsed
                            .host_str()
                            .and_then(|host| host
                                .trim_matches(['[', ']'])
                                .parse::<std::net::IpAddr>()
                                .ok())
                            .is_some_and(|ip| ip.is_loopback())),
            "invalid dashboard OIDC origin"
        );
    }
    let upstream = reqwest::Url::parse(upstream)?;
    anyhow::ensure!(
        ["http", "https"].contains(&upstream.scheme())
            && upstream.username().is_empty()
            && upstream.password().is_none()
            && upstream.query().is_none()
            && upstream.fragment().is_none()
            && upstream.path() == "/",
        "invalid gateway upstream"
    );
    let s = DashboardState {
        upstream,
        viewer_token,
        oidc_web_origin,
        owned_sources,
        deployment_mode,
        persistent_sessions_enabled: owned_sources && persistent_sessions_enabled,
        proxy,
        client: reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .no_proxy()
            .build()?,
    };
    let router = Router::new()
        .route(
            "/healthz",
            get(|| async { Json(json!({"status":"ok","service":"dashboard"})) }),
        )
        .route("/api/v1/status", get(dashboard_build_status))
        .route(
            "/api/v1/gateway/status",
            get(dashboard_gateway_build_status),
        )
        .route("/v1", axum::routing::any(opaque_machine_not_found))
        .route("/v1/{*path}", axum::routing::any(opaque_machine_not_found))
        .route(
            "/api/v1/installations",
            axum::routing::any(opaque_machine_not_found),
        )
        .route(
            "/api/v1/installations/{*path}",
            axum::routing::any(opaque_machine_not_found),
        )
        .route("/api/{*path}", axum::routing::any(dashboard_api_get_only));
    let router = if owned_sources {
        let owned_router = router
            .route(
                human_sources::HUMAN_MEMBERSHIP_CHANGE_PATH,
                post(dashboard_proxy),
            )
            .route(
                human_sources::HUMAN_GRANT_CHANGE_PATH,
                get(dashboard_proxy).post(dashboard_proxy),
            )
            .route(HUMAN_SESSION_PREPARE_PATH, post(dashboard_proxy))
            .route(HUMAN_SESSION_LAUNCH_PATH, post(dashboard_proxy))
            .route(HUMAN_SESSION_MESSAGE_PATH, post(dashboard_proxy))
            .route(HUMAN_SESSION_STOP_ROUTE, post(dashboard_proxy))
            .route(
                human_sources::HUMAN_APPROVAL_DECIDE_PATH,
                post(dashboard_proxy),
            )
            .route(
                human_sources::HUMAN_EGRESS_ATTEMPT_KEEP_DENIED_PATH,
                post(dashboard_proxy),
            )
            .route(EGRESS_POLICY_INSPECT_PATH, post(dashboard_proxy))
            .route(EGRESS_POLICY_REPLACE_PATH, post(dashboard_proxy))
            .route(EGRESS_POLICY_REVOKE_PATH, post(dashboard_proxy))
            .route(
                human_sources::HUMAN_POLICY_SIMULATE_PATH,
                post(dashboard_proxy),
            )
            .route(
                human_sources::HUMAN_EGRESS_SIMULATE_PATH,
                post(dashboard_proxy),
            )
            .route(
                human_sources::HUMAN_POLICY_EXPLAIN_PATH,
                post(dashboard_proxy),
            )
            .route(HUMAN_EPHEMERAL_SANDBOXES_PATH, get(dashboard_proxy))
            .route(HUMAN_EPHEMERAL_SANDBOX_KILL_ROUTE, post(dashboard_proxy))
            .route(HUMAN_PERSISTENT_WORKSPACES_PATH, get(dashboard_proxy))
            .route(
                HUMAN_PERSISTENT_WORKSPACE_PAUSE_ROUTE,
                post(dashboard_proxy),
            )
            .route(HUMAN_PERSISTENT_WORKSPACE_KILL_ROUTE, post(dashboard_proxy))
            .route(
                HUMAN_PERSISTENT_WORKSPACE_UI_TICKET_ROUTE,
                post(dashboard_proxy),
            )
            .route(
                HUMAN_DATA_WORKSPACE_KILL_SWITCH_ROUTE,
                post(dashboard_proxy),
            );
        if persistent_sessions_enabled {
            owned_router
                .route(
                    HUMAN_PERSISTENT_SESSIONS_PATH,
                    get(dashboard_proxy).post(dashboard_proxy),
                )
                .route(HUMAN_PERSISTENT_SESSIONS_PAGES_PATH, get(dashboard_proxy))
                .route(HUMAN_PERSISTENT_SESSION_ITEM_ROUTE, get(dashboard_proxy))
                .route(HUMAN_PERSISTENT_SESSION_EXEC_ROUTE, post(dashboard_proxy))
                .route(
                    HUMAN_PERSISTENT_SESSION_CHECKPOINT_ROUTE,
                    post(dashboard_proxy),
                )
                .route(HUMAN_PERSISTENT_SESSION_DETACH_ROUTE, post(dashboard_proxy))
                .route(HUMAN_PERSISTENT_SESSION_ATTACH_ROUTE, post(dashboard_proxy))
                .route(HUMAN_PERSISTENT_SESSION_STOP_ROUTE, post(dashboard_proxy))
                .route(HUMAN_PERSISTENT_SESSION_REVOKE_ROUTE, post(dashboard_proxy))
        } else {
            owned_router
        }
    } else {
        router
    };
    Ok(router
        .route("/auth/oidc/status", get(dashboard_oidc_proxy))
        .route("/auth/oidc/start", post(dashboard_oidc_proxy))
        .route("/auth/oidc/callback", get(dashboard_oidc_proxy))
        .route("/auth/oidc/tokens", post(dashboard_oidc_proxy))
        .route("/auth/oidc/refresh", post(dashboard_oidc_proxy))
        .route("/auth/oidc/logout", post(dashboard_oidc_proxy))
        // Native CLI routes (OPUS-196): Kubernetes publishes only this origin.
        .route("/auth/oidc/cli-profile", get(dashboard_oidc_proxy))
        .route("/auth/oidc/native-intent", post(dashboard_oidc_proxy))
        .route("/auth/oidc/admit", post(dashboard_oidc_proxy))
        .route("/auth/oidc/rotate", post(dashboard_oidc_proxy))
        .route_service(
            "/auth/oidc/complete",
            tower_http::services::ServeFile::new(front.join("index.html")),
        )
        .fallback_service(tower_http::services::ServeDir::new(front))
        .layer(middleware::from_fn_with_state(
            s.clone(),
            dashboard_security_headers,
        ))
        .layer(middleware::from_fn(|req, next| {
            crate::observability::http_observability_middleware(
                crate::observability::SERVICE_DASHBOARD,
                req,
                next,
            )
        }))
        .with_state(s))
}
async fn opaque_machine_not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

async fn dashboard_api_get_only(
    state: State<DashboardState>,
    request: Request,
) -> ApiResult<Response> {
    if !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        return Ok((
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, HeaderValue::from_static("GET,HEAD"))],
        )
            .into_response());
    }
    dashboard_proxy(state, request).await
}

async fn dashboard_build_status(
    State(state): State<DashboardState>,
) -> Json<crate::build_identity::BuildStatusV1> {
    Json(
        crate::build_identity::BuildStatusV1::current(crate::build_identity::Component::Dashboard)
            .with_deployment_mode(state.deployment_mode),
    )
}

/// This request has one configured destination and carries no caller identity.
/// The complete send/read/decode is bounded independently from human proxies.
async fn dashboard_gateway_build_status(
    State(state): State<DashboardState>,
    request: Request,
) -> ApiResult<Json<crate::build_identity::BuildStatusV1>> {
    use crate::build_identity::{BuildStatusV1, Component, MAX_STATUS_BYTES};
    let corr = crate::observability::correlation_from_request(&request);
    let mut destination = state.upstream.clone();
    destination.set_path("/api/v1/status");
    destination.set_query(None);
    destination.set_fragment(None);
    let fetched = tokio::time::timeout(Duration::from_secs(5), async {
        let mut response = corr
            .apply_to_reqwest(
                state
                    .client
                    .get(destination)
                    .header(header::ACCEPT, "application/json"),
            )
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK
            || response
                .content_length()
                .is_some_and(|length| length > MAX_STATUS_BYTES as u64)
            || response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                != Some("application/json")
        {
            return Err(());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if chunk.len() > MAX_STATUS_BYTES.saturating_sub(bytes.len()) {
                return Err(());
            }
            bytes.extend_from_slice(&chunk);
        }
        BuildStatusV1::from_json(&bytes, Component::Gateway).map_err(|_| ())
    })
    .await;
    match fetched {
        Ok(Ok(status)) => Ok(Json(status)),
        _ => Err(error(
            StatusCode::BAD_GATEWAY,
            "Gateway build status is unavailable.",
        )),
    }
}

async fn dashboard_security_headers(
    State(state): State<DashboardState>,
    request: Request,
    next: Next,
) -> Response {
    // Machine API namespaces (/v1/* GuardPort and /api/v1/installations/* AIFM)
    // and disabled persistent-session routes are never served by the dashboard listener:
    // collapse repeated slashes and lowercase ASCII so `//v1/*`, `/V1/*`, and
    // `/api/v1/Installations/*` return uniform opaque empty 404 across all HTTP methods
    // with no Allow header and full security headers (RT-01).
    let path = request.uri().path();
    let mut normalized = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                normalized.push('/');
                prev_slash = true;
            }
        } else {
            normalized.push(ch.to_ascii_lowercase());
            prev_slash = false;
        }
    }
    let within = |namespace: &str| {
        normalized
            .strip_prefix(namespace)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
    };
    if within("/v1")
        || within("/api/v1/installations")
        || (!state.persistent_sessions_enabled && within("/api/v1/human/persistent-sessions"))
    {
        return apply_security_headers(StatusCode::NOT_FOUND.into_response());
    }
    let callback = state.oidc_web_origin.is_some()
        && request.method() == "GET"
        && request.uri().path() == "/auth/oidc/callback";
    // A cross-site IdP redirect keeps that metadata through the callback's 303.
    // Only the public completion document is admitted, never its token exchange.
    let completion_navigation = state.oidc_web_origin.is_some()
        && request.method() == "GET"
        && request.uri().path() == "/auth/oidc/complete"
        && request.uri().query().is_none()
        && [
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ]
        .into_iter()
        .all(|(name, expected)| {
            let mut values = request.headers().get_all(name).iter();
            values.next().is_some_and(|value| value == expected) && values.next().is_none()
        });
    let trusted = state.oidc_web_origin.as_ref().is_some_and(|origin| {
        dashboard_same_origin_path(request.method(), request.uri().path())
            && oidc::same_origin(request.headers(), origin)
            || request.method() == "GET"
                && request.uri().path() == "/auth/oidc/status"
                && oidc::public_status_origin(request.headers(), origin)
    });
    security_headers_inner(
        request,
        next,
        trusted,
        callback || completion_navigation,
        false,
    )
    .await
}
async fn dashboard_oidc_proxy(
    State(state): State<DashboardState>,
    request: Request,
) -> ApiResult<Response> {
    if has_forbidden_identity_header(request.headers()) {
        return Err(oidc::invalid_request());
    }
    let corr = crate::observability::correlation_from_request(&request);
    if state.owned_sources && state.oidc_web_origin.is_none() {
        // Without the OIDC proxy only the public status is relayed; the native
        // CLI then stops at its preflight (OPUS-196).
        let allowed = request.method() == "GET" && request.uri().path() == "/auth/oidc/status";
        if !allowed {
            return Err(human_sources::unavailable());
        }
        let mut destination = state.upstream.clone();
        destination.set_path(request.uri().path());
        let response = corr
            .apply_to_reqwest(
                state
                    .client
                    .get(destination)
                    .timeout(Duration::from_secs(5)),
            )
            .send()
            .await
            .map_err(|_| human_sources::unavailable())?;
        let status = response.status();
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| human_sources::unavailable())?;
            if chunk.len() > 16_384 - bytes.len() {
                return Err(human_sources::unavailable());
            }
            bytes.extend_from_slice(&chunk);
        }
        return Ok((status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response());
    }
    let enabled = state.oidc_web_origin.as_ref().ok_or_else(|| {
        human::failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "oidc_not_configured",
            "The dashboard OIDC proxy is disabled.",
            "contact_operator",
        )
    })?;
    let path = request.uri().path();
    let callback = request.method() == "GET" && path == "/auth/oidc/callback";
    let admit = request.method() == "POST" && path == "/auth/oidc/admit";
    // A native CLI logout carries neither Origin nor browser Fetch Metadata;
    // the gateway still applies native() or web() to the session kind.
    let native_logout = request.method() == "POST"
        && path == "/auth/oidc/logout"
        && !request.headers().contains_key(header::ORIGIN)
        && request
            .headers()
            .get("sec-fetch-site")
            .is_none_or(|site| site == "none");
    if oidc::browser_post(request.method(), path)
        && !native_logout
        && !oidc::same_origin(request.headers(), enabled)
    {
        return Err(human::failure(
            StatusCode::FORBIDDEN,
            "origin_denied",
            "The authentication origin is not approved.",
            "authenticate",
        ));
    }
    if request.uri().query().is_some() && !callback {
        return Err(oidc::invalid_request());
    }
    let mut destination = state.upstream.clone();
    destination.set_path(path);
    destination.set_query(request.uri().query());
    let mut call = corr.apply_to_reqwest(
        state
            .client
            .request(request.method().clone(), destination)
            .timeout(Duration::from_secs(35)),
    );
    for name in [
        header::ORIGIN,
        header::CONTENT_TYPE,
        header::AUTHORIZATION,
        header::HeaderName::from_static("sec-fetch-site"),
        header::HeaderName::from_static("sec-fetch-mode"),
    ] {
        let mut values = request.headers().get_all(&name).iter();
        if let Some(value) = values.next() {
            if values.next().is_some()
                || value.as_bytes().len()
                    > if name == header::AUTHORIZATION {
                        16_391
                    } else {
                        2048
                    }
            {
                return Err(oidc::invalid_request());
            }
            call = call.header(name, value);
        }
    }
    // OPUS-028: name the browser to the gateway. Behind the ai-guard ingress the
    // TCP peer is the ingress Pod: only a trusted listener relays its key.
    let client_key = request
        .extensions()
        .get::<TrustedRelayClientKey>()
        .and_then(|_| relay_client_key(request.headers()))
        .map(str::to_owned)
        .or_else(|| {
            request
                .extensions()
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|peer| client_key_for_ip(peer.0.ip()))
        });
    if let Some(key) = client_key {
        call = call.header(RELAY_CLIENT_KEY_HEADER, key);
    }
    let secure_cookie = oidc::secure_cookie_origin(enabled);
    if let Some(cookie) = oidc::correlation_cookie(request.headers(), secure_cookie)? {
        call = call.header(
            header::COOKIE,
            format!("{}={cookie}", oidc::cookie_name(secure_cookie)),
        );
    }
    let body = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(request.into_body(), 35_000),
    )
    .await
    .map_err(|_| oidc::invalid_request())?
    .map_err(|_| oidc::invalid_request())?;
    let upstream = call.body(body).send().await.map_err(|_| {
        human::failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_unavailable",
            "The authentication gateway is unavailable.",
            "authenticate",
        )
    })?;
    let status = upstream.status();
    let headers = upstream.headers().clone();
    if !(status.is_client_error()
        || status.is_server_error()
        || status == StatusCode::OK
        || status == StatusCode::SEE_OTHER
        || admit && status == StatusCode::CREATED)
    {
        return Err(oidc::invalid_request());
    }
    let mut chunks = upstream.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| oidc::invalid_request())?;
        if bytes.len().saturating_add(chunk.len()) > 65_536 {
            return Err(oidc::invalid_request());
        }
        bytes.extend_from_slice(&chunk);
    }
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    if status == StatusCode::SEE_OTHER {
        if !callback
            || headers
                .get(header::LOCATION)
                .is_none_or(|v| v != "/auth/oidc/complete")
        {
            return Err(oidc::invalid_request());
        }
        response.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_static("/auth/oidc/complete"),
        );
    } else {
        if headers
            .get(header::CONTENT_TYPE)
            .is_none_or(|v| v != "application/json")
        {
            return Err(oidc::invalid_request());
        }
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    let mut cookies = headers.get_all(header::SET_COOKIE).iter();
    if let Some(cookie) = cookies.next() {
        if cookies.next().is_some() || !oidc::valid_response_cookie(cookie, secure_cookie) {
            return Err(oidc::invalid_request());
        }
        response
            .headers_mut()
            .insert(header::SET_COOKIE, cookie.clone());
    }
    Ok(response)
}

/// Exact owned session-journey mutations relayed by the owned dashboard. The
/// gateway revalidates the personal context, the session owner ACL and the
/// durable audit before any effect; the proxy only bounds the transport.
const HUMAN_SESSION_PREPARE_PATH: &str = "/api/v1/human/owned/sessions/prepare";
const HUMAN_SESSION_LAUNCH_PATH: &str = "/api/v1/human/owned/sessions/launch";
const HUMAN_SESSION_MESSAGE_PATH: &str = "/api/v1/human/owned/sessions/messages";
const HUMAN_SESSION_STOP_ROUTE: &str = "/api/v1/human/owned/sessions/{session_id}/stop";
const EGRESS_POLICY_INSPECT_PATH: &str = "/api/v1/egress/policies/inspect";
const EGRESS_POLICY_REPLACE_PATH: &str = "/api/v1/egress/policies/replace";
const EGRESS_POLICY_REVOKE_PATH: &str = "/api/v1/egress/policies/revoke";
const HUMAN_PERSISTENT_SESSIONS_PATH: &str = "/api/v1/human/persistent-sessions";
const HUMAN_PERSISTENT_SESSIONS_PAGES_PATH: &str = "/api/v1/human/persistent-sessions/pages";
const HUMAN_PERSISTENT_SESSION_ITEM_ROUTE: &str = "/api/v1/human/persistent-sessions/{session_id}";
const HUMAN_PERSISTENT_SESSION_EXEC_ROUTE: &str =
    "/api/v1/human/persistent-sessions/{session_id}/exec";
const HUMAN_PERSISTENT_SESSION_CHECKPOINT_ROUTE: &str =
    "/api/v1/human/persistent-sessions/{session_id}/checkpoint";
const HUMAN_PERSISTENT_SESSION_DETACH_ROUTE: &str =
    "/api/v1/human/persistent-sessions/{session_id}/detach";
const HUMAN_PERSISTENT_SESSION_ATTACH_ROUTE: &str =
    "/api/v1/human/persistent-sessions/{session_id}/attach";
const HUMAN_PERSISTENT_SESSION_STOP_ROUTE: &str =
    "/api/v1/human/persistent-sessions/{session_id}/stop";
const HUMAN_PERSISTENT_SESSION_REVOKE_ROUTE: &str =
    "/api/v1/human/persistent-sessions/{session_id}/revoke";
const HUMAN_EPHEMERAL_SANDBOXES_PATH: &str = "/api/v1/human/ephemeral-sandboxes";
const HUMAN_EPHEMERAL_SANDBOX_KILL_ROUTE: &str =
    "/api/v1/human/ephemeral-sandboxes/{operation_id}/kill";
const HUMAN_PERSISTENT_WORKSPACES_PATH: &str = "/api/v1/human/persistent-workspaces";
const HUMAN_PERSISTENT_WORKSPACE_PAUSE_ROUTE: &str =
    "/api/v1/human/persistent-workspaces/{workspace_id}/pause";
const HUMAN_PERSISTENT_WORKSPACE_KILL_ROUTE: &str =
    "/api/v1/human/persistent-workspaces/{workspace_id}/kill";
const HUMAN_PERSISTENT_WORKSPACE_UI_TICKET_ROUTE: &str =
    "/api/v1/human/persistent-workspaces/{workspace_id}/ui-ticket";
const HUMAN_DATA_WORKSPACE_KILL_SWITCH_ROUTE: &str =
    "/api/v1/human/data-workspaces/{data_workspace_id}/kill-switch";

#[derive(Clone, Copy)]
enum DashboardPersistentSessionChange {
    Create,
    Exec,
    Checkpoint,
    Detach,
    Attach,
    Stop,
    Revoke,
}

impl DashboardPersistentSessionChange {
    fn from_path(path: &str) -> Option<Self> {
        if path == HUMAN_PERSISTENT_SESSIONS_PATH {
            return Some(Self::Create);
        }
        let rest = path.strip_prefix("/api/v1/human/persistent-sessions/")?;
        let (id, action) = rest.split_once('/')?;
        human::persistent_sessions::valid_persistent_session_id(id)?;
        match action {
            "exec" => Some(Self::Exec),
            "checkpoint" => Some(Self::Checkpoint),
            "detach" => Some(Self::Detach),
            "attach" => Some(Self::Attach),
            "stop" => Some(Self::Stop),
            "revoke" => Some(Self::Revoke),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum DashboardSessionChange {
    Prepare,
    Launch,
    Message,
    Stop,
}

impl DashboardSessionChange {
    fn from_path(path: &str) -> Option<Self> {
        match path {
            HUMAN_SESSION_PREPARE_PATH => Some(Self::Prepare),
            HUMAN_SESSION_LAUNCH_PATH => Some(Self::Launch),
            HUMAN_SESSION_MESSAGE_PATH => Some(Self::Message),
            _ if path
                .strip_prefix("/api/v1/human/owned/sessions/")
                .and_then(|tail| tail.strip_suffix("/stop"))
                .is_some_and(|id| {
                    crate::control::session_control::canonical_uuid(id)
                        .ok()
                        .is_some_and(|uuid| !uuid.is_nil())
                }) =>
            {
                Some(Self::Stop)
            }
            _ => None,
        }
    }

    fn max_body_bytes(self) -> usize {
        match self {
            Self::Prepare => human::SESSION_PREPARE_BODY_MAX_BYTES,
            Self::Launch => human::SESSION_LAUNCH_BODY_MAX_BYTES,
            Self::Message => human::SESSION_MESSAGE_BODY_MAX_BYTES,
            Self::Stop => human::owned_session_actions::SESSION_STOP_BODY_MAX_BYTES,
        }
    }

    fn invalid(self) -> (StatusCode, Json<Value>) {
        match self {
            Self::Prepare => human::invalid_session_prepare_request(),
            Self::Launch => human::invalid_session_launch_request(),
            Self::Message => human::invalid_session_message_request(),
            Self::Stop => human::owned_session_actions::invalid_session_stop_request(),
        }
    }
}

#[derive(Clone, Copy)]
enum DashboardHumanChange<'a> {
    Membership(&'a str),
    Grant,
    Session(DashboardSessionChange),
    ApprovalDecide,
    EgressPolicy,
    PolicySimulate,
    PolicyExplain,
    PersistentSession(DashboardPersistentSessionChange),
    PersistentWorkspaceControl,
}

async fn dashboard_proxy(State(s): State<DashboardState>, request: Request) -> ApiResult<Response> {
    if has_forbidden_identity_header(request.headers()) {
        return Err(human::invalid_request());
    }
    let corr = crate::observability::correlation_from_request(&request);
    let path = request.uri().path();
    let canonical_path = path
        .strip_prefix("/api/v1/")
        .map(|suffix| format!("/api/{suffix}"))
        .unwrap_or_else(|| path.to_owned());
    let versioned_human = path.starts_with("/api/v1/human/");
    let owned_session_read = versioned_human
        && (human_dashboard_session_preparation(&canonical_path)
            || human_dashboard_session_conversation(&canonical_path));
    if (owned_session_read || path == human_sources::HUMAN_SESSION_TARGETS_PATH) && !s.owned_sources
    {
        return Err(human_sources::unavailable());
    }
    // These are the only POSTs admitted here. Check the target before
    // processing authentication, context or body.
    let change = if s.owned_sources && request.method() == "POST" {
        Some(if path == human_sources::HUMAN_GRANT_CHANGE_PATH {
            if request.uri().query().is_some() {
                return Err(human::invalid_grant_request());
            }
            DashboardHumanChange::Grant
        } else if let Some(session) = DashboardSessionChange::from_path(path) {
            if request.uri().query().is_some() {
                return Err(session.invalid());
            }
            DashboardHumanChange::Session(session)
        } else if path
            .strip_prefix("/api/v1/human/approvals/")
            .and_then(|tail| tail.strip_suffix("/decide"))
            .is_some_and(human::guard_telemetry::valid_approval_id_path_segment)
            || path
                .strip_prefix("/api/v1/human/egress/attempts/")
                .and_then(|tail| tail.strip_suffix("/keep-denied"))
                .is_some_and(human::guard_telemetry::valid_approval_id_path_segment)
        {
            if request.uri().query().is_some() {
                return Err(human::guard_telemetry::invalid_approval_decide_request());
            }
            DashboardHumanChange::ApprovalDecide
        } else if let Some(ps_change) = DashboardPersistentSessionChange::from_path(path) {
            if request.uri().query().is_some() {
                return Err(human::persistent_sessions::invalid_persistent_session_request());
            }
            DashboardHumanChange::PersistentSession(ps_change)
        } else if path
            .strip_prefix("/api/v1/human/ephemeral-sandboxes/")
            .and_then(|tail| tail.split_once('/'))
            .is_some_and(|(id, action)| {
                uuid::Uuid::parse_str(id).is_ok_and(|u| !u.is_nil() && u.to_string() == id)
                    && action == "kill"
            })
            || path
                .strip_prefix("/api/v1/human/persistent-workspaces/")
                .and_then(|tail| tail.split_once('/'))
                .is_some_and(|(id, action)| {
                    uuid::Uuid::parse_str(id).is_ok_and(|u| !u.is_nil() && u.to_string() == id)
                        && matches!(action, "pause" | "kill" | "ui-ticket")
                })
            || path
                .strip_prefix("/api/v1/human/data-workspaces/")
                .and_then(|tail| tail.split_once('/'))
                .is_some_and(|(id, action)| {
                    uuid::Uuid::parse_str(id).is_ok_and(|u| !u.is_nil() && u.to_string() == id)
                        && action == "kill-switch"
                })
        {
            if request.uri().query().is_some() {
                return Err(human::invalid_request());
            }
            DashboardHumanChange::PersistentWorkspaceControl
        } else if path == human_sources::HUMAN_POLICY_SIMULATE_PATH
            || path == human_sources::HUMAN_EGRESS_SIMULATE_PATH
        {
            if request.uri().query().is_some() {
                return Err(human::policy_tools::invalid_policy_tool_request());
            }
            DashboardHumanChange::PolicySimulate
        } else if path == human_sources::HUMAN_POLICY_EXPLAIN_PATH {
            if request.uri().query().is_some() {
                return Err(human::policy_tools::invalid_policy_tool_request());
            }
            DashboardHumanChange::PolicyExplain
        } else if matches!(
            path,
            EGRESS_POLICY_INSPECT_PATH | EGRESS_POLICY_REPLACE_PATH | EGRESS_POLICY_REVOKE_PATH
        ) {
            if request.uri().query().is_some() {
                return Err(egress_policy::failure(
                    crate::control::egress_policy::EgressPolicyAdminErrorV1::InvalidRequest,
                ));
            }
            DashboardHumanChange::EgressPolicy
        } else {
            let membership_id = human_sources::membership_change_id(
                request.uri(),
                human_sources::HUMAN_MEMBERSHIP_CHANGE_PATH,
            )
            .ok_or_else(human::invalid_membership_request)?;
            DashboardHumanChange::Membership(membership_id)
        })
    } else {
        None
    };
    let human_change = change.is_some();
    if s.owned_sources && !human_change {
        let owned_static_path = [
            "/api/v1/human/identity",
            "/api/v1/human/resources",
            "/api/v1/human/events",
            "/api/v1/human/events/recent",
            "/api/v1/human/export",
            "/api/v1/human/journal/trends",
            human_sources::HUMAN_GUARD_TELEMETRY_PATH,
            human_sources::HUMAN_APPROVALS_PATH,
            human_sources::HUMAN_CAPABILITIES_PATH,
            human_sources::HUMAN_EGRESS_POLICIES_PATH,
            human_sources::HUMAN_EGRESS_ATTEMPTS_PATH,
            human_sources::HUMAN_EGRESS_GRANTS_PATH,
            human_sources::HUMAN_EGRESS_COVERAGE_PATH,
            human_sources::HUMAN_EGRESS_SUMMARY_PATH,
            "/api/v1/human/owned/brokers",
            human_sources::HUMAN_SESSION_TARGETS_PATH,
            "/api/v1/human/workers",
            "/api/v1/human/summary",
            "/api/v1/human/admin/memberships",
            human_sources::HUMAN_GRANT_CHANGE_PATH,
            "/api/v1/human/admin/configuration",
            "/api/v1/human/admin/integrity",
            "/api/v1/human/admin/quota",
            "/api/v1/human/admin/usage",
            HUMAN_PERSISTENT_SESSIONS_PATH,
            HUMAN_PERSISTENT_SESSIONS_PAGES_PATH,
            HUMAN_EPHEMERAL_SANDBOXES_PATH,
            HUMAN_PERSISTENT_WORKSPACES_PATH,
        ]
        .contains(&path);
        let allowed = request.method() == "GET"
            && (owned_static_path
                || versioned_human
                    && human_dashboard_event_detail(&canonical_path)
                    && human::owned_event_detail_query(request.uri())
                // The metadata stream only; the gateway rechecks it before admission.
                || path == "/api/v1/human/stream" && human::owned_stream_query(request.uri())
                || versioned_human
                    && human_dashboard_message_receipt(&canonical_path)
                    && request.uri().query().is_none()
                || versioned_human
                    && human_dashboard_persistent_session_item(&canonical_path)
                    && request.uri().query().is_none()
                || owned_session_read && request.uri().query().is_none());
        if !allowed {
            return Err(human_sources::unavailable());
        }
    }
    let human_path = human_change || versioned_human && human_dashboard_path(&canonical_path);
    let federation_path = path == "/api/v1/federation/workers";
    if human_path && request.method() != "GET" && !human_change {
        return Err(human::failure(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "The dashboard relays human reads only on this route.",
            "none",
        ));
    }
    let token = (if human_path {
        oidc::human_bearer(request.headers())
    } else {
        bearer(request.headers())
    })
    .ok_or_else(|| {
        if human_path {
            human::failure(
                StatusCode::UNAUTHORIZED,
                "authentication_required",
                "A human bearer proof is required.",
                "authenticate",
            )
        } else {
            error(StatusCode::UNAUTHORIZED, "Jeton de lecture requis.")
        }
    })?
    .to_owned();
    if !human_path
        && s.viewer_token
            .as_ref()
            .is_some_and(|expected| !token_matches(&token, expected))
    {
        return Err(error(StatusCode::UNAUTHORIZED, "Jeton invalide."));
    }
    if ![
        "/api/events",
        "/api/overview",
        "/api/agents",
        "/api/sandboxes",
        "/api/stream",
        "/api/export",
        "/api/integrity",
        "/api/identity",
        "/api/workers",
        "/api/quota",
        "/api/usage",
    ]
    .contains(&canonical_path.as_str())
        && !federation_path
        && !human_path
        && !canonical_path
            .strip_prefix("/api/workers/")
            .is_some_and(|id| {
                uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id)
            })
    {
        return Err(error(StatusCode::NOT_FOUND, "Route de lecture inconnue."));
    }
    if s.owned_sources {
        // No viewer fallback or legacy verification request precedes the
        // gateway's own modern authentication and context checks.
    } else if human_path {
        if canonical_path != "/api/human/identity" {
            verify_dashboard_human(&s, &token, &corr).await?;
        }
    } else {
        verify_dashboard_viewer(&s, &token, &corr).await?;
    }
    let mut url = s.upstream.clone();
    match change {
        Some(DashboardHumanChange::Membership(id)) => {
            let owned_path =
                human_sources::HUMAN_OWNED_MEMBERSHIP_CHANGE_PATH.replace("{membership_id}", id);
            url.set_path(&owned_path);
        }
        Some(DashboardHumanChange::Grant) => {
            url.set_path(human_sources::HUMAN_OWNED_GRANT_CHANGE_PATH)
        }
        Some(
            DashboardHumanChange::Session(_)
            | DashboardHumanChange::ApprovalDecide
            | DashboardHumanChange::EgressPolicy
            | DashboardHumanChange::PolicySimulate
            | DashboardHumanChange::PolicyExplain
            | DashboardHumanChange::PersistentSession(_)
            | DashboardHumanChange::PersistentWorkspaceControl,
        ) => {
            // The exact admitted path; a query was refused before admission.
            url.set_path(path);
        }
        None => {
            url.set_path(path);
            url.set_query(request.uri().query());
        }
    }
    let stream_route = matches!(
        canonical_path.as_str(),
        "/api/stream" | "/api/human/stream" | "/api/export" | "/api/human/export"
    );
    let mut stream_permit = if stream_route {
        Some(acquire_dashboard_stream(&s, human_path)?)
    } else {
        None
    };
    let header_timeout = if stream_route {
        s.proxy.stream_header_timeout
    } else {
        s.proxy.unary_timeout
    };
    let mut call = corr
        .apply_to_reqwest(
            s.client
                .request(request.method().clone(), url)
                .bearer_auth(&token),
        )
        .timeout(if stream_route {
            s.proxy.stream_max_lifetime
        } else {
            s.proxy.unary_timeout
        });
    if human_path {
        let mut contexts = request.headers().get_all("x-aiguard-context").iter();
        if let Some(context) = contexts.next() {
            if contexts.next().is_some()
                || context.as_bytes().len() > 4096
                || human_change && context.to_str().ok().is_none_or(str::is_empty)
            {
                if human_change {
                    return Err(human::failure(
                        StatusCode::FORBIDDEN,
                        "context_invalid",
                        "Select a current authorized context.",
                        "select_context",
                    ));
                }
                return Err(human::failure(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "The context header is ambiguous or exceeds its bound.",
                    "select_context",
                ));
            }
            call = call.header("x-aiguard-context", context);
        } else if human_change {
            return Err(human::failure(
                StatusCode::FORBIDDEN,
                "context_required",
                "Select a current authorized context.",
                "select_context",
            ));
        }
    }
    if let Some(change) = change {
        let json = header::HeaderValue::from_static("application/json");
        let (body, content_type) = match change {
            DashboardHumanChange::Membership(_) => {
                (human::membership_change_body(request).await?.0, json)
            }
            DashboardHumanChange::Grant => (human::grant_change_body(request).await?.0, json),
            DashboardHumanChange::Session(session) => {
                dashboard_session_change_body(request, session).await?
            }
            DashboardHumanChange::ApprovalDecide => {
                dashboard_json_change_body(
                    request,
                    human::guard_telemetry::APPROVAL_DECIDE_BODY_MAX_BYTES,
                    human::guard_telemetry::invalid_approval_decide_request,
                )
                .await?
            }
            DashboardHumanChange::EgressPolicy => {
                dashboard_json_change_body(
                    request,
                    crate::control::egress_policy::REQUEST_BYTES,
                    || {
                        egress_policy::failure(
                            crate::control::egress_policy::EgressPolicyAdminErrorV1::InvalidRequest,
                        )
                    },
                )
                .await?
            }
            DashboardHumanChange::PolicySimulate | DashboardHumanChange::PolicyExplain => {
                dashboard_policy_tool_body(request).await?
            }
            DashboardHumanChange::PersistentSession(ps_change) => match ps_change {
                DashboardPersistentSessionChange::Create
                | DashboardPersistentSessionChange::Exec => {
                    dashboard_json_change_body(
                        request,
                        human::persistent_sessions::PERSISTENT_SESSION_BODY_MAX_BYTES,
                        human::persistent_sessions::invalid_persistent_session_request,
                    )
                    .await?
                }
                DashboardPersistentSessionChange::Revoke => {
                    dashboard_json_change_body(
                        request,
                        human::persistent_sessions::PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
                        human::persistent_sessions::invalid_persistent_session_request,
                    )
                    .await?
                }
                DashboardPersistentSessionChange::Stop => {
                    let has_ct = request.headers().contains_key(header::CONTENT_TYPE);
                    if has_ct {
                        dashboard_json_change_body(
                            request,
                            human::persistent_sessions::PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
                            human::persistent_sessions::invalid_persistent_session_request,
                        )
                        .await?
                    } else {
                        let raw = tokio::time::timeout(
                            Duration::from_secs(5),
                            axum::body::to_bytes(
                                request.into_body(),
                                human::persistent_sessions::PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
                            ),
                        )
                        .await
                        .map_err(|_| human::persistent_sessions::invalid_persistent_session_request())?
                        .map_err(|_| human::persistent_sessions::invalid_persistent_session_request())?;
                        if !raw.is_empty() {
                            return Err(
                                human::persistent_sessions::invalid_persistent_session_request(),
                            );
                        }
                        (axum::body::Bytes::from_static(b"{}"), json)
                    }
                }
                DashboardPersistentSessionChange::Checkpoint
                | DashboardPersistentSessionChange::Detach
                | DashboardPersistentSessionChange::Attach => {
                    let raw = tokio::time::timeout(
                        Duration::from_secs(5),
                        axum::body::to_bytes(
                            request.into_body(),
                            human::persistent_sessions::PERSISTENT_SESSION_CONTROL_BODY_MAX_BYTES,
                        ),
                    )
                    .await
                    .map_err(|_| human::persistent_sessions::invalid_persistent_session_request())?
                    .map_err(|_| {
                        human::persistent_sessions::invalid_persistent_session_request()
                    })?;
                    if !raw.iter().all(u8::is_ascii_whitespace) {
                        return Err(
                            human::persistent_sessions::invalid_persistent_session_request(),
                        );
                    }
                    (axum::body::Bytes::new(), json)
                }
            },
            DashboardHumanChange::PersistentWorkspaceControl => {
                let has_ct = request.headers().contains_key(header::CONTENT_TYPE);
                if has_ct {
                    dashboard_json_change_body(request, 4 * 1024, human::invalid_request).await?
                } else {
                    let raw = tokio::time::timeout(
                        Duration::from_secs(5),
                        axum::body::to_bytes(request.into_body(), 4 * 1024),
                    )
                    .await
                    .map_err(|_| human::invalid_request())?
                    .map_err(|_| human::invalid_request())?;
                    if !raw.is_empty() {
                        return Err(human::invalid_request());
                    }
                    (axum::body::Bytes::from_static(b"{}"), json)
                }
            }
        };
        // Forward the exact change and its operation ID. The gateway rechecks
        // the bearer, selected context, stored subject and current authority.
        call = call.header(header::CONTENT_TYPE, content_type).body(body);
    } else if let Some(cursor) = request.headers().get("last-event-id") {
        call = call.header("last-event-id", cursor);
    }
    let upstream = tokio::time::timeout(header_timeout, call.send())
        .await
        .map_err(|_| {
            if human_path {
                human::failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "identity_unavailable",
                    "The human gateway is unavailable.",
                    "retry",
                )
            } else {
                error(StatusCode::GATEWAY_TIMEOUT, "Collecteur indisponible.")
            }
        })?
        .map_err(|err| {
            if human_path {
                human::failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "identity_unavailable",
                    "The human gateway is unavailable.",
                    "retry",
                )
            } else if err.is_timeout() {
                error(StatusCode::GATEWAY_TIMEOUT, "Collecteur indisponible.")
            } else {
                error(StatusCode::BAD_GATEWAY, "Collecteur indisponible.")
            }
        })?;
    let status = upstream.status();
    let headers = upstream.headers().clone();
    let is_sse = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"));
    let streaming_response = stream_route
        || is_sse
        || upstream
            .content_length()
            .is_none_or(|len| len > DASHBOARD_MAX_UNARY_RESPONSE_BYTES);
    if streaming_response && stream_permit.is_none() {
        stream_permit = Some(acquire_dashboard_stream(&s, human_path)?);
    }
    let idle_timeout = if streaming_response {
        s.proxy.stream_idle_timeout
    } else {
        s.proxy.unary_timeout
    };
    let max_lifetime = if streaming_response {
        s.proxy.stream_max_lifetime
    } else {
        s.proxy.unary_timeout
    };
    let body = async_stream::stream! {
        let _permit = stream_permit;
        let deadline = tokio::time::Instant::now() + max_lifetime;
        let mut chunks = upstream.bytes_stream();
        loop {
            let step = std::cmp::min(tokio::time::Instant::now() + idle_timeout, deadline);
            match tokio::time::timeout_at(step, chunks.next()).await {
                Ok(Some(Ok(bytes))) => yield Ok::<_, std::io::Error>(bytes),
                Ok(Some(Err(err))) => {
                    yield Err(std::io::Error::other(err));
                    break;
                }
                Ok(None) => break,
                Err(_) => {
                    yield Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "dashboard upstream timed out",
                    ));
                    break;
                }
            }
        }
    };
    let mut response = Response::new(Body::from_stream(body));
    *response.status_mut() = status;
    for key in [
        header::CONTENT_TYPE,
        header::CONTENT_DISPOSITION,
        header::CACHE_CONTROL,
    ] {
        if let Some(v) = headers.get(&key) {
            response.headers_mut().insert(key, v.clone());
        }
    }
    if let Some(v) = headers.get(STREAM_TENANT_HEADER) {
        response.headers_mut().insert(
            header::HeaderName::from_static(STREAM_TENANT_HEADER),
            v.clone(),
        );
    }
    if let Some(v) = headers.get("x-aiguard-audit") {
        response.headers_mut().insert(
            header::HeaderName::from_static("x-aiguard-audit"),
            v.clone(),
        );
    }
    Ok(response)
}

fn acquire_dashboard_stream(
    state: &DashboardState,
    human_path: bool,
) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
    state
        .proxy
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            if human_path {
                human::failure(
                    StatusCode::TOO_MANY_REQUESTS,
                    "capacity_exhausted",
                    "Too many concurrent dashboard streams.",
                    "retry",
                )
            } else {
                error(StatusCode::TOO_MANY_REQUESTS, "Trop de flux simultanés.")
            }
        })
}

/// Validate the transport as a bounded JSON object and retain its exact body
/// and media type. The gateway owns the typed request and authorization.
async fn dashboard_session_change_body(
    request: Request,
    session: DashboardSessionChange,
) -> ApiResult<(axum::body::Bytes, header::HeaderValue)> {
    dashboard_json_change_body(request, session.max_body_bytes(), || session.invalid()).await
}

async fn dashboard_json_change_body(
    request: Request,
    max_body_bytes: usize,
    invalid: impl Fn() -> (StatusCode, Json<Value>),
) -> ApiResult<(axum::body::Bytes, header::HeaderValue)> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .cloned()
        .ok_or_else(&invalid)?;
    let (body, _) = human::delegated_change_body::<Value>(request, max_body_bytes, invalid).await?;
    Ok((body, content_type))
}

async fn dashboard_policy_tool_body(
    request: Request,
) -> ApiResult<(axum::body::Bytes, header::HeaderValue)> {
    let (parts, body) = request.into_parts();
    if parts.headers.get_all(header::CONTENT_TYPE).iter().count() != 1 {
        return Err(human::policy_tools::invalid_policy_tool_request());
    }
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .cloned()
        .ok_or_else(human::policy_tools::invalid_policy_tool_request)?;
    let media = content_type
        .to_str()
        .ok()
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    if !media.eq_ignore_ascii_case("application/json") {
        return Err(human::policy_tools::invalid_policy_tool_request());
    }
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(body, human::policy_tools::POLICY_TOOL_BODY_MAX_BYTES),
    )
    .await
    .map_err(|_| {
        human::failure(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "Request body timed out.",
            "retry",
        )
    })?
    .map_err(|_| {
        human::failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Request body exceeds the 64 KiB limit.",
            "retry",
        )
    })?;
    if bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(b'{')
    {
        return Err(human::policy_tools::invalid_policy_tool_request());
    }
    Ok((bytes, content_type))
}

fn human_dashboard_path(path: &str) -> bool {
    [
        "/api/human/identity",
        "/api/human/brokers",
        "/api/human/owned/brokers",
        "/api/human/owned/sessions/targets",
        "/api/human/workers",
        "/api/human/federation/workers",
        "/api/human/summary",
        "/api/human/admin/quota",
        "/api/human/admin/usage",
        "/api/human/admin/memberships",
        "/api/human/admin/grants",
        "/api/human/admin/configuration",
        "/api/human/admin/integrity",
        "/api/human/resources",
        "/api/human/events",
        "/api/human/events/recent",
        "/api/human/journal/trends",
        "/api/human/guard/telemetry",
        "/api/human/approvals",
        "/api/human/capabilities",
        "/api/human/egress/policies",
        "/api/human/egress/attempts",
        "/api/human/egress/grants",
        "/api/human/egress/coverage",
        "/api/human/egress/summary",
        "/api/human/persistent-sessions",
        "/api/human/persistent-sessions/pages",
        "/api/human/ephemeral-sandboxes",
        "/api/human/persistent-workspaces",
        "/api/human/export",
        "/api/human/stream",
    ]
    .contains(&path)
        || human_dashboard_event_detail(path)
        || human_dashboard_message_receipt(path)
        || human_dashboard_session_preparation(path)
        || human_dashboard_session_conversation(path)
        || human_dashboard_persistent_session_item(path)
}

fn human_dashboard_persistent_session_item(path: &str) -> bool {
    path.strip_prefix("/api/human/persistent-sessions/")
        .is_some_and(|id| human::persistent_sessions::valid_persistent_session_id(id).is_some())
}

fn human_dashboard_event_detail(path: &str) -> bool {
    path.strip_prefix("/api/human/events/")
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id))
}

/// One retained SendSessionMessage receipt read (metadata and delivery status
/// only, never the body). The gateway revalidates the personal context and the
/// session's owner ACL; the proxy relays the exact canonical UUID detail only.
fn human_dashboard_message_receipt(path: &str) -> bool {
    path.strip_prefix("/api/human/owned/sessions/messages/")
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id))
}

/// One retained launch-preparation receipt read. The gateway revalidates the
/// personal context and the preparation's owner; the proxy relays the exact
/// canonical UUID detail only, never a query in owned mode.
fn human_dashboard_session_preparation(path: &str) -> bool {
    path.strip_prefix("/api/human/owned/sessions/preparations/")
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id))
}

fn human_dashboard_session_conversation(path: &str) -> bool {
    path.strip_prefix("/api/human/owned/sessions/")
        .and_then(|tail| tail.strip_suffix("/conversation"))
        .is_some_and(|id| crate::control::session_control::canonical_uuid(id).is_ok())
}

async fn verify_dashboard_human(
    state: &DashboardState,
    token: &str,
    corr: &crate::observability::RequestCorrelation,
) -> ApiResult<()> {
    let mut url = state.upstream.clone();
    url.set_path("/api/v1/human/identity");
    let mut response = corr
        .apply_to_reqwest(
            state
                .client
                .get(url)
                .bearer_auth(token)
                .timeout(Duration::from_secs(3)),
        )
        .send()
        .await
        .map_err(|_| {
            human::failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity_unavailable",
                "Human identity verification is unavailable.",
                "retry",
            )
        })?;
    if response.status() == StatusCode::UNAUTHORIZED {
        return Err(human::failure(
            StatusCode::UNAUTHORIZED,
            "credential_invalid",
            "The human credential is invalid, revoked or expired.",
            "authenticate",
        ));
    }
    if !response.status().is_success() {
        return Err(dashboard_human_preflight_failure(response).await);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        human::failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_unavailable",
            "Human identity verification is incomplete.",
            "retry",
        )
    })? {
        if bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|size| size > crate::identity::HUMAN_MAX_PAGE_BYTES)
        {
            return Err(human::failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity_unavailable",
                "The human identity response exceeds its bound.",
                "contact_operator",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    let identity: crate::identity::HumanIdentityV1 =
        serde_json::from_slice(&bytes).map_err(|_| {
            human::failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity_unavailable",
                "The human identity response is invalid.",
                "contact_operator",
            )
        })?;
    if identity.version != 1
        || !matches!(
            (&identity.authentication.method[..], &identity.principal),
            (
                "local_credential",
                crate::identity::PrincipalRefV1::HumanLocal { .. }
            ) | (
                "oidc_access_token",
                crate::identity::PrincipalRefV1::HumanOidc { .. }
            )
        )
        || identity.authentication.method == "oidc_access_token"
            && (uuid::Uuid::parse_str(&identity.authentication.credential_id).is_err()
                || identity
                    .authentication
                    .expires_at
                    .as_ref()
                    .is_none_or(|expiry| chrono::DateTime::parse_from_rfc3339(expiry).is_err()))
    {
        return Err(human::failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "A supported authenticated human identity is required.",
            "review_permissions",
        ));
    }
    Ok(())
}

async fn dashboard_human_preflight_failure(
    mut response: reqwest::Response,
) -> (StatusCode, Json<Value>) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        error: Rejection,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Rejection {
        code: String,
        #[serde(rename = "message")]
        _message: String,
        retry_action: String,
    }
    let unavailable = || {
        human::failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_unavailable",
            "Human identity verification was refused.",
            "retry",
        )
    };
    let status = response.status();
    let mut bytes = Vec::new();
    loop {
        // The original request's three-second total timeout also covers chunks.
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(_) => return unavailable(),
        };
        if bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|size| size > 4096)
        {
            return unavailable();
        }
        bytes.extend_from_slice(&chunk);
    }
    let Ok(envelope) = serde_json::from_slice::<Envelope>(&bytes) else {
        return unavailable();
    };
    if status == StatusCode::TOO_MANY_REQUESTS
        && envelope.error.code == "audit_read_budget_exhausted"
        && envelope.error.retry_action == "contact_operator"
    {
        // Both exhausted and disabled human-read budgets use this closed tuple.
        // Neither the upstream message nor any upstream header is forwarded.
        return human::failure(
            StatusCode::TOO_MANY_REQUESTS,
            "audit_read_budget_exhausted",
            "The human read audit budget does not permit this read. Preserve the audit and contact the operator.",
            "contact_operator",
        );
    }
    unavailable()
}

async fn verify_dashboard_viewer(
    s: &DashboardState,
    token: &str,
    corr: &crate::observability::RequestCorrelation,
) -> ApiResult<()> {
    let mut url = s.upstream.clone();
    url.set_path("/api/v1/identity");
    let mut response = corr
        .apply_to_reqwest(
            s.client
                .get(url)
                .bearer_auth(token)
                .timeout(Duration::from_secs(3)),
        )
        .send()
        .await
        .map_err(|_| {
            error(
                StatusCode::BAD_GATEWAY,
                "Vérification d'identité indisponible.",
            )
        })?;
    if response.status() == StatusCode::UNAUTHORIZED {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "Identité de lecture invalide.",
        ));
    }
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        return Err(store_io::capacity());
    }
    if !response.status().is_success() {
        return Err(error(
            StatusCode::BAD_GATEWAY,
            "Vérification d'identité refusée.",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| error(StatusCode::BAD_GATEWAY, "Réponse d'identité incomplète."))?
    {
        if bytes.len() + chunk.len() > 4096 {
            return Err(error(
                StatusCode::BAD_GATEWAY,
                "Réponse d'identité trop volumineuse.",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    let identity: Value = serde_json::from_slice(&bytes)
        .map_err(|_| error(StatusCode::BAD_GATEWAY, "Réponse d'identité invalide."))?;
    if identity["role"] != "viewer" {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Le dashboard accepte uniquement le rôle viewer.",
        ));
    }
    if !identity["tenant_id"]
        .as_str()
        .is_some_and(|id| validate_tenant_id(id).is_ok())
    {
        return Err(error(
            StatusCode::BAD_GATEWAY,
            "Périmètre d'identité invalide.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod ingestion_window_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tower::ServiceExt;

    fn request(path: &str, body: Value) -> Request {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", "Bearer synthetic-runner")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    // The RED used this same real route/SQLite schedule and received429 on
    // /decide. Only the clock/count are seeded, independent of host throughput.
    #[tokio::test]
    async fn exhausted_ingestion_does_not_spend_the_control_decision_window() {
        for ingest_path in ["/api/events", "/api/v1/events"] {
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let store = Arc::new(
                Store::open(
                    &directory.path().join("audit.sqlite"),
                    Redactor::new(vec![]),
                    1000,
                )
                .unwrap(),
            );
            let state = GatewayState::for_tenants(
                vec![TenantGateway {
                    tenant_id: "local".into(),
                    store: store.clone(),
                    runner_token: "synthetic-runner".into(),
                    viewer_token: "synthetic-viewer".into(),
                }],
                Policy::default(),
                None,
                Redactor::new(vec![]),
            )
            .unwrap();
            // Hold a single window without relying on machine throughput. The
            // future Instant is confined to this unit test and never persisted.
            *state.tenants[0].ingestion_rate.lock().unwrap() =
                (Instant::now() + Duration::from_secs(60), 199);
            let router = gateway_router(state);
            let mut event = Event::new("command.started");
            // Worker-controlled fields impersonate a trusted producer. Their
            // route still selects ingestion and cannot spend control capacity.
            event.source = "runner".into();
            let identity = event.id.clone();
            let ingested = router
                .clone()
                .oneshot(request(ingest_path, json!(event)))
                .await
                .unwrap();
            assert_eq!(ingested.status(), StatusCode::OK);
            assert!(
                store
                    .events(&EventQuery::default())
                    .unwrap()
                    .iter()
                    .any(|row| row.event.id == identity)
            );
            let decision_id = uuid::Uuid::new_v4();
            let refused = router
                .clone()
                .oneshot(request(ingest_path, json!(Event::new("command.started"))))
                .await
                .unwrap();
            assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(refused.headers()[header::RETRY_AFTER], "1");
            let body = axum::body::to_bytes(refused.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
                "write_rate_limited"
            );
            let control = router
                .clone()
                .oneshot(request(
                    "/api/v1/control/events",
                    json!(Event::new("command.started")),
                ))
                .await
                .unwrap();
            assert_eq!(control.status(), StatusCode::OK);
            let decision = router
                .oneshot(request(
                    "/api/v1/decide",
                    json!({"request_id":decision_id,"profile":"strict","command":{"argv":["id"],"cwd":"/workspace"}}),
                ))
                .await
                .unwrap();
            assert_eq!(
                decision.status(),
                StatusCode::OK,
                "worker-driven ingestion refused the independent control route"
            );
            assert!(
                store
                    .events(&EventQuery::default())
                    .unwrap()
                    .iter()
                    .any(|row| row.event.kind == "security.decision"
                        && row.event.data["request_id"] == decision_id.to_string())
            );
        }
    }

    #[tokio::test]
    async fn legacy_batch_preserves_receipts_and_rolls_back_before_conflict_reply() {
        const PATH: &str = "/api/v1/events/batch";
        const SECRET: &str = "synthetic-batch-private-value";
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let store = Arc::new(
            Store::open(
                &directory.path().join("audit.sqlite"),
                Redactor::new(Vec::new()),
                1000,
            )
            .unwrap(),
        );
        let state = GatewayState::for_tenants(
            vec![TenantGateway {
                tenant_id: "local".into(),
                store: store.clone(),
                runner_token: "synthetic-runner".into(),
                viewer_token: "synthetic-viewer".into(),
            }],
            Policy::default(),
            None,
            Redactor::new(vec![SECRET.into()]),
        )
        .unwrap();
        let router = gateway_router(state.clone());
        let post = |path, value| router.clone().oneshot(request(path, value));
        let mut original = Event::new("activity.coverage");
        original.source = "runner".into();
        original.provenance = "declared".into();
        original.coverage = "partial".into();
        original.data = json!({"text": SECRET});
        let other = Event::new("activity.channel");
        let batch = json!({"events": [&original, &other, &original]});
        let base = store.head().unwrap();
        let expected = json!({"stored": [
            {"id": original.id, "seq": base + 1},
            {"id": other.id, "seq": base + 2},
            {"id": original.id, "seq": base + 1}
        ]});
        for _ in 0..2 {
            let response = post(PATH, batch.clone()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        }
        let rows = store
            .events(&EventQuery {
                after: Some(base),
                ..EventQuery::default()
            })
            .unwrap();
        let row = rows.iter().find(|row| row.event.id == original.id).unwrap();
        assert_eq!(row.event.source, "runner");
        assert_eq!(row.event.provenance, "declared");
        assert_eq!(row.event.coverage, "partial");
        assert_eq!(row.event.data["text"], "[REDACTED]");

        let next = Event::new("activity.channel");
        let mut divergent = original;
        divergent.data = json!({"text": "different synthetic content"});
        let conflict = post(PATH, json!({"events": [&next, &divergent]}))
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(conflict.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"error": "Un identifiant du lot existe déjà avec un contenu différent."})
        );
        assert_eq!(store.head().unwrap(), base + 2);
        assert_eq!(
            post("/api/events/batch", batch).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        for invalid in [json!({"events": []}), json!({"events": vec![&other; 65]})] {
            assert_eq!(
                post(PATH, invalid).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
        }
        let mut oversized = Event::new("activity.channel");
        oversized.data = json!({"text": "x".repeat(262_144)});
        assert_eq!(
            post(PATH, json!({"events": [oversized]}))
                .await
                .unwrap()
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        *state.tenants[0].ingestion_rate.lock().unwrap() =
            (Instant::now() + Duration::from_secs(60), 199);
        let overflow = post(PATH, json!({"events": [&next, &other]}))
            .await
            .unwrap();
        assert_eq!(overflow.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(overflow.headers()[header::RETRY_AFTER], "1");
        let body = axum::body::to_bytes(overflow.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
            "write_rate_limited"
        );
        assert_eq!(state.tenants[0].ingestion_rate.lock().unwrap().1, 199);
        assert_eq!(store.head().unwrap(), base + 2);
        let recovered = post(PATH, json!({"events": [&next]})).await.unwrap();
        assert_eq!(recovered.status(), StatusCode::OK);
        assert_eq!(store.head().unwrap(), base + 3);
        assert_eq!(state.tenants[0].ingestion_rate.lock().unwrap().1, 200);
    }

    #[tokio::test]
    async fn control_route_is_runner_only_closed_and_tenant_scoped() {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let a = Arc::new(
            Store::open_for_tenant(
                &directory.path().join("a.sqlite"),
                "a",
                Redactor::new(vec![]),
                1000,
            )
            .unwrap(),
        );
        let b = Arc::new(
            Store::open_for_tenant(
                &directory.path().join("b.sqlite"),
                "b",
                Redactor::new(vec![]),
                1000,
            )
            .unwrap(),
        );
        let state = GatewayState::for_tenants(
            vec![
                TenantGateway {
                    tenant_id: "a".into(),
                    store: a.clone(),
                    runner_token: "synthetic-runner".into(),
                    viewer_token: "synthetic-viewer".into(),
                },
                TenantGateway {
                    tenant_id: "b".into(),
                    store: b.clone(),
                    runner_token: "other-runner".into(),
                    viewer_token: "other-viewer".into(),
                },
            ],
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap();
        let router = gateway_router(state);
        for (token, status) in [
            ("synthetic-viewer", StatusCode::FORBIDDEN),
            ("unrecognized-worker-token", StatusCode::UNAUTHORIZED),
        ] {
            let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let observed = polled.clone();
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/control/events")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from_stream(futures_util::stream::once(async move {
                    observed.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, std::io::Error>("invalid JSON body")
                })))
                .unwrap();
            assert_eq!(
                router.clone().oneshot(request).await.unwrap().status(),
                status
            );
            assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
        }
        for kind in [
            "file.created",
            "control.fake",
            "worker.fake",
            "security.decision",
            "usage.allocation",
            "command.started.unapproved",
        ] {
            let response = router
                .clone()
                .oneshot(request("/api/v1/control/events", json!(Event::new(kind))))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{kind}");
        }
        let mut event = Event::new("command.started");
        // Session metadata cannot select tenant B's database.
        event.session_id = Some("tenant-b-session".into());
        let identity = event.id.clone();
        let response = router
            .clone()
            .oneshot(request("/api/v1/control/events", json!(event)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            a.events(&EventQuery::default())
                .unwrap()
                .iter()
                .any(|row| row.event.id == identity)
        );
        assert!(
            !b.events(&EventQuery::default())
                .unwrap()
                .iter()
                .any(|row| row.event.id == identity)
        );
        let response = router
            .oneshot(request(
                "/api/control/events",
                json!(Event::new("command.started")),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn retry_hint_never_relabels_quota_or_durable_audit_refusals() {
        for body in [
            json!({"refusal":"quota"}),
            json!({"error":{"code":"audit_write_budget_exhausted","retry_action":"contact_operator"}}),
            json!({"error":"x".repeat(8192)}),
        ] {
            let expected = serde_json::to_vec(&body).unwrap();
            let mut response = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
            response
                .headers_mut()
                .insert("x-test-preserved", HeaderValue::from_static("yes"));
            let response = write_rate_retry_header(response).await;
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers()["x-test-preserved"], "yes");
            assert!(response.headers().get(header::RETRY_AFTER).is_none());
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 16384)
                    .await
                    .unwrap()
                    .as_ref(),
                expected
            );
        }
    }
}

#[cfg(test)]
mod storage_refusal_tests {
    use super::*;
    use crate::tenant_store::StorageCapabilityUnavailable;

    #[test]
    fn an_unported_family_is_a_typed_501_never_an_audit_outage() {
        let refusal = StorageCapabilityUnavailable("kubernetes_session");
        let (status, Json(body)) = storage_capability_refusal(refusal);
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(body["error"]["code"], "storage_capability_unavailable");
        assert_eq!(body["error"]["capability"], "kubernetes_session");
        // The generic failure mapper keeps the same answer instead of the 503
        // reserved for an unavailable, inconsistent or full audit.
        let (status, Json(mapped)) = unavailable(anyhow::Error::new(refusal));
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(mapped, body);
        let (status, _) = unavailable(anyhow::anyhow!("other"));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[cfg(test)]
mod dashboard_proxy_bounds_tests {
    use super::*;
    use tower::ServiceExt;

    #[tokio::test]
    async fn v01_legacy_dashboard_proxy_enforces_timeouts_and_stream_subpool_while_healthz_stays_live()
     {
        let stub = Router::new()
            .route(
                "/api/v1/identity",
                get(|| async { Json(json!({"role": "viewer", "tenant_id": "tenant-a"})) }),
            )
            .route(
                "/api/v1/overview",
                get(|| async { futures_util::future::pending::<Response>().await }),
            )
            .route(
                "/api/v1/stream",
                get(|| async {
                    let body = async_stream::stream! {
                        yield Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b": open\n\n"));
                        futures_util::future::pending::<()>().await;
                    };
                    let mut response = Response::new(Body::from_stream(body));
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    );
                    response
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, stub).await;
        });

        let front = tempfile::tempdir().unwrap();
        std::fs::write(front.path().join("index.html"), "<title>test</title>").unwrap();
        let router = dashboard_router_with_bounds(
            &format!("http://{addr}"),
            Some("viewer-token".into()),
            front.path().to_path_buf(),
            None,
            false,
            crate::build_identity::DeploymentMode::LocalCompose,
            false,
            DashboardProxyBounds {
                unary_timeout: Duration::from_millis(150),
                stream_header_timeout: Duration::from_millis(150),
                stream_idle_timeout: Duration::from_millis(250),
                stream_max_lifetime: Duration::from_secs(2),
                streams: Arc::new(tokio::sync::Semaphore::new(2)),
            },
        )
        .unwrap();

        // 1. Stalled legacy unary upstream times out instead of hanging indefinitely.
        let stalled = tokio::time::timeout(
            Duration::from_secs(2),
            router.clone().oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/overview")
                    .header(header::AUTHORIZATION, "Bearer viewer-token")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("legacy unary timeout must fire")
        .unwrap();
        assert_eq!(stalled.status(), StatusCode::GATEWAY_TIMEOUT);

        // 2. Saturate the 2-slot streaming sub-pool with live SSE streams.
        let mut held = Vec::new();
        for _ in 0..2 {
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/api/v1/stream")
                        .header(header::AUTHORIZATION, "Bearer viewer-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            held.push(response);
        }

        // 3. A 3rd stream is refused 429 while /healthz remains responsive.
        let rejected = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/stream")
                    .header(header::AUTHORIZATION, "Bearer viewer-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);

        let health = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // 4. Dropping held streams releases their sub-pool permits, and a
        //    mid-body stall terminates at stream_idle_timeout.
        drop(held);
        let recovered = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/stream")
                    .header(header::AUTHORIZATION, "Bearer viewer-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(recovered.status(), StatusCode::OK);
        let mut chunks = recovered.into_body().into_data_stream();
        let first = tokio::time::timeout(Duration::from_secs(2), chunks.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&first[..], b": open\n\n");
        let timed_out = tokio::time::timeout(Duration::from_secs(2), chunks.next())
            .await
            .expect("idle stream chunk timeout must fire");
        assert!(matches!(timed_out, Some(Err(_)) | None));

        server.abort();
    }

    #[tokio::test]
    async fn early_403_and_414_refusals_include_all_security_headers() {
        let router = Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .layer(middleware::from_fn(security_headers));

        let long_uri = format!("/healthz?{}", "a".repeat(4100));
        let cases = [
            (
                axum::http::Request::builder()
                    .uri(&long_uri)
                    .body(Body::empty())
                    .unwrap(),
                StatusCode::URI_TOO_LONG,
            ),
            (
                axum::http::Request::builder()
                    .uri("/healthz")
                    .header(header::ORIGIN, "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
                StatusCode::FORBIDDEN,
            ),
            (
                axum::http::Request::builder()
                    .uri("/healthz")
                    .header(header::ORIGIN, "null")
                    .body(Body::empty())
                    .unwrap(),
                StatusCode::FORBIDDEN,
            ),
            (
                axum::http::Request::builder()
                    .uri("/healthz")
                    .header("sec-fetch-site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
                StatusCode::FORBIDDEN,
            ),
        ];

        for (request, expected_status) in cases {
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected_status);
            let headers = response.headers();
            assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
            assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
            assert!(
                headers
                    .get("content-security-policy")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.contains("default-src 'self'"))
            );
        }
    }

    #[tokio::test]
    async fn configured_non_loopback_origin_allowed_only_on_browser_api_paths() {
        let dir = tempfile::tempdir().unwrap();
        let router = dashboard_router_with_human_mode(
            "http://127.0.0.1:9",
            None,
            dir.path().to_path_buf(),
            Some("https://ai-guard.example.test".into()),
            true,
        )
        .unwrap();

        // Exact configured non-loopback origin passes the origin guard on browser API routes
        // and Vite crossorigin module/stylesheet assets.
        std::fs::create_dir_all(dir.path().join("assets")).unwrap();
        std::fs::write(dir.path().join("assets/app.js"), "console.log('ok');").unwrap();
        std::fs::write(dir.path().join("assets/app.css"), "body{}").unwrap();
        for (method, path) in [
            ("GET", "/assets/app.js"),
            ("GET", "/assets/app.css"),
            ("POST", "/api/v1/egress/policies/inspect"),
            ("POST", "/api/v1/egress/policies/replace"),
            ("POST", "/api/v1/human/owned/sessions/prepare"),
            ("GET", "/api/v1/status"),
        ] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(header::ORIGIN, "https://ai-guard.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "cors")
                .body(Body::empty())
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_ne!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "configured same-origin must not be rejected on {method} {path}"
            );
        }

        // Foreign origins, scheme downgrades, cross-site fetches, and non-browser machine paths
        // remain strictly fail-closed.
        for (method, path, origin, sfs, expected) in [
            (
                "POST",
                "/api/v1/egress/policies/inspect",
                "https://evil.example.test",
                "same-origin",
                StatusCode::FORBIDDEN,
            ),
            (
                "POST",
                "/api/v1/egress/policies/inspect",
                "http://ai-guard.example.test",
                "same-origin",
                StatusCode::FORBIDDEN,
            ),
            (
                "POST",
                "/api/v1/egress/policies/inspect",
                "https://ai-guard.example.test",
                "cross-site",
                StatusCode::FORBIDDEN,
            ),
            (
                "POST",
                "/api/v1/egress/connect-permits",
                "https://ai-guard.example.test",
                "same-origin",
                StatusCode::FORBIDDEN,
            ),
            (
                "GET",
                "/v1/health",
                "https://ai-guard.example.test",
                "same-origin",
                StatusCode::NOT_FOUND,
            ),
            (
                "GET",
                "/api/v1/installations/test",
                "https://ai-guard.example.test",
                "same-origin",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(header::ORIGIN, origin)
                .header("sec-fetch-site", sfs)
                .body(Body::empty())
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                expected,
                "unexpected status for {method} {path} origin={origin} sfs={sfs}"
            );
        }
    }
}
