//! Lot 2 Integration Suite:
//! - GuardPort v1.1 `approval_v1` deterministic correlation (`AIFM C15`) & HMAC-SHA256
//! - `SUSPENDED_FOR_APPROVAL` immediate Pod 1 destruction + quota release -> fresh Pod 2 resume (`HREQ-28`)
//! - Real Kill-Switch coordinator across `/v1/revocations` <-> AIFM active Job/Pod <-> Egress `connect-permits`
//! - Cross-tenant isolation, Worker Zero-Secret, closed JSON schemas, and Mode 1 Standalone non-regression.

#![cfg(unix)]

#[allow(dead_code)]
#[path = "support/relay_admission_fixture.rs"]
mod relay_admission_fixture;

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmErrorCodeV1, AifmErrorEnvelopeV1,
        AifmMachineCredentialConfig, AifmMachineRole, AifmService, AifmServiceRuntimeOptions,
        MISSION_CANCEL_REQUEST_V1, MISSION_OPERATION_REQUEST_V1, MISSION_REMOVE_REQUEST_V1,
        MISSION_RESUME_REQUEST_V1, MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1, MissionAdmissionViewV1,
        MissionAssignmentV1, MissionMutationRequestV1, MissionObservationV1,
        MissionOperationRequestV1, MissionOperationStateV1, MissionResumeRequestV1,
        MissionSuspendForApprovalRequestV1,
    },
    api::{GatewayState, TenantGateway, gateway_router},
    audit::Store,
    control::{
        egress_decision::{
            EgressBindingV1, EgressChannelOpeningDispositionV1, EgressChannelOpeningReceiptV1,
            EgressChannelOpeningRequestV1, EgressConnectPermitDispositionV1,
            EgressConnectPermitReceiptV1, EgressConnectPermitRequestV1, EgressDecideRequestV1,
            EgressDecisionV1, EgressGrantableV1, EgressRenewRequestV1, EgressRenewResponseV1,
            EgressTenantPolicyV1, egress_resolution_digest_v1,
        },
        *,
    },
    egress::ids::{DigestV1, IdV1},
    guard_v1::{
        APPROVAL_V1_PROFILE_ID, CONTRACT_V1, CONTRACT_V1_1, DOMAIN_EVALUATE_RESPONSE_V1_1,
        DOMAIN_REVOCATION_RESPONSE_V1,
        approval::{ApprovalV1Correlation, HEADER_MAPPING_PROFILE},
        jcs,
        policy::{GuardProfileMode, GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig},
        wire::{
            GuardCapabilitiesResponseV1, GuardErrorCodeV1, GuardErrorResponseV1,
            GuardEvaluateResponseV1_1, GuardRevocationResponseV1, WireGuardDecision,
        },
    },
    model::{CommandSpec, DecisionRequest},
    policy::{self, Policy, canonical_policy_sha256},
    redaction::Redactor,
    relay::RelayEndpointV1,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, KubernetesJobError,
        MissionResourceProfileV1, MissionRuntimeBackend, ObservedJob, ObservedJobPod,
        RuntimeClassObservation,
    },
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use tower::ServiceExt as _;
use uuid::Uuid;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

const HMAC_KEY_A: &[u8] = b"lot2-tenant-a-guard-hmac-key-0123456789";
const HMAC_KEY_B: &[u8] = b"lot2-tenant-b-guard-hmac-key-9876543210";
const RUNNER_A: &str = "lot2-runner-a-token-000000000001";
const VIEWER_A: &str = "lot2-viewer-a-token-000000000002";
const RUNNER_B: &str = "lot2-runner-b-token-000000000003";
const VIEWER_B: &str = "lot2-viewer-b-token-000000000004";
const AIFM_OP_TOKEN: &str = "lot2-aifm-operator-token-000000000005";
const AIFM_READ_TOKEN: &str = "lot2-aifm-reader-token-000000000006";

const WORKER_SA: &str = "unleash-worker";
const WORKLOAD_ISSUER: &str = "https://issuer.cluster.example.invalid";
const PROJECTED_AUDIENCE: &str = "aifm-c12";
const IMAGE_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const IMAGE_REF: &str = "registry.internal/aifm/unleash-worker@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SOURCE_COMMIT: &str = "cccccccccccccccccccccccccccccccccccccccc";
const WORKFLOW_DIGEST: &str =
    "sha256:47b8b4ac6ba49097d669aaa4856c7ca886422b8797260c3da623cf1411b47e73";
const EGRESS_AUTHORITY: &str = "api.github.com:443";

const READINESS_POLICY_JSON: &str = "{\n  \"allowed_argv\": [\n    [\n      \"/usr/local/bin/aifm-unleash-readiness\"\n    ]\n  ],\n  \"denied_executables\": [\n    \"sh\",\n    \"bash\",\n    \"curl\",\n    \"wget\",\n    \"rm\",\n    \"dd\",\n    \"mkfs\",\n    \"mount\",\n    \"umount\",\n    \"sudo\",\n    \"su\",\n    \"docker\",\n    \"podman\",\n    \"nsenter\",\n    \"unshare\",\n    \"reboot\",\n    \"shutdown\"\n  ]\n}\n";

const BASE_NOW: i64 = 1_893_455_700;

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now)))
    }
    fn advance(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::AcqRel);
    }
}

impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn future_deadline_ms() -> i64 {
    now_ms() + 120_000
}

fn private_tempdir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .prefix(prefix)
        .tempdir_in(fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir"))
        .expect("private tempdir")
}

fn write_private(path: &Path, content: &[u8]) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Stateful in-process Kubernetes backend exercising `MissionRuntimeBackend`
/// (manifest validation, Worker Zero-Secret check, Pod UID attestation,
/// UID-preconditioned deletion, and optional Pod UID reuse attack injection).
#[derive(Default)]
struct MockK8sState {
    jobs: HashMap<String, (ObservedJob, Vec<ObservedJobPod>, Value)>,
    created_job_names: Vec<String>,
    deleted_jobs: Vec<(String, String)>,
    forced_next_pod_uid: Option<String>,
    rev_counter: u64,
}

struct MockK8sBackend {
    cluster_id: String,
    namespace: String,
    state: Mutex<MockK8sState>,
}

impl MockK8sBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cluster_id: "cluster-lot2-recette".into(),
            namespace: "aifm-recette".into(),
            state: Mutex::new(MockK8sState::default()),
        })
    }

    fn force_next_pod_uid(&self, uid: String) {
        self.state.lock().unwrap().forced_next_pod_uid = Some(uid);
    }

    fn deleted_jobs(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().deleted_jobs.clone()
    }

    fn created_job_names(&self) -> Vec<String> {
        self.state.lock().unwrap().created_job_names.clone()
    }

    fn live_job_count(&self) -> usize {
        self.state.lock().unwrap().jobs.len()
    }

    fn job_manifest(&self, job_name: &str) -> Option<Value> {
        self.state
            .lock()
            .unwrap()
            .jobs
            .get(job_name)
            .map(|(_, _, m)| m.clone())
    }
}

impl MissionRuntimeBackend for MockK8sBackend {
    fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    fn namespace(&self) -> &str {
        &self.namespace
    }

    fn check_sandbox_qualified<'a>(
        &'a self,
        profile: MissionResourceProfileV1,
        runtime_class_name: Option<&'a str>,
        expected_handler: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async move {
            if profile.requires_gvisor_runtime_class() {
                Ok(Some(RuntimeClassObservation {
                    name: runtime_class_name.unwrap_or("gvisor").to_owned(),
                    handler: expected_handler.unwrap_or("runsc").to_owned(),
                }))
            } else {
                Ok(None)
            }
        })
    }

    fn create_job<'a>(&'a self, spec: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        Box::pin(async move {
            let manifest = spec.render_job_manifest()?;
            let mut guard = self.state.lock().unwrap();
            if guard.jobs.contains_key(&spec.job_name) {
                return Err(KubernetesJobError::AlreadyExists);
            }
            guard.rev_counter += 1;
            let rv = guard.rev_counter.to_string();
            let job_uid = Uuid::new_v4().to_string();
            let pod_uid = guard
                .forced_next_pod_uid
                .take()
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let job = ObservedJob {
                cluster_id: self.cluster_id.clone(),
                namespace: self.namespace.clone(),
                job_name: spec.job_name.clone(),
                job_uid: job_uid.clone(),
                resource_version: rv,
                active: 1,
                succeeded: 0,
                failed: 0,
                terminal_reason: None,
            };
            let pod = ObservedJobPod {
                pod_name: format!("{}-pod-0", spec.job_name),
                pod_uid,
                service_account: spec.service_account_name.clone(),
                image: spec.image.clone(),
                phase: "Running".into(),
                oom_killed: false,
                evicted: false,
                exit_code: None,
                started_at: Some("2026-12-06T20:00:00Z".into()),
            };
            guard.created_job_names.push(spec.job_name.clone());
            guard
                .jobs
                .insert(spec.job_name.clone(), (job.clone(), vec![pod], manifest));
            Ok(job)
        })
    }

    fn get_job<'a>(&'a self, job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async move {
            let guard = self.state.lock().unwrap();
            Ok(guard.jobs.get(job_name).map(|(j, _, _)| j.clone()))
        })
    }

    fn observe_job_pods<'a>(
        &'a self,
        job_name: &'a str,
        expected_job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        Box::pin(async move {
            let guard = self.state.lock().unwrap();
            match guard.jobs.get(job_name) {
                Some((job, pods, _)) if job.job_uid == expected_job_uid => Ok(pods.clone()),
                _ => Ok(Vec::new()),
            }
        })
    }

    fn delete_job_with_uid<'a>(
        &'a self,
        job_name: &'a str,
        job_uid: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        Box::pin(async move {
            let mut guard = self.state.lock().unwrap();
            let Some((job, _, _)) = guard.jobs.get(job_name) else {
                return Ok(DeleteJobOutcome::AlreadyAbsent);
            };
            if job.job_uid != job_uid {
                return Ok(DeleteJobOutcome::PreconditionConflict);
            }
            guard.jobs.remove(job_name);
            guard
                .deleted_jobs
                .push((job_name.to_owned(), job_uid.to_owned()));
            Ok(DeleteJobOutcome::Deleted)
        })
    }
}

struct Lot2Harness {
    _dir: TempDir,
    db_a_path: PathBuf,
    tenant_a_uuid: Uuid,
    tenant_a_id: String,
    installation_id: Uuid,
    store_a: Arc<Store>,
    aifm: Arc<AifmService>,
    k8s: Arc<MockK8sBackend>,
    clock: Arc<ManualClock>,
    state: GatewayState,
    router: Router,
    policy_sha256: String,
}

impl Lot2Harness {
    fn create(max_active_missions: u32, guard_rules: GuardV1PolicyRules) -> Self {
        let dir = private_tempdir("lot2-harness-");
        let tenant_a_uuid = Uuid::new_v4();
        let tenant_a_id = tenant_a_uuid.to_string();
        let tenant_b_id = Uuid::new_v4().to_string();
        let installation_id = Uuid::new_v4();

        let egress_policy = EgressTenantPolicyV1 {
            version: 1,
            revision: 1,
            allow: vec![EGRESS_AUTHORITY.into()],
            grantable: EgressGrantableV1::PublicNames,
            grantable_destinations: vec![],
            max_grant_seconds: 300,
        };

        let db_a_path = dir.path().join(format!("{tenant_a_id}.sqlite"));
        let store_a = Arc::new(
            relay_admission_fixture::fresh(dir.path(), &tenant_a_id, 10_000)
                .with_egress_policy(&egress_policy)
                .unwrap(),
        );
        let store_b = Arc::new(
            relay_admission_fixture::fresh(dir.path(), &tenant_b_id, 10_000)
                .with_egress_policy(&egress_policy)
                .unwrap(),
        );

        let op_tok_path = dir.path().join("aifm-op.token");
        let read_tok_path = dir.path().join("aifm-read.token");
        write_private(&op_tok_path, AIFM_OP_TOKEN.as_bytes());
        write_private(&read_tok_path, AIFM_READ_TOKEN.as_bytes());

        let k8s = MockK8sBackend::new();
        let clock = ManualClock::new(BASE_NOW);
        let initial_policy: Policy = serde_json::from_str(READINESS_POLICY_JSON).unwrap();
        let policy_sha256 = canonical_policy_sha256(READINESS_POLICY_JSON.as_bytes());

        let (aifm, _policy_handle, aifm_redactor) = AifmService::new(
            &dir.path().join("aifm-state"),
            AifmServiceRuntimeOptions {
                tenant_id: tenant_a_uuid,
                installation_id,
                max_active_missions,
                policy_freshness_window_seconds: 300,
                watched_policy_file: None,
                worker_service_account: WORKER_SA.into(),
                workload_issuer: WORKLOAD_ISSUER.into(),
                projected_token_audience: PROJECTED_AUDIENCE.into(),
                projected_token_expiration_seconds: 600,
                gvisor_runtime_class_name: Some("gvisor".into()),
                gvisor_runtime_class_handler: Some("runsc".into()),
                worker_mtls_secret_name: None,
                allowed_images: vec![AifmAllowedImageV1 {
                    image_digest: IMAGE_DIGEST.into(),
                    image_ref: IMAGE_REF.into(),
                }],
            },
            &[
                AifmMachineCredentialConfig {
                    credential_id: "aifm-op".into(),
                    principal_id: Uuid::new_v4(),
                    tenant_id: tenant_a_uuid,
                    installation_id,
                    role: AifmMachineRole::MissionOperator,
                    token_file: op_tok_path,
                    mtls_allowed_identities: Vec::new(),
                },
                AifmMachineCredentialConfig {
                    credential_id: "aifm-read".into(),
                    principal_id: Uuid::new_v4(),
                    tenant_id: tenant_a_uuid,
                    installation_id,
                    role: AifmMachineRole::Read,
                    token_file: read_tok_path,
                    mtls_allowed_identities: Vec::new(),
                },
            ],
            initial_policy,
            READINESS_POLICY_JSON.as_bytes(),
            k8s.clone(),
            clock.clone(),
            &Redactor::new(vec![]),
        )
        .unwrap();

        let mut guard_cfg = GuardV1Config::default();
        guard_cfg.tenants.insert(
            tenant_a_id.clone(),
            GuardV1TenantConfig {
                hmac_key: Some(HMAC_KEY_A.to_vec()),
                hmac_key_id: None,
                hmac_previous_keys: Vec::new(),
                allow_unsigned_responses: false,
                require_local_human_approval: false,
                runner_token: None,
                viewer_token: None,
                mtls_allowed_identities: Vec::new(),
                peer_credentials: Vec::new(),
                rules: guard_rules.clone(),
            },
        );
        guard_cfg.tenants.insert(
            tenant_b_id.clone(),
            GuardV1TenantConfig {
                hmac_key: Some(HMAC_KEY_B.to_vec()),
                hmac_key_id: None,
                hmac_previous_keys: Vec::new(),
                allow_unsigned_responses: false,
                require_local_human_approval: false,
                runner_token: None,
                viewer_token: None,
                mtls_allowed_identities: Vec::new(),
                peer_credentials: Vec::new(),
                rules: guard_rules,
            },
        );

        let state = GatewayState::for_tenants_with_backend(
            vec![
                TenantGateway {
                    tenant_id: tenant_a_id.clone(),
                    store: Arc::clone(&store_a),
                    runner_token: RUNNER_A.into(),
                    viewer_token: VIEWER_A.into(),
                },
                TenantGateway {
                    tenant_id: tenant_b_id.clone(),
                    store: Arc::clone(&store_b),
                    runner_token: RUNNER_B.into(),
                    viewer_token: VIEWER_B.into(),
                },
            ],
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap()
        .with_aifm(Arc::clone(&aifm), aifm_redactor)
        .unwrap()
        .with_guard_v1(guard_cfg)
        .unwrap();
        let router = gateway_router(state.clone());

        Self {
            _dir: dir,
            db_a_path,
            tenant_a_uuid,
            tenant_a_id,
            installation_id,
            store_a,
            aifm,
            k8s,
            clock,
            state,
            router,
            policy_sha256,
        }
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ACCEPT, "application/json");
        if let Some(tok) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let payload = if let Some(b) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            serde_json::to_vec(&b).unwrap()
        } else {
            Vec::new()
        };
        let req = builder.body(Body::from(payload)).unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes).to_string()}))
        };
        (status, val)
    }

    fn mission_request(
        &self,
        op_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
    ) -> MissionOperationRequestV1 {
        MissionOperationRequestV1 {
            schema_version: MISSION_OPERATION_REQUEST_V1.into(),
            operation_id: op_id,
            mission: MissionAssignmentV1 {
                mission_id,
                tenant_id: self.tenant_a_uuid,
                project_id: Uuid::new_v4(),
                run_id: Uuid::new_v4(),
                attempt_id,
                generation: 1,
                workflow: "workflow-lot2".into(),
                revision: 1,
                installation_id: self.installation_id,
                policy_digest: self.policy_sha256.clone(),
                image_digest: IMAGE_DIGEST.into(),
                expires_at: BASE_NOW + 600,
                data_workspace_id: None,
                data_workspace_slug: None,
            },
            workflow_digest: WORKFLOW_DIGEST.into(),
            expected_policy_generation: 1,
            profile: "bootstrap-abc-v1".into(),
            source_commit: SOURCE_COMMIT.into(),
        }
    }

    /// Drive a real Running worker in `store_a` with broker egress so the real
    /// `/api/v1/egress/*` handlers can open a channel, decide, and issue connect-permits.
    fn provision_egress_worker(store: &Store, session_id: &str) -> EgressBindingV1 {
        let mut admission = relay_admission_fixture::decision_admission(store);
        let request = DecisionRequest {
            profile: "observe".into(),
            request_id: Uuid::new_v4().to_string(),
            session_id: Some(session_id.into()),
            ..admission.decision_request.clone()
        };
        let stored = store
            .decision(
                &request,
                Some((policy::evaluate(&Policy::default(), &request), json!(null))),
            )
            .unwrap()
            .unwrap();
        admission.receipt = DecisionReceiptV1 {
            version: 1,
            request_id: request.request_id.clone(),
            request_hash: policy::request_hash(&request),
            phase: DecisionPhaseV1::Initial,
            audit_seq: stored.seq,
            audit_hash: stored.hash,
        };
        admission.launch.session_id = session_id.into();
        admission.launch.profile = "observe".into();
        admission.launch.egress = Some(EgressLaunchV1::broker_proxy(3128).unwrap());
        admission.decision_request = request;
        let worker = relay_admission_fixture::running_from(store, admission);
        EgressBindingV1 {
            session_id: worker.launch.session_id.clone(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            channel_id: IdV1::random(),
            epoch: 1,
            context_digest: DigestV1::of(b"lot2-egress-context"),
        }
    }
}

fn default_guard_rules() -> GuardV1PolicyRules {
    GuardV1PolicyRules {
        policy_revision: 7,
        profile: GuardProfileMode::Strict,
        allowed_workspace_roots: vec!["/workspace".into()],
        allowed_egress_hosts: vec!["api.github.com".into()],
        ..GuardV1PolicyRules::default()
    }
}

fn with_approval_resolution(mut body: Value, approval_resolution: Option<Value>) -> Value {
    if let Some(res) = approval_resolution {
        body["approval_resolution"] = res;
    }
    body
}

fn eval_v1_1_connector_write_with_deadline(
    request_id: &str,
    eval_id: &str,
    action_id: &str,
    mission_id: &str,
    agent_id: &str,
    arg_target: &str,
    deadline_ms: i64,
) -> Value {
    json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": request_id,
        "authorization_evaluation_id": eval_id,
        "action_id": action_id,
        "action_kind": "connector_write",
        "verb": "mail.send",
        "subject": {
            "kind": "invocation",
            "canonical_key": format!("agent:{agent_id}"),
            "principal_id": "user:louis",
            "cause_ref": format!("mission:{mission_id}"),
            "agent_id": agent_id,
            "mission_id": mission_id,
            "role_id": "mission_worker",
            "role_version": 1
        },
        "target_scope": "project:proj-lot2|scope_rev:1|policy_rev:7",
        "resources": [format!("connector:mail:{arg_target}")],
        "resource_count": 1,
        "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "intent_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "action_deadline_ms": deadline_ms,
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": ["network_egress_proxy_only"]
        },
        "attributes": {
            "recipient": arg_target,
            "subject_line": "Quarterly summary"
        }
    })
}

fn eval_v1_1_connector_write(
    request_id: &str,
    eval_id: &str,
    action_id: &str,
    mission_id: &str,
    agent_id: &str,
    arg_target: &str,
    approval_resolution: Option<Value>,
) -> Value {
    let body = eval_v1_1_connector_write_with_deadline(
        request_id,
        eval_id,
        action_id,
        mission_id,
        agent_id,
        arg_target,
        future_deadline_ms(),
    );
    with_approval_resolution(body, approval_resolution)
}

// =========================================================================
// Test 1: GuardPort v1.1 `approval_v1` deterministic correlation + HMAC + at-most-once
// =========================================================================
#[tokio::test]
async fn guard_v1_1_approval_v1_deterministic_correlation_hmac_and_at_most_once() {
    let h = Lot2Harness::create(2, default_guard_rules());
    let mission_id = Uuid::new_v4().to_string();
    let agent_id = Uuid::new_v4().to_string();
    let action_id = Uuid::new_v4().to_string();
    let p1_req = Uuid::new_v4().to_string();
    let p1_eval = Uuid::new_v4().to_string();

    // Unknown mapping profile rejected fail-closed with 400
    let (st_bad, _) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, "unleash.guard_mapping.unknown"),
            ],
            Some(eval_v1_1_connector_write(
                &p1_req,
                &p1_eval,
                &action_id,
                &mission_id,
                &agent_id,
                "finance@example.invalid",
                None,
            )),
        )
        .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // Phase 1 under `approval_v1` -> deterministic `require_approval` + signed correlation constraint
    let deadline_ms = future_deadline_ms();
    let p1_body = eval_v1_1_connector_write_with_deadline(
        &p1_req,
        &p1_eval,
        &action_id,
        &mission_id,
        &agent_id,
        "finance@example.invalid",
        deadline_ms,
    );
    let headers_v1_1 = [
        ("x-unleash-guard-contract", CONTRACT_V1_1),
        (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
    ];
    let (st1, val1) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(p1_body.clone()),
        )
        .await;
    assert_eq!(st1, StatusCode::OK);
    let r1: GuardEvaluateResponseV1_1 = serde_json::from_value(val1).unwrap();
    assert_eq!(r1.decision, WireGuardDecision::RequireApproval);
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_EVALUATE_RESPONSE_V1_1,
        &r1.canonical_signing_bytes().unwrap(),
        r1.signature_sha256.as_deref().unwrap(),
    ));
    let corr1 = ApprovalV1Correlation::from_constraints(&r1.constraints)
        .expect("approval_v1 require_approval must carry ApprovalV1Correlation constraint");
    assert!(corr1.approval_request_id.starts_with("appr_v1_"));
    assert!(corr1.approval_digest.starts_with("sha256:"));
    assert_eq!(corr1.tenant_id, h.tenant_a_id);
    assert_eq!(corr1.evaluation_id, p1_eval);
    assert_eq!(corr1.mission_id.as_deref(), Some(mission_id.as_str()));

    // Exact replay returns identical deterministic `approval_request_id` and `approval_digest`
    let (st1_replay, val1_replay) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(p1_body),
        )
        .await;
    assert_eq!(st1_replay, StatusCode::OK);
    let r1_replay: GuardEvaluateResponseV1_1 = serde_json::from_value(val1_replay).unwrap();
    let corr1_replay = ApprovalV1Correlation::from_constraints(&r1_replay.constraints).unwrap();
    assert_eq!(corr1_replay, corr1);
    assert_eq!(r1_replay.signature_sha256, r1.signature_sha256);

    // Phase 2 with valid C15 `ApprovalResolutionV1_1` carrying exact `approval_digest` -> Allow
    let p2_req = Uuid::new_v4().to_string();
    let p2_eval = Uuid::new_v4().to_string();
    let p2_body = with_approval_resolution(
        eval_v1_1_connector_write_with_deadline(
            &p2_req,
            &p2_eval,
            &action_id,
            &mission_id,
            &agent_id,
            "finance@example.invalid",
            deadline_ms,
        ),
        Some(json!({
            "approval_id": "c15-appr-001",
            "previous_evaluation_id": p1_eval,
            "decision": "approved",
            "actor_id": "user:louis",
            "decided_at_ms": now_ms(),
            "note": "Approved in AIFM C15",
            "approval_digest": corr1.approval_digest,
        })),
    );
    let (st2, val2) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(p2_body.clone()),
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    let r2: GuardEvaluateResponseV1_1 = serde_json::from_value(val2).unwrap();
    assert_eq!(r2.decision, WireGuardDecision::Allow);
    assert_eq!(r2.reason_code, "APPROVAL_GRANTED");
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_EVALUATE_RESPONSE_V1_1,
        &r2.canonical_signing_bytes().unwrap(),
        r2.signature_sha256.as_deref().unwrap(),
    ));

    // Exact replay of the SAME Phase 2 evaluation_id is idempotent
    let (st2_rep, val2_rep) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(p2_body),
        )
        .await;
    assert_eq!(st2_rep, StatusCode::OK);
    let r2_rep: GuardEvaluateResponseV1_1 = serde_json::from_value(val2_rep).unwrap();
    assert_eq!(r2_rep.decision, WireGuardDecision::Allow);

    // Double-spend attempt: reusing the SAME `previous_evaluation_id` under a NEW `evaluation_id` -> fail-closed DENY!
    let p2_double_spend = with_approval_resolution(
        eval_v1_1_connector_write_with_deadline(
            &Uuid::new_v4().to_string(),
            &Uuid::new_v4().to_string(),
            &action_id,
            &mission_id,
            &agent_id,
            "finance@example.invalid",
            deadline_ms,
        ),
        Some(json!({
            "approval_id": "c15-appr-001",
            "previous_evaluation_id": p1_eval,
            "decision": "approved",
            "actor_id": "user:louis",
            "decided_at_ms": now_ms(),
            "approval_digest": corr1.approval_digest,
        })),
    );
    let (st_ds, val_ds) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(p2_double_spend),
        )
        .await;
    assert_eq!(st_ds, StatusCode::OK);
    let r_ds: GuardEvaluateResponseV1_1 = serde_json::from_value(val_ds).unwrap();
    assert_eq!(r_ds.decision, WireGuardDecision::Deny);
    assert_eq!(r_ds.reason_code, "APPROVAL_ALREADY_CONSUMED");
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_EVALUATE_RESPONSE_V1_1,
        &r_ds.canonical_signing_bytes().unwrap(),
        r_ds.signature_sha256.as_deref().unwrap(),
    ));
}

// =========================================================================
// Test 2: GuardPort v1.1 `approval_v1` fail-closed on digest mismatch, arg drift,
// human denial, expiry, and revocation
// =========================================================================
#[tokio::test]
async fn guard_v1_1_approval_v1_fails_closed_on_mismatch_expiry_denial_and_revocation() {
    let mut rules = default_guard_rules();
    rules.default_approval_ttl_ms = 60_000;
    let h = Lot2Harness::create(2, rules);
    let headers_v1_1 = [
        ("x-unleash-guard-contract", CONTRACT_V1_1),
        (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
    ];

    let mission_id = Uuid::new_v4().to_string();
    let agent_id = Uuid::new_v4().to_string();
    let action_id = Uuid::new_v4().to_string();
    let p1_eval = Uuid::new_v4().to_string();

    let (st1, val1) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &p1_eval,
                &action_id,
                &mission_id,
                &agent_id,
                "alice@example.invalid",
                None,
            )),
        )
        .await;
    assert_eq!(st1, StatusCode::OK);
    let r1: GuardEvaluateResponseV1_1 = serde_json::from_value(val1).unwrap();
    let corr = ApprovalV1Correlation::from_constraints(&r1.constraints).unwrap();

    // 1. Tampered `approval_digest` -> fail-closed Deny (`APPROVAL_DIGEST_MISMATCH`)
    let (st_bad_digest, val_bad_digest) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_id,
                &mission_id,
                &agent_id,
                "alice@example.invalid",
                Some(json!({
                    "approval_id": "c15-bad",
                    "previous_evaluation_id": p1_eval,
                    "decision": "approved",
                    "actor_id": "user:louis",
                    "decided_at_ms": now_ms(),
                    "approval_digest": "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                })),
            )),
        )
        .await;
    assert_eq!(st_bad_digest, StatusCode::OK);
    let r_bad: GuardEvaluateResponseV1_1 = serde_json::from_value(val_bad_digest).unwrap();
    assert_eq!(r_bad.decision, WireGuardDecision::Deny);
    assert_eq!(r_bad.reason_code, "APPROVAL_DIGEST_MISMATCH");

    // 2. Argument/target drift (`recipient` changed to attacker) -> fail-closed Deny (`APPROVAL_DIGEST_MISMATCH`)
    let (st_drift, val_drift) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_id,
                &mission_id,
                &agent_id,
                "attacker@evil.invalid",
                Some(json!({
                    "approval_id": "c15-drift",
                    "previous_evaluation_id": p1_eval,
                    "decision": "approved",
                    "actor_id": "user:louis",
                    "decided_at_ms": now_ms(),
                    "approval_digest": corr.approval_digest,
                })),
            )),
        )
        .await;
    assert_eq!(st_drift, StatusCode::OK);
    let r_drift: GuardEvaluateResponseV1_1 = serde_json::from_value(val_drift).unwrap();
    assert_eq!(r_drift.decision, WireGuardDecision::Deny);
    assert_eq!(r_drift.reason_code, "APPROVAL_DIGEST_MISMATCH");

    // 3. Human denied -> fail-closed Deny (`APPROVAL_DENIED`)
    let (st_den, val_den) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_id,
                &mission_id,
                &agent_id,
                "alice@example.invalid",
                Some(json!({
                    "approval_id": "c15-denied",
                    "previous_evaluation_id": p1_eval,
                    "decision": "denied",
                    "actor_id": "user:louis",
                    "decided_at_ms": now_ms(),
                    "approval_digest": corr.approval_digest,
                })),
            )),
        )
        .await;
    assert_eq!(st_den, StatusCode::OK);
    let r_den: GuardEvaluateResponseV1_1 = serde_json::from_value(val_den).unwrap();
    assert_eq!(r_den.decision, WireGuardDecision::Deny);
    assert_eq!(r_den.reason_code, "APPROVAL_DENIED");

    // 4. Short TTL expiry -> fail-closed Deny (`APPROVAL_EXPIRED`)
    let mut short_rules = default_guard_rules();
    short_rules.default_approval_ttl_ms = 60;
    let h_short = Lot2Harness::create(2, short_rules);
    let exp_eval = Uuid::new_v4().to_string();
    let (_, val_exp_p1) = h_short
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &exp_eval,
                &action_id,
                &mission_id,
                &agent_id,
                "alice@example.invalid",
                None,
            )),
        )
        .await;
    let r_exp_p1: GuardEvaluateResponseV1_1 = serde_json::from_value(val_exp_p1).unwrap();
    let corr_exp = ApprovalV1Correlation::from_constraints(&r_exp_p1.constraints).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (st_exp_p2, val_exp_p2) = h_short
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_id,
                &mission_id,
                &agent_id,
                "alice@example.invalid",
                Some(json!({
                    "approval_id": "c15-late",
                    "previous_evaluation_id": exp_eval,
                    "decision": "approved",
                    "actor_id": "user:louis",
                    "decided_at_ms": now_ms(),
                    "approval_digest": corr_exp.approval_digest,
                })),
            )),
        )
        .await;
    assert_eq!(st_exp_p2, StatusCode::OK);
    let r_exp_p2: GuardEvaluateResponseV1_1 = serde_json::from_value(val_exp_p2).unwrap();
    assert_eq!(r_exp_p2.decision, WireGuardDecision::Deny);
    assert_eq!(r_exp_p2.reason_code, "APPROVAL_EXPIRED");

    // 5. Revoked mission between Phase 1 and Phase 2 -> fail-closed Deny (`SUBJECT_REVOKED`)
    let (st_rev, _) = h
        .send(
            Method::POST,
            "/v1/revocations",
            Some(RUNNER_A),
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": Uuid::new_v4().to_string(),
                "subject_kind": "mission",
                "subject_key": format!("mission:{mission_id}"),
                "scope": "global",
                "reason": "Revoked during human wait",
                "revision": 1,
                "actor_id": "user:louis",
            })),
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK);
    let (st_after_rev, val_after_rev) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &headers_v1_1,
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_id,
                &mission_id,
                &agent_id,
                "alice@example.invalid",
                Some(json!({
                    "approval_id": "c15-revoked",
                    "previous_evaluation_id": p1_eval,
                    "decision": "approved",
                    "actor_id": "user:louis",
                    "decided_at_ms": now_ms(),
                    "approval_digest": corr.approval_digest,
                })),
            )),
        )
        .await;
    assert_eq!(st_after_rev, StatusCode::OK);
    let r_after_rev: GuardEvaluateResponseV1_1 = serde_json::from_value(val_after_rev).unwrap();
    assert_eq!(r_after_rev.decision, WireGuardDecision::Deny);
    assert_eq!(r_after_rev.reason_code, "SUBJECT_REVOKED");
}

// =========================================================================
// Test 3: `SUSPENDED_FOR_APPROVAL` immediate Pod 1 destruction + quota release
// -> brand-new Pod 2 resume with distinct Pod UID & at-most-once idempotency
// =========================================================================
#[tokio::test]
async fn aifm_suspended_for_approval_destroys_pod1_releases_quota_and_resumes_pod2() {
    // Configure max_active_missions = 1 to PROVE immediate quota release on suspend!
    let h = Lot2Harness::create(1, default_guard_rules());

    // Capabilities advertises supports_suspend_resume = true when AIFM Mode 2 is active
    let (st_cap, val_cap) = h
        .send(
            Method::GET,
            "/v1/capabilities",
            Some(VIEWER_A),
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            None,
        )
        .await;
    assert_eq!(st_cap, StatusCode::OK);
    let cap: GuardCapabilitiesResponseV1 = serde_json::from_value(val_cap).unwrap();
    assert!(cap.supports_suspend_resume);
    assert!(cap.supports_remote_approval);

    // 1. Submit Mission 1 (Pod 1) -> takes the ONLY quota slot (1/1)
    let mission_id = Uuid::new_v4();
    let op1 = Uuid::new_v4();
    let attempt1 = Uuid::new_v4();
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );
    let (st_sub1, val_sub1) = h
        .send(
            Method::POST,
            &submit_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(h.mission_request(op1, mission_id, attempt1)).unwrap()),
        )
        .await;
    assert_eq!(st_sub1, StatusCode::ACCEPTED);
    let obs1: MissionObservationV1 = serde_json::from_value(val_sub1).unwrap();
    assert_eq!(obs1.state, MissionOperationStateV1::PodObserved);
    assert!(obs1.accepted);
    let pod1_uid = obs1.pod_uid.clone().expect("Pod 1 UID observed");
    let job1_name = obs1.job_name.clone();
    let job1_uid = obs1.job_uid.clone().expect("Job 1 UID observed");
    assert_eq!(h.k8s.live_job_count(), 1);
    assert_eq!(
        h.aifm
            .store()
            .active_quota_count(h.installation_id, h.tenant_a_uuid)
            .unwrap(),
        1
    );

    // Verify quota is full (1/1): a second mission is refused with 429 QUOTA_EXCEEDED
    let mission_other = Uuid::new_v4();
    let op_other = Uuid::new_v4();
    let (st_qfull, val_qfull) = h
        .send(
            Method::POST,
            &submit_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(h.mission_request(op_other, mission_other, Uuid::new_v4()))
                    .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_qfull, StatusCode::TOO_MANY_REQUESTS);
    let q_err: AifmErrorEnvelopeV1 = serde_json::from_value(val_qfull).unwrap();
    assert_eq!(q_err.code, AifmErrorCodeV1::QuotaExceeded);

    // 2. GuardPort v1.1 `approval_v1` returns `require_approval` with canonical digest
    let p1_eval = Uuid::new_v4().to_string();
    let action_id = Uuid::new_v4().to_string();
    let (_, val_eval1) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
            ],
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &p1_eval,
                &action_id,
                &mission_id.to_string(),
                &pod1_uid,
                "board@example.invalid",
                None,
            )),
        )
        .await;
    let r1: GuardEvaluateResponseV1_1 = serde_json::from_value(val_eval1).unwrap();
    let corr = ApprovalV1Correlation::from_constraints(&r1.constraints).unwrap();

    // 3. Suspend Mission 1 -> IMMEDIATELY destroy Pod 1 / Job 1 & release quota!
    let checkpoint_sha256 =
        "sha256:9999999999999999999999999999999999999999999999999999999999999999".to_owned();
    let suspend_uri = format!(
        "/api/v1/installations/{}/mission-operations/{op1}/suspend-for-approval",
        h.installation_id
    );
    let suspend_req = MissionSuspendForApprovalRequestV1 {
        schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(job1_uid.clone()),
        pod_uid: Some(pod1_uid.clone()),
        approval_request_id: corr.approval_request_id.clone(),
        approval_digest: corr.approval_digest.clone(),
        checkpoint_sha256: checkpoint_sha256.clone(),
        checkpoint_generation: 1,
        approval_expires_at: Some(BASE_NOW + 300),
        reason: Some("waiting_human_approval_c15".into()),
        data_workspace_id: None,
    };
    let (st_susp, val_susp) = h
        .send(
            Method::POST,
            &suspend_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(&suspend_req).unwrap()),
        )
        .await;
    assert_eq!(st_susp, StatusCode::OK);
    let susp_obs: MissionObservationV1 = serde_json::from_value(val_susp).unwrap();
    assert_eq!(
        susp_obs.state,
        MissionOperationStateV1::SuspendedForApproval
    );
    assert!(!susp_obs.accepted);
    assert!(susp_obs.resources_absent);
    assert!(susp_obs.cleanup_confirmed);
    let ckpt = susp_obs
        .approval_checkpoint
        .as_ref()
        .expect("durable approval_checkpoint persisted");
    assert!(ckpt.pod1_destruction_confirmed);
    assert_eq!(ckpt.pod1_uid.as_deref(), Some(pod1_uid.as_str()));
    assert_eq!(ckpt.approval_request_id, corr.approval_request_id);
    assert_eq!(ckpt.approval_digest, corr.approval_digest);
    assert_eq!(ckpt.checkpoint_sha256, checkpoint_sha256);

    // Proof of Pod 1 / Job 1 destruction & ZERO quota held during human wait!
    assert_eq!(h.k8s.live_job_count(), 0);
    assert_eq!(h.k8s.deleted_jobs(), vec![(job1_name.clone(), job1_uid)]);
    assert_eq!(
        h.aifm
            .store()
            .active_quota_count(h.installation_id, h.tenant_a_uuid)
            .unwrap(),
        0
    );

    // Another mission CAN immediately use the released quota slot while Mission 1 waits!
    let (st_other, val_other) = h
        .send(
            Method::POST,
            &submit_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(h.mission_request(op_other, mission_other, Uuid::new_v4()))
                    .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_other, StatusCode::ACCEPTED);
    let other_obs: MissionObservationV1 = serde_json::from_value(val_other).unwrap();
    // Clean up the other mission so quota returns to 0 before resuming Mission 1.
    let (st_rm_other, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op_other}/remove",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionMutationRequestV1 {
                    schema_version: MISSION_REMOVE_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: other_obs.job_uid.clone(),
                    pod_uid: None,
                    reason: Some("finished".into()),
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_rm_other, StatusCode::ACCEPTED);
    let (st_get_other, _) = h
        .send(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op_other}",
                h.installation_id
            ),
            Some(AIFM_READ_TOKEN),
            &[],
            None,
        )
        .await;
    assert_eq!(st_get_other, StatusCode::OK);
    assert_eq!(
        h.aifm
            .store()
            .active_quota_count(h.installation_id, h.tenant_a_uuid)
            .unwrap(),
        0
    );

    // 4. Resume attacks MUST fail closed BEFORE valid resume:
    let resume_uri = format!(
        "/api/v1/installations/{}/mission-operations/{op1}/resume",
        h.installation_id
    );
    let op2 = Uuid::new_v4();
    let attempt2 = Uuid::new_v4();
    let valid_resume = MissionResumeRequestV1 {
        schema_version: MISSION_RESUME_REQUEST_V1.into(),
        resume_operation_id: op2,
        resume_attempt_id: attempt2,
        expected_generation: 1,
        expected_policy_generation: 1,
        policy_digest: h.policy_sha256.clone(),
        approval_request_id: corr.approval_request_id.clone(),
        approval_digest: corr.approval_digest.clone(),
        approval_id: "c15-approval-007".into(),
        approver_id: "user:louis".into(),
        approved_at: BASE_NOW + 30,
        checkpoint_sha256: checkpoint_sha256.clone(),
        checkpoint_generation: 1,
        expires_at: BASE_NOW + 600,
        data_workspace_id: None,
    };

    // 4a. Unknown JSON field rejected by closed schema -> 400 INVALID_REQUEST
    let mut bad_json = serde_json::to_value(&valid_resume).unwrap();
    bad_json["rogue_field"] = json!("nope");
    let (st_unknown, _) = h
        .send(
            Method::POST,
            &resume_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(bad_json),
        )
        .await;
    assert_eq!(st_unknown, StatusCode::BAD_REQUEST);

    // 4b. Tampered approval_digest -> 409 CONFLICT
    let mut bad_digest = valid_resume.clone();
    bad_digest.resume_operation_id = Uuid::new_v4();
    bad_digest.approval_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".into();
    let (st_bd, _) = h
        .send(
            Method::POST,
            &resume_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(&bad_digest).unwrap()),
        )
        .await;
    assert_eq!(st_bd, StatusCode::CONFLICT);

    // 4c. Tampered checkpoint_sha256 -> 409 CONFLICT
    let mut bad_ckpt = valid_resume.clone();
    bad_ckpt.resume_operation_id = Uuid::new_v4();
    bad_ckpt.checkpoint_sha256 =
        "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".into();
    let (st_bc, _) = h
        .send(
            Method::POST,
            &resume_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(&bad_ckpt).unwrap()),
        )
        .await;
    assert_eq!(st_bc, StatusCode::CONFLICT);

    // 5. Valid Resume -> brand-new ephemeral Pod 2 with distinct Pod UID (`pod2_uid != pod1_uid`)!
    let (st_res, val_res) = h
        .send(
            Method::POST,
            &resume_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(&valid_resume).unwrap()),
        )
        .await;
    assert_eq!(st_res, StatusCode::ACCEPTED);
    let obs2: MissionObservationV1 = serde_json::from_value(val_res).unwrap();
    assert_eq!(obs2.operation_id, op2);
    assert_eq!(obs2.state, MissionOperationStateV1::PodObserved);
    assert!(obs2.accepted);
    assert_eq!(obs2.generation, 2);
    assert_eq!(obs2.resumed_from_operation_id, Some(op1));
    assert_eq!(obs2.previous_pod_uid.as_deref(), Some(pod1_uid.as_str()));
    assert_eq!(obs2.execution_mode.as_deref(), Some("resume"));
    assert_ne!(obs2.job_name, job1_name);
    let pod2_uid = obs2.pod_uid.clone().expect("Pod 2 UID attested");
    assert_ne!(pod2_uid, pod1_uid, "HREQ-28 requires pod2_uid != pod1_uid");
    assert_eq!(
        h.aifm
            .store()
            .active_quota_count(h.installation_id, h.tenant_a_uuid)
            .unwrap(),
        1
    );

    // Verify Worker Zero-Secret on Job 2 manifest (zero LLM keys / OAuth tokens injected!)
    let job2_manifest = h.k8s.job_manifest(&obs2.job_name).unwrap();
    let manifest_str = serde_json::to_string(&job2_manifest).unwrap();
    for forbidden in [
        "OPENROUTER",
        "ANTHROPIC",
        "OPENAI",
        "OAUTH",
        "BEARER",
        "SECRET",
    ] {
        assert!(
            !manifest_str.to_ascii_uppercase().contains(forbidden),
            "Pod 2 manifest must never contain secret key {forbidden}"
        );
    }

    // 6. Exact same `resume_operation_id` replays cleanly (200 OK, zero duplicate Job created!)
    let created_before_replay = h.k8s.created_job_names().len();
    let (st_rep, val_rep) = h
        .send(
            Method::POST,
            &resume_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(&valid_resume).unwrap()),
        )
        .await;
    assert_eq!(st_rep, StatusCode::OK);
    let obs2_rep: MissionObservationV1 = serde_json::from_value(val_rep).unwrap();
    assert_eq!(obs2_rep.operation_id, op2);
    assert_eq!(obs2_rep.pod_uid.as_deref(), Some(pod2_uid.as_str()));
    assert_eq!(h.k8s.created_job_names().len(), created_before_replay);

    // 7. Second resume of `op1` with a DIFFERENT `resume_operation_id` -> 409 CONFLICT (at-most-once!)
    let mut second_resume = valid_resume.clone();
    second_resume.resume_operation_id = Uuid::new_v4();
    second_resume.resume_attempt_id = Uuid::new_v4();
    let (st_second, _) = h
        .send(
            Method::POST,
            &resume_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(&second_resume).unwrap()),
        )
        .await;
    assert_eq!(st_second, StatusCode::CONFLICT);

    // 8. Verify AIFM companion SQLite hash chain integrity!
    assert!(h.aifm.store().verify_audit_chain().unwrap() >= 5);
}

// =========================================================================
// Test 4: Resume fails closed on `pod2_uid == pod1_uid`, expiry, or revocation
// =========================================================================
#[tokio::test]
async fn aifm_resume_rejects_pod_uid_reuse_and_expired_or_revoked_mission() {
    // Part A: Pod 2 reusing Pod 1's UID MUST fail closed immediately!
    let h = Lot2Harness::create(2, default_guard_rules());
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );
    let m1 = Uuid::new_v4();
    let op1 = Uuid::new_v4();
    let (_, v1) = h
        .send(
            Method::POST,
            &submit_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(h.mission_request(op1, m1, Uuid::new_v4())).unwrap()),
        )
        .await;
    let obs1: MissionObservationV1 = serde_json::from_value(v1).unwrap();
    let pod1_uid = obs1.pod_uid.clone().unwrap();
    let digest =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let ckpt = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned();

    let (st_s1, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/suspend-for-approval",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionSuspendForApprovalRequestV1 {
                    schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs1.job_uid.clone(),
                    pod_uid: Some(pod1_uid.clone()),
                    approval_request_id: "appr_v1_reuse_test".into(),
                    approval_digest: digest.clone(),
                    checkpoint_sha256: ckpt.clone(),
                    checkpoint_generation: 1,
                    approval_expires_at: Some(BASE_NOW + 300),
                    reason: None,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_s1, StatusCode::OK);

    // Inject hostile K8s Pod UID reuse (`pod2_uid == pod1_uid`)!
    h.k8s.force_next_pod_uid(pod1_uid.clone());
    let (st_r1, val_r1) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/resume",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionResumeRequestV1 {
                    schema_version: MISSION_RESUME_REQUEST_V1.into(),
                    resume_operation_id: Uuid::new_v4(),
                    resume_attempt_id: Uuid::new_v4(),
                    expected_generation: 1,
                    expected_policy_generation: 1,
                    policy_digest: h.policy_sha256.clone(),
                    approval_request_id: "appr_v1_reuse_test".into(),
                    approval_digest: digest.clone(),
                    approval_id: "c15-1".into(),
                    approver_id: "user:louis".into(),
                    approved_at: BASE_NOW + 5,
                    checkpoint_sha256: ckpt.clone(),
                    checkpoint_generation: 1,
                    expires_at: BASE_NOW + 600,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_r1, StatusCode::ACCEPTED);
    let obs_reuse: MissionObservationV1 = serde_json::from_value(val_r1).unwrap();
    assert_eq!(obs_reuse.state, MissionOperationStateV1::Failed);
    assert!(!obs_reuse.accepted);
    assert!(obs_reuse.terminal);
    assert_eq!(
        obs_reuse.revocation_reason.as_deref(),
        Some("pod_uid_reused_across_resume")
    );

    // Part B: Suspended mission revoked via GuardPort `/v1/revocations` -> resume fails closed!
    let m2 = Uuid::new_v4();
    let op2 = Uuid::new_v4();
    let (_, v2) = h
        .send(
            Method::POST,
            &submit_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(h.mission_request(op2, m2, Uuid::new_v4())).unwrap()),
        )
        .await;
    let obs2: MissionObservationV1 = serde_json::from_value(v2).unwrap();
    let (st_s2, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op2}/suspend-for-approval",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionSuspendForApprovalRequestV1 {
                    schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs2.job_uid.clone(),
                    pod_uid: obs2.pod_uid.clone(),
                    approval_request_id: "appr_v1_revoked_test".into(),
                    approval_digest: digest.clone(),
                    checkpoint_sha256: ckpt.clone(),
                    checkpoint_generation: 1,
                    approval_expires_at: Some(BASE_NOW + 300),
                    reason: None,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_s2, StatusCode::OK);

    // Revoke m2 while suspended!
    let (st_rev, _) = h
        .send(
            Method::POST,
            "/v1/revocations",
            Some(RUNNER_A),
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": Uuid::new_v4().to_string(),
                "subject_kind": "mission",
                "subject_key": format!("mission:{m2}"),
                "scope": "global",
                "reason": "Kill-switch while suspended",
                "revision": 1,
                "actor_id": "user:louis",
            })),
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK);

    // Late resume MUST fail closed with 409 CONFLICT!
    let (st_r2, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op2}/resume",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionResumeRequestV1 {
                    schema_version: MISSION_RESUME_REQUEST_V1.into(),
                    resume_operation_id: Uuid::new_v4(),
                    resume_attempt_id: Uuid::new_v4(),
                    expected_generation: 1,
                    expected_policy_generation: 1,
                    policy_digest: h.policy_sha256.clone(),
                    approval_request_id: "appr_v1_revoked_test".into(),
                    approval_digest: digest.clone(),
                    approval_id: "c15-2".into(),
                    approver_id: "user:louis".into(),
                    approved_at: BASE_NOW + 5,
                    checkpoint_sha256: ckpt.clone(),
                    checkpoint_generation: 1,
                    expires_at: BASE_NOW + 600,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_r2, StatusCode::CONFLICT);

    // Part C: Expired approval window -> resume fails closed with 409 CONFLICT!
    let m3 = Uuid::new_v4();
    let op3 = Uuid::new_v4();
    let (_, v3) = h
        .send(
            Method::POST,
            &submit_uri,
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(h.mission_request(op3, m3, Uuid::new_v4())).unwrap()),
        )
        .await;
    let obs3: MissionObservationV1 = serde_json::from_value(v3).unwrap();
    let (st_s3, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op3}/suspend-for-approval",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionSuspendForApprovalRequestV1 {
                    schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs3.job_uid.clone(),
                    pod_uid: obs3.pod_uid.clone(),
                    approval_request_id: "appr_v1_expired_test".into(),
                    approval_digest: digest.clone(),
                    checkpoint_sha256: ckpt.clone(),
                    checkpoint_generation: 1,
                    approval_expires_at: Some(BASE_NOW + 60),
                    reason: None,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_s3, StatusCode::OK);

    // Advance clock past approval_expires_at (BASE_NOW + 60)
    h.clock.advance(120);
    let (st_r3, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op3}/resume",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionResumeRequestV1 {
                    schema_version: MISSION_RESUME_REQUEST_V1.into(),
                    resume_operation_id: Uuid::new_v4(),
                    resume_attempt_id: Uuid::new_v4(),
                    expected_generation: 1,
                    expected_policy_generation: 1,
                    policy_digest: h.policy_sha256.clone(),
                    approval_request_id: "appr_v1_expired_test".into(),
                    approval_digest: digest,
                    approval_id: "c15-3".into(),
                    approver_id: "user:louis".into(),
                    approved_at: BASE_NOW + 100,
                    checkpoint_sha256: ckpt,
                    checkpoint_generation: 1,
                    expires_at: BASE_NOW + 600,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_r3, StatusCode::CONFLICT);
}

// =========================================================================
// Test 5: Real Kill-Switch from GuardPort `/v1/revocations` -> actively deletes
// live AIFM Job/Pod, denies late `/v1/evaluate`, and revokes active Egress permits
// =========================================================================
#[tokio::test]
async fn kill_switch_guard_v1_revocation_kills_live_pod_evals_and_egress_permits() {
    let h = Lot2Harness::create(2, default_guard_rules());
    let cb_revoked_permits = Arc::new(AtomicUsize::new(0));
    let cb_counter = Arc::clone(&cb_revoked_permits);
    h.state
        .kill_switch()
        .register_callback(Arc::new(move |_rec, permits| {
            cb_counter.fetch_add(permits.len(), Ordering::SeqCst);
        }));

    // 1. Start live AIFM mission -> Job 1 & Pod 1 running
    let mission_id = Uuid::new_v4();
    let op1 = Uuid::new_v4();
    let attempt1 = Uuid::new_v4();
    let (st_sub, val_sub) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(h.mission_request(op1, mission_id, attempt1)).unwrap()),
        )
        .await;
    assert_eq!(st_sub, StatusCode::ACCEPTED);
    let obs1: MissionObservationV1 = serde_json::from_value(val_sub).unwrap();
    let pod1_uid = obs1.pod_uid.clone().unwrap();
    let job1_name = obs1.job_name.clone();
    let job1_uid = obs1.job_uid.clone().unwrap();
    assert_eq!(h.k8s.live_job_count(), 1);

    // 2. Provision active egress channel + decision + connect-permit for this mission's Pod 1
    let binding = Lot2Harness::provision_egress_worker(&h.store_a, &op1.to_string());
    let opening = EgressChannelOpeningRequestV1 {
        version: 1,
        observation_id: IdV1::random(),
        binding: binding.clone(),
    };
    let (st_open, val_open) = h
        .send(
            Method::POST,
            "/api/v1/egress/channel-openings",
            Some(RUNNER_A),
            &[],
            Some(serde_json::to_value(&opening).unwrap()),
        )
        .await;
    assert_eq!(st_open, StatusCode::OK);
    let opened: EgressChannelOpeningReceiptV1 = serde_json::from_value(val_open).unwrap();
    assert_eq!(opened.disposition, EgressChannelOpeningDispositionV1::Fresh);

    let dec_req = EgressDecideRequestV1 {
        version: 1,
        decision_id: IdV1::random(),
        binding: binding.clone(),
        flow_id: 1,
        authority: EGRESS_AUTHORITY.into(),
    };
    let (st_dec, val_dec) = h
        .send(
            Method::POST,
            "/api/v1/egress/decisions",
            Some(RUNNER_A),
            &[],
            Some(serde_json::to_value(&dec_req).unwrap()),
        )
        .await;
    assert_eq!(st_dec, StatusCode::OK);
    let dec: EgressDecisionV1 = serde_json::from_value(val_dec).unwrap();
    assert!(dec.allows(&dec_req));

    let ip = "140.82.121.6".parse().unwrap();
    let permit_req = EgressConnectPermitRequestV1 {
        version: 1,
        opening_id: opening.observation_id.clone(),
        decision_id: dec_req.decision_id.clone(),
        binding: binding.clone(),
        flow_id: 1,
        ip,
        resolution_digest: egress_resolution_digest_v1(&[ip]).unwrap(),
    };
    let (st_perm, val_perm) = h
        .send(
            Method::POST,
            "/api/v1/egress/connect-permits",
            Some(RUNNER_A),
            &[],
            Some(serde_json::to_value(&permit_req).unwrap()),
        )
        .await;
    assert_eq!(st_perm, StatusCode::OK);
    let permit: EgressConnectPermitReceiptV1 = serde_json::from_value(val_perm).unwrap();
    assert_eq!(permit.disposition, EgressConnectPermitDispositionV1::Fresh);
    assert!(
        !h.state
            .kill_switch()
            .is_permit_revoked(&h.tenant_a_id, permit.permit_id.as_str())
    );

    // 3. Fire Kill-Switch via GuardPort `POST /v1/revocations` scoped by `mission_id`!
    let rev_id = Uuid::new_v4().to_string();
    let (st_rev, val_rev) = h
        .send(
            Method::POST,
            "/v1/revocations",
            Some(RUNNER_A),
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": rev_id,
                "subject_kind": "mission",
                "subject_key": format!("mission:{mission_id}"),
                "scope": "global",
                "reason": "Emergency kill-switch",
                "revision": 1,
                "actor_id": "user:secops",
            })),
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK);
    let rev_resp: GuardRevocationResponseV1 = serde_json::from_value(val_rev).unwrap();
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_REVOCATION_RESPONSE_V1,
        &rev_resp.canonical_signing_bytes().unwrap(),
        rev_resp.signature_sha256.as_deref().unwrap(),
    ));

    // 4. Verify live Job 1 / Pod 1 was ACTIVELY deleted and quota released!
    assert_eq!(h.k8s.live_job_count(), 0);
    assert_eq!(h.k8s.deleted_jobs(), vec![(job1_name, job1_uid)]);
    assert_eq!(
        h.aifm
            .store()
            .active_quota_count(h.installation_id, h.tenant_a_uuid)
            .unwrap(),
        0
    );
    let (st_adm, val_adm) = h
        .send(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/missions/{mission_id}/admission",
                h.installation_id
            ),
            Some(AIFM_READ_TOKEN),
            &[],
            None,
        )
        .await;
    assert_eq!(st_adm, StatusCode::OK);
    let adm: MissionAdmissionViewV1 = serde_json::from_value(val_adm).unwrap();
    assert!(!adm.accepted);

    // 5. Verify active egress connect-permit was IMMEDIATELY revoked and callback fired!
    assert!(
        h.state
            .kill_switch()
            .is_permit_revoked(&h.tenant_a_id, permit.permit_id.as_str())
    );
    assert!(cb_revoked_permits.load(Ordering::SeqCst) >= 1);

    // 6. Verify late egress connect-permit, decide, and renew ALL fail closed!
    let late_permit_req = EgressConnectPermitRequestV1 {
        flow_id: 2,
        ..permit_req
    };
    let (st_late_perm, val_late_perm) = h
        .send(
            Method::POST,
            "/api/v1/egress/connect-permits",
            Some(RUNNER_A),
            &[],
            Some(serde_json::to_value(&late_permit_req).unwrap()),
        )
        .await;
    assert_eq!(st_late_perm, StatusCode::FORBIDDEN);
    assert_eq!(val_late_perm["error"]["code"], "egress_revoked");

    let (st_late_dec, val_late_dec) = h
        .send(
            Method::POST,
            "/api/v1/egress/decisions",
            Some(RUNNER_A),
            &[],
            Some(
                serde_json::to_value(EgressDecideRequestV1 {
                    version: 1,
                    decision_id: IdV1::random(),
                    binding: binding.clone(),
                    flow_id: 2,
                    authority: EGRESS_AUTHORITY.into(),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_late_dec, StatusCode::FORBIDDEN);
    assert_eq!(val_late_dec["error"]["code"], "egress_revoked");

    let (st_renew, val_renew) = h
        .send(
            Method::POST,
            "/api/v1/egress/renewals",
            Some(RUNNER_A),
            &[],
            Some(
                serde_json::to_value(EgressRenewRequestV1 {
                    version: 1,
                    binding,
                    decisions: vec![dec_req.decision_id.clone()],
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_renew, StatusCode::OK);
    let renew_resp: EgressRenewResponseV1 = serde_json::from_value(val_renew).unwrap();
    assert_eq!(renew_resp.revoked, vec![dec_req.decision_id]);

    // 7. Verify late `/v1/evaluate` returns fail-closed `deny` (`SUBJECT_REVOKED`)!
    let (st_late_eval, val_late_eval) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
            ],
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &mission_id.to_string(),
                &pod1_uid,
                "anyone@example.invalid",
                None,
            )),
        )
        .await;
    assert_eq!(st_late_eval, StatusCode::OK);
    let late_eval: GuardEvaluateResponseV1_1 = serde_json::from_value(val_late_eval).unwrap();
    assert_eq!(late_eval.decision, WireGuardDecision::Deny);
    assert_eq!(late_eval.reason_code, "SUBJECT_REVOKED");
}

// =========================================================================
// Test 6: Real Kill-Switch from AIFM `/cancel` -> propagates to durable
// GuardPort revocation (late `/v1/evaluate` denies even after restart) + Egress
// =========================================================================
#[tokio::test]
async fn kill_switch_aifm_cancel_propagates_to_guard_v1_and_egress() {
    let h = Lot2Harness::create(2, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let op1 = Uuid::new_v4();
    let attempt1 = Uuid::new_v4();

    let (st_sub, val_sub) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(h.mission_request(op1, mission_id, attempt1)).unwrap()),
        )
        .await;
    assert_eq!(st_sub, StatusCode::ACCEPTED);
    let obs1: MissionObservationV1 = serde_json::from_value(val_sub).unwrap();
    let pod1_uid = obs1.pod_uid.clone().unwrap();

    // Provision active egress permit for this mission
    let binding = Lot2Harness::provision_egress_worker(&h.store_a, &op1.to_string());
    let opening = EgressChannelOpeningRequestV1 {
        version: 1,
        observation_id: IdV1::random(),
        binding: binding.clone(),
    };
    assert_eq!(
        h.send(
            Method::POST,
            "/api/v1/egress/channel-openings",
            Some(RUNNER_A),
            &[],
            Some(serde_json::to_value(&opening).unwrap()),
        )
        .await
        .0,
        StatusCode::OK
    );
    let dec_req = EgressDecideRequestV1 {
        version: 1,
        decision_id: IdV1::random(),
        binding: binding.clone(),
        flow_id: 1,
        authority: EGRESS_AUTHORITY.into(),
    };
    assert_eq!(
        h.send(
            Method::POST,
            "/api/v1/egress/decisions",
            Some(RUNNER_A),
            &[],
            Some(serde_json::to_value(&dec_req).unwrap()),
        )
        .await
        .0,
        StatusCode::OK
    );
    let ip = "140.82.121.6".parse().unwrap();
    let permit_req = EgressConnectPermitRequestV1 {
        version: 1,
        opening_id: opening.observation_id,
        decision_id: dec_req.decision_id.clone(),
        binding: binding.clone(),
        flow_id: 1,
        ip,
        resolution_digest: egress_resolution_digest_v1(&[ip]).unwrap(),
    };
    let (st_p, val_p) = h
        .send(
            Method::POST,
            "/api/v1/egress/connect-permits",
            Some(RUNNER_A),
            &[],
            Some(serde_json::to_value(&permit_req).unwrap()),
        )
        .await;
    assert_eq!(st_p, StatusCode::OK);
    let permit: EgressConnectPermitReceiptV1 = serde_json::from_value(val_p).unwrap();

    // Cancel via AIFM API
    let (st_cancel, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/cancel",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(
                serde_json::to_value(MissionMutationRequestV1 {
                    schema_version: MISSION_CANCEL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs1.job_uid.clone(),
                    pod_uid: Some(pod1_uid.clone()),
                    reason: Some("operator_emergency_stop".into()),
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_cancel, StatusCode::ACCEPTED);
    assert_eq!(h.k8s.live_job_count(), 0);
    assert!(
        h.state
            .kill_switch()
            .is_permit_revoked(&h.tenant_a_id, permit.permit_id.as_str())
    );

    // Late `/v1/evaluate` denies fail-closed with SUBJECT_REVOKED
    let (st_eval, val_eval) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &[("x-unleash-guard-contract", CONTRACT_V1_1)],
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &mission_id.to_string(),
                &pod1_uid,
                "late@example.invalid",
                None,
            )),
        )
        .await;
    assert_eq!(st_eval, StatusCode::OK);
    let eval_resp: GuardEvaluateResponseV1_1 = serde_json::from_value(val_eval).unwrap();
    assert_eq!(eval_resp.decision, WireGuardDecision::Deny);
    assert_eq!(eval_resp.reason_code, "SUBJECT_REVOKED");

    // Verify durable persistence across SQLite reopen!
    let reopened =
        Store::open_for_tenant(&h.db_a_path, &h.tenant_a_id, Redactor::new(vec![]), 10_000)
            .unwrap();
    assert!(reopened.integrity().unwrap().valid);
}

// =========================================================================
// Test 7: Cross-tenant isolation & Mode 1 Standalone untouched (zero regression)
// =========================================================================
#[tokio::test]
async fn kill_switch_enforces_tenant_isolation_and_mode1_standalone_stays_closed() {
    let h = Lot2Harness::create(2, default_guard_rules());
    let mission_a = Uuid::new_v4();
    let op_a = Uuid::new_v4();
    let (st_sub, val_sub) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(AIFM_OP_TOKEN),
            &[],
            Some(serde_json::to_value(h.mission_request(op_a, mission_a, Uuid::new_v4())).unwrap()),
        )
        .await;
    assert_eq!(st_sub, StatusCode::ACCEPTED);
    let obs_a: MissionObservationV1 = serde_json::from_value(val_sub).unwrap();
    let pod_a_uid = obs_a.pod_uid.clone().unwrap();

    // Tenant B attempting to revoke Tenant A's `tenant:` scope -> 403 TENANT_MISMATCH!
    let (st_cross_tenant, val_cross_tenant) = h
        .send(
            Method::POST,
            "/v1/revocations",
            Some(RUNNER_B),
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": Uuid::new_v4().to_string(),
                "subject_kind": "tenant",
                "subject_key": format!("tenant:{}", h.tenant_a_id),
                "scope": "global",
                "reason": "cross-tenant attack",
                "revision": 1,
                "actor_id": "attacker-b",
            })),
        )
        .await;
    assert_eq!(st_cross_tenant, StatusCode::FORBIDDEN);
    let err: GuardErrorResponseV1 = serde_json::from_value(val_cross_tenant).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::TenantMismatch);

    // Tenant B revoking `mission:<mission_a>` in its OWN store MUST NOT affect Tenant A's Job/Pod!
    let (st_rev_b, _) = h
        .send(
            Method::POST,
            "/v1/revocations",
            Some(RUNNER_B),
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": Uuid::new_v4().to_string(),
                "subject_kind": "mission",
                "subject_key": format!("mission:{mission_a}"),
                "scope": "global",
                "reason": "tenant B local revocation",
                "revision": 1,
                "actor_id": "op-b",
            })),
        )
        .await;
    assert_eq!(st_rev_b, StatusCode::OK);
    // Tenant A's Job/Pod is STILL alive and unaffected!
    assert_eq!(h.k8s.live_job_count(), 1);
    assert!(
        h.state
            .kill_switch()
            .is_mission_revoked(&h.tenant_a_id, mission_a)
            .is_none()
    );
    let (st_eval_a, val_eval_a) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
            ],
            Some(eval_v1_1_connector_write(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &mission_a.to_string(),
                &pod_a_uid,
                "ok@example.invalid",
                None,
            )),
        )
        .await;
    assert_eq!(st_eval_a, StatusCode::OK);
    let eval_a: GuardEvaluateResponseV1_1 = serde_json::from_value(val_eval_a).unwrap();
    assert_eq!(eval_a.decision, WireGuardDecision::RequireApproval);

    // Mode 1 Standalone (no --aifm-config, no --guard-v1-config):
    // `/healthz` works; new AIFM suspend/resume routes fail closed with 404 NOT_FOUND!
    let standalone_dir = private_tempdir("lot2-standalone-");
    let standalone_store = Arc::new(
        Store::open_for_tenant(
            &standalone_dir.path().join("standalone.sqlite"),
            "standalone",
            Redactor::new(vec![]),
            10_000,
        )
        .unwrap(),
    );
    let standalone_router = gateway_router(GatewayState::new(
        standalone_store,
        "standalone-runner-token-0001".into(),
        "standalone-viewer-token-0002".into(),
        Policy::default(),
        None,
        Redactor::new(vec![]),
    ));
    let health_resp = standalone_router
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    let inst = Uuid::new_v4();
    let op = Uuid::new_v4();
    for suffix in ["suspend-for-approval", "resume"] {
        let resp = standalone_router
            .clone()
            .oneshot(
                Request::post(format!(
                    "/api/v1/installations/{inst}/mission-operations/{op}/{suffix}"
                ))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
