//! Group 3 Codex Astra 6.3 (Mandat 69) blocking plan witnesses on `ai-guard`:
//! - `ASTRA-006`: Warm-pool `AttemptBindingV1.data_workspace_id` + `X-AIGuard-Data-Workspace-Id`,
//!   mandatory `require_data_workspace` enforcement (HTTP 400, zero quota consumed), SQLite reopen
//!   persistence, scoped kill-switch terminating B without touching D, divergent replay 409.
//! - `ASTRA-008`: Transactional `MissionCreatePhaseV1` arbitration (2-`Notify` deterministic barrier
//!   on real reopened SQLite DB): kill-switch during in-flight CREATE retains quota & pending queue
//!   through transient delete failure + restart + lingering Pod until confirmed absence, abort
//!   before send (`create_calls == 0`), definitive 4xx release, lost-response rediscovery without
//!   duplicate CREATE, crash in `InFlight`, and sibling workspace D untouched.
//! - `ASTRA-125`: Durable `--state-dir` warm-pool reopen occupancy deduplication against live
//!   cluster inventory (`min_ready = max_ready = 1`, zero over-creation, preserves M56 empty virgin
//!   queue on reopen, terminating Pod holds slot until confirmed absent, replay idempotent).
//! - `ASTRA-013 / ASTRA-171 / ASTRA-181`: Server-side `ai-guard` contracts locked by active tests
//!   (installation scope 403, pre-effect persistent-workspace HTTP 400 `INVALID_REQUEST`
//!   `retryable=false` with zero DB row, attested `NOT_FOUND` v1 envelope + honest `volume_removed`).

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmMachineCredentialConfig, AifmMachineIdentity,
        AifmMachineRole, AifmService, AifmServiceRuntimeOptions, AifmStore, AttemptBindingV1,
        CloudMissionKindV1, DataWorkspacePolicyConfigV1, MissionCreatePhaseV1,
        MissionOperationStateV1, PersistentWorkspaceBackend, PersistentWorkspaceBackendError,
        PersistentWorkspaceRecordV1, PodResourceAllocationV1, PodUidV1, VirginNetworkModeV1,
        VirginPodCandidateV1, WarmPodStateV1, WarmPoolConfigV1, WarmPoolManager,
        warm_pool_controller::{
            ObservedClusterPodV1, WARM_POOL_CONTROLLER_SCHEMA_V1, WarmPoolControllerConfigV1,
            reconcile_warm_pool_once_with_inventory,
        },
    },
    api::{GatewayState, TenantGateway, gateway_router},
    audit::Store,
    policy::{Policy, canonical_policy_sha256},
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, KubernetesError, KubernetesJobError,
        MissionResourceProfileV1, MissionRuntimeBackend, ObservedJob, ObservedJobPod,
        RuntimeClassObservation,
    },
};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
    },
};
use tempfile::TempDir;
use tokio::sync::Notify;
use tower::ServiceExt;
use uuid::Uuid;

const BASE_NOW: i64 = 1_765_800_000;
const OP_TOKEN: &str = "astra-g3-op-token-00000000000000000000000000000000";
const READ_TOKEN: &str = "astra-g3-read-token-000000000000000000000000000000";
const RUNNER_TOKEN: &str = "astra-g3-runner-00000000000000000000000000000000";
const VIEWER_TOKEN: &str = "astra-g3-viewer-00000000000000000000000000000000";
const WORKER_SA: &str = "ai-guard-worker";
const WORKLOAD_ISSUER: &str = "https://kubernetes.default.svc.cluster.local";
const PROJECTED_AUDIENCE: &str = "https://aifm.ovtp.internal/worker";
const IMAGE_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const IMAGE_REF: &str = "registry.ovtp.internal/ovpt/worker-v2@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn default_policy_json() -> String {
    "{\n  \"allowed_argv\": [\n    [\n      \"/usr/local/bin/aifm-unleash-readiness\"\n    ]\n  ],\n  \"denied_executables\": [\n    \"sh\",\n    \"bash\",\n    \"curl\",\n    \"wget\",\n    \"rm\",\n    \"dd\",\n    \"mkfs\",\n    \"mount\",\n    \"umount\",\n    \"sudo\",\n    \"su\",\n    \"docker\",\n    \"podman\",\n    \"nsenter\",\n    \"unshare\",\n    \"reboot\",\n    \"shutdown\"\n  ]\n}\n"
        .to_owned()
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

struct ManualClock {
    now: AtomicI64,
}

impl ManualClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self {
            now: AtomicI64::new(now),
        })
    }
}

impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

fn sample_virgin_candidate(uid: &str, name: &str) -> VirginPodCandidateV1 {
    VirginPodCandidateV1 {
        pod_uid: PodUidV1::parse(uid).unwrap(),
        pod_name: name.into(),
        namespace: "ai-guard-warm-pool".into(),
        image_ref: IMAGE_REF.into(),
        runtime_class_name: "gvisor".into(),
        runtime_class_handler: "runsc".into(),
        runtime_class_deleting: false,
        read_only_root_filesystem: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        network_mode: VirginNetworkModeV1::None,
        mounted_volumes: Vec::new(),
        env_vars: BTreeMap::new(),
        secret_refs: Vec::new(),
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
        resources: PodResourceAllocationV1 {
            cpu_millicores: 1_000,
            memory_mib: 512,
        },
    }
}

#[derive(Default)]
struct ControllableK8sState {
    jobs: HashMap<String, (ObservedJob, Vec<ObservedJobPod>)>,
    /// Pods that linger for N observations even after Job deletion (ASTRA-008 step 4).
    lingering_pods: HashMap<String, (String, Vec<ObservedJobPod>, usize)>,
    create_calls: usize,
    delete_calls: usize,
    fail_delete_transient: bool,
    fail_create_status: Option<u16>,
    lose_create_response: bool,
    linger_pods_after_delete_turns: usize,
    rev_counter: u64,
}

struct ControllableK8sBackend {
    state: Mutex<ControllableK8sState>,
    pause_next_create: AtomicBool,
    create_entered: Notify,
    release_create: Notify,
}

impl ControllableK8sBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ControllableK8sState::default()),
            pause_next_create: AtomicBool::new(false),
            create_entered: Notify::new(),
            release_create: Notify::new(),
        })
    }
}

impl MissionRuntimeBackend for ControllableK8sBackend {
    fn cluster_id(&self) -> &str {
        "cluster-astra-g3"
    }

    fn namespace(&self) -> &str {
        "aifm-g3"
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
            let _manifest = spec.render_job_manifest()?;
            {
                let mut g = self.state.lock().unwrap();
                g.create_calls += 1;
                if let Some(code) = g.fail_create_status.take() {
                    return Err(KubernetesJobError::Transport(KubernetesError::ApiRejected(
                        code,
                    )));
                }
            }
            // Suspend BEFORE inserting into simulated Jobs table (zero lock held across await).
            if self.pause_next_create.swap(false, Ordering::SeqCst) {
                self.create_entered.notify_one();
                self.release_create.notified().await;
            }
            let mut g = self.state.lock().unwrap();
            if g.jobs.contains_key(&spec.job_name) {
                return Err(KubernetesJobError::AlreadyExists);
            }
            g.rev_counter += 1;
            let rv = g.rev_counter.to_string();
            let job_uid = Uuid::new_v4().to_string();
            let job = ObservedJob {
                cluster_id: self.cluster_id().into(),
                namespace: self.namespace().into(),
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
                pod_uid: Uuid::new_v4().to_string(),
                service_account: spec.service_account_name.clone(),
                image: spec.image.clone(),
                phase: "Running".into(),
                oom_killed: false,
                evicted: false,
                exit_code: None,
                started_at: Some("2026-12-15T12:00:00Z".into()),
            };
            g.jobs
                .insert(spec.job_name.clone(), (job.clone(), vec![pod]));
            if g.lose_create_response {
                g.lose_create_response = false;
                return Err(KubernetesJobError::Transport(
                    KubernetesError::TransportUnavailable,
                ));
            }
            Ok(job)
        })
    }

    fn get_job<'a>(&'a self, job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async move {
            let g = self.state.lock().unwrap();
            Ok(g.jobs.get(job_name).map(|(j, _)| j.clone()))
        })
    }

    fn observe_job_pods<'a>(
        &'a self,
        job_name: &'a str,
        expected_job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        Box::pin(async move {
            let mut g = self.state.lock().unwrap();
            if let Some((job, pods)) = g.jobs.get(job_name)
                && job.job_uid == expected_job_uid
            {
                return Ok(pods.clone());
            }
            if let Some((uid, pods, remaining)) = g.lingering_pods.get_mut(job_name)
                && uid == expected_job_uid
                && *remaining > 0
            {
                *remaining -= 1;
                return Ok(pods.clone());
            }
            Ok(Vec::new())
        })
    }

    fn delete_job_with_uid<'a>(
        &'a self,
        job_name: &'a str,
        job_uid: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        Box::pin(async move {
            let mut g = self.state.lock().unwrap();
            g.delete_calls += 1;
            if g.fail_delete_transient {
                return Err(KubernetesJobError::Transport(
                    KubernetesError::TransportUnavailable,
                ));
            }
            let Some((job, pods)) = g.jobs.get(job_name).cloned() else {
                return Ok(DeleteJobOutcome::AlreadyAbsent);
            };
            if job.job_uid != job_uid {
                return Ok(DeleteJobOutcome::PreconditionConflict);
            }
            g.jobs.remove(job_name);
            let linger = g.linger_pods_after_delete_turns;
            if linger > 0 {
                g.lingering_pods
                    .insert(job_name.to_owned(), (job_uid.to_owned(), pods, linger));
            }
            Ok(DeleteJobOutcome::Deleted)
        })
    }
}

struct MockPwBackend {
    remove_volume_result: AtomicBool,
}

impl PersistentWorkspaceBackend for MockPwBackend {
    fn start_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        _proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        Ok("http://127.0.0.1:19999".into())
    }

    fn pause_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        Ok(())
    }

    fn checkpoint_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        _output_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        Ok(("0".repeat(64), 0))
    }

    fn kill_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        Ok(remove_volume && self.remove_volume_result.load(Ordering::SeqCst))
    }
}

struct Harness {
    _dir: TempDir,
    state_dir: PathBuf,
    op_tok_path: PathBuf,
    read_tok_path: PathBuf,
    tenant_id: Uuid,
    installation_id: Uuid,
    op_principal_id: Uuid,
    read_principal_id: Uuid,
    policy_sha256: String,
    k8s: Arc<ControllableK8sBackend>,
    clock: Arc<ManualClock>,
    aifm: Arc<AifmService>,
    state: GatewayState,
    router: Router,
}

impl Harness {
    fn build(require_data_workspace: bool, max_active_missions: u32, with_warm_pool: bool) -> Self {
        let dir = private_tempdir("astra-g3-");
        let state_dir = dir.path().join("aifm-state");
        let op_tok_path = dir.path().join("op.token");
        let read_tok_path = dir.path().join("read.token");
        write_private(&op_tok_path, OP_TOKEN.as_bytes());
        write_private(&read_tok_path, READ_TOKEN.as_bytes());

        let tenant_id = Uuid::new_v4();
        let installation_id = Uuid::new_v4();
        let op_principal_id = Uuid::new_v4();
        let read_principal_id = Uuid::new_v4();
        let k8s = ControllableK8sBackend::new();
        let clock = ManualClock::new(BASE_NOW);
        let policy_json = default_policy_json();
        let policy_sha256 = canonical_policy_sha256(policy_json.as_bytes());

        let (aifm, redactor) = Self::open_service(
            &state_dir,
            tenant_id,
            installation_id,
            op_principal_id,
            read_principal_id,
            &op_tok_path,
            &read_tok_path,
            max_active_missions,
            require_data_workspace,
            with_warm_pool,
            k8s.clone(),
            clock.clone(),
        );
        let store_path = dir.path().join("tenant-a.sqlite");
        let tenant_store = Arc::new(
            Store::open_for_tenant(
                &store_path,
                &tenant_id.to_string(),
                Redactor::new(vec![]),
                10_000,
            )
            .unwrap(),
        );
        let state = GatewayState::for_tenants_with_backend(
            vec![TenantGateway {
                tenant_id: tenant_id.to_string(),
                store: tenant_store,
                runner_token: RUNNER_TOKEN.into(),
                viewer_token: VIEWER_TOKEN.into(),
            }],
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap()
        .with_aifm(Arc::clone(&aifm), redactor)
        .unwrap();
        let router = gateway_router(state.clone());

        Self {
            _dir: dir,
            state_dir,
            op_tok_path,
            read_tok_path,
            tenant_id,
            installation_id,
            op_principal_id,
            read_principal_id,
            policy_sha256,
            k8s,
            clock,
            aifm,
            state,
            router,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_service(
        state_dir: &Path,
        tenant_id: Uuid,
        installation_id: Uuid,
        op_principal_id: Uuid,
        read_principal_id: Uuid,
        op_tok_path: &Path,
        read_tok_path: &Path,
        max_active_missions: u32,
        require_data_workspace: bool,
        with_warm_pool: bool,
        k8s: Arc<ControllableK8sBackend>,
        clock: Arc<ManualClock>,
    ) -> (Arc<AifmService>, Redactor) {
        let policy_json = default_policy_json();
        let initial_policy: Policy = serde_json::from_str(&policy_json).unwrap();
        let (aifm, _, redactor) = AifmService::new(
            state_dir,
            AifmServiceRuntimeOptions {
                tenant_id,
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
                    credential_id: "op-cred".into(),
                    principal_id: op_principal_id,
                    tenant_id,
                    installation_id,
                    role: AifmMachineRole::MissionOperator,
                    token_file: op_tok_path.to_path_buf(),
                    mtls_allowed_identities: Vec::new(),
                },
                AifmMachineCredentialConfig {
                    credential_id: "read-cred".into(),
                    principal_id: read_principal_id,
                    tenant_id,
                    installation_id,
                    role: AifmMachineRole::Read,
                    token_file: read_tok_path.to_path_buf(),
                    mtls_allowed_identities: Vec::new(),
                },
            ],
            initial_policy,
            policy_json.as_bytes(),
            k8s,
            clock,
            &Redactor::new(vec![]),
        )
        .unwrap();
        aifm.attach_data_workspace_policy(DataWorkspacePolicyConfigV1 {
            require_data_workspace,
            max_active_missions_per_data_workspace: Some(max_active_missions),
            max_persistent_workspaces_per_data_workspace: Some(4),
            data_workspace_quotas: BTreeMap::new(),
        })
        .unwrap();
        if with_warm_pool {
            let wp_cfg = WarmPoolConfigV1 {
                enabled: true,
                max_virgin_pods: 8,
                virgin_pod_ttl_ms: 600_000,
                ..WarmPoolConfigV1::default()
            };
            let mgr = Arc::new(
                WarmPoolManager::open_durable(&state_dir.join("aifm_warm_pool.sqlite"), wp_cfg)
                    .unwrap(),
            );
            aifm.attach_warm_pool(mgr).unwrap();
        }
        (aifm, redactor)
    }

    fn reopen_service(
        &self,
        require_data_workspace: bool,
        max_active_missions: u32,
    ) -> Arc<AifmService> {
        let (svc, _) = Self::open_service(
            &self.state_dir,
            self.tenant_id,
            self.installation_id,
            self.op_principal_id,
            self.read_principal_id,
            &self.op_tok_path,
            &self.read_tok_path,
            max_active_missions,
            require_data_workspace,
            false,
            self.k8s.clone(),
            self.clock.clone(),
        );
        svc
    }

    fn op_identity(&self) -> AifmMachineIdentity {
        AifmMachineIdentity {
            credential_id: "op-cred".into(),
            principal_id: self.op_principal_id,
            tenant_id: self.tenant_id,
            installation_id: self.installation_id,
            role: AifmMachineRole::MissionOperator,
            mtls_allowed_identities: Vec::new(),
        }
    }

    fn open_store(&self) -> AifmStore {
        let policy_json = default_policy_json();
        AifmStore::open(
            &self.state_dir,
            self.installation_id,
            self.tenant_id,
            &policy_json,
            &self.policy_sha256,
            "test-reopen",
            BASE_NOW,
            Redactor::new(vec![]),
        )
        .unwrap()
    }

    fn mission_req(&self, op_id: Uuid, mission_id: Uuid, dws_id: Option<Uuid>) -> Value {
        json!({
            "schema_version": "ai-guard.mission-operation-request.v1",
            "operation_id": op_id,
            "expected_policy_generation": 1,
            "profile": "readiness-probe",
            "workflow_digest": format!("sha256:{}", "c".repeat(64)),
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "mission": {
                "mission_id": mission_id,
                "tenant_id": self.tenant_id,
                "project_id": Uuid::new_v4(),
                "run_id": Uuid::new_v4(),
                "attempt_id": Uuid::new_v4(),
                "generation": 1,
                "workflow": "readiness",
                "revision": 1,
                "installation_id": self.installation_id,
                "policy_digest": self.policy_sha256,
                "image_digest": IMAGE_DIGEST,
                "expires_at": BASE_NOW + 600,
                "data_workspace_id": dws_id,
            }
        })
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        bearer: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ACCEPT, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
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
}

/// ASTRA-006: Warm-pool `data_workspace_id` transport (body & header), mandatory enforcement
/// (HTTP 400 zero-quota), durable SQLite reopen preservation, scoped kill-switch terminating B
/// without touching sibling D, and divergent replay HTTP 409.
#[tokio::test]
async fn astra_006_warm_pool_data_workspace_scope_reopen_and_scoped_kill_switch() {
    let h = Harness::build(true, 4, true);
    let wp = h.aifm.warm_pool().expect("warm pool configured");
    let now_ms = BASE_NOW * 1_000;
    let uid_b = Uuid::new_v4().to_string();
    let uid_d = Uuid::new_v4().to_string();
    let uid_extra = Uuid::new_v4().to_string();
    wp.admit_virgin_pod(sample_virgin_candidate(&uid_b, "ai-guard-wp-b001"), now_ms)
        .unwrap();
    wp.admit_virgin_pod(sample_virgin_candidate(&uid_d, "ai-guard-wp-d001"), now_ms)
        .unwrap();
    wp.admit_virgin_pod(
        sample_virgin_candidate(&uid_extra, "ai-guard-wp-e001"),
        now_ms,
    )
    .unwrap();

    let claim_uri = format!(
        "/api/v1/installations/{}/warm-pool/claim",
        h.installation_id
    );
    let ws_b = Uuid::new_v4();
    let ws_d = Uuid::new_v4();

    // 1. Missing data_workspace_id under `require_data_workspace = true` -> 400, zero virgin pods consumed!
    let (st_missing, err_missing) = h
        .send(
            Method::POST,
            &claim_uri,
            OP_TOKEN,
            &[],
            Some(json!({
                "tenant_id": h.tenant_id,
                "mission_id": Uuid::new_v4(),
                "attempt_id": Uuid::new_v4(),
                "generation": 1,
                "mission_kind": "workflow_run"
            })),
        )
        .await;
    assert_eq!(st_missing, StatusCode::BAD_REQUEST, "{err_missing}");
    assert_eq!(wp.virgin_pool_len().unwrap(), 3);

    // 2. Divergent body vs `X-AIGuard-Data-Workspace-Id` header -> 403 FORBIDDEN, zero virgin pods consumed!
    let (st_mismatch, _) = h
        .send(
            Method::POST,
            &claim_uri,
            OP_TOKEN,
            &[("X-AIGuard-Data-Workspace-Id", &ws_d.to_string())],
            Some(json!({
                "tenant_id": h.tenant_id,
                "mission_id": Uuid::new_v4(),
                "attempt_id": Uuid::new_v4(),
                "generation": 1,
                "mission_kind": "workflow_run",
                "data_workspace_id": ws_b
            })),
        )
        .await;
    assert_eq!(st_mismatch, StatusCode::FORBIDDEN);
    assert_eq!(wp.virgin_pool_len().unwrap(), 3);

    // 3. Claim for workspace B via body -> 200 with `binding.data_workspace_id == ws_b`.
    let mission_b = Uuid::new_v4();
    let attempt_b = Uuid::new_v4();
    let (st_b, rec_b) = h
        .send(
            Method::POST,
            &claim_uri,
            OP_TOKEN,
            &[],
            Some(json!({
                "tenant_id": h.tenant_id,
                "mission_id": mission_b,
                "attempt_id": attempt_b,
                "generation": 1,
                "mission_kind": "workflow_run",
                "data_workspace_id": ws_b
            })),
        )
        .await;
    assert_eq!(st_b, StatusCode::OK, "{rec_b}");
    assert_eq!(rec_b["binding"]["data_workspace_id"], json!(ws_b));
    let pod_b_uid = rec_b["pod_uid"].as_str().unwrap().to_owned();

    // 4. Divergent replay with same `(tenant, mission_b, attempt_b, gen=1)` targeting ws_d -> 409!
    let (st_div, _) = h
        .send(
            Method::POST,
            &claim_uri,
            OP_TOKEN,
            &[],
            Some(json!({
                "tenant_id": h.tenant_id,
                "mission_id": mission_b,
                "attempt_id": attempt_b,
                "generation": 1,
                "mission_kind": "workflow_run",
                "data_workspace_id": ws_d
            })),
        )
        .await;
    assert_eq!(st_div, StatusCode::CONFLICT);
    assert_eq!(wp.virgin_pool_len().unwrap(), 2);

    // 5. Claim for workspace D via `X-AIGuard-Data-Workspace-Id` header only -> 200 with ws_d!
    let (st_d, rec_d) = h
        .send(
            Method::POST,
            &claim_uri,
            OP_TOKEN,
            &[("X-AIGuard-Data-Workspace-Id", &ws_d.to_string())],
            Some(json!({
                "tenant_id": h.tenant_id,
                "mission_id": Uuid::new_v4(),
                "attempt_id": Uuid::new_v4(),
                "generation": 1,
                "mission_kind": "workflow_run"
            })),
        )
        .await;
    assert_eq!(st_d, StatusCode::OK, "{rec_d}");
    assert_eq!(rec_d["binding"]["data_workspace_id"], json!(ws_d));
    let pod_d_uid = rec_d["pod_uid"].as_str().unwrap().to_owned();

    // 6. Reopen SQLite warm-pool DB -> both bindings retain their exact `data_workspace_id`!
    {
        let reopened = WarmPoolManager::open_durable(
            &h.state_dir.join("aifm_warm_pool.sqlite"),
            WarmPoolConfigV1 {
                enabled: true,
                max_virgin_pods: 8,
                ..WarmPoolConfigV1::default()
            },
        )
        .unwrap();
        let state_b = reopened
            .pod_state(&PodUidV1::parse(&pod_b_uid).unwrap())
            .unwrap()
            .unwrap();
        match state_b {
            WarmPodStateV1::Bound { binding, .. } => {
                assert_eq!(binding.data_workspace_id, Some(ws_b))
            }
            other => panic!("expected Bound for B, got {other:?}"),
        }
        let state_d = reopened
            .pod_state(&PodUidV1::parse(&pod_d_uid).unwrap())
            .unwrap()
            .unwrap();
        match state_d {
            WarmPodStateV1::Bound { binding, .. } => {
                assert_eq!(binding.data_workspace_id, Some(ws_d))
            }
            other => panic!("expected Bound for D, got {other:?}"),
        }
    }

    // 7. Scoped kill-switch on B terminates ONLY B's warm-pool Pod; D stays Bound and healthy!
    let ks_uri = format!(
        "/api/v1/installations/{}/data-workspaces/{}/kill-switch",
        h.installation_id, ws_b
    );
    let (st_ks, ks_body) = h
        .send(
            Method::POST,
            &ks_uri,
            OP_TOKEN,
            &[],
            Some(json!({ "reason": "astra_006_revoke_b", "remove_volumes": false })),
        )
        .await;
    assert_eq!(st_ks, StatusCode::OK, "{ks_body}");

    let pending = wp.pending_destruction_pods().unwrap();
    assert!(
        pending.iter().any(|u| u.as_str() == pod_b_uid),
        "B's warm-pool Pod MUST move to pending destruction"
    );
    assert!(
        !pending.iter().any(|u| u.as_str() == pod_d_uid),
        "Sibling D's warm-pool Pod MUST remain untouched"
    );

    // 8. Any subsequent claim for revoked workspace B is rejected 409 without consuming virgin pods.
    let (st_after, _) = h
        .send(
            Method::POST,
            &claim_uri,
            OP_TOKEN,
            &[],
            Some(json!({
                "tenant_id": h.tenant_id,
                "mission_id": Uuid::new_v4(),
                "attempt_id": Uuid::new_v4(),
                "generation": 1,
                "mission_kind": "workflow_run",
                "data_workspace_id": ws_b
            })),
        )
        .await;
    assert_eq!(st_after, StatusCode::CONFLICT);
    assert_eq!(wp.virgin_pool_len().unwrap(), 1);
}

/// ASTRA-008: Deterministic 2-`Notify` barrier test on a REAL reopened SQLite store covering:
/// 1. Kill-switch on B during in-flight CREATE -> access closed, quota STILL held, cleanup
///    unconfirmed while GET returns 404.
/// 2. Release CREATE with synthetic UID + transient DELETE failure -> UID persisted, quota STILL
///    held, row remains in `list_pending_kill_switch_operations`.
/// 3. Restart service on reopened SQLite DB, heal backend, `reconcile_pending_kill_switch_deletions`
///    with Pod lingering 1 turn -> quota STILL held; next pass confirms absence -> single quota
///    release, row leaves pending queue, total `create_calls == 1` even on 2nd pass.
/// 4. Sibling data workspace D mission remains active & untouched throughout!
#[tokio::test]
async fn astra_008_kill_switch_during_inflight_create_preserves_quota_and_reconciles_across_restart()
 {
    let h = Harness::build(true, 4, false);
    let ws_b = Uuid::new_v4();
    let ws_d = Uuid::new_v4();
    let op_d = Uuid::new_v4();
    let mission_d = Uuid::new_v4();

    // First launch a normal mission in sibling workspace D so we prove D stays untouched.
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );
    let (st_d, _) = h
        .send(
            Method::POST,
            &submit_uri,
            OP_TOKEN,
            &[],
            Some(h.mission_req(op_d, mission_d, Some(ws_d))),
        )
        .await;
    assert_eq!(st_d, StatusCode::ACCEPTED);
    assert_eq!(h.k8s.state.lock().unwrap().create_calls, 1);

    // Prepare mission in workspace B and pause inside `create_job` BEFORE inserting the Job!
    let op_b = Uuid::new_v4();
    let mission_b = Uuid::new_v4();
    h.k8s.pause_next_create.store(true, Ordering::SeqCst);
    let req_b = h.mission_req(op_b, mission_b, Some(ws_b));

    let submit_b_fut = h.send(Method::POST, &submit_uri, OP_TOKEN, &[], Some(req_b));
    let race_fut = async {
        // Step 1: Wait until `create_job` is suspended mid-flight.
        h.k8s.create_entered.notified().await;
        assert_eq!(h.k8s.state.lock().unwrap().create_calls, 2);
        {
            let store = h.open_store();
            let row = store
                .get_operation(h.installation_id, h.tenant_id, op_b)
                .unwrap()
                .unwrap();
            assert!(row.job_uid.is_none());
            assert_eq!(row.create_phase, MissionCreatePhaseV1::InFlight);
            assert!(row.quota_held);
        }

        // Step 2: Concurrent scoped kill-switch on B while GET returns 404 (Job not inserted yet).
        let ks_report = h
            .aifm
            .kill_switch_revoke_data_workspace(
                ws_b,
                "rev-astra-008",
                "secops",
                "astra_008_inflight_race",
                false,
                h.state.kill_switch(),
            )
            .await
            .unwrap();
        assert!(
            !ks_report.cleanup_confirmed,
            "cleanup MUST remain unconfirmed while CREATE is in flight"
        );
        {
            let store = h.open_store();
            let row = store
                .get_operation(h.installation_id, h.tenant_id, op_b)
                .unwrap()
                .unwrap();
            assert!(!row.accepted);
            assert!(row.remove_requested);
            assert!(!row.cleanup_confirmed);
            assert!(!row.resources_absent);
            assert!(
                row.quota_held,
                "quota MUST stay held while CREATE is in flight"
            );
            assert_ne!(row.state, MissionOperationStateV1::Removed);
        }

        // Step 3: Inject transient DELETE failure BEFORE releasing CREATE so late compensation fails!
        {
            let mut g = h.k8s.state.lock().unwrap();
            g.fail_delete_transient = true;
            g.linger_pods_after_delete_turns = 1;
        }
        h.k8s.release_create.notify_one();
    };

    let ((st_b, _), ()) = tokio::join!(submit_b_fut, race_fut);
    assert_eq!(st_b, StatusCode::CONFLICT);

    // Verify UID recorded, quota STILL held, and op_b is in `list_pending_kill_switch_operations`!
    {
        let store = h.open_store();
        let row = store
            .get_operation(h.installation_id, h.tenant_id, op_b)
            .unwrap()
            .unwrap();
        assert!(row.job_uid.is_some(), "late job_uid MUST be persisted");
        assert_eq!(row.create_phase, MissionCreatePhaseV1::Created);
        assert!(!row.accepted);
        assert!(
            row.quota_held,
            "quota MUST remain held until DELETE + absence confirmed"
        );
        assert!(!row.cleanup_confirmed);
        let pending = store
            .list_pending_kill_switch_operations(h.installation_id, h.tenant_id)
            .unwrap();
        assert!(
            pending.iter().any(|r| r.operation_id == op_b),
            "op_b MUST remain in pending kill-switch queue"
        );
    }

    // Step 4: Restart AifmService on the REOPENED SQLite store, heal backend, reconcile!
    // First reconcile pass deletes Job, but Pod lingers 1 turn -> quota MUST stay held!
    h.k8s.state.lock().unwrap().fail_delete_transient = false;
    let restarted = h.reopen_service(true, 4);
    let pass1 = restarted
        .reconcile_pending_kill_switch_deletions("reconciler")
        .await
        .unwrap();
    assert!(
        !pass1.cleanup_confirmed,
        "lingering Pod MUST keep cleanup_confirmed = false"
    );
    {
        let store = h.open_store();
        let row = store
            .get_operation(h.installation_id, h.tenant_id, op_b)
            .unwrap()
            .unwrap();
        assert!(row.quota_held, "quota MUST remain held while Pod lingers");
        assert!(!row.cleanup_confirmed);
    }

    // Second reconcile pass: Job & Pod now absent -> Removed, cleanup_confirmed, quota released ONCE!
    let pass2 = restarted
        .reconcile_pending_kill_switch_deletions("reconciler")
        .await
        .unwrap();
    assert!(pass2.cleanup_confirmed);
    {
        let store = h.open_store();
        let row_b = store
            .get_operation(h.installation_id, h.tenant_id, op_b)
            .unwrap()
            .unwrap();
        assert_eq!(row_b.state, MissionOperationStateV1::Removed);
        assert!(row_b.terminal);
        assert!(row_b.cleanup_confirmed);
        assert!(row_b.resources_absent);
        assert!(!row_b.quota_held);
        assert!(
            store
                .list_pending_kill_switch_operations(h.installation_id, h.tenant_id)
                .unwrap()
                .is_empty()
        );
        // Sibling workspace D MUST remain completely untouched and active!
        let row_d = store
            .get_operation(h.installation_id, h.tenant_id, op_d)
            .unwrap()
            .unwrap();
        assert!(row_d.accepted);
        assert!(row_d.quota_held);
        assert!(!row_d.terminal);
    }

    // Third pass is an idempotent no-op with ZERO second CREATE for B (only 1 for D + 1 for B = 2).
    let pass3 = restarted
        .reconcile_pending_kill_switch_deletions("reconciler")
        .await
        .unwrap();
    assert!(pass3.cleanup_confirmed);
    assert!(pass3.affected_operation_ids.is_empty());
    assert_eq!(h.k8s.state.lock().unwrap().create_calls, 2);
}

/// ASTRA-008 complementary cases:
/// - Abort BEFORE CREATE leaves the process (`NotSent` -> `AbortedBeforeCreate`, `create_calls == 0`, quota freed).
/// - Definitive 4xx rejection (`ApiRejected(422)`) -> `Failed`, `RejectedBeforeCreate`, quota freed.
/// - Lost CREATE response then exact `operation_id` replay -> rediscovers Job UID without a 2nd CREATE.
/// - Crash between `begin_job_create_dispatch` (`InFlight`) and response -> `InFlight` survives
///   SQLite reopen and empty GET + kill-switch does NOT prematurely release quota.
#[tokio::test]
async fn astra_008_abort_before_send_definitive_4xx_lost_response_and_crash_reopen() {
    let h = Harness::build(true, 4, false);
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    // Case A: Definitive 4xx (`ApiRejected(422)`) -> Failed, quota freed immediately.
    let ws_a = Uuid::new_v4();
    let op_422 = Uuid::new_v4();
    h.k8s.state.lock().unwrap().fail_create_status = Some(422);
    let (st_422, _) = h
        .send(
            Method::POST,
            &submit_uri,
            OP_TOKEN,
            &[],
            Some(h.mission_req(op_422, Uuid::new_v4(), Some(ws_a))),
        )
        .await;
    assert_eq!(st_422, StatusCode::BAD_REQUEST);
    {
        let store = h.open_store();
        let row = store
            .get_operation(h.installation_id, h.tenant_id, op_422)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, MissionOperationStateV1::Failed);
        assert_eq!(row.create_phase, MissionCreatePhaseV1::RejectedBeforeCreate);
        assert!(!row.quota_held);
    }

    // Case B: Lost CREATE response -> Job actually exists in K8s; exact replay rediscovers UID
    // WITHOUT emitting a second CREATE!
    let op_lost = Uuid::new_v4();
    let req_lost = h.mission_req(op_lost, Uuid::new_v4(), Some(ws_a));
    h.k8s.state.lock().unwrap().lose_create_response = true;
    let creates_before = h.k8s.state.lock().unwrap().create_calls;
    let (st_lost, _) = h
        .send(
            Method::POST,
            &submit_uri,
            OP_TOKEN,
            &[],
            Some(req_lost.clone()),
        )
        .await;
    assert_eq!(st_lost, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h.k8s.state.lock().unwrap().create_calls, creates_before + 1);
    {
        let store = h.open_store();
        let row = store
            .get_operation(h.installation_id, h.tenant_id, op_lost)
            .unwrap()
            .unwrap();
        assert!(row.job_uid.is_none());
        assert_eq!(row.create_phase, MissionCreatePhaseV1::InFlight);
        assert!(row.quota_held);
    }
    let (st_replay, obs_replay) = h
        .send(Method::POST, &submit_uri, OP_TOKEN, &[], Some(req_lost))
        .await;
    assert_eq!(st_replay, StatusCode::OK, "{obs_replay}");
    assert!(obs_replay["job_uid"].as_str().is_some());
    assert_eq!(
        h.k8s.state.lock().unwrap().create_calls,
        creates_before + 1,
        "Replay MUST rediscover existing Job without a 2nd CREATE"
    );

    // Case C: Reserve in store (`NotSent`), revoke ws_unsent BEFORE dispatch -> AbortedBeforeCreate,
    // 0 CREATE calls, quota freed immediately!
    let ws_unsent = Uuid::new_v4();
    let op_unsent = Uuid::new_v4();
    let req_unsent_val = h.mission_req(op_unsent, Uuid::new_v4(), Some(ws_unsent));
    let req_unsent: agentsandbox::aifm::MissionOperationRequestV1 =
        serde_json::from_value(req_unsent_val).unwrap();
    let store = h.open_store();
    store
        .reserve_mission_operation(
            h.installation_id,
            h.tenant_id,
            "op-cred",
            &req_unsent,
            "sha256:unsent",
            1,
            "cluster-astra-g3",
            "aifm-g3",
            "aifm-unsent-job",
            4,
            Some(4),
            BASE_NOW,
        )
        .unwrap();
    let creates_before_unsent = h.k8s.state.lock().unwrap().create_calls;
    let ks_unsent = h
        .aifm
        .kill_switch_revoke_data_workspace(
            ws_unsent,
            "rev-unsent",
            "secops",
            "revoke_before_send",
            false,
            h.state.kill_switch(),
        )
        .await
        .unwrap();
    assert!(ks_unsent.cleanup_confirmed);
    assert_eq!(
        h.k8s.state.lock().unwrap().create_calls,
        creates_before_unsent
    );
    let row_unsent = store
        .get_operation(h.installation_id, h.tenant_id, op_unsent)
        .unwrap()
        .unwrap();
    assert_eq!(
        row_unsent.create_phase,
        MissionCreatePhaseV1::AbortedBeforeCreate
    );
    assert_eq!(row_unsent.state, MissionOperationStateV1::Removed);
    assert!(!row_unsent.quota_held);

    // Case D: Crash between `begin_job_create_dispatch` (`InFlight`) and response -> reopen store,
    // `InFlight` persists and kill-switch with empty GET MUST NOT release quota!
    let ws_crash = Uuid::new_v4();
    let op_crash = Uuid::new_v4();
    let req_crash: agentsandbox::aifm::MissionOperationRequestV1 =
        serde_json::from_value(h.mission_req(op_crash, Uuid::new_v4(), Some(ws_crash))).unwrap();
    store
        .reserve_mission_operation(
            h.installation_id,
            h.tenant_id,
            "op-cred",
            &req_crash,
            "sha256:crash",
            1,
            "cluster-astra-g3",
            "aifm-g3",
            "aifm-crash-job",
            4,
            Some(4),
            BASE_NOW,
        )
        .unwrap();
    store
        .begin_job_create_dispatch(
            op_crash,
            h.installation_id,
            h.tenant_id,
            "op-cred",
            BASE_NOW,
        )
        .unwrap();
    drop(store);

    let restarted = h.reopen_service(true, 4);
    let ks_crash = restarted
        .kill_switch_revoke_data_workspace(
            ws_crash,
            "rev-crash",
            "secops",
            "revoke_after_crash",
            false,
            h.state.kill_switch(),
        )
        .await
        .unwrap();
    assert!(!ks_crash.cleanup_confirmed);
    let reopened_store = h.open_store();
    let row_crash = reopened_store
        .get_operation(h.installation_id, h.tenant_id, op_crash)
        .unwrap()
        .unwrap();
    assert_eq!(row_crash.create_phase, MissionCreatePhaseV1::InFlight);
    assert!(row_crash.quota_held);
    assert!(!row_crash.cleanup_confirmed);
}

/// ASTRA-125: Reopen durable SQLite warm-pool with cluster inventory:
/// 1. `min_ready = max_ready = 1`: cycle 1 creates P (`virgin_created == 1`, `virgin_pods_ready == None`).
/// 2. Reopen SQLite with P still present in cluster inventory -> 0 new creations,
///    `virgin_pods_registered == 0` (preserving M56 empty virgin queue on reopen!).
/// 3. P still terminating -> still 0 new creations.
/// 4. P confirmed absent -> exactly 1 new creation; replay -> 0 new creations.
/// 5. Bound Pod present in BOTH SQLite and cluster inventory is deduplicated (counted ONCE).
#[test]
fn astra_125_durable_reopen_respects_cluster_occupancy_and_preserves_m56() {
    let dir = private_tempdir("astra-125-");
    let db_path = dir.path().join("aifm_warm_pool.sqlite");
    let ctrl_cfg = WarmPoolControllerConfigV1 {
        schema: WARM_POOL_CONTROLLER_SCHEMA_V1.into(),
        namespace: "ai-guard-warm-pool".into(),
        runtime_class_name: "gvisor".into(),
        expected_runtime_handler: "runsc".into(),
        network_policy_name: "ai-guard-default-deny".into(),
        image_ref: IMAGE_REF.into(),
        min_ready: 1,
        max_ready: 1,
        virgin_pod_ttl_ms: 60_000,
        reconcile_interval_secs: 10,
    };
    let wp_cfg = WarmPoolConfigV1 {
        enabled: true,
        max_virgin_pods: 1,
        virgin_pod_ttl_ms: 60_000,
        ..WarmPoolConfigV1::default()
    };

    let cluster_pods = Arc::new(Mutex::new(BTreeSet::<PodUidV1>::new()));
    let create_count = Arc::new(AtomicUsize::new(0));

    // Cycle 1: fresh DB, empty cluster -> creates exactly 1 Pod P.
    let pod_p_uid = {
        let mgr = WarmPoolManager::open_durable(&db_path, wp_cfg.clone()).unwrap();
        let inv = cluster_pods.lock().unwrap().clone();
        let cp = Arc::clone(&cluster_pods);
        let cc = Arc::clone(&create_count);
        let rep = reconcile_warm_pool_once_with_inventory(
            &ctrl_cfg,
            &mgr,
            true,
            true,
            1_765_800_000_000,
            Some(&inv),
            move |pod_name, _manifest| {
                cc.fetch_add(1, Ordering::SeqCst);
                let uid = PodUidV1::parse(&Uuid::new_v4().to_string()).unwrap();
                cp.lock().unwrap().insert(uid.clone());
                Ok(ObservedClusterPodV1 {
                    pod_uid: uid,
                    pod_name: pod_name.to_owned(),
                })
            },
            |_uid| Ok(true),
        )
        .unwrap();
        assert_eq!(rep.virgin_created, 1);
        assert_eq!(rep.virgin_pods_registered, 1);
        assert_eq!(rep.virgin_pods_ready, None);
        cluster_pods.lock().unwrap().iter().next().unwrap().clone()
    };
    assert_eq!(create_count.load(Ordering::SeqCst), 1);

    // Cycle 2: reopen SQLite with P still in cluster inventory -> ZERO new creations,
    // virgin_pods_registered == 0 (M56 preserved: never adopt P blindly into virgin queue!).
    {
        let reopened = WarmPoolManager::open_durable(&db_path, wp_cfg.clone()).unwrap();
        assert_eq!(reopened.virgin_pool_len().unwrap(), 0);
        let inv = cluster_pods.lock().unwrap().clone();
        let cc = Arc::clone(&create_count);
        let rep = reconcile_warm_pool_once_with_inventory(
            &ctrl_cfg,
            &reopened,
            true,
            true,
            1_765_800_010_000,
            Some(&inv),
            move |pod_name, _| {
                cc.fetch_add(1, Ordering::SeqCst);
                Ok(ObservedClusterPodV1 {
                    pod_uid: PodUidV1::parse(&Uuid::new_v4().to_string()).unwrap(),
                    pod_name: pod_name.to_owned(),
                })
            },
            |_| Ok(true),
        )
        .unwrap();
        assert_eq!(
            rep.virgin_created, 0,
            "MUST NOT create 2nd Pod while P occupies slot"
        );
        assert_eq!(
            rep.virgin_pods_registered, 0,
            "M56 empty virgin queue preserved"
        );
        assert_eq!(rep.virgin_pods_ready, None);

        // Cycle 3: P terminating (still present in inventory) -> still ZERO new creations!
        let rep_term = reconcile_warm_pool_once_with_inventory(
            &ctrl_cfg,
            &reopened,
            true,
            true,
            1_765_800_020_000,
            Some(&inv),
            move |pod_name, _| {
                Ok(ObservedClusterPodV1 {
                    pod_uid: PodUidV1::parse(&Uuid::new_v4().to_string()).unwrap(),
                    pod_name: pod_name.to_owned(),
                })
            },
            |_| Ok(true),
        )
        .unwrap();
        assert_eq!(rep_term.virgin_created, 0);

        // Cycle 4: P confirmed absent -> exactly 1 new creation P2!
        cluster_pods.lock().unwrap().remove(&pod_p_uid);
        let inv_empty = cluster_pods.lock().unwrap().clone();
        let cp = Arc::clone(&cluster_pods);
        let cc2 = Arc::clone(&create_count);
        let rep_new = reconcile_warm_pool_once_with_inventory(
            &ctrl_cfg,
            &reopened,
            true,
            true,
            1_765_800_030_000,
            Some(&inv_empty),
            move |pod_name, _| {
                cc2.fetch_add(1, Ordering::SeqCst);
                let uid = PodUidV1::parse(&Uuid::new_v4().to_string()).unwrap();
                cp.lock().unwrap().insert(uid.clone());
                Ok(ObservedClusterPodV1 {
                    pod_uid: uid,
                    pod_name: pod_name.to_owned(),
                })
            },
            |_| Ok(true),
        )
        .unwrap();
        assert_eq!(rep_new.virgin_created, 1);
        assert_eq!(rep_new.virgin_pods_registered, 1);

        // Cycle 5: Replay with P2 in both manager and cluster -> ZERO duplicate creation!
        let inv_p2 = cluster_pods.lock().unwrap().clone();
        let rep_replay = reconcile_warm_pool_once_with_inventory(
            &ctrl_cfg,
            &reopened,
            true,
            true,
            1_765_800_040_000,
            Some(&inv_p2),
            |_pod_name, _| panic!("replay must not create another pod"),
            |_| Ok(true),
        )
        .unwrap();
        assert_eq!(rep_replay.virgin_created, 0);
        assert_eq!(create_count.load(Ordering::SeqCst), 2);

        // Cycle 6: Bind P2, reopen DB, increase max_ready=2 & min_ready=1 -> P2 is in BOTH SQLite
        // and cluster inventory; deduplication counts P2 ONCE (occupied = 1), allowing exactly 1
        // virgin creation rather than double-counting P2 as 2!
        let tenant = Uuid::new_v4();
        let binding = AttemptBindingV1 {
            tenant_id: tenant,
            mission_id: Uuid::new_v4(),
            attempt_id: Uuid::new_v4(),
            generation: 1,
            mission_kind: CloudMissionKindV1::WorkflowRun,
            data_workspace_id: None,
        };
        reopened
            .claim_virgin_pod(binding, 1_765_800_045_000, 1_765_800_045_000)
            .unwrap();
    }
    let mut cfg2 = ctrl_cfg.clone();
    cfg2.min_ready = 1;
    cfg2.max_ready = 2;
    let reopened2 = WarmPoolManager::open_durable(&db_path, wp_cfg).unwrap();
    let inv_p2 = cluster_pods.lock().unwrap().clone();
    let rep_dedup = reconcile_warm_pool_once_with_inventory(
        &cfg2,
        &reopened2,
        true,
        true,
        1_765_800_050_000,
        Some(&inv_p2),
        |pod_name, _| {
            Ok(ObservedClusterPodV1 {
                pod_uid: PodUidV1::parse(&Uuid::new_v4().to_string()).unwrap(),
                pod_name: pod_name.to_owned(),
            })
        },
        |_| Ok(true),
    )
    .unwrap();
    assert_eq!(
        rep_dedup.virgin_created, 1,
        "Deduplicated SQLite+cluster occupancy = 1 leaves 1 slot under max_ready = 2"
    );
}

/// ASTRA-013, ASTRA-171, ASTRA-181: Lock `ai-guard`'s exact server-side HTTP contracts
/// consumed by `ovpt-aifm`.
#[tokio::test]
async fn astra_013_171_181_server_side_contracts_locked() {
    let h = Harness::build(true, 4, false);
    let backend = Arc::new(MockPwBackend {
        remove_volume_result: AtomicBool::new(false),
    });
    h.aifm
        .attach_persistent_workspace_backend(backend.clone())
        .unwrap();

    // ASTRA-013: Wrong installation_id MUST be refused HTTP 403 (`FORBIDDEN`).
    let wrong_inst = Uuid::new_v4();
    let (st_wrong, body_wrong) = h
        .send(
            Method::GET,
            &format!("/api/v1/installations/{wrong_inst}/persistent-workspaces"),
            READ_TOKEN,
            &[],
            None,
        )
        .await;
    assert_eq!(st_wrong, StatusCode::FORBIDDEN, "{body_wrong}");
    assert_eq!(body_wrong["schema_version"], "ai-guard.aifm-error.v1");
    assert_eq!(body_wrong["code"], "FORBIDDEN");

    // ASTRA-181: Pre-effect validation failure on `POST /persistent-workspaces` (missing
    // mandatory `data_workspace_id`) returns closed `ai-guard.aifm-error.v1` HTTP 400
    // `INVALID_REQUEST` (`retryable: false`) and writes ZERO DB row.
    let pw_uri = format!(
        "/api/v1/installations/{}/persistent-workspaces",
        h.installation_id
    );
    let (st_bad, body_bad) = h
        .send(
            Method::POST,
            &pw_uri,
            OP_TOKEN,
            &[],
            Some(json!({
                "schema_version": "aifm.persistent-workspace.v1",
                "owner_principal_id": "oidc:https://sso.ovtp.fr/realms/ovpt:alice",
                "label": "Atelier Sans Espace",
                "image_digest": IMAGE_DIGEST,
                "c14_relay_config": {
                    "relay_url": "https://c14.ovtp.internal/v1/relay",
                    "model_profile_id": "mistral-internal",
                    "guardport_url": "https://guard.ovtp.internal/v1"
                }
            })),
        )
        .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST, "{body_bad}");
    assert_eq!(body_bad["schema_version"], "ai-guard.aifm-error.v1");
    assert_eq!(body_bad["code"], "INVALID_REQUEST");
    assert_eq!(body_bad["retryable"], false);
    let list_after_bad = h
        .aifm
        .list_persistent_workspaces(&h.op_identity(), h.installation_id, None)
        .unwrap();
    assert!(list_after_bad.items.is_empty());

    // ASTRA-171: Unknown workspace DELETE returns closed `ai-guard.aifm-error.v1` HTTP 404
    // `NOT_FOUND` (clearly distinguishable from a generic reverse-proxy 404), and a real
    // DELETE reports honest `volume_removed: false` when the backend did NOT remove the volume.
    let missing_id = Uuid::new_v4();
    let (st_404, body_404) = h
        .send(
            Method::DELETE,
            &format!("{pw_uri}/{missing_id}"),
            OP_TOKEN,
            &[],
            Some(json!({ "reason": "test_missing", "remove_volume": true })),
        )
        .await;
    assert_eq!(st_404, StatusCode::NOT_FOUND, "{body_404}");
    assert_eq!(body_404["schema_version"], "ai-guard.aifm-error.v1");
    assert_eq!(body_404["code"], "NOT_FOUND");

    let ws_id = Uuid::new_v4();
    let (st_create, created) = h
        .send(
            Method::POST,
            &pw_uri,
            OP_TOKEN,
            &[],
            Some(json!({
                "schema_version": "aifm.persistent-workspace.v1",
                "owner_principal_id": "oidc:https://sso.ovtp.fr/realms/ovpt:alice",
                "label": "Atelier B",
                "image_digest": IMAGE_DIGEST,
                "c14_relay_config": {
                    "relay_url": "https://c14.ovtp.internal/v1/relay",
                    "model_profile_id": "mistral-internal",
                    "guardport_url": "https://guard.ovtp.internal/v1"
                },
                "data_workspace_id": ws_id
            })),
        )
        .await;
    assert_eq!(st_create, StatusCode::CREATED, "{created}");
    let created_pw_id = created["workspace_id"].as_str().unwrap();

    // Backend reports volume NOT removed (`false`) -> API MUST NOT lie (`volume_removed == false`).
    let (st_del, del_body) = h
        .send(
            Method::DELETE,
            &format!("{pw_uri}/{created_pw_id}"),
            OP_TOKEN,
            &[("X-AIGuard-Data-Workspace-Id", &ws_id.to_string())],
            Some(json!({ "reason": "gdpr_cleanup", "remove_volume": true })),
        )
        .await;
    assert_eq!(st_del, StatusCode::OK, "{del_body}");
    assert_eq!(del_body["volume_removed"], false);
}
