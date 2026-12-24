//! Audit Wave Adversarial & Resilience Integration Test Suite (`ef82b3cd` + fixes).
//!
//! Covers:
//! - Lot 2: cold SQLite restart between `SUSPENDED_FOR_APPROVAL` and `resume`;
//!   kill-switch `/v1/revocations` (mission & tenant) surviving cold gateway restart
//!   across AIFM, GuardPort `/v1/evaluate`, and Egress `/api/v1/egress/*`;
//!   `approval_v1` at-most-once consumption surviving cold restart + blocking
//!   `approval_v1 -> none_accepted` profile downgrade;
//!   `scope: "project"` revocation isolation before & after cold restart;
//!   K8s `delete_job` `503` failure during suspend never releasing quota early;
//!   stale `reconcile` never reverting a concurrent `cancel`.
//! - Lot 3: adversarial SSRF (30x redirect to IMDS, HTTPS->HTTP downgrade, hop limit,
//!   `http://host:443/`, C12 IPv6 transition bypasses, C12 path traversal, cross-tenant
//!   `permit_id` non-leakage, invalid host redaction, whitespace host, non-canonical CIDR,
//!   `CLAUDE_CODE_OAUTH_TOKEN`, `QualifiedRuntimeClassV1` JSON `runc` bypass, `kata-crun`);
//!   multi-threaded concurrent `WarmPoolManager::claim_virgin_pod` (8 threads, zero double
//!   Pod UID attribution across tenants) + durable `SpecializationFailed` handling.
//! - Lot 4: real classic-BPF VM emulator verifying `build_seccomp_bpf_filter` bytecode for
//!   both `X86_64` and `Aarch64` (wrong arch -> KILL, x32 ABI `0x40000000` -> KILL,
//!   all denied syscalls -> EPERM, `clone3` -> ENOSYS, benign syscalls -> ALLOW);
//!   container `--mount` CSV injection, `"pasta"`/`"podman"`/`"private"`, `extra_env`
//!   TLS-disable/linker/runtime injection, metadata trailing-dot/IPv6-mapped/userinfo;
//!   real macOS `sandbox-exec` kernel tests (workspace symlink escape, uppercase `.ENV`,
//!   `.git-credentials`, external TCP `1.1.1.1:443`, host-only `.sb`, no `(subpath "/dev")`,
//!   forked grandchild timeout `killpg`).
//! - M0 / GuardPort / Mode 1: `GuardV1Config::load_from_file` rejecting `0644` and symlink
//!   secret files; `broker init-local` rejecting symlink `--env-file`; Mode 1 Standalone
//!   closing `/api/v1/installations/*` and `/v1/*` across all HTTP methods.

#![cfg(unix)]

#[allow(dead_code)]
#[path = "support/relay_admission_fixture.rs"]
mod relay_admission_fixture;

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmMachineCredentialConfig, AifmMachineRole, AifmService,
        AifmServiceRuntimeOptions, BrowserEgressEvaluateRequestV1, C12EgressEvaluateRequestV1,
        MISSION_CANCEL_REQUEST_V1, MISSION_OPERATION_REQUEST_V1, MISSION_RESUME_REQUEST_V1,
        MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1, MissionAssignmentV1, MissionMutationRequestV1,
        MissionObservationV1, MissionOperationRequestV1, MissionOperationStateV1,
        MissionResumeRequestV1, MissionSuspendForApprovalRequestV1, WarmPoolStatusSnapshotV1,
        WarmPoolTerminateRequestV1,
        warm_pool::{
            AttemptBindingV1, CloudMissionKindV1, IsolationProfileV1, PodClaimReceiptV1,
            PodResourceAllocationV1, PodUidV1, QualifiedRuntimeClassV1, TenantQuotaConfigV1,
            TerminationReasonV1, VirginNetworkModeV1, VirginPodCandidateV1,
            WARM_POOL_CONFIG_SCHEMA_V1, WarmPoolConfigV1, WarmPoolError, WarmPoolManager,
            verify_kernel_isolation_runtime_class,
        },
    },
    api::{GatewayState, TenantGateway, gateway_router},
    audit::Store,
    control::{
        egress_decision::{
            EgressBindingV1, EgressChannelOpeningRequestV1, EgressConnectPermitRequestV1,
            EgressGrantableV1, EgressTenantPolicyV1, egress_resolution_digest_v1,
        },
        *,
    },
    egress::{
        browser_profile::{
            BROWSER_EGRESS_PROFILE_SCHEMA_V1, BrowserEgressDecisionV1, BrowserEgressDenyReasonV1,
            BrowserEgressOutcomeV1, BrowserEgressProfileV1, C12ChannelV1, C12RelayRequestV1,
            DurableConnectPermitV1, EgressMissionKindV1, IpCidrV1, PinnedC12EndpointV1,
            verify_worker_zero_llm_secrets,
        },
        ids::{DigestV1, IdV1},
    },
    guard_v1::{
        APPROVAL_V1_PROFILE_ID, CONTRACT_V1, CONTRACT_V1_1,
        approval::{ApprovalV1Correlation, HEADER_MAPPING_PROFILE},
        kill_switch::{KillSwitchCoordinator, KillSwitchScope},
        policy::{GuardProfileMode, GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig},
        wire::{GuardEvaluateResponseV1_1, GuardRevocationResponseV1, WireGuardDecision},
    },
    local_pro::{
        BubblewrapBackendOptionsV1, ConfinementBackendPlanV1, ContainerBackendOptionsV1,
        EgressVerdictV1, HECTOR_LOCAL_PRO_SCHEMA_VERSION, HectorLocalProConfigV1,
        HectorMtlsChannelV1, LinuxSeccompArch, LocalInferenceConfigV1, LocalInferenceRuntimeV1,
        LocalProBackendV1, ResourceLimitsV1, WorkerIdentityBindingV1, build_seccomp_bpf_filter,
        evaluate_outbound_target, generate_seatbelt_profile,
        plan_confined_execution_with_ambient_keys,
    },
    model::{CommandSpec, DecisionRequest},
    policy::{self, Policy, canonical_policy_sha256},
    redaction::Redactor,
    relay::RelayEndpointV1,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, KubernetesError, KubernetesJobError,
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
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Barrier, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use tower::ServiceExt as _;
use uuid::Uuid;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const HMAC_KEY_A: &[u8] = b"audit-wave-tenant-a-hmac-key-0123456789";
const RUNNER_A: &str = "audit-wave-runner-a-token-000000000001";
const VIEWER_A: &str = "audit-wave-viewer-a-token-000000000002";
const AIFM_OP_TOKEN: &str = "audit-wave-aifm-op-token-000000000005";
const AIFM_READ_TOKEN: &str = "audit-wave-aifm-read-token-000000000006";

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
}
impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

fn future_deadline_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        + 120_000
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

#[derive(Default)]
struct FaultyK8sState {
    jobs: HashMap<String, (ObservedJob, Vec<ObservedJobPod>)>,
    manifests: HashMap<String, Value>,
    deleted_jobs: Vec<(String, String)>,
    rev_counter: u64,
}

struct FaultyK8sBackend {
    cluster_id: String,
    namespace: String,
    state: Mutex<FaultyK8sState>,
    fail_delete_transient: AtomicBool,
}

impl FaultyK8sBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cluster_id: "cluster-audit-wave".into(),
            namespace: "aifm-audit".into(),
            state: Mutex::new(FaultyK8sState::default()),
            fail_delete_transient: AtomicBool::new(false),
        })
    }

    fn set_fail_delete(&self, fail: bool) {
        self.fail_delete_transient.store(fail, Ordering::Release);
    }

    fn live_job_count(&self) -> usize {
        self.state.lock().unwrap().jobs.len()
    }

    fn manifest_for_job(&self, job_name: &str) -> Option<Value> {
        self.state.lock().unwrap().manifests.get(job_name).cloned()
    }
}

impl MissionRuntimeBackend for FaultyK8sBackend {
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
            if profile.requires_kernel_isolation_runtime_class() {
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
            guard.manifests.insert(spec.job_name.clone(), manifest);
            guard.rev_counter += 1;
            let job = ObservedJob {
                cluster_id: self.cluster_id.clone(),
                namespace: self.namespace.clone(),
                job_name: spec.job_name.clone(),
                job_uid: Uuid::new_v4().to_string(),
                resource_version: guard.rev_counter.to_string(),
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
                started_at: Some("2026-12-07T00:00:00Z".into()),
            };
            guard
                .jobs
                .insert(spec.job_name.clone(), (job.clone(), vec![pod]));
            Ok(job)
        })
    }
    fn get_job<'a>(&'a self, job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async move {
            let guard = self.state.lock().unwrap();
            Ok(guard.jobs.get(job_name).map(|(j, _)| j.clone()))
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
                Some((job, pods)) if job.job_uid == expected_job_uid => Ok(pods.clone()),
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
            if self.fail_delete_transient.load(Ordering::Acquire) {
                return Err(KubernetesJobError::Transport(KubernetesError::ApiRejected(
                    503,
                )));
            }
            let mut guard = self.state.lock().unwrap();
            let Some((job, _)) = guard.jobs.get(job_name) else {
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

fn default_guard_rules() -> GuardV1PolicyRules {
    GuardV1PolicyRules {
        policy_revision: 7,
        profile: GuardProfileMode::Strict,
        allowed_workspace_roots: vec!["/workspace".into()],
        allowed_egress_hosts: vec!["api.github.com".into()],
        ..GuardV1PolicyRules::default()
    }
}

struct RestartableLot2Harness {
    _dir: TempDir,
    db_a_path: PathBuf,
    aifm_state_dir: PathBuf,
    op_tok_path: PathBuf,
    read_tok_path: PathBuf,
    tenant_a_uuid: Uuid,
    tenant_a_id: String,
    installation_id: Uuid,
    max_active_missions: u32,
    guard_rules: GuardV1PolicyRules,
    k8s: Arc<FaultyK8sBackend>,
    clock: Arc<ManualClock>,
    store_a: Arc<Store>,
    aifm: Arc<AifmService>,
    kill_switch: Arc<KillSwitchCoordinator>,
    router: Router,
    policy_sha256: String,
}

impl RestartableLot2Harness {
    fn create(max_active_missions: u32, guard_rules: GuardV1PolicyRules) -> Self {
        let dir = private_tempdir("audit-wave-lot2-");
        let tenant_a_uuid = Uuid::new_v4();
        let tenant_a_id = tenant_a_uuid.to_string();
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
        let op_tok_path = dir.path().join("aifm-op.token");
        let read_tok_path = dir.path().join("aifm-read.token");
        write_private(&op_tok_path, AIFM_OP_TOKEN.as_bytes());
        write_private(&read_tok_path, AIFM_READ_TOKEN.as_bytes());

        let aifm_state_dir = dir.path().join("aifm-state");
        let k8s = FaultyK8sBackend::new();
        let clock = ManualClock::new(BASE_NOW);
        let policy_sha256 = canonical_policy_sha256(READINESS_POLICY_JSON.as_bytes());

        let (aifm, kill_switch, router) = Self::build_runtime(
            &aifm_state_dir,
            &op_tok_path,
            &read_tok_path,
            tenant_a_uuid,
            &tenant_a_id,
            installation_id,
            max_active_missions,
            &guard_rules,
            Arc::clone(&store_a),
            Arc::clone(&k8s),
            Arc::clone(&clock),
        );

        Self {
            _dir: dir,
            db_a_path,
            aifm_state_dir,
            op_tok_path,
            read_tok_path,
            tenant_a_uuid,
            tenant_a_id,
            installation_id,
            max_active_missions,
            guard_rules,
            k8s,
            clock,
            store_a,
            aifm,
            kill_switch,
            router,
            policy_sha256,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_runtime(
        aifm_state_dir: &Path,
        op_tok_path: &Path,
        read_tok_path: &Path,
        tenant_a_uuid: Uuid,
        tenant_a_id: &str,
        installation_id: Uuid,
        max_active_missions: u32,
        guard_rules: &GuardV1PolicyRules,
        store_a: Arc<Store>,
        k8s: Arc<FaultyK8sBackend>,
        clock: Arc<ManualClock>,
    ) -> (Arc<AifmService>, Arc<KillSwitchCoordinator>, Router) {
        let initial_policy: Policy = serde_json::from_str(READINESS_POLICY_JSON).unwrap();
        let (aifm, _policy_handle, aifm_redactor) = AifmService::new(
            aifm_state_dir,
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
                worker_mtls_secret_name: Some("unleash-worker-mtls".into()),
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
                    token_file: op_tok_path.to_path_buf(),
                    mtls_allowed_identities: Vec::new(),
                },
                AifmMachineCredentialConfig {
                    credential_id: "aifm-read".into(),
                    principal_id: Uuid::new_v4(),
                    tenant_id: tenant_a_uuid,
                    installation_id,
                    role: AifmMachineRole::Read,
                    token_file: read_tok_path.to_path_buf(),
                    mtls_allowed_identities: Vec::new(),
                },
            ],
            initial_policy,
            READINESS_POLICY_JSON.as_bytes(),
            k8s,
            clock,
            &Redactor::new(vec![]),
        )
        .unwrap();

        let mut guard_cfg = GuardV1Config::default();
        guard_cfg.tenants.insert(
            tenant_a_id.to_owned(),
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

        let state = GatewayState::for_tenants_with_backend(
            vec![TenantGateway {
                tenant_id: tenant_a_id.to_owned(),
                store: store_a,
                runner_token: RUNNER_A.into(),
                viewer_token: VIEWER_A.into(),
            }],
            Policy::default(),
            None,
            Redactor::new(vec!["fixture-private-provider-secret".into()]),
        )
        .unwrap()
        .with_aifm(Arc::clone(&aifm), aifm_redactor)
        .unwrap()
        .with_guard_v1(guard_cfg)
        .unwrap();
        let kill_switch = Arc::clone(state.kill_switch());
        let router = gateway_router(state);
        (aifm, kill_switch, router)
    }

    /// True cold restart: rebuilds `Store`, `AifmService`, `GuardV1Runtime`, and `KillSwitchCoordinator`
    /// fresh from SQLite files on disk (zero retained in-memory maps).
    fn cold_restart(&mut self) {
        let reopened_store = Arc::new(
            Store::open_for_tenant(
                &self.db_a_path,
                &self.tenant_a_id,
                Redactor::new(vec!["fixture-private-provider-secret".into()]),
                10_000,
            )
            .expect("reopen Store15 SQLite after cold restart"),
        );
        let (aifm, kill_switch, router) = Self::build_runtime(
            &self.aifm_state_dir,
            &self.op_tok_path,
            &self.read_tok_path,
            self.tenant_a_uuid,
            &self.tenant_a_id,
            self.installation_id,
            self.max_active_missions,
            &self.guard_rules,
            Arc::clone(&reopened_store),
            Arc::clone(&self.k8s),
            Arc::clone(&self.clock),
        );
        self.store_a = reopened_store;
        self.aifm = aifm;
        self.kill_switch = kill_switch;
        self.router = router;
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
                workflow: "workflow-audit-wave".into(),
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

    async fn submit_mission(&self, mission_id: Uuid) -> (Uuid, MissionObservationV1) {
        self.submit_mission_with_profile(mission_id, "bootstrap-abc-v1")
            .await
    }

    async fn submit_mission_with_profile(
        &self,
        mission_id: Uuid,
        profile: &str,
    ) -> (Uuid, MissionObservationV1) {
        let op_id = Uuid::new_v4();
        let attempt_id = Uuid::new_v4();
        let mut req = self.mission_request(op_id, mission_id, attempt_id);
        req.profile = profile.into();
        let (st, val) = self
            .send(
                Method::POST,
                &format!(
                    "/api/v1/installations/{}/mission-operations",
                    self.installation_id
                ),
                AIFM_OP_TOKEN,
                &[],
                Some(serde_json::to_value(req).unwrap()),
            )
            .await;
        assert_eq!(st, StatusCode::ACCEPTED, "submit_mission({profile}): {val}");
        let obs: MissionObservationV1 = serde_json::from_value(val).unwrap();
        (op_id, obs)
    }

    fn provision_egress_worker(&self, session_id: &str) -> EgressBindingV1 {
        let mut admission = relay_admission_fixture::decision_admission(&self.store_a);
        let request = DecisionRequest {
            profile: "observe".into(),
            request_id: Uuid::new_v4().to_string(),
            session_id: Some(session_id.into()),
            ..admission.decision_request.clone()
        };
        let stored = self
            .store_a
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
        let worker = relay_admission_fixture::running_from(&self.store_a, admission);
        EgressBindingV1 {
            session_id: worker.launch.session_id.clone(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            channel_id: IdV1::random(),
            epoch: 1,
            context_digest: DigestV1::of(b"audit-wave-egress-ctx"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_v1_1_body(
    request_id: &str,
    eval_id: &str,
    action_id: &str,
    mission_id: &str,
    agent_id: &str,
    project_id: &str,
    action_kind: &str,
    approval_resolution: Option<Value>,
) -> Value {
    let mut body = json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": request_id,
        "authorization_evaluation_id": eval_id,
        "action_id": action_id,
        "action_kind": action_kind,
        "verb": if action_kind == "local_read" { "fs.read" } else { "mail.send" },
        "subject": {
            "kind": "invocation",
            "canonical_key": format!("agent:{agent_id}"),
            "principal_id": "user:operator-1",
            "cause_ref": format!("mission:{mission_id}"),
            "agent_id": agent_id,
            "mission_id": mission_id,
            "role_id": "mission_worker",
            "role_version": 1
        },
        "target_scope": format!("project:{project_id}|scope_rev:1|policy_rev:7"),
        "resources": if action_kind == "local_read" {
            json!(["/workspace/readme.txt"])
        } else {
            json!(["connector:mail:board@example.invalid"])
        },
        "resource_count": 1,
        "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "intent_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "action_deadline_ms": future_deadline_ms(),
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": ["network_egress_proxy_only"]
        },
        "attributes": {
            "recipient": "board@example.invalid"
        }
    });
    if let Some(res) = approval_resolution {
        body["approval_resolution"] = res;
    }
    body
}

// ============================================================================
// LOT 2 ADVERSARIAL & RESILIENCE TESTS
// ============================================================================

#[tokio::test]
async fn lot2_cold_sqlite_restart_between_suspend_for_approval_and_resume() {
    let mut h = RestartableLot2Harness::create(1, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let (op1, obs1) = h.submit_mission(mission_id).await;
    let pod1_uid = obs1.pod_uid.clone().expect("Pod 1 UID");
    let job1_uid = obs1.job_uid.clone().expect("Job 1 UID");
    assert_eq!(h.k8s.live_job_count(), 1);

    let approval_digest = format!("sha256:{HASH_A}");
    let ckpt_sha = format!("sha256:{HASH_B}");
    let suspend_req = MissionSuspendForApprovalRequestV1 {
        schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(job1_uid),
        pod_uid: Some(pod1_uid.clone()),
        approval_request_id: "appr_v1_cold_restart_0001".into(),
        approval_digest: approval_digest.clone(),
        checkpoint_sha256: ckpt_sha.clone(),
        checkpoint_generation: 1,
        approval_expires_at: Some(BASE_NOW + 600),
        reason: Some("waiting_human_approval_across_restart".into()),
        data_workspace_id: None,
    };
    let (st_susp, val_susp) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/suspend-for-approval",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(suspend_req).unwrap()),
        )
        .await;
    assert_eq!(st_susp, StatusCode::OK, "suspend: {val_susp}");
    let susp_obs: MissionObservationV1 = serde_json::from_value(val_susp).unwrap();
    assert_eq!(
        susp_obs.state,
        MissionOperationStateV1::SuspendedForApproval
    );
    assert_eq!(h.k8s.live_job_count(), 0);

    // COLD GATEWAY RESTART
    h.cold_restart();

    let op2 = Uuid::new_v4();
    let resume_req = MissionResumeRequestV1 {
        schema_version: MISSION_RESUME_REQUEST_V1.into(),
        resume_operation_id: op2,
        resume_attempt_id: Uuid::new_v4(),
        expected_generation: 1,
        expected_policy_generation: 1,
        policy_digest: h.policy_sha256.clone(),
        approval_request_id: "appr_v1_cold_restart_0001".into(),
        approval_digest,
        approval_id: "c15-cold-001".into(),
        approver_id: "user:operator-1".into(),
        approved_at: BASE_NOW + 30,
        checkpoint_sha256: ckpt_sha,
        checkpoint_generation: 1,
        expires_at: BASE_NOW + 600,
        data_workspace_id: None,
    };
    let (st_res, val_res) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/resume",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(resume_req).unwrap()),
        )
        .await;
    assert_eq!(
        st_res,
        StatusCode::ACCEPTED,
        "resume after cold restart: {val_res}"
    );
    let obs2: MissionObservationV1 = serde_json::from_value(val_res).unwrap();
    assert_eq!(obs2.operation_id, op2);
    assert_eq!(obs2.generation, 2);
    let pod2_uid = obs2.pod_uid.expect("Pod 2 UID");
    assert_ne!(
        pod2_uid, pod1_uid,
        "Pod 2 UID must differ from Pod 1 UID after cold restart"
    );
    assert_eq!(h.k8s.live_job_count(), 1);
}

#[tokio::test]
async fn lot2_kill_switch_revocation_survives_cold_gateway_restart_across_aifm_guard_and_egress() {
    let mut h = RestartableLot2Harness::create(4, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let mission_str = mission_id.to_string();
    let (op1, obs1) = h.submit_mission(mission_id).await;

    // Suspend mission first so we can attempt a late `/resume` AFTER revocation + cold restart
    let approval_digest = format!("sha256:{HASH_A}");
    let ckpt_sha = format!("sha256:{HASH_B}");
    let (st_susp, _) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/suspend-for-approval",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(MissionSuspendForApprovalRequestV1 {
                    schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs1.job_uid.clone(),
                    pod_uid: obs1.pod_uid.clone(),
                    approval_request_id: "appr_v1_ks_restart".into(),
                    approval_digest: approval_digest.clone(),
                    checkpoint_sha256: ckpt_sha.clone(),
                    checkpoint_generation: 1,
                    approval_expires_at: Some(BASE_NOW + 600),
                    reason: None,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_susp, StatusCode::OK);

    // Provision a running worker whose `session_id == mission_str` for egress test
    let binding = h.provision_egress_worker(&mission_str);

    // Fire mission-scoped Kill-Switch via `POST /v1/revocations`
    let (st_rev, val_rev) = h
        .send(
            Method::POST,
            "/v1/revocations",
            RUNNER_A,
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": Uuid::new_v4().to_string(),
                "subject_kind": "mission",
                "subject_key": format!("mission:{mission_str}"),
                "scope": "global",
                "reason": "emergency kill-switch before gateway crash",
                "revision": 1,
                "actor_id": "user:secops",
            })),
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK, "revocation: {val_rev}");
    let _parsed: GuardRevocationResponseV1 = serde_json::from_value(val_rev).unwrap();

    // COLD GATEWAY RESTART (wipes ALL in-memory KillSwitchCoordinator & GuardV1Runtime maps!)
    h.cold_restart();

    // 1. Late AIFM `/resume` after cold restart MUST be refused fail-closed!
    let (st_res, val_res) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/resume",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(MissionResumeRequestV1 {
                    schema_version: MISSION_RESUME_REQUEST_V1.into(),
                    resume_operation_id: Uuid::new_v4(),
                    resume_attempt_id: Uuid::new_v4(),
                    expected_generation: 1,
                    expected_policy_generation: 1,
                    policy_digest: h.policy_sha256.clone(),
                    approval_request_id: "appr_v1_ks_restart".into(),
                    approval_digest,
                    approval_id: "c15-ks".into(),
                    approver_id: "user:operator-1".into(),
                    approved_at: BASE_NOW + 30,
                    checkpoint_sha256: ckpt_sha,
                    checkpoint_generation: 1,
                    expires_at: BASE_NOW + 600,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(
        st_res,
        StatusCode::CONFLICT,
        "late resume after revocation + cold restart must fail closed: {val_res}"
    );
    assert_eq!(h.k8s.live_job_count(), 0);

    // 2. Late GuardPort `/v1/evaluate` after cold restart MUST deny with SUBJECT_REVOKED!
    let (st_eval, val_eval) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            RUNNER_A,
            &[("x-unleash-guard-contract", CONTRACT_V1_1)],
            Some(eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &mission_str,
                "agent-ks-1",
                "proj-ks",
                "local_read",
                None,
            )),
        )
        .await;
    assert_eq!(st_eval, StatusCode::OK, "late evaluate: {val_eval}");
    let eval_resp: GuardEvaluateResponseV1_1 = serde_json::from_value(val_eval).unwrap();
    assert_eq!(eval_resp.decision, WireGuardDecision::Deny);
    assert_eq!(eval_resp.reason_code, "SUBJECT_REVOKED");

    // 3. Late Egress `channel-openings` AND `connect-permits` after cold restart -> 403 `egress_revoked`!
    let opening = EgressChannelOpeningRequestV1 {
        version: 1,
        observation_id: IdV1::random(),
        binding: binding.clone(),
    };
    let (st_open, val_open) = h
        .send(
            Method::POST,
            "/api/v1/egress/channel-openings",
            RUNNER_A,
            &[],
            Some(serde_json::to_value(&opening).unwrap()),
        )
        .await;
    assert_eq!(
        st_open,
        StatusCode::FORBIDDEN,
        "channel-openings after cold restart must return 403: {val_open}"
    );
    assert_eq!(val_open["error"]["code"], "egress_revoked");

    let ip: IpAddr = "140.82.121.6".parse().unwrap();
    let permit_req = EgressConnectPermitRequestV1 {
        version: 1,
        opening_id: opening.observation_id.clone(),
        decision_id: IdV1::random(),
        binding: binding.clone(),
        flow_id: 1,
        ip,
        resolution_digest: egress_resolution_digest_v1(&[ip]).unwrap(),
    };
    let (st_perm, val_perm) = h
        .send(
            Method::POST,
            "/api/v1/egress/connect-permits",
            RUNNER_A,
            &[],
            Some(serde_json::to_value(&permit_req).unwrap()),
        )
        .await;
    assert_eq!(
        st_perm,
        StatusCode::FORBIDDEN,
        "connect-permits after cold restart must return 403: {val_perm}"
    );
    assert_eq!(val_perm["error"]["code"], "egress_revoked");

    // 4. Tenant-wide revocation also survives cold restart and blocks NEW mission submission!
    let (st_trev, val_trev) = h
        .send(
            Method::POST,
            "/v1/revocations",
            RUNNER_A,
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": Uuid::new_v4().to_string(),
                "subject_kind": "tenant",
                "subject_key": format!("tenant:{}", h.tenant_a_id),
                "scope": "global",
                "reason": "tenant emergency shutdown",
                "revision": 2,
                "actor_id": "user:secops",
            })),
        )
        .await;
    assert_eq!(st_trev, StatusCode::OK, "tenant revocation: {val_trev}");

    h.cold_restart();

    let (st_new, val_new) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(h.mission_request(
                    Uuid::new_v4(),
                    Uuid::new_v4(),
                    Uuid::new_v4(),
                ))
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(
        st_new,
        StatusCode::CONFLICT,
        "new mission after tenant revocation + cold restart must fail closed: {val_new}"
    );
}

#[tokio::test]
async fn lot2_approval_v1_double_spend_after_cold_restart_and_profile_downgrade_blocked() {
    let mut h = RestartableLot2Harness::create(2, default_guard_rules());
    let mission_1 = Uuid::new_v4().to_string();
    let agent_1 = Uuid::new_v4().to_string();
    let action_1 = Uuid::new_v4().to_string();
    let p1_eval = Uuid::new_v4().to_string();

    // Phase 1 under `approval_v1` -> RequireApproval
    let (st1, val1) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            RUNNER_A,
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
            ],
            Some(eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &p1_eval,
                &action_1,
                &mission_1,
                &agent_1,
                "proj-appr",
                "connector_write",
                None,
            )),
        )
        .await;
    assert_eq!(st1, StatusCode::OK, "phase1: {val1}");
    let r1: GuardEvaluateResponseV1_1 = serde_json::from_value(val1).unwrap();
    assert_eq!(r1.decision, WireGuardDecision::RequireApproval);
    let corr = ApprovalV1Correlation::from_constraints(&r1.constraints)
        .expect("Phase 1 approval_v1 correlation");

    let now_epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let resolution_ok = json!({
        "approval_id": "c15-appr-cold-001",
        "previous_evaluation_id": p1_eval,
        "decision": "approved",
        "actor_id": "user:operator-1",
        "decided_at_ms": now_epoch_ms,
        "note": "Approved in AIFM C15",
        "approval_digest": corr.approval_digest,
    });

    // Phase 2 consumes approval -> Allow
    let (st2, val2) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            RUNNER_A,
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
            ],
            Some(eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_1,
                &mission_1,
                &agent_1,
                "proj-appr",
                "connector_write",
                Some(resolution_ok.clone()),
            )),
        )
        .await;
    assert_eq!(st2, StatusCode::OK, "phase2: {val2}");
    let r2: GuardEvaluateResponseV1_1 = serde_json::from_value(val2).unwrap();
    assert_eq!(r2.decision, WireGuardDecision::Allow);

    // COLD GATEWAY RESTART (wipes in-memory `consumed_approvals` HashMap!)
    h.cold_restart();

    // Attack A: Replay approval_v1 with brand-new request_id & evaluation_id after cold restart ->
    // MUST be denied with `APPROVAL_ALREADY_CONSUMED`!
    let (st3, val3) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            RUNNER_A,
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
            ],
            Some(eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_1,
                &mission_1,
                &agent_1,
                "proj-appr",
                "connector_write",
                Some(resolution_ok),
            )),
        )
        .await;
    assert_eq!(st3, StatusCode::OK, "replay after restart: {val3}");
    let r3: GuardEvaluateResponseV1_1 = serde_json::from_value(val3).unwrap();
    assert_eq!(r3.decision, WireGuardDecision::Deny);
    assert_eq!(r3.reason_code, "APPROVAL_ALREADY_CONSUMED");

    // Attack B: Profile downgrade bypass (`approval_v1` in Phase 1 -> NO mapping profile header
    // in Phase 2 omitting `approval_digest`) MUST fail closed!
    let mission_2 = Uuid::new_v4().to_string();
    let agent_2 = Uuid::new_v4().to_string();
    let action_2 = Uuid::new_v4().to_string();
    let p1_eval_b = Uuid::new_v4().to_string();
    let (st_b1, val_b1) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            RUNNER_A,
            &[
                ("x-unleash-guard-contract", CONTRACT_V1_1),
                (HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID),
            ],
            Some(eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &p1_eval_b,
                &action_2,
                &mission_2,
                &agent_2,
                "proj-appr",
                "connector_write",
                None,
            )),
        )
        .await;
    assert_eq!(st_b1, StatusCode::OK);
    let r_b1: GuardEvaluateResponseV1_1 = serde_json::from_value(val_b1).unwrap();
    let _corr_b = ApprovalV1Correlation::from_constraints(&r_b1.constraints).unwrap();

    // Send Phase 2 WITHOUT `X-Unleash-Guard-Mapping-Profile` and with a forged `approval_digest`!
    // Before L2-C3 fix, omitting the header downgraded to `none_accepted` and skipped approval_v1 verification.
    let (st_dg, val_dg) = h
        .send(
            Method::POST,
            "/v1/evaluate",
            RUNNER_A,
            &[("x-unleash-guard-contract", CONTRACT_V1_1)],
            Some(eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                &action_2,
                &mission_2,
                &agent_2,
                "proj-appr",
                "connector_write",
                Some(json!({
                    "approval_id": "forged-non-v1-approval-id",
                    "previous_evaluation_id": p1_eval_b,
                    "decision": "approved",
                    "actor_id": "user:attacker",
                    "decided_at_ms": now_epoch_ms,
                    "note": "downgrade attempt with forged digest",
                    "approval_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                })),
            )),
        )
        .await;
    assert_eq!(st_dg, StatusCode::OK, "downgrade attempt: {val_dg}");
    let r_dg: GuardEvaluateResponseV1_1 = serde_json::from_value(val_dg).unwrap();
    assert_eq!(
        r_dg.decision,
        WireGuardDecision::Deny,
        "profile downgrade on Phase 2 must fail closed"
    );
    assert_eq!(r_dg.reason_code, "APPROVAL_DIGEST_MISMATCH");
}

#[tokio::test]
async fn lot2_project_scoped_revocation_does_not_escalate_to_other_projects() {
    let mut h = RestartableLot2Harness::create(2, default_guard_rules());
    let shared_agent = format!("agent-shared-{}", Uuid::new_v4().simple());

    // Revoke `shared_agent` ONLY in `proj-alpha` (`scope: "project"`)
    let (st_rev, val_rev) = h
        .send(
            Method::POST,
            "/v1/revocations",
            RUNNER_A,
            &[("x-unleash-guard-contract", CONTRACT_V1)],
            Some(json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": Uuid::new_v4().to_string(),
                "subject_kind": "agent",
                "subject_key": format!("agent:{shared_agent}"),
                "scope": "project",
                "project_id": "proj-alpha",
                "reason": "scoped to proj-alpha only",
                "revision": 1,
                "actor_id": "user:ops",
            })),
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK, "project revocation: {val_rev}");

    for phase in ["before_restart", "after_restart"] {
        if phase == "after_restart" {
            h.cold_restart();
        }
        // In `proj-alpha`: DENIED (`SUBJECT_REVOKED`)
        let (st_a, val_a) = h
            .send(
                Method::POST,
                "/v1/evaluate",
                RUNNER_A,
                &[("x-unleash-guard-contract", CONTRACT_V1_1)],
                Some(eval_v1_1_body(
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    &shared_agent,
                    "proj-alpha",
                    "local_read",
                    None,
                )),
            )
            .await;
        assert_eq!(st_a, StatusCode::OK);
        let resp_a: GuardEvaluateResponseV1_1 = serde_json::from_value(val_a).unwrap();
        assert_eq!(
            resp_a.decision,
            WireGuardDecision::Deny,
            "{phase}: proj-alpha must deny"
        );
        assert_eq!(resp_a.reason_code, "SUBJECT_REVOKED");

        // In `proj-beta`: ALLOWED (project-scoped revocation must NOT escalate!)
        let (st_b, val_b) = h
            .send(
                Method::POST,
                "/v1/evaluate",
                RUNNER_A,
                &[("x-unleash-guard-contract", CONTRACT_V1_1)],
                Some(eval_v1_1_body(
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    &shared_agent,
                    "proj-beta",
                    "local_read",
                    None,
                )),
            )
            .await;
        assert_eq!(st_b, StatusCode::OK);
        let resp_b: GuardEvaluateResponseV1_1 = serde_json::from_value(val_b).unwrap();
        assert_eq!(
            resp_b.decision,
            WireGuardDecision::Allow,
            "{phase}: proj-beta must remain unaffected"
        );
    }
}

#[tokio::test]
async fn lot2_k8s_delete_failure_on_suspend_never_releases_quota_and_cancel_stays_monotone() {
    let h = RestartableLot2Harness::create(1, default_guard_rules());
    let mission_1 = Uuid::new_v4();
    let (op1, obs1) = h.submit_mission(mission_1).await;
    assert_eq!(h.k8s.live_job_count(), 1);

    // Inject transient K8s 503 during delete
    h.k8s.set_fail_delete(true);
    let (st_fail, val_fail) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/suspend-for-approval",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(MissionSuspendForApprovalRequestV1 {
                    schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs1.job_uid.clone(),
                    pod_uid: obs1.pod_uid.clone(),
                    approval_request_id: "appr_v1_k8s_503".into(),
                    approval_digest: format!("sha256:{HASH_A}"),
                    checkpoint_sha256: format!("sha256:{HASH_B}"),
                    checkpoint_generation: 1,
                    approval_expires_at: Some(BASE_NOW + 600),
                    reason: None,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(
        st_fail,
        StatusCode::SERVICE_UNAVAILABLE,
        "suspend must return 503 on K8s delete failure: {val_fail}"
    );
    assert_eq!(h.k8s.live_job_count(), 1);
    assert_eq!(
        h.aifm
            .store()
            .active_quota_count(h.installation_id, h.tenant_a_uuid)
            .unwrap(),
        1,
        "quota MUST remain held while Pod 1 deletion failed"
    );

    // 2nd mission must be rejected (quota full)
    let (st_q, val_q) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(h.mission_request(
                    Uuid::new_v4(),
                    Uuid::new_v4(),
                    Uuid::new_v4(),
                ))
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_q, StatusCode::TOO_MANY_REQUESTS, "quota check: {val_q}");

    // K8s recovers -> cancel op1 -> reconcile via GET MUST remain cancelled/terminal monotonically
    h.k8s.set_fail_delete(false);
    let (st_c, val_c) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/cancel",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(MissionMutationRequestV1 {
                    schema_version: MISSION_CANCEL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs1.job_uid.clone(),
                    pod_uid: obs1.pod_uid.clone(),
                    reason: Some("operator cancel".into()),
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_c, StatusCode::ACCEPTED, "cancel: {val_c}");

    let (st_get, val_get) = h
        .send(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            AIFM_READ_TOKEN,
            &[],
            None,
        )
        .await;
    assert_eq!(st_get, StatusCode::OK, "get after cancel: {val_get}");
    let obs_after: MissionObservationV1 = serde_json::from_value(val_get).unwrap();
    assert!(
        !obs_after.accepted,
        "cancelled mission must never revert to accepted=true"
    );
    assert!(matches!(
        obs_after.state,
        MissionOperationStateV1::Cancelled | MissionOperationStateV1::Removed
    ));
}

// ============================================================================
// LOT 3 ADVERSARIAL SSRF & MULTI-THREADED WARM-POOL CONCURRENCY TESTS
// ============================================================================

fn sample_browser_profile(
    tenant_id: Uuid,
    mission_id: Uuid,
    attempt_id: Uuid,
) -> BrowserEgressProfileV1 {
    BrowserEgressProfileV1 {
        schema_version: BROWSER_EGRESS_PROFILE_SCHEMA_V1.to_owned(),
        tenant_id,
        mission_id,
        attempt_id,
        mission_kind: EgressMissionKindV1::WebResearch,
        c12_control_endpoint: PinnedC12EndpointV1 {
            host: "aifm-c12.aifm-system.svc.cluster.local".to_owned(),
            port: 8443,
            require_mtls: true,
            pinned_ca_sha256: DigestV1::of(b"aifm-c12-root-ca-audit"),
            allowed_channels: vec![C12ChannelV1::Bootstrap, C12ChannelV1::LlmRelayC14],
            zero_llm_keys_in_worker: true,
            pinned_ips: vec!["10.96.12.10".parse().unwrap()],
        },
        allow_http_port_80: true,
        max_resolution_ips: 8,
        denied_extra_cidrs: vec!["203.0.114.0/24".to_owned()],
    }
}

fn active_permit(
    tenant_id: Uuid,
    mission_id: Uuid,
    attempt_id: Uuid,
    host: &str,
    port: u16,
    now_ms: i64,
) -> DurableConnectPermitV1 {
    DurableConnectPermitV1 {
        permit_id: IdV1::random(),
        tenant_id,
        mission_id,
        attempt_id,
        mission_kind: EgressMissionKindV1::WebResearch,
        host: host.to_owned(),
        port,
        not_before_ms: now_ms - 1_000,
        expires_at_ms: now_ms + 60_000,
        revoked: false,
        revoked_at_ms: None,
        audit_seq: 42,
        audit_hash: DigestV1::of(b"durable-audit-entry-42").as_str().to_owned(),
        resolution_digest: None,
    }
}

#[test]
fn lot3_anti_ssrf_redirects_scheme_port_ipv6_transitions_c12_path_and_redaction() {
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let mission_a = Uuid::new_v4();
    let attempt_a = Uuid::new_v4();
    let now = 1_700_000_000_000i64;
    let profile = sample_browser_profile(tenant_a, mission_a, attempt_a);
    let permit = active_permit(tenant_a, mission_a, attempt_a, "docs.example.com", 443, now);
    let public_ip = vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

    // 1. Pinned resolved IPs returned in decision (DNS-rebinding mitigation)
    let permits = vec![permit.clone()];
    let ok_dec = profile
        .evaluate_web_request("https://docs.example.com/guide", &public_ip, &permits, now)
        .unwrap();
    assert!(ok_dec.allowed);
    assert_eq!(ok_dec.audit_record.outcome, BrowserEgressOutcomeV1::Allowed);
    assert_eq!(ok_dec.pinned_resolved_ips, public_ip);

    // 2. HTTP 30x redirect to IMDS blocked via `evaluate_redirect_hop`
    let redir_imds = profile
        .evaluate_redirect_hop(
            "https://docs.example.com/start",
            "http://169.254.169.254/latest/meta-data/",
            1,
            3,
            &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            &permits,
            now,
        )
        .unwrap();
    assert!(!redir_imds.allowed);

    // 3. HTTPS -> HTTP redirect downgrade blocked
    let redir_dg = profile
        .evaluate_redirect_hop(
            "https://docs.example.com/start",
            "http://docs.example.com/plain",
            1,
            3,
            &public_ip,
            &permits,
            now,
        )
        .unwrap();
    assert!(!redir_dg.allowed);
    assert_eq!(
        redir_dg.deny_reason,
        Some(BrowserEgressDenyReasonV1::SchemeNotPermitted)
    );

    // 4. Redirect hop limit exceeded blocked
    let redir_limit = profile
        .evaluate_redirect_hop(
            "https://docs.example.com/hop3",
            "https://docs.example.com/hop4",
            3,
            3,
            &public_ip,
            &permits,
            now,
        )
        .unwrap();
    assert_eq!(
        redir_limit.deny_reason,
        Some(BrowserEgressDenyReasonV1::RedirectHopLimitExceeded)
    );

    // 5. Scheme/port mismatch (`http://docs.example.com:443/` downgrade) blocked!
    let scheme_port = profile
        .evaluate_web_request(
            "http://docs.example.com:443/downgrade",
            &public_ip,
            &permits,
            now,
        )
        .unwrap();
    assert!(!scheme_port.allowed);

    // 6. C12 IPv6 transition bypasses (`::169.254.169.254`, `64:ff9b::169.254.169.254`,
    //    `2002:a9fe:a9fe::1`, loopback `127.0.0.1`, and `denied_extra_cidrs`) blocked
    //    both at config-pin validation AND at runtime resolution!
    for bad_ip in [
        IpAddr::V6("::169.254.169.254".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("64:ff9b::169.254.169.254".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("2002:a9fe:a9fe::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(203, 0, 114, 5)),
    ] {
        // 6a. Pinned IP set to forbidden IP -> refused at validation OR denied at evaluation
        let mut p_c12 = profile.clone();
        p_c12.c12_control_endpoint.pinned_ips = vec![bad_ip];
        let c12_req = C12RelayRequestV1 {
            channel: C12ChannelV1::LlmRelayC14,
            host: p_c12.c12_control_endpoint.host.clone(),
            port: 8443,
            using_mtls: true,
            presented_ca_sha256: Some(p_c12.c12_control_endpoint.pinned_ca_sha256.clone()),
        };
        let res_pinned = p_c12.evaluate_c12_request_with_path(
            &c12_req,
            "/internal/v1/llm/relay",
            &[bad_ip],
            &["PATH"],
        );
        assert!(
            res_pinned.as_ref().map_or(true, |d| !d.allowed),
            "C12 pinned_ip must block forbidden/transition IP {bad_ip}: {res_pinned:?}"
        );
        // 6b. Clean pinned_ip (`10.96.12.10`) but DNS resolves to forbidden IP -> denied!
        let res_resolved = profile
            .evaluate_c12_request_with_path(
                &c12_req,
                "/internal/v1/llm/relay",
                &[bad_ip],
                &["PATH"],
            )
            .unwrap();
        assert!(
            !res_resolved.allowed,
            "C12 runtime resolution must block forbidden/transition IP {bad_ip}: {res_resolved:?}"
        );
    }

    // 7. C12 path traversal `/internal/v1/llm/../admin` blocked!
    let c12_ok_req = C12RelayRequestV1 {
        channel: C12ChannelV1::LlmRelayC14,
        host: profile.c12_control_endpoint.host.clone(),
        port: 8443,
        using_mtls: true,
        presented_ca_sha256: Some(profile.c12_control_endpoint.pinned_ca_sha256.clone()),
    };
    let c12_trav = profile
        .evaluate_c12_request_with_path(
            &c12_ok_req,
            "/internal/v1/llm/../admin",
            &["10.96.12.10".parse().unwrap()],
            &["PATH"],
        )
        .unwrap();
    assert!(!c12_trav.allowed);

    // 8. Cross-tenant `permit_id` MUST NOT leak into audit decision!
    let foreign_permit =
        active_permit(tenant_b, mission_a, attempt_a, "docs.example.com", 443, now);
    let cross_dec = profile
        .evaluate_web_request(
            "https://docs.example.com/guide",
            &public_ip,
            &[foreign_permit],
            now,
        )
        .unwrap();
    assert!(!cross_dec.allowed);
    assert_eq!(
        cross_dec.audit_record.permit_id, None,
        "foreign tenant permit_id must never leak into audit"
    );

    // 9. Malformed URL carrying secret redacted to `[redacted_invalid_target]`
    let bad_url_dec = profile
        .evaluate_web_request(
            "https://sk-super-secret-token!@bad host",
            &public_ip,
            &permits,
            now,
        )
        .unwrap();
    assert!(!bad_url_dec.allowed);
    assert!(
        !bad_url_dec
            .audit_record
            .target_host_redacted
            .contains("sk-super-secret")
    );
    assert_eq!(
        bad_url_dec.audit_record.target_host_redacted,
        "[redacted_invalid_target]"
    );

    // 10. Leading/trailing whitespace host rejected
    let ws_dec = profile
        .evaluate_web_request("https:// docs.example.com /path", &public_ip, &permits, now)
        .unwrap();
    assert!(!ws_dec.allowed);

    // 11. Non-canonical CIDR prefixes rejected
    assert!(IpCidrV1::parse("10.0.0.0/+8").is_err());
    assert!(IpCidrV1::parse("10.0.0.0/008").is_err());

    // 12. `CLAUDE_CODE_OAUTH_TOKEN` detected by `verify_worker_zero_llm_secrets`
    assert!(verify_worker_zero_llm_secrets(&["PATH", "CLAUDE_CODE_OAUTH_TOKEN"]).is_err());

    // 13. `QualifiedRuntimeClassV1` JSON deserialization refuses `runc`; `kata-crun` refused!
    let runc_json = json!({
        "name": "runc",
        "handler": "runc",
        "isolation": "gvisor"
    });
    assert!(
        serde_json::from_value::<QualifiedRuntimeClassV1>(runc_json).is_err(),
        "forged runc QualifiedRuntimeClassV1 must fail serde try_from"
    );
    assert!(
        verify_kernel_isolation_runtime_class("kata-crun", "kata-crun", false).is_err(),
        "kata-crun must NOT pass strict Kata handler allowlist"
    );
}

#[test]
fn lot3_warm_pool_multithreaded_concurrent_claim_never_double_binds_and_specialization_failure_is_durable()
 {
    let dir = private_tempdir("audit-wave-warmpool-");
    let db_path = dir.path().join("warmpool-concurrency.sqlite");

    let cfg = WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.to_owned(),
        enabled: true,
        max_virgin_pods: 4,
        virgin_pod_ttl_ms: 300_000,
        target_admission_latency_ms: 3_000,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 4,
            max_cpu_millicores: 16_000,
            max_memory_mib: 16_384,
        },
    };
    let mgr = Arc::new(WarmPoolManager::open_durable(&db_path, cfg.clone()).unwrap());

    let make_candidate = |name: String| VirginPodCandidateV1 {
        pod_uid: PodUidV1::random(),
        pod_name: name,
        namespace: "ai-guard-cloud".into(),
        image_ref: IMAGE_REF.into(),
        runtime_class_name: "gvisor".into(),
        runtime_class_handler: "runsc".into(),
        runtime_class_deleting: false,
        read_only_root_filesystem: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        network_mode: VirginNetworkModeV1::None,
        mounted_volumes: vec![],
        env_vars: BTreeMap::new(),
        secret_refs: vec![],
        labels: BTreeMap::from([(
            "app.kubernetes.io/managed-by".to_owned(),
            "ai-guard-warmpool".to_owned(),
        )]),
        annotations: BTreeMap::new(),
        resources: PodResourceAllocationV1 {
            cpu_millicores: 1_000,
            memory_mib: 1_024,
        },
    };

    for idx in 0..4 {
        mgr.admit_virgin_pod(
            make_candidate(format!("virgin-race-{idx}")),
            1_700_000_000_000,
        )
        .unwrap();
    }

    // 8 threads race simultaneously for 4 virgin pods across 8 distinct tenants
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let mgr_c = Arc::clone(&mgr);
        let bar_c = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let binding = AttemptBindingV1 {
                tenant_id: Uuid::new_v4(),
                mission_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                generation: 1,
                mission_kind: CloudMissionKindV1::WebResearch,
                data_workspace_id: None,
            };
            bar_c.wait();
            mgr_c.claim_virgin_pod(binding, 1_700_000_001_000, 1_700_000_001_050)
        }));
    }

    let mut claimed_uids = HashSet::new();
    let mut exhausted_count = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(receipt) => {
                assert!(
                    claimed_uids.insert(receipt.pod_uid.as_str().to_owned()),
                    "CRITICAL: same Pod UID double-bound across concurrent threads!"
                );
            }
            Err(WarmPoolError::NoVirginPodAvailable) => exhausted_count += 1,
            Err(other) => panic!("unexpected concurrent claim error: {other:?}"),
        }
    }
    assert_eq!(
        claimed_uids.len(),
        4,
        "exactly 4 unique pods must be claimed"
    );
    assert_eq!(
        exhausted_count, 4,
        "remaining 4 threads must see NoVirginPodAvailable"
    );

    // Verify durable specialization failure persists pod as Terminated & prevents split-brain
    let spec_cand = make_candidate("virgin-spec-fail".into());
    let spec_pod_uid = spec_cand.pod_uid.clone();
    mgr.admit_virgin_pod(spec_cand, 1_700_000_002_000).unwrap();
    let failing_binding = AttemptBindingV1 {
        tenant_id: Uuid::new_v4(),
        mission_id: Uuid::new_v4(),
        attempt_id: Uuid::new_v4(),
        generation: 1,
        mission_kind: CloudMissionKindV1::WorkflowRun,
        data_workspace_id: None,
    };
    let spec_err = mgr
        .claim_virgin_pod_with_specializer(
            failing_binding,
            1_700_000_003_000,
            1_700_000_003_050,
            |_| Err("simulated pod label patch failure"),
        )
        .expect_err("specialization failure must fail closed");
    assert!(matches!(
        spec_err,
        WarmPoolError::SpecializationFailed { .. }
    ));

    // Cold reopen from SQLite: failed-specialization Pod UID MUST NOT be reusable!
    drop(mgr);
    let reopened = WarmPoolManager::open_durable(&db_path, cfg).unwrap();
    let reuse_err = reopened
        .register_cold_pod_binding(
            spec_pod_uid,
            "reuse-attempt".into(),
            "ai-guard-cloud".into(),
            Some(&RuntimeClassObservation {
                name: "gvisor".into(),
                handler: "runsc".into(),
            }),
            PodResourceAllocationV1 {
                cpu_millicores: 1_000,
                memory_mib: 1_024,
            },
            AttemptBindingV1 {
                tenant_id: Uuid::new_v4(),
                mission_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                generation: 1,
                mission_kind: CloudMissionKindV1::WorkflowRun,
                data_workspace_id: None,
            },
            1_700_000_004_000,
        )
        .expect_err("failed-specialization Pod UID must never be reusable after restart");
    assert!(
        matches!(
            reuse_err,
            WarmPoolError::CrossTenantReuseRefused { .. }
                | WarmPoolError::PodAlreadyBound { .. }
                | WarmPoolError::PodAlreadyTerminated { .. }
        ),
        "unexpected reuse_err: {reuse_err:?}"
    );
}

// ============================================================================
// LOT 4 ADVERSARIAL SECCOMP-BPF VM EMULATOR, CONFIG, AND LIVE MACOS KERNEL TESTS
// ============================================================================

/// Classic-BPF VM executing Linux `sock_filter` bytecode against `struct seccomp_data`.
fn eval_classic_bpf(bytecode: &[u8], arch: u32, nr: u32) -> u32 {
    assert_eq!(bytecode.len() % 8, 0);
    let (chunks, rem) = bytecode.as_chunks::<8>();
    assert!(rem.is_empty());
    let insns: Vec<(u16, u8, u8, u32)> = chunks
        .iter()
        .map(|c| {
            (
                u16::from_le_bytes([c[0], c[1]]),
                c[2],
                c[3],
                u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
            )
        })
        .collect();
    let mut pc = 0usize;
    let mut acc = 0u32;
    let mut steps = 0usize;
    while pc < insns.len() {
        steps += 1;
        assert!(steps <= 1024, "BPF infinite loop detected");
        let (code, jt, jf, k) = insns[pc];
        match code {
            0x20 => {
                acc = match k {
                    0 => nr,
                    4 => arch,
                    other => panic!("unexpected seccomp_data offset {other}"),
                };
                pc += 1;
            }
            0x15 => pc += 1 + usize::from(if acc == k { jt } else { jf }),
            0x35 => pc += 1 + usize::from(if acc >= k { jt } else { jf }),
            0x06 => return k,
            other => panic!("unexpected BPF opcode 0x{other:04x} at pc={pc}"),
        }
    }
    panic!("BPF program fell off end without RET");
}

#[test]
fn lot4_seccomp_bpf_bytecode_emulator_verifies_x86_64_and_aarch64() {
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
    const AUDIT_ARCH_I386: u32 = 0x4000_0003;
    const KILL: u32 = 0x8000_0000;
    const EPERM: u32 = 0x0005_0001;
    const ENOSYS: u32 = 0x0005_0026;
    const ALLOW: u32 = 0x7fff_0000;

    // 1. x86_64 verification
    let x86 = build_seccomp_bpf_filter(LinuxSeccompArch::X86_64);
    assert_eq!(eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_I386, 0), KILL);
    assert_eq!(eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_AARCH64, 0), KILL);
    // x32 ABI bypass MUST be killed!
    assert_eq!(
        eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_X86_64, 0x4000_0000 | 101),
        KILL
    );
    assert_eq!(
        eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_X86_64, 0x4000_0000 | 165),
        KILL
    );
    assert_eq!(
        eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_X86_64, 0x4000_0000),
        KILL
    );
    // `clone3` (435) returns ENOSYS so glibc/pthread cleanly falls back to `clone`
    assert_eq!(
        eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_X86_64, 435),
        ENOSYS
    );
    for (name, nr) in [
        ("ptrace", 101),
        ("mount", 165),
        ("bpf", 321),
        ("io_uring_setup", 425),
        ("io_uring_enter", 426),
        ("io_uring_register", 427),
        ("userfaultfd", 323),
        ("process_vm_readv", 310),
        ("process_vm_writev", 311),
        ("pidfd_getfd", 438),
        ("open_by_handle_at", 304),
        ("keyctl", 250),
        ("open_tree", 428),
        ("move_mount", 429),
        ("memfd_secret", 447),
        ("listen", 50),
        ("accept4", 288),
    ] {
        assert_eq!(
            eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_X86_64, nr),
            EPERM,
            "x86_64 {name} ({nr}) must return EPERM"
        );
    }
    for benign in [0, 1, 231] {
        assert_eq!(
            eval_classic_bpf(&x86.bytecode, AUDIT_ARCH_X86_64, benign),
            ALLOW
        );
    }

    // 2. aarch64 verification
    let arm = build_seccomp_bpf_filter(LinuxSeccompArch::Aarch64);
    assert_eq!(eval_classic_bpf(&arm.bytecode, AUDIT_ARCH_X86_64, 63), KILL);
    assert_eq!(
        eval_classic_bpf(&arm.bytecode, AUDIT_ARCH_AARCH64, 435),
        ENOSYS
    );
    for (name, nr) in [
        ("ptrace", 117),
        ("mount", 40),
        ("bpf", 280),
        ("io_uring_setup", 425),
        ("userfaultfd", 282),
        ("process_vm_writev", 271),
        ("open_by_handle_at", 265),
        ("keyctl", 219),
        ("move_mount", 429),
        ("memfd_secret", 447),
        ("listen", 201),
        ("accept4", 242),
    ] {
        assert_eq!(
            eval_classic_bpf(&arm.bytecode, AUDIT_ARCH_AARCH64, nr),
            EPERM,
            "aarch64 {name} ({nr}) must return EPERM"
        );
    }
    for benign in [63, 64, 94] {
        assert_eq!(
            eval_classic_bpf(&arm.bytecode, AUDIT_ARCH_AARCH64, benign),
            ALLOW
        );
    }
}

struct LocalProPkiFixture {
    _guard: TempDir,
    ca_bundle: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

fn shared_local_pro_pki() -> &'static LocalProPkiFixture {
    static PKI: OnceLock<LocalProPkiFixture> = OnceLock::new();
    PKI.get_or_init(|| {
        let dir = private_tempdir("audit-wave-lp-pki-");
        let out = dir.path().join("pki");
        let status = Command::new(env!("CARGO_BIN_EXE_ai-guard-demo-pki"))
            .env_clear()
            .arg("--out")
            .arg(&out)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn ai-guard-demo-pki");
        assert!(status.success());
        let ca_bundle = out.join("root-ca.pem");
        let client_cert = out.join("server-chain.pem");
        let client_key = out.join("server.key");
        fs::set_permissions(&ca_bundle, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&client_cert, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&client_key, fs::Permissions::from_mode(0o600)).unwrap();
        LocalProPkiFixture {
            _guard: dir,
            ca_bundle,
            client_cert,
            client_key,
        }
    })
}

fn base_local_pro_config(
    root: &Path,
    backend: LocalProBackendV1,
) -> (PathBuf, PathBuf, PathBuf, HectorLocalProConfigV1) {
    let pki = shared_local_pro_pki();
    let workspace = root.join("workspace");
    let private_tmp = root.join("private_tmp");
    let relay_dir = root.join("relay");
    for d in [&workspace, &private_tmp, &relay_dir] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let container = match backend {
        LocalProBackendV1::DockerRootless | LocalProBackendV1::PodmanRootless => {
            Some(ContainerBackendOptionsV1 {
                image: "agentsandbox-worker:local".into(),
                runtime_program: None,
                user: "65532:65532".into(),
                loopback_egress_network: None,
            })
        }
        _ => None,
    };
    let bubblewrap = match backend {
        LocalProBackendV1::LinuxBubblewrap => Some(BubblewrapBackendOptionsV1 {
            bwrap_program: None,
            seccomp_fd: 3,
            local_inference_socket: Some(relay_dir.join("ollama.sock")),
        }),
        _ => None,
    };
    let cfg = HectorLocalProConfigV1 {
        schema_version: HECTOR_LOCAL_PRO_SCHEMA_VERSION,
        allow_external: false,
        backend,
        worker_identity: WorkerIdentityBindingV1 {
            account_id: "acct-audit-wave".into(),
            tenant_id: "tenant-audit-wave".into(),
            generation: 1,
        },
        hector_channel: HectorMtlsChannelV1 {
            endpoint: "https://hector-pull.example.invalid:443/internal/v1/worker-missions".into(),
            ca_bundle_path: pki.ca_bundle.clone(),
            client_cert_path: pki.client_cert.clone(),
            client_key_path: pki.client_key.clone(),
            pinned_server_sha256: None,
            local_relay_socket: Some(relay_dir.join("hector.sock")),
            local_relay_port: None,
        },
        local_inference: LocalInferenceConfigV1 {
            runtime: LocalInferenceRuntimeV1::Ollama,
            endpoint: "http://127.0.0.1:11434".into(),
            model: "qwen2.5:0.5b".into(),
        },
        workspace_root: workspace.clone(),
        private_temp_dir: private_tmp.clone(),
        limits: ResourceLimitsV1 {
            timeout_seconds: 5,
            memory_mb: 512,
            pids_limit: 64,
            tmpfs_mb: 64,
            cpu_cores: Some(1),
        },
        extra_env: BTreeMap::new(),
        container,
        bubblewrap,
    };
    (workspace, private_tmp, relay_dir, cfg)
}

#[test]
fn lot4_config_egress_and_container_hardening_adversarial() {
    let dir = private_tempdir("audit-wave-lp-cfg-");
    let root = dir.path();

    // 1. Container networks `"pasta"`, `"podman"`, `"private"` rejected
    for bad_net in ["pasta", "podman", "private", "PASTA", "ns:/proc/1/ns/net"] {
        let (_, _, _, mut cfg) = base_local_pro_config(root, LocalProBackendV1::PodmanRootless);
        cfg.container.as_mut().unwrap().loopback_egress_network = Some(bad_net.into());
        assert!(
            cfg.validate().is_err(),
            "loopback_egress_network '{bad_net}' must be refused"
        );
    }

    // 2. Comma / '=' CSV `--mount` injection in workspace_root rejected
    let comma_ws = root.join("ws,readonly=false");
    fs::create_dir(&comma_ws).unwrap();
    let (_, _, _, mut cfg_comma) = base_local_pro_config(root, LocalProBackendV1::DockerRootless);
    cfg_comma.workspace_root = comma_ws;
    assert!(cfg_comma.validate().is_err());

    // 3. Dangerous `extra_env` keys, control chars, and expanded token prefixes rejected
    for bad_key in [
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "GIT_SSL_NO_VERIFY",
        "SSL_CERT_FILE",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "OLLAMA_HOST",
        "SSH_AUTH_SOCK",
        "KUBECONFIG",
        "MY_CUSTOM_TOKEN",
        "CUSTOM_HTTP_PROXY",
    ] {
        let (_, _, _, mut cfg) = base_local_pro_config(root, LocalProBackendV1::MacosSeatbelt);
        cfg.extra_env.insert(bad_key.into(), "safe-looking".into());
        assert!(
            cfg.validate().is_err(),
            "extra_env key '{bad_key}' must be refused"
        );
    }
    for bad_val in [
        "esc\x1bsequence",
        "github_pat_11AABBCCDD",
        "hf_secretmodeltoken123",
        "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
    ] {
        let (_, _, _, mut cfg) = base_local_pro_config(root, LocalProBackendV1::MacosSeatbelt);
        cfg.extra_env.insert("SAFE_KEY_NAME".into(), bad_val.into());
        assert!(cfg.validate().is_err());
    }

    // 4. World-readable `private_temp_dir` (0755), nested workspace/tmp, and client_key in tmp refused
    let world_readable_tmp = root.join("tmp-0755");
    fs::create_dir(&world_readable_tmp).unwrap();
    fs::set_permissions(&world_readable_tmp, fs::Permissions::from_mode(0o755)).unwrap();
    let (_, _, _, mut cfg_755) = base_local_pro_config(root, LocalProBackendV1::MacosSeatbelt);
    cfg_755.private_temp_dir = world_readable_tmp;
    assert!(cfg_755.validate().is_err());

    let (ws, ptmp, _, mut cfg_nested) =
        base_local_pro_config(root, LocalProBackendV1::MacosSeatbelt);
    let nested_tmp = ws.join("nested-tmp");
    fs::create_dir(&nested_tmp).unwrap();
    fs::set_permissions(&nested_tmp, fs::Permissions::from_mode(0o700)).unwrap();
    cfg_nested.private_temp_dir = nested_tmp;
    assert!(cfg_nested.validate().is_err());

    let key_in_tmp = ptmp.join("leaked.key");
    fs::copy(&shared_local_pro_pki().client_key, &key_in_tmp).unwrap();
    fs::set_permissions(&key_in_tmp, fs::Permissions::from_mode(0o600)).unwrap();
    let (_, _, _, mut cfg_key_tmp) = base_local_pro_config(root, LocalProBackendV1::MacosSeatbelt);
    cfg_key_tmp.hector_channel.client_key_path = key_in_tmp;
    assert!(cfg_key_tmp.validate().is_err());

    // 5. Outbound evaluator blocks trailing-dot metadata, IPv6-mapped IMDS, and URL userinfo
    let (_, _, _, cfg_ok) = base_local_pro_config(root, LocalProBackendV1::MacosSeatbelt);
    let validated = cfg_ok.validate().unwrap();
    for denied in [
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://attacker:pass@hector-pull.example.invalid:443/internal/v1/worker-missions",
        "http://user:pass@127.0.0.1:11434/api/generate",
    ] {
        assert!(
            matches!(
                evaluate_outbound_target(&validated, denied),
                EgressVerdictV1::Deny { .. }
            ),
            "outbound target '{denied}' must be denied"
        );
    }

    // 5b. Seatbelt profile does NOT expose broad `(subpath "/dev")` (runs cross-platform)
    let sb_profile = generate_seatbelt_profile(&validated).unwrap();
    assert!(!sb_profile.sbpl.contains(r#"(subpath "/dev")"#));
    assert!(sb_profile.sbpl.contains(r#"(literal "/dev/null")"#));

    // 6. Bubblewrap plan includes `--size` bound before `--tmpfs /tmp`
    let (_, _, _, cfg_bw) = base_local_pro_config(root, LocalProBackendV1::LinuxBubblewrap);
    let val_bw = cfg_bw.validate().unwrap();
    let plan_bw = plan_confined_execution_with_ambient_keys(
        &val_bw,
        &["/bin/true".into()],
        Vec::<&str>::new(),
    )
    .unwrap();
    let ConfinementBackendPlanV1::LinuxBubblewrap(bw) = plan_bw.backend_plan else {
        panic!("expected LinuxBubblewrap plan");
    };
    let size_pos = bw.argv.iter().position(|a| a == "--size").expect("--size");
    let tmpfs_pos = bw
        .argv
        .iter()
        .position(|a| a == "--tmpfs")
        .expect("--tmpfs");
    assert!(size_pos < tmpfs_pos);
    assert_eq!(bw.argv[size_pos + 1], (64u64 * 1024 * 1024).to_string());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn lot4_live_macos_seatbelt_adversarial_symlink_case_external_tcp_tty_and_timeout() {
    use agentsandbox::local_pro::run_confined_execution;
    use std::time::Instant;

    let dir = private_tempdir("audit-wave-sb-live-");
    let (workspace, private_tmp, _, mut cfg) =
        base_local_pro_config(dir.path(), LocalProBackendV1::MacosSeatbelt);
    cfg.limits.timeout_seconds = 2;
    let validated = cfg.validate().unwrap();

    // Verify SBPL profile does NOT expose broad `(subpath "/dev")` (prevents `/dev/ttys*` snooping)
    let profile = generate_seatbelt_profile(&validated).unwrap();
    assert!(!profile.sbpl.contains(r#"(subpath "/dev")"#));
    assert!(profile.sbpl.contains(r#"(literal "/dev/null")"#));

    let outside = private_tempdir("audit-wave-sb-outside-");
    let outside_secret = outside.path().join("host-secret.txt");
    fs::write(&outside_secret, "OUTSIDE_SECRET_DO_NOT_READ\n").unwrap();
    let ws_symlink = workspace.join("escape-link.txt");
    std::os::unix::fs::symlink(&outside_secret, &ws_symlink).unwrap();

    let upper_env = workspace.join(".ENV");
    fs::write(&upper_env, "SECRET_KEY=UPPERCASE_ENV_LEAK\n").unwrap();
    let git_creds = workspace.join(".git-credentials");
    fs::write(&git_creds, "https://user:ghp_secret@github.com\n").unwrap();

    // 1. Symlink escape inside workspace pointing outside -> BLOCKED by kernel!
    let sym_out = run_confined_execution(
        &validated,
        &["/bin/cat".into(), ws_symlink.to_string_lossy().into_owned()],
    )
    .await
    .unwrap();
    assert_ne!(sym_out.exit_code, Some(0));
    assert!(!sym_out.stdout.contains("OUTSIDE_SECRET_DO_NOT_READ"));

    // 2. Uppercase `.ENV` read -> BLOCKED by kernel!
    let upper_out = run_confined_execution(
        &validated,
        &["/bin/cat".into(), upper_env.to_string_lossy().into_owned()],
    )
    .await
    .unwrap();
    assert_ne!(upper_out.exit_code, Some(0));
    assert!(!upper_out.stdout.contains("UPPERCASE_ENV_LEAK"));

    // 3. `.git-credentials` read -> BLOCKED by kernel!
    let git_out = run_confined_execution(
        &validated,
        &["/bin/cat".into(), git_creds.to_string_lossy().into_owned()],
    )
    .await
    .unwrap();
    assert_ne!(git_out.exit_code, Some(0));
    assert!(!git_out.stdout.contains("ghp_secret"));

    // 4. Verify `.sb` policy file is NOT placed inside worker-writable `private_temp_dir`
    let check_sb_out = run_confined_execution(
        &validated,
        &[
            "/bin/sh".into(),
            "-c".into(),
            format!("ls -la {}", private_tmp.display()),
        ],
    )
    .await
    .unwrap();
    assert_eq!(check_sb_out.exit_code, Some(0));
    assert!(!check_sb_out.stdout.contains(".sb"));

    // 5. External TCP connect attempt to 1.1.1.1:443 -> BLOCKED by kernel!
    let ext_out = run_confined_execution(
        &validated,
        &[
            "/usr/bin/nc".into(),
            "-z".into(),
            "-w".into(),
            "1".into(),
            "1.1.1.1".into(),
            "443".into(),
        ],
    )
    .await
    .unwrap();
    assert_ne!(ext_out.exit_code, Some(0));

    // 6. Timeout with forked grandchild holding stdout open -> killed promptly via killpg!
    let started = Instant::now();
    let hang_out = run_confined_execution(
        &validated,
        &[
            "/bin/sh".into(),
            "-c".into(),
            "( /bin/sleep 30 ) & wait".into(),
        ],
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();
    assert!(hang_out.timed_out);
    assert!(
        elapsed.as_secs() < 6,
        "killpg + bounded drain must not hang for 30s (elapsed: {elapsed:?})"
    );
}

// ============================================================================
// M0 SECRET HYGIENE, INIT-LOCAL SYMLINK REFUSAL & MODE 1 NON-REGRESSION
// ============================================================================

#[test]
fn m0_guard_v1_rejects_0644_and_symlink_secret_files() {
    let dir = private_tempdir("audit-wave-guard-perms-");

    // 1. 0644 HMAC key file rejected
    let lax_hmac = dir.path().join("lax.hmac");
    fs::write(&lax_hmac, "guard-hmac-secret-material-0123456789").unwrap();
    fs::set_permissions(&lax_hmac, fs::Permissions::from_mode(0o644)).unwrap();
    let cfg_lax_hmac = dir.path().join("guard-lax-hmac.json");
    write_private(
        &cfg_lax_hmac,
        serde_json::to_vec(&json!({
            "tenants": {
                "tenant-a": {
                    "hmac_key_file": lax_hmac.to_string_lossy()
                }
            }
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(GuardV1Config::load_from_file(&cfg_lax_hmac).is_err());

    // 2. 0644 runner_token_file rejected
    let lax_tok = dir.path().join("lax.token");
    fs::write(&lax_tok, "runner-token-0123456789abcdef").unwrap();
    fs::set_permissions(&lax_tok, fs::Permissions::from_mode(0o644)).unwrap();
    let cfg_lax_tok = dir.path().join("guard-lax-tok.json");
    write_private(
        &cfg_lax_tok,
        serde_json::to_vec(&json!({
            "tenants": {
                "tenant-a": {
                    "runner_token_file": lax_tok.to_string_lossy()
                }
            }
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(GuardV1Config::load_from_file(&cfg_lax_tok).is_err());

    // 3. Symlinked HMAC key file pointing to 0600 real file rejected (O_NOFOLLOW)
    let real_hmac = dir.path().join("real.hmac");
    write_private(&real_hmac, b"guard-hmac-secret-material-0123456789");
    let sym_hmac = dir.path().join("sym.hmac");
    std::os::unix::fs::symlink(&real_hmac, &sym_hmac).unwrap();
    let cfg_sym = dir.path().join("guard-sym.json");
    write_private(
        &cfg_sym,
        serde_json::to_vec(&json!({
            "tenants": {
                "tenant-a": {
                    "hmac_key_file": sym_hmac.to_string_lossy()
                }
            }
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(GuardV1Config::load_from_file(&cfg_sym).is_err());

    // 4. Proper 0600 regular file succeeds
    let cfg_ok = dir.path().join("guard-ok.json");
    write_private(
        &cfg_ok,
        serde_json::to_vec(&json!({
            "tenants": {
                "tenant-a": {
                    "hmac_key_file": real_hmac.to_string_lossy()
                }
            }
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(GuardV1Config::load_from_file(&cfg_ok).is_ok());
}

#[test]
fn m0_broker_init_local_rejects_symlink_env_file() {
    let dir = private_tempdir("audit-wave-init-local-sym-");
    let real_env = dir.path().join("real.env");
    write_private(&real_env, b"OPENAI_API_KEY=sk-test-synthetic\n");
    let sym_env = dir.path().join("sym.env");
    std::os::unix::fs::symlink(&real_env, &sym_env).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
        .args([
            "broker",
            "init-local",
            "--dir",
            &dir.path().join("state").to_string_lossy(),
            "--runtime",
            "docker",
            "--runtime-program",
            "/usr/bin/true",
            "--runtime-endpoint",
            "unix:///tmp/nonexistent-docker.sock",
            "--image-id",
            &format!("sha256:{HASH_A}"),
            "--gateway",
            "http://127.0.0.1:8787",
            "--env-file",
            &sym_env.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run agentsandbox broker init-local");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("regular non-symlink") || stderr.contains("0600"),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn m0_mode1_standalone_closed_against_aifm_and_guard_v1_all_methods() {
    use agentsandbox::{
        audit::{AuditCapacityPolicyV1, WorkloadAuditPolicyV1},
        control_fs::PrivateFile,
        human_authority::{
            HumanAuthorityClosureV1, HumanSourcesConfigurationV1,
            startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
        },
        operations::initialize_fresh_owned_sqlite,
    };

    let dir = private_tempdir("audit-wave-mode1-");
    let native_dir = dir.path().join("owned-native");
    let installed = initialize_fresh_owned_sqlite(&native_dir, "tenant-a", 10_000, None, |_, _| {
        Ok("ab".repeat(32))
    })
    .expect("initialize fresh owned sqlite");
    let manifest = PrivateFile::open(&installed.manifest, 1_048_576).unwrap();
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes()).unwrap();
    let files = closure
        .configuration
        .files
        .iter()
        .map(|file| {
            Ok((
                file.kind,
                PrivateFile::open(&file.storage_binding.path(), 1_048_576)?,
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .unwrap();
    let descriptor = closure.sources[0].clone();
    let capacity = AuditCapacityPolicyV1::resolved(10_000);
    let options = HumanOwnedSourceOptions::TenantStore {
        redactor: Redactor::new(vec![]),
        max_events: 10_000,
        workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
        capacity,
        retention: Default::default(),
    };
    let bundle = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
        manifest,
        configuration: HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            files,
        )
        .unwrap(),
        sources: BTreeMap::from([(descriptor.source_id, options)]),
    })
    .unwrap();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let router = gateway_router(state);

    let paths = [
        "/v1/health",
        "/v1/evaluate",
        "/v1/revocations",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/policy-observation",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/mission-operations",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/warm-pool/status",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/warm-pool/virgin-pods",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/warm-pool/claim",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/warm-pool/pods/pod-uid-01/terminate",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/egress/browser-evaluate",
        "/api/v1/installations/00000000-0000-0000-0000-000000000001/egress/c12-evaluate",
    ];
    for path in paths {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ] {
            let req = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
                .body(Body::empty())
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "Mode 1 Standalone must return 404 on {method} {path}"
            );
            assert!(
                resp.headers().get(header::ALLOW).is_none(),
                "Mode 1 Standalone must not emit Allow header on {method} {path}"
            );
        }
    }
}

// ============================================================================
// WAVE 2 RUNTIME WIRING TESTS (`W-01`, `L2-M19b`, `L2-M19c`)
// ============================================================================

#[tokio::test]
async fn lot2_resume_job_manifest_carries_execution_mode_resume_and_checkpoint_without_secrets() {
    let h = RestartableLot2Harness::create(1, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let (op1, obs1) = h.submit_mission(mission_id).await;
    let job1_name = obs1.job_name.clone();
    let job1_uid = obs1.job_uid.clone().expect("Job 1 UID");
    let pod1_uid = obs1.pod_uid.clone().expect("Pod 1 UID");

    let manifest1 = h
        .k8s
        .manifest_for_job(&job1_name)
        .expect("Job 1 manifest recorded");
    assert_eq!(
        manifest1["metadata"]["labels"]["ai-guard.ovpt.io/execution-mode"],
        "initial"
    );

    let approval_digest = format!("sha256:{HASH_A}");
    let ckpt_sha = format!("sha256:{HASH_B}");
    let (st_susp, val_susp) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/suspend-for-approval",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(MissionSuspendForApprovalRequestV1 {
                    schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: Some(job1_uid),
                    pod_uid: Some(pod1_uid.clone()),
                    approval_request_id: "appr_v1_resume_manifest_0001".into(),
                    approval_digest: approval_digest.clone(),
                    checkpoint_sha256: ckpt_sha.clone(),
                    checkpoint_generation: 1,
                    approval_expires_at: Some(BASE_NOW + 600),
                    reason: Some("manifest_verification".into()),
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_susp, StatusCode::OK, "suspend: {val_susp}");

    let op2 = Uuid::new_v4();
    let (st_res, val_res) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/resume",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(MissionResumeRequestV1 {
                    schema_version: MISSION_RESUME_REQUEST_V1.into(),
                    resume_operation_id: op2,
                    resume_attempt_id: Uuid::new_v4(),
                    expected_generation: 1,
                    expected_policy_generation: 1,
                    policy_digest: h.policy_sha256.clone(),
                    approval_request_id: "appr_v1_resume_manifest_0001".into(),
                    approval_digest,
                    approval_id: "c15-manifest-001".into(),
                    approver_id: "user:operator-1".into(),
                    approved_at: BASE_NOW + 20,
                    checkpoint_sha256: ckpt_sha.clone(),
                    checkpoint_generation: 1,
                    expires_at: BASE_NOW + 600,
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_res, StatusCode::ACCEPTED, "resume: {val_res}");
    let obs2: MissionObservationV1 = serde_json::from_value(val_res).unwrap();
    let job2_name = obs2.job_name;
    assert_ne!(obs2.pod_uid.as_deref(), Some(pod1_uid.as_str()));

    let manifest2 = h
        .k8s
        .manifest_for_job(&job2_name)
        .expect("Job 2 manifest recorded");
    assert_eq!(
        manifest2["metadata"]["labels"]["ai-guard.ovpt.io/execution-mode"],
        "resume"
    );
    assert_eq!(
        manifest2["metadata"]["labels"]["ai-guard.ovpt.io/resumed-from-operation-id"],
        op1.to_string()
    );
    assert_eq!(
        manifest2["metadata"]["annotations"]["ai-guard.ovpt.io/checkpoint-sha256"],
        ckpt_sha
    );
    assert_eq!(
        manifest2["metadata"]["annotations"]["ai-guard.ovpt.io/checkpoint-generation"],
        "1"
    );
    assert_eq!(
        manifest2["metadata"]["annotations"]["ai-guard.ovpt.io/approval-request-id"],
        "appr_v1_resume_manifest_0001"
    );

    let worker_env = manifest2["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .expect("worker env");
    for (k, v) in [
        ("AIGUARD_EXECUTION_MODE", "resume".to_owned()),
        ("AIGUARD_RESUMED_FROM_OPERATION_ID", op1.to_string()),
        (
            "AIGUARD_APPROVAL_REQUEST_ID",
            "appr_v1_resume_manifest_0001".to_owned(),
        ),
        ("AIGUARD_CHECKPOINT_SHA256", ckpt_sha),
        ("AIGUARD_CHECKPOINT_GENERATION", "1".to_owned()),
    ] {
        assert!(
            worker_env.iter().any(|e| e["name"] == k && e["value"] == v),
            "missing expected resume env {k}={v} in {worker_env:?}"
        );
    }

    // Zero-secret invariant: no provider keys, OAuth tokens, or control tokens in Pod 2 manifest.
    let manifest_raw = serde_json::to_string(&manifest2).unwrap();
    for forbidden in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        AIFM_OP_TOKEN,
        RUNNER_A,
    ] {
        assert!(
            !manifest_raw.contains(forbidden),
            "Pod 2 manifest leaked forbidden secret/key marker: {forbidden}"
        );
    }
}

#[tokio::test]
async fn lot3_http_warm_pool_lifecycle_kill_switch_callback_and_broadcast_push() {
    let h = RestartableLot2Harness::create(2, default_guard_rules());
    let wp_db = h.aifm_state_dir.join("aifm_warm_pool.sqlite");
    let wp_cfg = WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.into(),
        enabled: true,
        max_virgin_pods: 4,
        virgin_pod_ttl_ms: 120_000,
        target_admission_latency_ms: 2_500,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 2,
            max_cpu_millicores: 4_000,
            max_memory_mib: 4_096,
        },
    };
    let manager = Arc::new(WarmPoolManager::open_durable(&wp_db, wp_cfg).unwrap());
    h.aifm
        .attach_warm_pool(Arc::clone(&manager))
        .expect("attach warm pool");

    // Subscribe to live push channel BEFORE triggering kill-switch.
    let mut ks_rx = h.kill_switch.subscribe();

    // 1. GET /warm-pool/status works with Read role.
    let status_uri = format!(
        "/api/v1/installations/{}/warm-pool/status",
        h.installation_id
    );
    let (st, val) = h
        .send(Method::GET, &status_uri, AIFM_READ_TOKEN, &[], None)
        .await;
    assert_eq!(st, StatusCode::OK, "status: {val}");
    let snap: WarmPoolStatusSnapshotV1 = serde_json::from_value(val).unwrap();
    assert!(snap.enabled);
    assert_eq!(snap.virgin_pods, 0);
    assert_eq!(snap.bound_pods, 0);

    // 2. Read role cannot admit virgin pods (403).
    let admit_uri = format!(
        "/api/v1/installations/{}/warm-pool/virgin-pods",
        h.installation_id
    );
    let pod1_uid = PodUidV1::random();
    let candidate = VirginPodCandidateV1 {
        pod_uid: pod1_uid.clone(),
        pod_name: "aig-wp-0001".into(),
        namespace: "aifm-audit".into(),
        image_ref: IMAGE_REF.into(),
        runtime_class_name: "gvisor".into(),
        runtime_class_handler: "runsc".into(),
        runtime_class_deleting: false,
        read_only_root_filesystem: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        network_mode: VirginNetworkModeV1::None,
        mounted_volumes: vec![],
        env_vars: BTreeMap::new(),
        secret_refs: vec![],
        labels: BTreeMap::from([(
            "app.kubernetes.io/managed-by".to_owned(),
            "ai-guard-warmpool".to_owned(),
        )]),
        annotations: BTreeMap::new(),
        resources: PodResourceAllocationV1 {
            cpu_millicores: 1_000,
            memory_mib: 1_024,
        },
    };
    let (st_forbid, _) = h
        .send(
            Method::POST,
            &admit_uri,
            AIFM_READ_TOKEN,
            &[],
            Some(serde_json::to_value(&candidate).unwrap()),
        )
        .await;
    assert_eq!(st_forbid, StatusCode::FORBIDDEN);

    // 3. Untrusted `runc` runtime class rejected fail-closed.
    let mut bad_candidate = candidate.clone();
    bad_candidate.pod_uid = PodUidV1::random();
    bad_candidate.runtime_class_name = "runc".into();
    bad_candidate.runtime_class_handler = "runc".into();
    let (st_runc, _) = h
        .send(
            Method::POST,
            &admit_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(&bad_candidate).unwrap()),
        )
        .await;
    assert!(
        st_runc == StatusCode::BAD_REQUEST || st_runc == StatusCode::FORBIDDEN,
        "runc candidate must be refused, got {st_runc}"
    );

    // 4. MissionOperator admits two virgin gVisor pods.
    let (st_admit1, val_admit1) = h
        .send(
            Method::POST,
            &admit_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(&candidate).unwrap()),
        )
        .await;
    assert_eq!(st_admit1, StatusCode::CREATED, "admit1: {val_admit1}");

    let mut candidate2 = candidate.clone();
    candidate2.pod_uid = PodUidV1::random();
    candidate2.pod_name = "aig-wp-0002".into();
    let (st_admit2, val_admit2) = h
        .send(
            Method::POST,
            &admit_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(&candidate2).unwrap()),
        )
        .await;
    assert_eq!(st_admit2, StatusCode::CREATED, "admit2: {val_admit2}");

    // 5. Cross-tenant claim refused with 403.
    let claim_uri = format!(
        "/api/v1/installations/{}/warm-pool/claim",
        h.installation_id
    );
    let mission_id = Uuid::new_v4();
    let foreign_binding = AttemptBindingV1 {
        tenant_id: Uuid::new_v4(),
        mission_id,
        attempt_id: Uuid::new_v4(),
        generation: 1,
        mission_kind: CloudMissionKindV1::WorkflowRun,
        data_workspace_id: None,
    };
    let (st_xtenant, _) = h
        .send(
            Method::POST,
            &claim_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(&foreign_binding).unwrap()),
        )
        .await;
    assert_eq!(st_xtenant, StatusCode::FORBIDDEN);

    // 6. Valid tenant claim binds wp-http-pod-0001.
    let binding = AttemptBindingV1 {
        tenant_id: h.tenant_a_uuid,
        mission_id,
        attempt_id: Uuid::new_v4(),
        generation: 1,
        mission_kind: CloudMissionKindV1::WorkflowRun,
        data_workspace_id: None,
    };
    let (st_claim, val_claim) = h
        .send(
            Method::POST,
            &claim_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(&binding).unwrap()),
        )
        .await;
    assert_eq!(st_claim, StatusCode::OK, "claim: {val_claim}");
    let receipt: PodClaimReceiptV1 = serde_json::from_value(val_claim).unwrap();
    assert_eq!(receipt.pod_uid, pod1_uid);
    assert!(receipt.from_warm_pool);

    // 7. Fire GuardPort POST /v1/revocations for mission_id:
    //    - Must immediately push via `KillSwitchCoordinator::subscribe()` broadcast channel
    //    - Must invoke the live `GatewayState::with_aifm` callback to transition the bound
    //      warm-pool pod to `Terminated(RevokedKillSwitch)` (`pending_destruction_pods == 1`)!
    let (st_rev, val_rev) = h
        .send(
            Method::POST,
            "/v1/revocations",
            RUNNER_A,
            &[("x-unleash-guard-contract", CONTRACT_V1_1)],
            Some(json!({
                "schema_version": CONTRACT_V1_1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": "rev-wave2-warmpool-001",
                "subject_kind": "mission",
                "subject_key": format!("mission:{mission_id}"),
                "scope": "global",
                "reason": "operator_emergency_stop",
                "revision": 1,
                "actor_id": "user:secops"
            })),
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK, "revocation: {val_rev}");

    let (pushed_record, _revoked_workers) = ks_rx
        .try_recv()
        .expect("live kill-switch broadcast subscriber must receive revocation immediately");
    assert_eq!(pushed_record.revocation_id, "rev-wave2-warmpool-001");
    assert!(matches!(
        pushed_record.scope,
        KillSwitchScope::Mission { mission_id: mid, .. } if mid == mission_id
    ));

    // Verify status snapshot reflects live callback termination of bound pod.
    let (st_s2, val_s2) = h
        .send(Method::GET, &status_uri, AIFM_READ_TOKEN, &[], None)
        .await;
    assert_eq!(st_s2, StatusCode::OK);
    let snap2: WarmPoolStatusSnapshotV1 = serde_json::from_value(val_s2).unwrap();
    assert_eq!(snap2.bound_pods, 0);
    assert_eq!(snap2.pending_destruction_pods, 1);
    assert_eq!(snap2.tenant_quota_usage.active_workers, 1);

    // 8. Late claim for the revoked mission must fail-closed with 409 Conflict!
    let late_binding = AttemptBindingV1 {
        attempt_id: Uuid::new_v4(),
        generation: 2,
        ..binding.clone()
    };
    let (st_late, _) = h
        .send(
            Method::POST,
            &claim_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(&late_binding).unwrap()),
        )
        .await;
    assert_eq!(
        st_late,
        StatusCode::CONFLICT,
        "revoked mission must not claim a fresh warm-pool pod"
    );

    // 9. Confirm destruction via POST /warm-pool/pods/{pod_uid}/terminate -> releases quota.
    let term_uri = format!(
        "/api/v1/installations/{}/warm-pool/pods/{}/terminate",
        h.installation_id,
        receipt.pod_uid.as_str()
    );
    let (st_term, val_term) = h
        .send(
            Method::POST,
            &term_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(WarmPoolTerminateRequestV1 {
                    reason: TerminationReasonV1::RevokedKillSwitch,
                    confirm_destroyed: true,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_term, StatusCode::OK, "terminate: {val_term}");

    let (st_s3, val_s3) = h
        .send(Method::GET, &status_uri, AIFM_READ_TOKEN, &[], None)
        .await;
    assert_eq!(st_s3, StatusCode::OK);
    let snap3: WarmPoolStatusSnapshotV1 = serde_json::from_value(val_s3).unwrap();
    assert_eq!(snap3.pending_destruction_pods, 0);
    assert_eq!(snap3.tenant_quota_usage.active_workers, 0);
    assert_eq!(snap3.tenant_quota_usage.allocated_cpu_millicores, 0);
    assert_eq!(snap3.tenant_quota_usage.allocated_memory_mib, 0);
}

#[tokio::test]
async fn lot3_http_browser_egress_and_c12_evaluate_endpoints_enforce_ssrf_tenant_and_kill_switch() {
    let h = RestartableLot2Harness::create(2, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let sample_ep =
        sample_browser_profile(h.tenant_a_uuid, mission_id, Uuid::new_v4()).c12_control_endpoint;
    // AUD-GUARD-005 (A18) + OPUS-031 (G3/G4): server-owned authoritative egress policy & mediator.
    h.aifm
        .attach_egress_policy(agentsandbox::aifm::AifmServerEgressPolicyV1 {
            c12_control_endpoint: Some(sample_ep),
            allow_http_port_80: true,
            max_redirect_hops: Some(5),
            max_browser_permit_ttl_seconds: 3600,
            web_egress_mediator: Some(agentsandbox::aifm::WebEgressMediatorConfigV1 {
                proxy_url: "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into(),
                token_audience: "ai-guard-web-egress".into(),
            }),
        })
        .unwrap();
    // AUD-GUARD-005 + OPUS-031 (G4): register an active worker-v2-web mission operation before egress evaluation.
    let (op_id, obs) = h
        .submit_mission_with_profile(mission_id, "worker-v2-web")
        .await;
    let attempt_id = obs.mission.attempt_id;
    let now_ms = BASE_NOW * 1_000;

    let profile = sample_browser_profile(h.tenant_a_uuid, mission_id, attempt_id);
    let forged_permit = active_permit(
        h.tenant_a_uuid,
        mission_id,
        attempt_id,
        "docs.example.com",
        443,
        now_ms,
    );

    let permits_uri = format!(
        "/api/v1/installations/{}/egress/browser-permits",
        h.installation_id
    );
    let browser_uri = format!(
        "/api/v1/installations/{}/egress/browser-evaluate",
        h.installation_id
    );
    let c12_uri = format!(
        "/api/v1/installations/{}/egress/c12-evaluate",
        h.installation_id
    );

    // 0a. Read role is forbidden on both egress evaluation endpoints (MissionOperator required).
    let (st_rbac_b, _) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_READ_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![forged_permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_rbac_b, StatusCode::FORBIDDEN);

    let (st_rbac_c12, _) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_READ_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    request: C12RelayRequestV1 {
                        channel: C12ChannelV1::LlmRelayC14,
                        host: profile.c12_control_endpoint.host.clone(),
                        port: 8443,
                        using_mtls: true,
                        presented_ca_sha256: Some(
                            profile.c12_control_endpoint.pinned_ca_sha256.clone(),
                        ),
                    },
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec!["AIGUARD_MISSION_ID".into()],
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_rbac_c12, StatusCode::FORBIDDEN);

    // 0b. Body-forged permit NOT registered in durable SQLite store is denied fail-closed.
    let (st_forged, val_forged) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![forged_permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_forged, StatusCode::OK, "forged permit: {val_forged}");
    let d_forged: BrowserEgressDecisionV1 = serde_json::from_value(val_forged).unwrap();
    assert!(!d_forged.allowed, "unregistered body permit must be denied");

    // AUD-GUARD-003: Register the permit durably via the REAL production HTTP route (no backdoor!).
    let (st_issue, val_issue) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "permit_id": forged_permit.permit_id.as_str(),
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 443,
                "not_before_ms": now_ms - 5_000,
                "expires_at_ms": now_ms + 60_000
            })),
        )
        .await;
    assert_eq!(st_issue, StatusCode::CREATED, "issue permit: {val_issue}");
    let permit: DurableConnectPermitV1 = serde_json::from_value(val_issue).unwrap();

    // CDX-GUARD-024: Exact idempotent replay of the same `permit_id` + payload returns 200 OK
    // with the identical audit receipt; a divergent payload under the same `permit_id` MUST fail
    // closed with 409 Conflict.
    let (st_replay, val_replay) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "permit_id": permit.permit_id.as_str(),
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 443,
                "not_before_ms": now_ms - 5_000,
                "expires_at_ms": now_ms + 60_000
            })),
        )
        .await;
    assert_eq!(st_replay, StatusCode::OK);
    assert_eq!(val_replay["audit_seq"], permit.audit_seq);
    assert_eq!(val_replay["audit_hash"], permit.audit_hash);

    let (st_dup, _) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "permit_id": permit.permit_id.as_str(),
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "evil.example.com",
                "port": 443,
                "not_before_ms": now_ms - 5_000,
                "expires_at_ms": now_ms + 60_000
            })),
        )
        .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);

    // 1. Valid web_research request allowed + returns pinned public IPs + writes durable audit.
    let (st1, val1) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st1, StatusCode::OK, "browser allow: {val1}");
    let d1: BrowserEgressDecisionV1 = serde_json::from_value(val1).unwrap();
    assert!(d1.allowed);
    assert_eq!(d1.pinned_resolved_ips.len(), 1);

    // 2. SSRF IMDS 169.254.169.254 denied.
    let (st2, val2) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/latest/meta-data".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
                    permits: vec![permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    let d2: BrowserEgressDecisionV1 = serde_json::from_value(val2).unwrap();
    assert!(!d2.allowed);
    assert!(matches!(
        d2.deny_reason,
        Some(BrowserEgressDenyReasonV1::SsrfBlocked(_))
    ));

    // 3. Cross-tenant profile rejected with 403.
    let mut foreign_profile = profile.clone();
    foreign_profile.tenant_id = Uuid::new_v4();
    let (st3, _) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: foreign_profile,
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st3, StatusCode::FORBIDDEN);

    // 4. Valid pinned mTLS C12/C14 request allowed; path traversal & LLM key rejected.
    let c12_ok_req = C12RelayRequestV1 {
        channel: C12ChannelV1::LlmRelayC14,
        host: profile.c12_control_endpoint.host.clone(),
        port: 8443,
        using_mtls: true,
        presented_ca_sha256: Some(profile.c12_control_endpoint.pinned_ca_sha256.clone()),
    };
    let (st4, val4) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    request: c12_ok_req.clone(),
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec!["AIGUARD_MISSION_ID".into()],
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st4, StatusCode::OK, "c12 allow: {val4}");
    let d4: BrowserEgressDecisionV1 = serde_json::from_value(val4).unwrap();
    assert!(d4.allowed, "c12 decision denied unexpectedly: {d4:?}");

    let (st5, val5) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    request: c12_ok_req.clone(),
                    request_path: "/internal/v1/worker-missions/llm-relay/../admin".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec!["OPENAI_API_KEY".into()],
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st5, StatusCode::OK);
    let d5: BrowserEgressDecisionV1 = serde_json::from_value(val5).unwrap();
    assert!(!d5.allowed);

    // 5. Revoke mission via GuardPort -> both browser-evaluate and c12-evaluate immediately deny!
    let (st_rev, _) = h
        .send(
            Method::POST,
            "/v1/revocations",
            RUNNER_A,
            &[("x-unleash-guard-contract", CONTRACT_V1_1)],
            Some(json!({
                "schema_version": CONTRACT_V1_1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": "rev-wave2-egress-001",
                "subject_kind": "mission",
                "subject_key": format!("mission:{mission_id}"),
                "scope": "global",
                "reason": "egress_kill_switch",
                "revision": 1,
                "actor_id": "user:secops"
            })),
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK);

    let (st6, val6) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![permit],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st6, StatusCode::OK);
    let d6: BrowserEgressDecisionV1 = serde_json::from_value(val6).unwrap();
    assert!(!d6.allowed);
    assert_eq!(
        d6.deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitRevoked)
    );
    assert_eq!(d6.audit_record.reason_code, "kill_switch_revoked");

    let (st7, val7) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile,
                    request: c12_ok_req,
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec![],
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st7, StatusCode::OK);
    let d7: BrowserEgressDecisionV1 = serde_json::from_value(val7).unwrap();
    assert!(!d7.allowed);
    assert_eq!(
        d7.deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitRevoked)
    );
    assert_eq!(d7.audit_record.reason_code, "kill_switch_revoked");
}

#[tokio::test]
async fn wave2_http_egress_sha256_prefix_and_10_c12_channels_strict_contract() {
    let h = RestartableLot2Harness::create(4, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let now_ms = BASE_NOW * 1_000;
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let c12_ip = IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10));

    let raw_ca = DigestV1::of(b"aifm-c12-root-ca-http-sha256");
    let raw_res = egress_resolution_digest_v1(&[public_ip]).unwrap();
    let permits_uri = format!(
        "/api/v1/installations/{}/egress/browser-permits",
        h.installation_id
    );
    let browser_uri = format!(
        "/api/v1/installations/{}/egress/browser-evaluate",
        h.installation_id
    );
    let c12_uri = format!(
        "/api/v1/installations/{}/egress/c12-evaluate",
        h.installation_id
    );

    let c12_ep_json = json!({
        "host": "aifm-c12.aifm-system.svc.cluster.local",
        "port": 8443,
        "require_mtls": true,
        "pinned_ca_sha256": format!("sha256:{}", raw_ca.as_str()),
        "allowed_channels": [
            "bootstrap",
            "llm_relay_c14",
            "artifacts_c07",
            "events",
            "checkpoint",
            "resume_context",
            "tool_proxy_execute",
            "shard_context",
            "item_commit",
            "batch_report",
            "acknowledge",
            "acknowledgement",
            "claim_start",
            "review_context",
            "review_report",
            "review_report_read"
        ],
        "zero_llm_keys_in_worker": true,
        "pinned_ips": ["10.96.12.10"]
    });
    let parsed_c12: PinnedC12EndpointV1 = serde_json::from_value(c12_ep_json.clone()).unwrap();
    h.aifm
        .attach_egress_policy(agentsandbox::aifm::AifmServerEgressPolicyV1 {
            c12_control_endpoint: Some(parsed_c12),
            allow_http_port_80: false,
            max_redirect_hops: Some(5),
            max_browser_permit_ttl_seconds: 3600,
            web_egress_mediator: Some(agentsandbox::aifm::WebEgressMediatorConfigV1 {
                proxy_url: "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into(),
                token_audience: "ai-guard-web-egress".into(),
            }),
        })
        .unwrap();
    let (_op_id, obs) = h
        .submit_mission_with_profile(mission_id, "worker-v2-web")
        .await;
    let attempt_id = obs.mission.attempt_id;

    let profile_json = json!({
        "schema_version": BROWSER_EGRESS_PROFILE_SCHEMA_V1,
        "tenant_id": h.tenant_a_uuid,
        "mission_id": mission_id,
        "attempt_id": attempt_id,
        "mission_kind": "web_research",
        "c12_control_endpoint": c12_ep_json,
        "allow_http_port_80": false,
        "max_resolution_ips": 8,
        "denied_extra_cidrs": []
    });

    // 1. POST /egress/browser-permits issues the durable permit over HTTP with `sha256:` digest,
    //    and POST /egress/browser-evaluate accepts it verbatim.
    let permit_id = IdV1::random();
    let (st_issue, val_issue) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "permit_id": permit_id.as_str(),
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 443,
                "not_before_ms": now_ms - 5_000,
                "expires_at_ms": now_ms + 60_000,
                "resolution_digest": format!("sha256:{}", raw_res.as_str())
            })),
        )
        .await;
    assert_eq!(
        st_issue,
        StatusCode::CREATED,
        "issue permit sha256: {val_issue}"
    );
    let stored_permit: DurableConnectPermitV1 = serde_json::from_value(val_issue).unwrap();
    let (st_ok, val_ok) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "profile": profile_json,
                "target_url": "https://docs.example.com/spec",
                "resolved_ips": [public_ip.to_string()],
                "permits": [{
                    "permit_id": permit_id,
                    "tenant_id": h.tenant_a_uuid,
                    "mission_id": mission_id,
                    "attempt_id": attempt_id,
                    "host": "docs.example.com",
                    "port": 443,
                    "not_before_ms": now_ms - 5_000,
                    "expires_at_ms": now_ms + 60_000,
                    "revoked": false,
                    "audit_seq": stored_permit.audit_seq,
                    "audit_hash": stored_permit.audit_hash,
                    "resolution_digest": format!("sha256:{}", raw_res.as_str())
                }]
            })),
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK, "browser-evaluate sha256: {val_ok}");
    let d_ok: BrowserEgressDecisionV1 = serde_json::from_value(val_ok).unwrap();
    assert!(d_ok.allowed);

    // 2. Malformed uppercase or double-prefixed digest returns 400 INVALID_REQUEST.
    for bad_digest in [
        format!("SHA256:{}", raw_res.as_str()),
        format!("sha256:sha256:{}", raw_res.as_str()),
        format!("sha256:{}", raw_res.as_str().to_uppercase()),
    ] {
        let (st_bad, err_bad) = h
            .send(
                Method::POST,
                &browser_uri,
                AIFM_OP_TOKEN,
                &[],
                Some(json!({
                    "profile": profile_json,
                    "target_url": "https://docs.example.com/spec",
                    "resolved_ips": [public_ip.to_string()],
                    "permits": [{
                        "permit_id": IdV1::random(),
                        "tenant_id": h.tenant_a_uuid,
                        "mission_id": mission_id,
                        "attempt_id": attempt_id,
                        "host": "docs.example.com",
                        "port": 443,
                        "not_before_ms": now_ms - 5_000,
                        "expires_at_ms": now_ms + 60_000,
                        "revoked": false,
                        "audit_seq": 10,
                        "audit_hash": format!("sha256:{}", "e".repeat(64)),
                        "resolution_digest": bad_digest
                    }]
                })),
            )
            .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST, "expected 400: {err_bad}");
        assert_eq!(err_bad["code"], "INVALID_REQUEST");
    }

    // 3. POST /egress/c12-evaluate accepts tool_proxy_execute, 3 ADR 0012 routes, and the 6
    //    lifecycle/review C12 channels with `sha256:<64hex>` CA pin and blocks traversal.
    for (channel, path) in [
        (
            "tool_proxy_execute",
            "/internal/v1/worker-missions/tool-proxy/execute",
        ),
        (
            "shard_context",
            "/internal/v1/worker-missions/shard-context",
        ),
        ("item_commit", "/internal/v1/worker-missions/item-commit"),
        ("batch_report", "/internal/v1/worker-missions/batch-report"),
        ("acknowledge", "/internal/v1/worker-missions/acknowledge"),
        (
            "acknowledgement",
            "/internal/v1/worker-missions/acknowledgement",
        ),
        ("claim_start", "/internal/v1/worker-missions/claim-start"),
        (
            "review_context",
            "/internal/v1/worker-missions/review-context",
        ),
        (
            "review_report",
            "/internal/v1/worker-missions/review-report",
        ),
        (
            "review_report_read",
            "/internal/v1/worker-missions/review-report/read",
        ),
    ] {
        let (st_c12, val_c12) = h
            .send(
                Method::POST,
                &c12_uri,
                AIFM_OP_TOKEN,
                &[],
                Some(json!({
                    "profile": profile_json,
                    "request": {
                        "host": "aifm-c12.aifm-system.svc.cluster.local",
                        "port": 8443,
                        "channel": channel,
                        "using_mtls": true,
                        "presented_ca_sha256": format!("sha256:{}", raw_ca.as_str())
                    },
                    "request_path": path,
                    "resolved_ips": [c12_ip.to_string()],
                    "worker_env_keys": []
                })),
            )
            .await;
        assert_eq!(st_c12, StatusCode::OK, "c12 {channel} failed: {val_c12}");
        let dec: BrowserEgressDecisionV1 = serde_json::from_value(val_c12).unwrap();
        assert!(dec.allowed, "c12 channel {channel} must be allowed");

        let (st_trav, val_trav) = h
            .send(
                Method::POST,
                &c12_uri,
                AIFM_OP_TOKEN,
                &[],
                Some(json!({
                    "profile": profile_json,
                    "request": {
                        "host": "aifm-c12.aifm-system.svc.cluster.local",
                        "port": 8443,
                        "channel": channel,
                        "using_mtls": true,
                        "presented_ca_sha256": raw_ca.as_str()
                    },
                    "request_path": format!("{path}/%2e%2e/admin"),
                    "resolved_ips": [c12_ip.to_string()],
                    "worker_env_keys": []
                })),
            )
            .await;
        assert_eq!(st_trav, StatusCode::OK);
        let dec_trav: BrowserEgressDecisionV1 = serde_json::from_value(val_trav).unwrap();
        assert!(!dec_trav.allowed);
        assert_eq!(
            dec_trav.deny_reason,
            Some(BrowserEgressDenyReasonV1::C12ChannelNotAllowed)
        );
    }
}

#[tokio::test]
async fn aud_guard_003_and_005_http_browser_permits_suspended_mission_c12_truth_and_worker_egress_ks()
 {
    let h = RestartableLot2Harness::create(4, default_guard_rules());
    let permits_uri = format!(
        "/api/v1/installations/{}/egress/browser-permits",
        h.installation_id
    );
    let browser_uri = format!(
        "/api/v1/installations/{}/egress/browser-evaluate",
        h.installation_id
    );
    let c12_uri = format!(
        "/api/v1/installations/{}/egress/c12-evaluate",
        h.installation_id
    );

    // 1. AUD-GUARD-005: Attach authoritative server-side egress policy (A18), then verify
    //    unknown (unregistered) mission is denied fail-closed on BOTH endpoints and cannot be issued a permit.
    let ghost_mission = Uuid::new_v4();
    let ghost_attempt = Uuid::new_v4();
    let ghost_profile = sample_browser_profile(h.tenant_a_uuid, ghost_mission, ghost_attempt);
    h.aifm
        .attach_egress_policy(agentsandbox::aifm::AifmServerEgressPolicyV1 {
            c12_control_endpoint: Some(ghost_profile.c12_control_endpoint.clone()),
            allow_http_port_80: false,
            max_redirect_hops: Some(3),
            max_browser_permit_ttl_seconds: 3600,
            web_egress_mediator: Some(agentsandbox::aifm::WebEgressMediatorConfigV1 {
                proxy_url: "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into(),
                token_audience: "ai-guard-web-egress".into(),
            }),
        })
        .unwrap();
    let (st_ghost_issue, _) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "mission_id": ghost_mission,
                "attempt_id": ghost_attempt,
                "host": "docs.example.com",
                "port": 443,
                "ttl_seconds": 60
            })),
        )
        .await;
    assert_eq!(st_ghost_issue, StatusCode::CONFLICT);

    let (st_ghost_c12, val_ghost_c12) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: ghost_profile.clone(),
                    request: C12RelayRequestV1 {
                        channel: C12ChannelV1::LlmRelayC14,
                        host: ghost_profile.c12_control_endpoint.host.clone(),
                        port: 8443,
                        using_mtls: true,
                        presented_ca_sha256: Some(
                            ghost_profile.c12_control_endpoint.pinned_ca_sha256.clone(),
                        ),
                    },
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec![],
                    pod_uid: None,
                    operation_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_ghost_c12, StatusCode::OK);
    let dec_ghost: BrowserEgressDecisionV1 = serde_json::from_value(val_ghost_c12).unwrap();
    assert!(!dec_ghost.allowed, "unregistered mission must fail closed");

    // 2. Submit real active worker-v2-web mission (server egress policy already attached above).
    let mission_id = Uuid::new_v4();
    let (op_id, obs) = h
        .submit_mission_with_profile(mission_id, "worker-v2-web")
        .await;
    let attempt_id = obs.mission.attempt_id;
    let mut profile = sample_browser_profile(h.tenant_a_uuid, mission_id, attempt_id);
    profile.allow_http_port_80 = false;

    // 3. AUD-GUARD-003: RBAC + SSRF + port + TTL checks on POST/GET/DELETE browser-permits.
    let (st_read_post, _) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_READ_TOKEN,
            &[],
            Some(json!({
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 443,
                "ttl_seconds": 60
            })),
        )
        .await;
    assert_eq!(st_read_post, StatusCode::FORBIDDEN);

    for bad_host in ["169.254.169.254", "localhost", "metadata.google.internal"] {
        let (st_ssrf, _) = h
            .send(
                Method::POST,
                &permits_uri,
                AIFM_OP_TOKEN,
                &[],
                Some(json!({
                    "mission_id": mission_id,
                    "attempt_id": attempt_id,
                    "host": bad_host,
                    "port": 443,
                    "ttl_seconds": 60
                })),
            )
            .await;
        assert_eq!(
            st_ssrf,
            StatusCode::FORBIDDEN,
            "host {bad_host} must be forbidden"
        );
    }

    let (st_port80, _) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 80,
                "ttl_seconds": 60
            })),
        )
        .await;
    assert_eq!(st_port80, StatusCode::FORBIDDEN);

    let (st_ttl_over, _) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 443,
                "ttl_seconds": 7200
            })),
        )
        .await;
    assert_eq!(st_ttl_over, StatusCode::BAD_REQUEST);

    // Valid issue -> 201 Created, list -> contains it, DELETE unknown -> 404 NotFound (0 audit),
    // DELETE existing -> 200 (revoked=true, already_revoked=false), repeat -> already_revoked=true.
    let (st_ok, val_ok) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 443,
                "ttl_seconds": 300
            })),
        )
        .await;
    assert_eq!(st_ok, StatusCode::CREATED, "issue valid permit: {val_ok}");
    let permit: DurableConnectPermitV1 = serde_json::from_value(val_ok).unwrap();

    let (st_list, val_list) = h
        .send(Method::GET, &permits_uri, AIFM_READ_TOKEN, &[], None)
        .await;
    assert_eq!(st_list, StatusCode::OK, "list permits: {val_list}");
    assert_eq!(val_list["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        val_list["items"][0]["mission_id"],
        json!(mission_id.to_string())
    );

    let (st_del_unknown, _) = h
        .send(
            Method::DELETE,
            &format!("{permits_uri}/{}", IdV1::random().as_str()),
            AIFM_OP_TOKEN,
            &[],
            None,
        )
        .await;
    assert_eq!(st_del_unknown, StatusCode::NOT_FOUND);

    // 4. AUD-GUARD-005 (A18): Server-owned C12 endpoint & allow_http_port_80 reject caller tampering.
    let mut spoofed_profile = profile.clone();
    spoofed_profile.c12_control_endpoint.host = "evil-c12.attacker.invalid".into();
    let (st_spoof, _) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: spoofed_profile,
                    request: C12RelayRequestV1 {
                        channel: C12ChannelV1::LlmRelayC14,
                        host: "evil-c12.attacker.invalid".into(),
                        port: 8443,
                        using_mtls: true,
                        presented_ca_sha256: Some(
                            profile.c12_control_endpoint.pinned_ca_sha256.clone(),
                        ),
                    },
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec![],
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_spoof, StatusCode::FORBIDDEN);

    let mut http80_profile = profile.clone();
    http80_profile.allow_http_port_80 = true;
    let (st_h80, _) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: http80_profile,
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_h80, StatusCode::FORBIDDEN);

    // 5. AUD-GUARD-005: KillSwitchScope::WorkerEgress on pod_uid immediately blocks evaluation!
    let real_pod_uid = obs
        .pod_uid
        .clone()
        .unwrap_or_else(|| "pod-uid-killed-001".into());
    h.kill_switch
        .activate(agentsandbox::guard_v1::kill_switch::KillSwitchRecord {
            revocation_id: "rev-worker-pod-001".into(),
            scope: KillSwitchScope::WorkerEgress {
                tenant_id: h.tenant_a_uuid.to_string(),
                session_id: String::new(),
                worker_id: real_pod_uid.clone(),
            },
            reason: "worker_compromised".into(),
            actor_id: "secops".into(),
            revoked_at_ms: BASE_NOW * 1_000,
        });
    let (st_ks_w, val_ks_w) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: Some(real_pod_uid),
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_ks_w, StatusCode::OK);
    let dec_ks_w: BrowserEgressDecisionV1 = serde_json::from_value(val_ks_w).unwrap();
    assert!(!dec_ks_w.allowed);
    assert_eq!(dec_ks_w.audit_record.reason_code, "kill_switch_revoked");

    // 6. AUD-GUARD-003: DELETE permit revokes it -> browser-evaluate denies even for healthy pod.
    let (st_del1, val_del1) = h
        .send(
            Method::DELETE,
            &format!("{permits_uri}/{}", permit.permit_id.as_str()),
            AIFM_OP_TOKEN,
            &[],
            None,
        )
        .await;
    assert_eq!(st_del1, StatusCode::OK);
    assert_eq!(val_del1["revoked"], json!(true));
    assert_eq!(val_del1["already_revoked"], json!(false));

    let (st_del2, val_del2) = h
        .send(
            Method::DELETE,
            &format!("{permits_uri}/{}", permit.permit_id.as_str()),
            AIFM_OP_TOKEN,
            &[],
            None,
        )
        .await;
    assert_eq!(st_del2, StatusCode::OK);
    assert_eq!(val_del2["already_revoked"], json!(true));

    let (st_after_rev, val_after_rev) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![permit.clone()],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_after_rev, StatusCode::OK);
    let dec_after_rev: BrowserEgressDecisionV1 = serde_json::from_value(val_after_rev).unwrap();
    assert!(!dec_after_rev.allowed, "revoked permit must be denied");

    // 7. AUD-GUARD-005: Suspended mission (`suspended_for_approval`) MUST fail closed on c12-evaluate!
    let suspend_req = MissionSuspendForApprovalRequestV1 {
        schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: obs.job_uid.clone(),
        pod_uid: obs.pod_uid.clone(),
        approval_request_id: "appr_v1_m32_suspend_egress".into(),
        approval_digest: format!("sha256:{HASH_A}"),
        checkpoint_sha256: format!("sha256:{HASH_B}"),
        checkpoint_generation: 1,
        approval_expires_at: Some(BASE_NOW + 600),
        reason: Some("approval_pause".into()),
        data_workspace_id: None,
    };
    let (st_susp, val_susp) = h
        .send(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op_id}/suspend-for-approval",
                h.installation_id
            ),
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(suspend_req).unwrap()),
        )
        .await;
    assert_eq!(st_susp, StatusCode::OK, "suspend: {val_susp}");

    let pinned_ca = profile.c12_control_endpoint.pinned_ca_sha256.clone();
    let (st_susp_c12, val_susp_c12) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile,
                    request: C12RelayRequestV1 {
                        channel: C12ChannelV1::LlmRelayC14,
                        host: "aifm-c12.aifm-system.svc.cluster.local".into(),
                        port: 8443,
                        using_mtls: true,
                        presented_ca_sha256: Some(pinned_ca),
                    },
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec![],
                    pod_uid: None,
                    operation_id: Some(op_id),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_susp_c12, StatusCode::OK);
    let dec_susp: BrowserEgressDecisionV1 = serde_json::from_value(val_susp_c12).unwrap();
    assert!(
        !dec_susp.allowed,
        "suspended_for_approval mission must fail closed on c12-evaluate"
    );
}

#[tokio::test]
async fn aud_guard_003_and_005_closure_mandatory_egress_policy_mission_kind_and_authoritative_kill_switch()
 {
    let h = RestartableLot2Harness::create(4, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let (_op_id, obs) = h.submit_mission(mission_id).await;
    let attempt_id = obs.mission.attempt_id;
    let mut profile = sample_browser_profile(h.tenant_a_uuid, mission_id, attempt_id);
    profile.allow_http_port_80 = false;
    let pinned_ca = profile.c12_control_endpoint.pinned_ca_sha256.clone();

    let permits_uri = format!(
        "/api/v1/installations/{}/egress/browser-permits",
        h.installation_id
    );
    let browser_uri = format!(
        "/api/v1/installations/{}/egress/browser-evaluate",
        h.installation_id
    );
    let c12_uri = format!(
        "/api/v1/installations/{}/egress/c12-evaluate",
        h.installation_id
    );

    // 1. AUD-GUARD-005 (A18): Before server egress_policy is attached, ALL egress endpoints MUST fail closed (503).
    let (st_unconf_p, _) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "host": "docs.example.com",
                "port": 443,
                "ttl_seconds": 300
            })),
        )
        .await;
    assert_eq!(st_unconf_p, StatusCode::SERVICE_UNAVAILABLE);

    let (st_unconf_b, _) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_unconf_b, StatusCode::SERVICE_UNAVAILABLE);

    let (st_unconf_c12, _) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    request: C12RelayRequestV1 {
                        channel: C12ChannelV1::LlmRelayC14,
                        host: "aifm-c12.aifm-system.svc.cluster.local".into(),
                        port: 8443,
                        using_mtls: true,
                        presented_ca_sha256: Some(pinned_ca.clone()),
                    },
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec![],
                    pod_uid: None,
                    operation_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_unconf_c12, StatusCode::SERVICE_UNAVAILABLE);

    // Attach authoritative server egress_policy now.
    h.aifm
        .attach_egress_policy(agentsandbox::aifm::AifmServerEgressPolicyV1 {
            c12_control_endpoint: Some(profile.c12_control_endpoint.clone()),
            allow_http_port_80: false,
            max_redirect_hops: Some(5),
            max_browser_permit_ttl_seconds: 3600,
            web_egress_mediator: Some(agentsandbox::aifm::WebEgressMediatorConfigV1 {
                proxy_url: "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into(),
                token_audience: "ai-guard-web-egress".into(),
            }),
        })
        .unwrap();
    let mission_id = Uuid::new_v4();
    let (op_id, obs) = h
        .submit_mission_with_profile(mission_id, "worker-v2-web")
        .await;
    let attempt_id = obs.mission.attempt_id;
    let mut profile = sample_browser_profile(h.tenant_a_uuid, mission_id, attempt_id);
    profile.allow_http_port_80 = false;

    // 2. AUD-GUARD-003: Non-web_research mission_kind MUST be rejected 403 at permit issuance.
    let (st_bad_kind, _) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "mission_kind": "workflow_run",
                "host": "docs.example.com",
                "port": 443,
                "ttl_seconds": 300
            })),
        )
        .await;
    assert_eq!(
        st_bad_kind,
        StatusCode::FORBIDDEN,
        "non-web_research mission_kind must be rejected 403 at permit issuance"
    );

    // Valid web_research permit is persisted with mission_kind == "web_research".
    let (st_ok_p, val_ok_p) = h
        .send(
            Method::POST,
            &permits_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(json!({
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "mission_kind": "web_research",
                "host": "docs.example.com",
                "port": 443,
                "ttl_seconds": 300
            })),
        )
        .await;
    assert_eq!(st_ok_p, StatusCode::CREATED, "issue permit: {val_ok_p}");
    assert_eq!(val_ok_p["mission_kind"], "web_research");
    let permit: DurableConnectPermitV1 = serde_json::from_value(val_ok_p).unwrap();

    let (st_list, val_list) = h
        .send(Method::GET, &permits_uri, AIFM_READ_TOKEN, &[], None)
        .await;
    assert_eq!(st_list, StatusCode::OK);
    assert_eq!(val_list["items"][0]["mission_kind"], "web_research");

    // 3. AUD-GUARD-005 (A18): WorkerEgress kill-switch targeting ONLY server-authoritative `operation_id`
    //    MUST NOT be bypassed when caller omits `operation_id: None` and `pod_uid: None`!
    let op_str = op_id.to_string();
    h.kill_switch
        .activate(agentsandbox::guard_v1::kill_switch::KillSwitchRecord {
            revocation_id: "aud-guard-005-op-egress-kill".into(),
            scope: KillSwitchScope::WorkerEgress {
                tenant_id: h.tenant_a_uuid.to_string(),
                session_id: op_str,
                worker_id: String::new(),
            },
            reason: "aud-guard-005-op-egress-kill".into(),
            actor_id: "operator:aud-005".into(),
            revoked_at_ms: BASE_NOW * 1_000,
        });

    let (st_b_omit, val_b_omit) = h
        .send(
            Method::POST,
            &browser_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(BrowserEgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    target_url: "https://docs.example.com/guide".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                    permits: vec![permit],
                    redirect_from_url: None,
                    redirect_hop_index: None,
                    max_redirect_hops: None,
                    pod_uid: None,
                    operation_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_b_omit, StatusCode::OK);
    let dec_b_omit: BrowserEgressDecisionV1 = serde_json::from_value(val_b_omit).unwrap();
    assert!(
        !dec_b_omit.allowed && dec_b_omit.audit_record.reason_code == "kill_switch_revoked",
        "omitting operation_id/pod_uid must NEVER bypass WorkerEgress kill-switch on browser-evaluate"
    );

    let (st_c12_omit, val_c12_omit) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: profile.clone(),
                    request: C12RelayRequestV1 {
                        channel: C12ChannelV1::LlmRelayC14,
                        host: "aifm-c12.aifm-system.svc.cluster.local".into(),
                        port: 8443,
                        using_mtls: true,
                        presented_ca_sha256: Some(pinned_ca.clone()),
                    },
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec![],
                    pod_uid: None,
                    operation_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_c12_omit, StatusCode::OK);
    let dec_c12_omit: BrowserEgressDecisionV1 = serde_json::from_value(val_c12_omit).unwrap();
    assert!(
        !dec_c12_omit.allowed && dec_c12_omit.audit_record.reason_code == "kill_switch_revoked",
        "omitting operation_id/pod_uid must NEVER bypass WorkerEgress kill-switch on c12-evaluate"
    );

    // 4. AUD-GUARD-005: Succeeded / terminal mission MUST fail closed on c12-evaluate!
    let mission_done = Uuid::new_v4();
    let (op_done, obs_done) = h.submit_mission(mission_done).await;
    let attempt_done = obs_done.mission.attempt_id;
    let db_path = h.aifm_state_dir.join("aifm_control.sqlite");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE mission_operations SET state = 'succeeded', terminal = 1 WHERE operation_id = ?1",
        rusqlite::params![op_done.to_string()],
    )
    .unwrap();
    drop(conn);

    let done_profile = sample_browser_profile(h.tenant_a_uuid, mission_done, attempt_done);
    let (st_done, val_done) = h
        .send(
            Method::POST,
            &c12_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(
                serde_json::to_value(C12EgressEvaluateRequestV1 {
                    profile: done_profile,
                    request: C12RelayRequestV1 {
                        channel: C12ChannelV1::LlmRelayC14,
                        host: "aifm-c12.aifm-system.svc.cluster.local".into(),
                        port: 8443,
                        using_mtls: true,
                        presented_ca_sha256: Some(pinned_ca),
                    },
                    request_path: "/internal/v1/worker-missions/llm-relay/completions".into(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 96, 12, 10))],
                    worker_env_keys: vec![],
                    pod_uid: None,
                    operation_id: Some(op_done),
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_done, StatusCode::OK);
    let dec_done: BrowserEgressDecisionV1 = serde_json::from_value(val_done).unwrap();
    assert!(
        !dec_done.allowed,
        "succeeded/terminal mission must fail closed on c12-evaluate"
    );

    // 5. AUD-GUARD-005: Warm-pool virgin pod admission audit tags `attestation_source = caller_declared_unobserved`.
    let wp_cfg = WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.into(),
        enabled: true,
        max_virgin_pods: 2,
        virgin_pod_ttl_ms: 600_000,
        target_admission_latency_ms: 5_000,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 2,
            max_cpu_millicores: 4_000,
            max_memory_mib: 4_096,
        },
    };
    let wp = Arc::new(WarmPoolManager::new(wp_cfg).unwrap());
    h.aifm.attach_warm_pool(Arc::clone(&wp)).unwrap();
    let admit_uri = format!(
        "/api/v1/installations/{}/warm-pool/virgin-pods",
        h.installation_id
    );
    let cand = VirginPodCandidateV1 {
        pod_uid: PodUidV1::random(),
        pod_name: "aig-wp-aud005-01".into(),
        namespace: "aifm-workers".into(),
        image_ref: IMAGE_REF.into(),
        runtime_class_name: "gvisor".into(),
        runtime_class_handler: "runsc".into(),
        runtime_class_deleting: false,
        read_only_root_filesystem: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        network_mode: VirginNetworkModeV1::None,
        mounted_volumes: vec![],
        env_vars: BTreeMap::new(),
        secret_refs: vec![],
        labels: BTreeMap::from([(
            "app.kubernetes.io/managed-by".to_owned(),
            "ai-guard-warmpool".to_owned(),
        )]),
        annotations: BTreeMap::new(),
        resources: PodResourceAllocationV1 {
            cpu_millicores: 500,
            memory_mib: 512,
        },
    };
    let (st_adm, val_adm) = h
        .send(
            Method::POST,
            &admit_uri,
            AIFM_OP_TOKEN,
            &[],
            Some(serde_json::to_value(&cand).unwrap()),
        )
        .await;
    assert_eq!(st_adm, StatusCode::CREATED, "admit virgin pod: {val_adm}");
    let wp_events = wp.pool_lifecycle_audit_events().unwrap();
    assert!(
        wp_events
            .iter()
            .any(|e| e.attestation_source.as_deref() == Some("caller_declared_unobserved")),
        "WarmPoolAuditEventV1 must carry attestation_source = caller_declared_unobserved"
    );
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let payload: String = conn
        .query_row(
            "SELECT payload_json FROM aifm_audit_events WHERE kind = 'warm_pool.virgin_pod.admitted' ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("durable warm_pool.virgin_pod.admitted audit row");
    assert!(
        payload.contains("caller_declared_unobserved"),
        "durable audit payload must tag caller_declared_unobserved: {payload}"
    );
}

#[tokio::test]
async fn pnc_g5_kill_switch_reconciles_after_k8s_outage_and_matches_warm_pool_pod_uid() {
    let h = RestartableLot2Harness::create(4, default_guard_rules());
    let mission_id = Uuid::new_v4();
    let (_op_id, obs) = h.submit_mission(mission_id).await;
    assert_eq!(h.k8s.live_job_count(), 1);

    // 1. Simulate a Kubernetes API deletion outage while the live kill-switch fires!
    h.k8s.set_fail_delete(true);
    let report_outage = h
        .aifm
        .kill_switch_revoke_mission(mission_id, "rev-pnc-g5-outage", "secops", "k8s_outage_kill")
        .await
        .expect("kill_switch_revoke_mission must succeed durably even when K8s delete fails");
    assert!(
        !report_outage.cleanup_confirmed,
        "cleanup_confirmed must be false while K8s deletion failed"
    );
    assert_eq!(
        h.k8s.live_job_count(),
        1,
        "Job still exists on K8s until outage resolves"
    );
    let pending_before = h
        .aifm
        .store()
        .list_pending_kill_switch_operations(h.installation_id, h.tenant_a_uuid)
        .unwrap();
    assert_eq!(pending_before.len(), 1);
    assert!(!pending_before[0].accepted, "admission revoked immediately");

    // 2. K8s recovers -> reconcile_pending_kill_switch_deletions retries & confirms cleanup!
    h.k8s.set_fail_delete(false);
    let report_reconciled = h
        .aifm
        .reconcile_pending_kill_switch_deletions("secops-reconciler")
        .await
        .expect("reconcile pending kill-switch deletions");
    assert!(
        report_reconciled.cleanup_confirmed,
        "reconcile must confirm cleanup once K8s recovers"
    );
    assert_eq!(
        h.k8s.live_job_count(),
        0,
        "Job must be deleted after reconcile"
    );
    let pending_after = h
        .aifm
        .store()
        .list_pending_kill_switch_operations(h.installation_id, h.tenant_a_uuid)
        .unwrap();
    assert!(
        pending_after.is_empty(),
        "no pending kill-switch deletions may remain after successful reconcile"
    );

    // 3. WorkerEgress kill-switch with exact `pod_uid` terminates matching bound warm-pool Pod!
    let wp_cfg = WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.into(),
        enabled: true,
        max_virgin_pods: 2,
        virgin_pod_ttl_ms: 600_000,
        target_admission_latency_ms: 5_000,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 2,
            max_cpu_millicores: 4_000,
            max_memory_mib: 4_096,
        },
    };
    let wp = Arc::new(WarmPoolManager::new(wp_cfg).unwrap());
    h.aifm.attach_warm_pool(Arc::clone(&wp)).unwrap();
    let target_pod = PodUidV1::random();
    let cand = VirginPodCandidateV1 {
        pod_uid: target_pod.clone(),
        pod_name: "aig-wp-pnc-g5-01".into(),
        namespace: "aifm-workers".into(),
        image_ref: IMAGE_REF.into(),
        runtime_class_name: "gvisor".into(),
        runtime_class_handler: "runsc".into(),
        runtime_class_deleting: false,
        read_only_root_filesystem: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        network_mode: VirginNetworkModeV1::None,
        mounted_volumes: vec![],
        env_vars: BTreeMap::new(),
        secret_refs: vec![],
        labels: BTreeMap::from([(
            "app.kubernetes.io/managed-by".to_owned(),
            "ai-guard-warmpool".to_owned(),
        )]),
        annotations: BTreeMap::new(),
        resources: PodResourceAllocationV1 {
            cpu_millicores: 500,
            memory_mib: 512,
        },
    };
    wp.admit_virgin_pod(cand, BASE_NOW * 1_000).unwrap();
    let claim = wp
        .claim_virgin_pod(
            AttemptBindingV1 {
                tenant_id: h.tenant_a_uuid,
                mission_id: Uuid::new_v4(),
                attempt_id: obs.mission.attempt_id,
                generation: 1,
                mission_kind: CloudMissionKindV1::WorkflowRun,
                data_workspace_id: None,
            },
            BASE_NOW * 1_000,
            BASE_NOW * 1_000,
        )
        .unwrap();
    assert_eq!(claim.pod_uid, target_pod);
    assert_eq!(wp.status_snapshot(h.tenant_a_uuid).unwrap().bound_pods, 1);

    h.kill_switch
        .activate(agentsandbox::guard_v1::kill_switch::KillSwitchRecord {
            revocation_id: "rev-pnc-g5-pod-uid".into(),
            scope: KillSwitchScope::WorkerEgress {
                tenant_id: h.tenant_a_uuid.to_string(),
                session_id: String::new(),
                worker_id: target_pod.as_str().to_owned(),
            },
            reason: "pod_uid_kill".into(),
            actor_id: "secops".into(),
            revoked_at_ms: BASE_NOW * 1_000,
        });
    let snap = wp.status_snapshot(h.tenant_a_uuid).unwrap();
    assert_eq!(
        snap.bound_pods, 0,
        "matching bound warm-pool pod must be terminated"
    );
    assert_eq!(snap.pending_destruction_pods, 1);
}
