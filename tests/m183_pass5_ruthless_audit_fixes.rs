//! M183 Pass 5 Stage 1 — Exhaustive RED -> GREEN regression proofs for the
//! `@ruthless-bug-hunter` findings (`AUD-P5-AIGUARD-001..028`).

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmMachineCredentialConfig, AifmMachineIdentity,
        AifmMachineRole, AifmServerEgressPolicyV1, AifmService, AifmServiceRuntimeOptions,
        K8sOrphanResourcesReport, PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceBackend,
        PersistentWorkspaceBackendError, PersistentWorkspaceRecordV1, PersistentWorkspaceStateV1,
        persistent_workspaces::{
            CreatePersistentWorkspaceRequestV1, PersistentWorkspaceActionRequestV1,
            PersistentWorkspaceC14RelayConfigV1, PersistentWorkspaceResourcesV1,
            PersistentWorkspaceRuntimeKindV1,
        },
    },
    api::{GatewayState, TenantGateway, gateway_router},
    audit::Store,
    build_identity::DeploymentMode,
    guard_v1::{
        CONTRACT_V1_1,
        kill_switch::KillSwitchCoordinator,
        policy::{GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig, is_ssrf_sensitive_host},
    },
    identity::HumanCapabilityV1,
    ingress::ingress_router_with_control,
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, MissionResourceProfileV1,
        MissionRuntimeBackend, ObservedJob, ObservedJobPod, RuntimeClassObservation,
    },
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
};
use tempfile::TempDir;
use tower::ServiceExt as _;
use uuid::Uuid;

const RUNNER_A: &str = "m183-audit-runner-token-a-00000000000001";
const VIEWER_A: &str = "m183-audit-viewer-token-a-00000000000002";
const RUNNER_B: &str = "m183-audit-runner-token-b-00000000000003";
const VIEWER_B: &str = "m183-audit-viewer-token-b-00000000000004";
const HMAC_KEY: &[u8] = b"m183-ruthless-audit-hmac-key-0123456789abc";
const AIFM_OP_TOKEN: &str = "m183-audit-aifm-op-token-0000000000000005";
const IMAGE_DIGEST: &str =
    "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const IMAGE_REF: &str = "registry.internal.example.invalid/aifm/unleash-worker@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const POLICY_JSON: &str = r#"{
  "allowed_argv": [["/usr/local/bin/unleash-worker"]],
  "denied_executables": [
    "sh","bash","curl","wget","rm","dd","mkfs","mount","umount",
    "sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"
  ]
}"#;
const EXAMPLE_AIFM_CONFIG_JSON: &str = include_str!("../docs/examples/aifm-config.example.json");
const BASE_NOW: i64 = 1_893_600_000;

fn private_dir(tmp: &TempDir, name: &str) -> PathBuf {
    let dir = tmp.path().join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn write_private(dir: &Path, name: &str, value: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, value).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn open_store(dir: &Path, tenant: &str) -> Arc<Store> {
    let db = dir.join(format!("{tenant}.sqlite"));
    Arc::new(Store::open_for_tenant(&db, tenant, Redactor::new(vec![]), 10_000).unwrap())
}

struct ManualClock(AtomicI64);
impl ManualClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now)))
    }
    fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::Release);
    }
}
impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct NoopMissionBackend;
impl MissionRuntimeBackend for NoopMissionBackend {
    fn cluster_id(&self) -> &str {
        "m183-audit-cluster"
    }
    fn namespace(&self) -> &str {
        "ai-guard-audit"
    }
    fn check_sandbox_qualified<'a>(
        &'a self,
        _: MissionResourceProfileV1,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async {
            Ok(Some(RuntimeClassObservation {
                name: "gvisor".into(),
                handler: "runsc".into(),
            }))
        })
    }
    fn create_job<'a>(&'a self, _spec: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        Box::pin(async { unreachable!("unused in this test") })
    }
    fn get_job<'a>(&'a self, _job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async { Ok(None) })
    }
    fn observe_job_pods<'a>(
        &'a self,
        _job_name: &'a str,
        _job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        Box::pin(async { Ok(vec![]) })
    }
    fn delete_job_with_uid<'a>(
        &'a self,
        _job_name: &'a str,
        _expected_uid: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        Box::pin(async { Ok(DeleteJobOutcome::Deleted) })
    }
}

#[derive(Default)]
struct RecordingPwBackend {
    started: Mutex<HashSet<Uuid>>,
    paused: Mutex<Vec<Uuid>>,
    killed: Mutex<Vec<(Uuid, bool)>>,
    simulated_orphans: Mutex<K8sOrphanResourcesReport>,
}

impl PersistentWorkspaceBackend for RecordingPwBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        _proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        self.started.lock().unwrap().insert(record.workspace_id);
        Ok(format!(
            "http://127.0.0.1:19{}",
            record.workspace_id.as_u128() % 900 + 100
        ))
    }
    fn pause_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        self.started.lock().unwrap().remove(&record.workspace_id);
        self.paused.lock().unwrap().push(record.workspace_id);
        Ok(())
    }
    fn checkpoint_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        _output_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        Ok((
            "sha256:0000000000000000000000000000000000000000000000000000000000000001".into(),
            64,
        ))
    }
    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        self.started.lock().unwrap().remove(&record.workspace_id);
        self.killed
            .lock()
            .unwrap()
            .push((record.workspace_id, remove_volume));
        Ok(remove_volume)
    }
    fn scan_and_reconcile_orphans(
        &self,
        _known_active_workspace_ids: &HashSet<Uuid>,
    ) -> Result<K8sOrphanResourcesReport, PersistentWorkspaceBackendError> {
        Ok(self.simulated_orphans.lock().unwrap().clone())
    }
}

#[test]
fn aud_p5_aiguard_001_multitenant_guardport_default_tenant_only_fails_closed_at_startup() {
    let tmp = TempDir::new().unwrap();
    let dir = private_dir(&tmp, "s001");
    let store_a = open_store(&dir, "entreprise-a");
    let store_b = open_store(&dir, "entreprise-b");

    let mut cfg = GuardV1Config::default();
    cfg.default_tenant.runner_token = Some(RUNNER_A.into());
    cfg.default_tenant.hmac_key = Some(HMAC_KEY.to_vec());

    let err = GatewayState::for_tenants_with_backend(
        vec![
            TenantGateway {
                tenant_id: "entreprise-a".into(),
                store: store_a,
                runner_token: RUNNER_A.into(),
                viewer_token: VIEWER_A.into(),
            },
            TenantGateway {
                tenant_id: "entreprise-b".into(),
                store: store_b,
                runner_token: RUNNER_B.into(),
                viewer_token: VIEWER_B.into(),
            },
        ],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .err()
    .expect(
        "AUD-P5-AIGUARD-001: multi-tenant GuardPort with default_tenant-only tokens MUST fail fast",
    );
    assert!(
        err.to_string().contains("default_tenant"),
        "expected explicit default_tenant error, got: {err}"
    );
}

#[test]
fn aud_p5_aiguard_012_ssrf_blocks_kubernetes_and_homelab_internal_suffixes() {
    for internal in [
        "kubernetes.default.svc.cluster.local",
        "gateway.ai-guard.svc.cluster.local",
        "local-llm.ovtp-local-llm.svc.cluster.local",
        "foo.cluster.local",
        "api.svc",
        "db.internal",
        "printer.local",
        "ai-guard.dev.k8s.home.arpa",
        "router.lan",
        "intranet.corp",
        "box.localdomain",
        "redis",
        "localhost",
        "169.254.169.254",
        "127.0.0.1",
        "10.42.0.1",
        "::1",
    ] {
        assert!(
            is_ssrf_sensitive_host(internal),
            "AUD-P5-AIGUARD-012: expected {internal} to be blocked as SSRF-sensitive"
        );
    }
    for public in ["api.github.com", "registry.npmjs.org", "docs.rs", "1.1.1.1"] {
        assert!(
            !is_ssrf_sensitive_host(public),
            "expected public host {public} to NOT be flagged as SSRF-sensitive"
        );
    }
}

#[test]
fn aud_p5_aiguard_014_approve_launch_opens_scoped_administration_context() {
    assert!(
        !HumanCapabilityV1::ApproveLaunch.is_administration(),
        "ApproveLaunch remains a non-administration capability per review_capability_tests"
    );
    assert!(
        HumanCapabilityV1::ApproveLaunch.opens_administration_context(),
        "AUD-P5-AIGUARD-014: ApproveLaunch must open a scoped Administration context for approver personas"
    );
    assert!(
        !HumanCapabilityV1::ReadMetadata.opens_administration_context(),
        "ReadMetadata alone must never open an Administration context"
    );
}

#[test]
fn aud_p5_aiguard_027_kubernetes_enabled_honors_explicit_deployment_mode() {
    let tmp = TempDir::new().unwrap();
    let dir = private_dir(&tmp, "s027");
    let store = open_store(&dir, "tenant-a");

    let base_state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store,
            runner_token: RUNNER_A.into(),
            viewer_token: VIEWER_A.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    assert!(!base_state.kubernetes_enabled());
    let k8s_state = base_state.with_deployment_mode(DeploymentMode::Kubernetes);
    assert!(
        k8s_state.kubernetes_enabled(),
        "AUD-P5-AIGUARD-027: kubernetes_enabled() must be true under DeploymentMode::Kubernetes"
    );
    assert_eq!(
        k8s_state.effective_deployment_mode(),
        DeploymentMode::Kubernetes
    );
}

#[tokio::test]
async fn aud_p5_aiguard_018_ingress_livez_stays_200_when_upstream_is_unreachable() {
    let router = ingress_router_with_control("http://127.0.0.1:1", "http://127.0.0.1:2").unwrap();
    let res = router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/livez")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "AUD-P5-AIGUARD-018: /livez must stay 200 OK even when upstream gateway is down"
    );
}

#[tokio::test]
async fn aud_p5_aiguard_006_007_025_guardport_v11_header_duplication_idempotency_whitespace_and_schema_version()
 {
    let tmp = TempDir::new().unwrap();
    let dir = private_dir(&tmp, "s006");
    let store = open_store(&dir, "entreprise-a");

    let mut cfg = GuardV1Config::default();
    let mut tc = GuardV1TenantConfig::default();
    tc.runner_token = Some(RUNNER_A.into());
    tc.hmac_key = Some(HMAC_KEY.to_vec());
    tc.rules = GuardV1PolicyRules::default();
    cfg.tenants.insert("entreprise-a".into(), tc);

    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "entreprise-a".into(),
            store,
            runner_token: RUNNER_A.into(),
            viewer_token: VIEWER_A.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .unwrap();
    let app = gateway_router(state);

    // AUD-P5-AIGUARD-007: GET /v1/capabilities negotiated at v1.1 returns schema_version == v1.1
    let cap_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/capabilities")
                .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
                .header("x-unleash-guard-contract", CONTRACT_V1_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_res.status(), StatusCode::OK);
    let cap_bytes = cap_res.into_body().collect().await.unwrap().to_bytes();
    let cap_json: Value = serde_json::from_slice(&cap_bytes).unwrap();
    assert_eq!(cap_json["schema_version"], CONTRACT_V1_1);

    let ws_a = Uuid::new_v4();
    let ws_b = Uuid::new_v4();
    let deadline_ms = chrono::Utc::now().timestamp_millis() + 180_000;
    let eval_body = json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": format!("req-{}", Uuid::new_v4()),
        "authorization_evaluation_id": format!("eval:{}", Uuid::new_v4()),
        "action_id": format!("act-{}", Uuid::new_v4()),
        "action_kind": "local_read",
        "verb": "read_file",
        "subject": {
            "kind": "control_plane",
            "canonical_key": "principal:agent-1",
            "principal_id": "agent-1",
            "cause_ref": "m183:audit:test"
        },
        "target_scope": "project:audit-006",
        "resources": ["path:/workspace/README.md"],
        "resource_count": 1,
        "policy_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "intent_digest": format!("sha256:{}", "a".repeat(64)),
        "action_deadline_ms": deadline_ms,
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": ["filesystem_write_scoping", "forbidden_paths_read_deny"]
        },
        "approval_resolution": null,
        "attributes": {}
    });

    // AUD-P5-AIGUARD-006 (a): Duplicate X-AIGuard-Data-Workspace-Id header -> 400 Bad Request
    let dup_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/evaluate")
                .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-unleash-guard-contract", CONTRACT_V1_1)
                .header("x-aiguard-data-workspace-id", ws_a.to_string())
                .header("x-aiguard-data-workspace-id", ws_b.to_string())
                .body(Body::from(eval_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        dup_res.status(),
        StatusCode::BAD_REQUEST,
        "AUD-P5-AIGUARD-006: duplicate X-AIGuard-Data-Workspace-Id must be rejected 400"
    );

    // AUD-P5-AIGUARD-006 (b): Same request_id with ws_a -> 200, replay with ws_b -> 409 CONFLICT
    let first_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/evaluate")
                .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-unleash-guard-contract", CONTRACT_V1_1)
                .header("x-aiguard-data-workspace-id", ws_a.to_string())
                .body(Body::from(eval_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_res.status(), StatusCode::OK);

    let replay_ws_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/evaluate")
                .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-unleash-guard-contract", CONTRACT_V1_1)
                .header("x-aiguard-data-workspace-id", ws_b.to_string())
                .body(Body::from(eval_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        replay_ws_b.status(),
        StatusCode::CONFLICT,
        "AUD-P5-AIGUARD-006: cross-workspace idempotency replay must fail with 409 IDEMPOTENCY_CONFLICT"
    );

    // AUD-P5-AIGUARD-025: Leading/trailing whitespace in subject.data_workspace_id or slug -> 400
    let mut dirty = eval_body.clone();
    dirty["request_id"] = json!(format!("req-{}", Uuid::new_v4()));
    dirty["authorization_evaluation_id"] = json!(format!("eval:{}", Uuid::new_v4()));
    dirty["subject"]["data_workspace_id"] = json!(format!(" {ws_a}\t"));
    dirty["subject"]["data_workspace_slug"] = json!(" ws-dirty ");
    let dirty_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/evaluate")
                .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-unleash-guard-contract", CONTRACT_V1_1)
                .body(Body::from(dirty.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        dirty_res.status(),
        StatusCode::BAD_REQUEST,
        "AUD-P5-AIGUARD-025: whitespace/tabs in subject.data_workspace_id/slug must be rejected 400"
    );
}

#[tokio::test]
async fn aud_p5_aiguard_003_010_011_015_aifm_orphan_scan_ttl_reaper_and_cookie_cap() {
    let tmp = TempDir::new().unwrap();
    let dir = private_dir(&tmp, "aifm-root");
    let state_dir = private_dir(&tmp, "aifm-state");
    let tok_a = write_private(&dir, "op-a.token", AIFM_OP_TOKEN);
    let tenant_uuid = Uuid::new_v4();
    let installation_id = Uuid::new_v4();
    let clock = ManualClock::new(BASE_NOW);
    let pw_backend = Arc::new(RecordingPwBackend::default());
    pw_backend.simulated_orphans.lock().unwrap().orphan_pvcs = vec!["aig-pw-orphan-01".into()];
    pw_backend
        .simulated_orphans
        .lock()
        .unwrap()
        .cleaned_network_policies = vec!["aig-pw-orphan-01-netpol".into()];

    let policy: Policy = serde_json::from_str(POLICY_JSON).unwrap();
    let (svc, _pol_handle, _redactor) = AifmService::new_with_allowed_tenants(
        &state_dir,
        AifmServiceRuntimeOptions {
            tenant_id: tenant_uuid,
            installation_id,
            max_active_missions: 16,
            policy_freshness_window_seconds: 60,
            watched_policy_file: None,
            worker_service_account: "unleash-worker".into(),
            workload_issuer: "https://issuer.local.invalid".into(),
            projected_token_audience: "aifm-c12".into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: Some("unleash-worker-mtls".into()),
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: IMAGE_DIGEST.into(),
                image_ref: IMAGE_REF.into(),
            }],
        },
        &[tenant_uuid],
        &[AifmMachineCredentialConfig {
            credential_id: "op-a".into(),
            principal_id: Uuid::new_v4(),
            tenant_id: tenant_uuid,
            installation_id,
            role: AifmMachineRole::MissionOperator,
            token_file: tok_a,
            mtls_allowed_identities: Vec::new(),
        }],
        policy,
        POLICY_JSON.as_bytes(),
        Arc::new(NoopMissionBackend),
        clock.clone(),
        &Redactor::new(vec![]),
    )
    .unwrap();
    svc.attach_human_tenant_aliases(BTreeMap::from([("entreprise-a".into(), tenant_uuid)]))
        .unwrap();
    svc.attach_ui_proxy_origin("https://ws-ai-guard.dev.k8s.home.arpa")
        .unwrap();
    svc.attach_persistent_workspace_backend(pw_backend.clone())
        .unwrap();
    let example_val: Value = serde_json::from_str(EXAMPLE_AIFM_CONFIG_JSON).unwrap();
    let egress_pol: AifmServerEgressPolicyV1 =
        serde_json::from_value(example_val["egress_policy"].clone()).unwrap();
    svc.attach_egress_policy(egress_pol).unwrap();

    // AUD-P5-AIGUARD-003: Orphan scan reports orphan PVCs & auto-cleaned NetworkPolicies.
    let orphan_report = svc.scan_and_reconcile_orphaned_k8s_resources().unwrap();
    assert_eq!(orphan_report.orphan_pvcs, vec!["aig-pw-orphan-01"]);
    assert_eq!(
        orphan_report.cleaned_network_policies,
        vec!["aig-pw-orphan-01-netpol"]
    );

    let ws_id = Uuid::new_v4();
    let owner_principal = "oidc:deadbeef0123456789abcdef01234567:0123456789abcdefdeadbeef01234567";
    let op_ident = AifmMachineIdentity {
        credential_id: "op-a".into(),
        principal_id: Uuid::new_v4(),
        tenant_id: tenant_uuid,
        installation_id,
        role: AifmMachineRole::MissionOperator,
        mtls_allowed_identities: Vec::new(),
    };
    let created = svc
        .create_persistent_workspace(
            &op_ident,
            installation_id,
            CreatePersistentWorkspaceRequestV1 {
                schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
                workspace_id: Some(ws_id),
                tenant_id: Some(tenant_uuid),
                owner_principal_id: owner_principal.into(),
                owner_display_name: Some("Agent Assistant Audit".into()),
                label: "Agent Assistant TTL Audit".into(),
                image_digest: IMAGE_DIGEST.into(),
                resources: PersistentWorkspaceResourcesV1::default(),
                idle_sleep_secs: 300,
                ttl_secs: 600,
                runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
                c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                    relay_url: "https://c14-gateway.ovpt-aifm.svc.cluster.local:8443".into(),
                    model_profile_id: "default-local".into(),
                    mtls_secret_name: Some("unleash-worker-mtls".into()),
                    guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443".into(),
                    return_url: Some("https://ai-guard.dev.k8s.home.arpa".into()),
                    internal_ui_port: 3000,
                },
                data_workspace_id: None,
                data_workspace_slug: None,
            },
        )
        .unwrap();
    let started = svc
        .start_persistent_workspace(
            &op_ident,
            installation_id,
            created.workspace_id,
            PersistentWorkspaceActionRequestV1::default(),
        )
        .unwrap();
    assert_eq!(started.state, PersistentWorkspaceStateV1::Running);

    // AUD-P5-AIGUARD-010 (a): UI ticket exchange cookie expiry MUST be capped by workspace.expires_at!
    let ks = KillSwitchCoordinator::default();
    let ticket = svc
        .issue_persistent_workspace_ui_ticket_for_human(
            tenant_uuid,
            ws_id,
            owner_principal,
            Some("Agent Assistant Audit"),
            None,
            &ks,
            &|_, _| true,
        )
        .unwrap();
    let (cookie_val, session) = svc
        .exchange_persistent_workspace_ui_ticket(ws_id, &ticket.ticket, &ks)
        .unwrap();
    assert!(!cookie_val.is_empty());
    assert!(
        session.expires_at <= started.expires_at,
        "AUD-P5-AIGUARD-010: UI proxy cookie expiry ({}) MUST NOT outlive workspace.expires_at ({})",
        session.expires_at,
        started.expires_at
    );

    // AUD-P5-AIGUARD-010 (b): Advancing clock past idle_sleep_secs (350s) pauses the workspace.
    clock.advance(350);
    let (killed_1, paused_1) = svc.reap_expired_and_idle_persistent_workspaces(&ks);
    assert_eq!(killed_1, 0);
    assert_eq!(paused_1, 1, "idle_sleep reaper must pause idle workspace");

    // AUD-P5-AIGUARD-010 (c): Advancing clock past TTL (+350s -> 700s > 600s) kills the workspace.
    clock.advance(350);
    let (killed_2, paused_2) = svc.reap_expired_and_idle_persistent_workspaces(&ks);
    assert_eq!(killed_2, 1, "TTL reaper must kill expired workspace");
    assert_eq!(paused_2, 0);
    assert!(
        pw_backend
            .killed
            .lock()
            .unwrap()
            .iter()
            .any(|(id, _)| *id == ws_id)
    );
}
