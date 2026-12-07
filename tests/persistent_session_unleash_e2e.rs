//! Integration & Real-Docker E2E Suite:
//! - Long-lived persistent container sessions (`src/persistent_session/`)
//! - Live Kill-Switch wiring (`GuardPort /v1/revocations` -> `KillSwitchCoordinator` -> container destruction)
//! - Portable GitHub `Unleash` (`ea71f553`) <-> `ai-guard` (`GuardPort v1.1` TLS 1.3 + mTLS + HMAC JCS + `approval_v1` + Egress Control)

#![cfg(unix)]

#[allow(dead_code)]
#[path = "support/relay_admission_fixture.rs"]
mod relay_admission_fixture;

use agentsandbox::{
    api::{GatewayState, TenantGateway, gateway_router},
    audit::Store,
    control::*,
    guard_v1::{
        CONTRACT_V1_1,
        policy::{GuardProfileMode, GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig},
    },
    model::{CommandSpec, DecisionRequest},
    persistent_session::{
        CliContainerRuntime, ContainerEngineKind, PersistentContainerHardeningV1,
        PersistentContainerRuntime, PersistentEgressModeV1, PersistentSessionCreateRequestV1,
        PersistentSessionError, PersistentSessionManager, PersistentSessionQuotaV1,
        PersistentSessionStateV1, runtime::RawExecOutput,
    },
    policy::{self, Policy},
    redaction::Redactor,
    relay::RelayEndpointV1,
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tempfile::TempDir;
use tower::ServiceExt as _;
use uuid::Uuid;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

const RUNNER_TOKEN: &str = "ps-e2e-runner-token-0000000000000001";
const VIEWER_TOKEN: &str = "ps-e2e-viewer-token-0000000000000002";
const HMAC_KEY: &[u8] = b"ps-e2e-hmac-secret-key-0123456789abcd";
const UNLEASH_EXPECTED_SHA: &str = "ea71f5531bbbba56dbd8bbb09aad6e123d1c8625";

fn private_tempdir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .prefix(prefix)
        .tempdir_in(fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir"))
        .expect("private tempdir")
}

#[derive(Default)]
struct RecordingFakeRuntime {
    running: Mutex<BTreeMap<String, bool>>,
    removed: Mutex<Vec<String>>,
}

impl PersistentContainerRuntime for RecordingFakeRuntime {
    fn create_volume(
        &self,
        _volume_name: &str,
        _labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        Ok(())
    }
    fn start_container(
        &self,
        container_name: &str,
        _volume_name: &str,
        _req: &PersistentSessionCreateRequestV1,
        _labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        self.running
            .lock()
            .unwrap()
            .insert(container_name.to_owned(), true);
        Ok(())
    }
    fn exec_in_container(
        &self,
        container_name: &str,
        argv: &[String],
        _workdir: &str,
        _timeout_secs: u64,
    ) -> Result<RawExecOutput, PersistentSessionError> {
        if !self.is_container_running(container_name)? {
            return Err(PersistentSessionError::Runtime("stopped".into()));
        }
        Ok(RawExecOutput {
            exit_code: 0,
            stdout: argv.join(" "),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
    fn snapshot_workspace(
        &self,
        _container_name: &str,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentSessionError> {
        fs::write(output_path, b"snapshot").unwrap();
        Ok((
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
            8,
        ))
    }
    fn is_container_running(&self, container_name: &str) -> Result<bool, PersistentSessionError> {
        Ok(*self
            .running
            .lock()
            .unwrap()
            .get(container_name)
            .unwrap_or(&false))
    }
    fn force_remove_container(&self, container_name: &str) -> Result<(), PersistentSessionError> {
        self.running
            .lock()
            .unwrap()
            .insert(container_name.to_owned(), false);
        self.removed.lock().unwrap().push(container_name.to_owned());
        Ok(())
    }
    fn remove_volume(&self, _volume_name: &str) -> Result<(), PersistentSessionError> {
        Ok(())
    }
}

#[test]
fn persistent_session_hardening_and_zero_secret_invariants() {
    let req = PersistentSessionCreateRequestV1 {
        tenant_id: "tenant-alpha".into(),
        owner_principal_id: "user:alice".into(),
        mission_id: None,
        image_ref: "agentsandbox-unleash-worker:ea71f553".into(),
        hardening: PersistentContainerHardeningV1::default(),
        egress: PersistentEgressModeV1::None,
        absolute_ttl_secs: 3600,
        idle_timeout_secs: 900,
        env: BTreeMap::from([("AIGUARD_SESSION_LABEL".into(), "long-run-1".into())]),
        guard_creds_volume: None,
    };
    req.validate().expect("default hardened spec must validate");

    let args = CliContainerRuntime::build_start_args(
        "aig-ps-test-1",
        "aig-ps-test-1-work",
        &req,
        &BTreeMap::new(),
    );
    assert!(args.contains(&"--read-only".to_owned()));
    assert!(args.contains(&"--cap-drop=ALL".to_owned()));
    assert!(args.contains(&"--security-opt=no-new-privileges:true".to_owned()));
    assert!(args.windows(2).any(|w| w == ["--user", "1000:1000"]));
    assert!(args.windows(2).any(|w| w == ["--network", "none"]));
    assert!(args.windows(2).any(|w| w == ["--pids-limit", "128"]));

    // Forbidden networks refused fail-closed.
    for bad_net in ["host", "bridge", "default", "pasta", "slirp4netns"] {
        let mut r = req.clone();
        r.egress = PersistentEgressModeV1::ControlledInternal {
            network_name: bad_net.into(),
            public_ca_volume: None,
            egress_proxy_url: None,
        };
        assert!(
            r.validate().is_err(),
            "forbidden network `{bad_net}` must be rejected"
        );
    }

    // Forbidden secrets in env refused fail-closed.
    for secret_key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OIDC_CLIENT_SECRET",
        "CA_PRIVATE_KEY",
        "DOCKER_HOST",
        "HMAC_KEY",
    ] {
        let mut r = req.clone();
        r.env.insert(secret_key.into(), "synthetic-value".into());
        assert!(
            matches!(
                r.validate(),
                Err(PersistentSessionError::ForbiddenSecretEnv(_))
            ),
            "secret env key `{secret_key}` must be rejected"
        );
    }

    // Inline PEM private key in harmless env key name refused fail-closed.
    let mut r_pem = req.clone();
    r_pem.env.insert(
        "APP_CONFIG".into(),
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----".into(),
    );
    assert!(matches!(
        r_pem.validate(),
        Err(PersistentSessionError::ForbiddenSecretEnv(_))
    ));
}

#[tokio::test]
async fn persistent_session_live_kill_switch_watcher_wired_to_guard_v1_revocations() {
    let dir = private_tempdir("ps-live-ks-");
    let tenant_a = Uuid::new_v4().to_string();
    let tenant_b = Uuid::new_v4().to_string();
    let store_a = Arc::new(relay_admission_fixture::fresh(
        dir.path(),
        &tenant_a,
        10_000,
    ));
    let store_b = Arc::new(relay_admission_fixture::fresh(
        dir.path(),
        &tenant_b,
        10_000,
    ));

    let mut guard_cfg = GuardV1Config::default();
    guard_cfg.tenants.insert(
        tenant_a.clone(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY.to_vec()),
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            rules: GuardV1PolicyRules {
                policy_revision: 1,
                profile: GuardProfileMode::Strict,
                allowed_workspace_roots: vec!["/workspace".into()],
                ..GuardV1PolicyRules::default()
            },
        },
    );

    let state = GatewayState::for_tenants_with_backend(
        vec![
            TenantGateway {
                tenant_id: tenant_a.clone(),
                store: store_a,
                runner_token: RUNNER_TOKEN.into(),
                viewer_token: VIEWER_TOKEN.into(),
            },
            TenantGateway {
                tenant_id: tenant_b.clone(),
                store: store_b,
                runner_token: "runner-b-token-00000000000000000001".into(),
                viewer_token: "viewer-b-token-00000000000000000002".into(),
            },
        ],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(guard_cfg)
    .unwrap();

    let rt = Arc::new(RecordingFakeRuntime::default());
    let mgr = Arc::new(
        PersistentSessionManager::open(
            &dir.path().join("ps-state"),
            Arc::clone(&rt) as _,
            PersistentSessionQuotaV1::default(),
        )
        .unwrap(),
    );
    let watcher = mgr.spawn_kill_switch_watcher(state.kill_switch(), true);
    let router = gateway_router(state);

    let mission_a = Uuid::new_v4();
    let now = chrono::Utc::now().timestamp_millis();
    let rec_a = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_a.clone(),
                owner_principal_id: "user:alice".into(),
                mission_id: Some(mission_a),
                image_ref: "agentsandbox-unleash-worker:ea71f553".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now,
        )
        .unwrap();
    let rec_b = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_b.clone(),
                owner_principal_id: "user:bob".into(),
                mission_id: Some(mission_a),
                image_ref: "agentsandbox-unleash-worker:ea71f553".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now,
        )
        .unwrap();

    // Fire real GuardPort POST /v1/revocations for tenant_a + mission_a!
    let body = serde_json::to_vec(&json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": Uuid::new_v4().to_string(),
        "revocation_id": "rev-ps-live-001",
        "subject_kind": "mission",
        "subject_key": format!("mission:{mission_a}"),
        "scope": "global",
        "reason": "live_persistent_kill_switch",
        "revision": 1,
        "actor_id": "user:secops"
    }))
    .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/revocations")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(body))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let st = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        st,
        StatusCode::OK,
        "revocation failed: {}",
        String::from_utf8_lossy(&bytes)
    );

    // Poll briefly for the async broadcast watcher to destroy tenant_a's persistent container.
    for _ in 0..40 {
        if !rt.is_container_running(&rec_a.container_name).unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !rt.is_container_running(&rec_a.container_name).unwrap(),
        "tenant A persistent container must be destroyed by live kill-switch"
    );
    assert!(
        rt.is_container_running(&rec_b.container_name).unwrap(),
        "tenant B persistent container must remain isolated and untouched"
    );
    let st_a = mgr
        .get_session_status(rec_a.session_id, &tenant_a, "user:alice", now + 1000)
        .unwrap();
    assert_eq!(st_a.state, PersistentSessionStateV1::Revoked);

    watcher.abort();
}

/// REAL DOCKER E2E (no mocks):
/// Drives a real hardened persistent container built from GitHub Unleash (`ea71f553`):
/// - verifies container hardening via `docker inspect`
/// - verifies GitHub Unleash binaries + `BUILD-REVISION` SHA
/// - executes multi-step stateful commands persisting files across execs
/// - creates a verified SHA-256 `/workspace` checkpoint
/// - detaches, proves cross-tenant & cross-owner refusal, re-attaches
/// - proves outbound egress is blocked (`--network=none`)
/// - fires live GuardPort `/v1/revocations` -> immediately destroys the real Docker container!
#[tokio::test]
#[ignore = "requires live Docker daemon and agentsandbox-unleash-worker:ea71f553 image"]
async fn e2e_real_docker_persistent_session_lifecycle_isolation_and_kill_switch() {
    let dir = private_tempdir("ps-real-docker-e2e-");
    let tenant_a = Uuid::new_v4().to_string();
    let store_a = Arc::new(relay_admission_fixture::fresh(
        dir.path(),
        &tenant_a,
        10_000,
    ));

    let mut guard_cfg = GuardV1Config::default();
    guard_cfg.tenants.insert(
        tenant_a.clone(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY.to_vec()),
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            rules: GuardV1PolicyRules::default(),
        },
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: tenant_a.clone(),
            store: store_a,
            runner_token: RUNNER_TOKEN.into(),
            viewer_token: VIEWER_TOKEN.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(guard_cfg)
    .unwrap();

    let rt = Arc::new(CliContainerRuntime::new(ContainerEngineKind::Docker));
    let mgr = Arc::new(
        PersistentSessionManager::open(
            &dir.path().join("ps-state"),
            Arc::clone(&rt) as _,
            PersistentSessionQuotaV1 {
                max_active_sessions: 1,
                max_total_memory_mb: 1024,
                max_total_cpus_millicores: 2000,
            },
        )
        .unwrap(),
    );
    let watcher = mgr.spawn_kill_switch_watcher(state.kill_switch(), true);
    let router = gateway_router(state);

    let mission_id = Uuid::new_v4();
    let now = chrono::Utc::now().timestamp_millis();
    let rec = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_a.clone(),
                owner_principal_id: "user:alice".into(),
                mission_id: Some(mission_id),
                image_ref: "agentsandbox-unleash-worker:ea71f553".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::from([("AIGUARD_PERSISTENT_MODE".into(), "neon-e2e".into())]),
                guard_creds_volume: None,
            },
            now,
        )
        .expect("create real persistent Docker container");

    // 1. Inspect real Docker container hardening attributes.
    let inspect_out = Command::new("docker")
        .args(["inspect", &rec.container_name])
        .stdin(Stdio::null())
        .output()
        .expect("docker inspect");
    assert!(inspect_out.status.success());
    let inspected: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    let hc = &inspected[0]["HostConfig"];
    assert_eq!(hc["ReadonlyRootfs"], true);
    assert_eq!(hc["NetworkMode"], "none");
    assert_eq!(hc["PidsLimit"], 128);
    assert_eq!(inspected[0]["Config"]["User"], "1000:1000");
    assert!(hc["CapDrop"].as_array().unwrap().iter().any(|c| c == "ALL"));
    assert!(
        hc["SecurityOpt"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().is_some_and(|v| v.contains("no-new-privileges")))
    );

    // 2. Verify GitHub-fetched Unleash revision & binaries inside the live persistent container.
    let rev_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["cat".into(), "/usr/share/unleash/BUILD-REVISION".into()],
            "/workspace",
            15,
            now + 100,
        )
        .unwrap();
    assert_eq!(rev_exec.exit_code, 0);
    assert_eq!(rev_exec.stdout.trim(), UNLEASH_EXPECTED_SHA);

    let bin_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["unleash".into(), "--version".into()],
            "/workspace",
            15,
            now + 200,
        )
        .unwrap();
    assert_eq!(bin_exec.exit_code, 0, "stderr: {}", bin_exec.stderr);

    // 3. Multi-step stateful execution preserving `/workspace/session.log` across commands.
    let s1 = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &[
                "sh".into(),
                "-c".into(),
                "printf 'step-1-ok\\n' > /workspace/session.log".into(),
            ],
            "/workspace",
            15,
            now + 300,
        )
        .unwrap();
    assert_eq!(s1.exit_code, 0);

    let s2 = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &[
                "sh".into(),
                "-c".into(),
                "printf 'step-2-persisted\\n' >> /workspace/session.log && cat /workspace/session.log".into(),
            ],
            "/workspace",
            15,
            now + 400,
        )
        .unwrap();
    assert_eq!(s2.exit_code, 0);
    assert_eq!(s2.stdout, "step-1-ok\nstep-2-persisted\n");

    // 4. Verify read-only rootfs refuses writes outside `/workspace` and `/tmp`.
    let ro_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["touch".into(), "/usr/local/bin/pwn".into()],
            "/workspace",
            15,
            now + 500,
        )
        .unwrap();
    assert_ne!(ro_exec.exit_code, 0, "read-only rootfs must reject writes");

    // 5. Verify unauthorized outbound network is blocked (`--network=none`).
    let egress_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &[
                "unleash-guard-runner".into(),
                "--endpoint".into(),
                "https://127.0.0.1:8443".into(),
                "egress-probe".into(),
                "--url".into(),
                "https://1.1.1.1".into(),
            ],
            "/workspace",
            15,
            now + 600,
        )
        .unwrap();
    assert_eq!(egress_exec.exit_code, 0, "stderr: {}", egress_exec.stderr);
    let egress_val: Value = serde_json::from_str(&egress_exec.stdout).unwrap();
    assert_eq!(egress_val["reachable"], false);

    // 6. Workspace checkpoint SHA-256 + detach + cross-tenant/cross-owner denial + re-attach!
    let ckpt = mgr
        .checkpoint_session(rec.session_id, &tenant_a, "user:alice", now + 700)
        .unwrap();
    assert!(ckpt.sha256.starts_with("sha256:"));
    assert!(ckpt.size_bytes > 0);
    assert!(Path::new(&ckpt.archive_path).is_file());

    let detached = mgr
        .detach_session(rec.session_id, &tenant_a, "user:alice", now + 800)
        .unwrap();
    assert_eq!(detached.state, PersistentSessionStateV1::Detached);

    assert!(matches!(
        mgr.attach_session(rec.session_id, "foreign-tenant", "user:mallory", now + 850),
        Err(PersistentSessionError::CrossTenantAccessDenied { .. })
    ));
    assert!(matches!(
        mgr.attach_session(rec.session_id, &tenant_a, "user:bob", now + 860),
        Err(PersistentSessionError::CrossOwnerAccessDenied { .. })
    ));

    let reattached = mgr
        .attach_session(rec.session_id, &tenant_a, "user:alice", now + 900)
        .unwrap();
    assert_eq!(reattached.state, PersistentSessionStateV1::Running);

    let s3 = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["cat".into(), "/workspace/session.log".into()],
            "/workspace",
            15,
            now + 1000,
        )
        .unwrap();
    assert_eq!(s3.stdout, "step-1-ok\nstep-2-persisted\n");

    // 7. Tenant quota (max 1 active) blocks a second concurrent session.
    assert!(matches!(
        mgr.create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_a.clone(),
                owner_principal_id: "user:alice".into(),
                mission_id: None,
                image_ref: "agentsandbox-unleash-worker:ea71f553".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now + 1100,
        ),
        Err(PersistentSessionError::QuotaExceeded(_))
    ));

    // 8. Live GuardPort POST /v1/revocations triggers KillSwitchCoordinator ->
    //    immediately kills and destroys the REAL Docker container & volume!
    let rev_body = serde_json::to_vec(&json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": Uuid::new_v4().to_string(),
        "revocation_id": "rev-real-docker-ps-001",
        "subject_kind": "mission",
        "subject_key": format!("mission:{mission_id}"),
        "scope": "global",
        "reason": "e2e_kill_switch_test",
        "revision": 1,
        "actor_id": "user:secops"
    }))
    .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/revocations")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(rev_body))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    for _ in 0..80 {
        if !rt.is_container_running(&rec.container_name).unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !rt.is_container_running(&rec.container_name).unwrap(),
        "real Docker container must be destroyed by live kill-switch"
    );

    // Late exec fails closed with SessionRevoked, and chained SQLite audit verifies 100%.
    assert!(matches!(
        mgr.exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["id".into()],
            "/workspace",
            10,
            now + 2000,
        ),
        Err(PersistentSessionError::SessionRevoked(_))
    ));
    assert!(mgr.store().verify_audit_chain().unwrap() >= 8);
    watcher.abort();
}
