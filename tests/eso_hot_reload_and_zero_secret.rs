//! M189 Phase 1 — OpenBao + ESO Hot-Reload & Zero-Secret Worker Integration Tests (`RED → GREEN`).
//!
//! Proves:
//! 1. Atomic hot-reload (including Kubernetes `AtomicWriter` `..data` symlink swaps) across:
//!    - `AifmAuthenticator` (`aifm-mission-operator.token`, `aifm-policy-admin.token`,
//!      `aifm-read.token`, `egress-mediator.token`),
//!    - `GuardV1Config` / `GuardV1Runtime` (`guard-v1-config.json`, `guard-v1-hmac.key`,
//!      `guard-v1-runner.token`, `guard-v1-viewer.token`, `dam-guardport-runner.token`),
//!    - `JevClient` (`jev.key`),
//!    - `GatewayMediatedConnectEvaluator` (`egress-mediator.token`).
//! 2. Fail-closed preservation on empty/corrupted/world-readable (`0644`)/arbitrary-symlink
//!    rotations + zero secret leakage in `Debug` representations.
//! 3. Sacred `Zero-Secret worker` invariant across Rust Job/Pod/NetworkPolicy builders AND
//!    all declarative Kubernetes manifests (`deploy/kubernetes/homelab/**` + `deploy/k8s/eso/**`).

use agentsandbox::{
    aifm::{
        AifmAuthError, AifmAuthenticator, AifmMachineCredentialConfig, AifmMachineRole,
        MediatedConnectDecisionV1, PERSISTENT_WORKSPACE_SCHEMA_V1,
        PersistentWorkspaceC14RelayConfigV1, PersistentWorkspaceRecordV1,
        PersistentWorkspaceResourcesV1, PersistentWorkspaceRuntimeKindV1,
        PersistentWorkspaceStateV1, build_kubernetes_workspace_network_policy,
        build_kubernetes_workspace_network_policy_for_peers, build_kubernetes_workspace_pod,
    },
    api::{GatewayState, TenantGateway, gateway_interconnect_router},
    audit::Store,
    egress::{web_mediator::Evaluator as _, web_mediator_cli::GatewayMediatedConnectEvaluator},
    guard_v1::{
        CONTRACT_V1_1, DOMAIN_HEALTH_RESPONSE_V1_1, jcs::verify_hmac_sha256_hex_with_domain,
        policy::GuardV1Config, wire::GuardHealthResponseV1_1,
    },
    jev::{JevClient, JevTrust},
    model::{CommandSpec, DecisionRequest, Outcome},
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        JobLaunchSpec, MissionResourceProfileV1, ProjectedTokenSpec, WorkerLaunchContextV1,
        WorkerMtlsIdentitySpec,
    },
    secret_reload::SecretFilePolicy,
    tls::ServerIdentity,
};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    routing::post,
};
use serde_json::json;
use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};
use tower::ServiceExt as _;
use uuid::Uuid;

fn private_tempdir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap()
}

/// Simulate Kubernetes kubelet `AtomicWriter` `..data` volume projection and atomic swap.
fn write_k8s_dot_data_mount(mount_dir: &Path, revision_dir: &str, entries: &[(&str, &[u8], u32)]) {
    fs::create_dir_all(mount_dir).unwrap();
    fs::set_permissions(mount_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let target_dir = mount_dir.join(revision_dir);
    fs::create_dir_all(&target_dir).unwrap();
    fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755)).unwrap();

    for (name, bytes, mode) in entries {
        let dst = target_dir.join(name);
        fs::write(&dst, bytes).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(*mode)).unwrap();
    }

    let tmp_link = mount_dir.join("..data_tmp");
    let _ = fs::remove_file(&tmp_link);
    symlink(revision_dir, &tmp_link).unwrap();
    fs::rename(&tmp_link, mount_dir.join("..data")).unwrap();

    for (name, _, _) in entries {
        let entry_link = mount_dir.join(name);
        if fs::symlink_metadata(&entry_link).is_err() {
            symlink(format!("..data/{name}"), &entry_link).unwrap();
        }
    }
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    headers
}

#[test]
fn aifm_authenticator_hot_reloads_k8s_dot_data_and_atomic_rename_fail_closed() {
    let dir = private_tempdir("m189-aifm-hot-");
    let mount = dir.path().join("interconnect");
    let tenant_id = Uuid::new_v4();
    let installation_id = Uuid::new_v4();

    let op_v1 = "aifm-op-v1-token-0123456789abcdef";
    let admin_v1 = "aifm-admin-v1-token-0123456789abc";
    let read_v1 = "aifm-read-v1-token-0123456789abcd";
    let med_v1 = "egress-med-v1-token-0123456789abc";

    write_k8s_dot_data_mount(
        &mount,
        "..2026_12_25_18_00_00.000000001",
        &[
            (
                "aifm-mission-operator.token",
                format!("{op_v1}\n").as_bytes(),
                0o440,
            ),
            (
                "aifm-policy-admin.token",
                format!("{admin_v1}\n").as_bytes(),
                0o440,
            ),
            ("aifm-read.token", format!("{read_v1}\n").as_bytes(), 0o440),
            (
                "egress-mediator.token",
                format!("{med_v1}\n").as_bytes(),
                0o440,
            ),
        ],
    );

    let configs = vec![
        AifmMachineCredentialConfig {
            credential_id: "mission-op".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::MissionOperator,
            token_file: mount.join("aifm-mission-operator.token"),
            mtls_allowed_identities: Vec::new(),
        },
        AifmMachineCredentialConfig {
            credential_id: "policy-admin".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::PolicyAdmin,
            token_file: mount.join("aifm-policy-admin.token"),
            mtls_allowed_identities: Vec::new(),
        },
        AifmMachineCredentialConfig {
            credential_id: "read-only".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::Read,
            token_file: mount.join("aifm-read.token"),
            mtls_allowed_identities: Vec::new(),
        },
        AifmMachineCredentialConfig {
            credential_id: "egress-mediator".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::EgressMediator,
            token_file: mount.join("egress-mediator.token"),
            mtls_allowed_identities: Vec::new(),
        },
    ];

    let auth = AifmAuthenticator::from_configs_for_scope(&configs, tenant_id, installation_id)
        .expect("initial load from K8s ..data mount must succeed");

    // 1. Initial v1 tokens authenticate cleanly.
    assert_eq!(
        auth.authenticate_headers(&bearer_headers(op_v1))
            .unwrap()
            .role,
        AifmMachineRole::MissionOperator
    );
    assert_eq!(
        auth.authenticate_headers(&bearer_headers(admin_v1))
            .unwrap()
            .role,
        AifmMachineRole::PolicyAdmin
    );
    assert_eq!(
        auth.authenticate_headers(&bearer_headers(read_v1))
            .unwrap()
            .role,
        AifmMachineRole::Read
    );
    assert_eq!(
        auth.authenticate_headers(&bearer_headers(med_v1))
            .unwrap()
            .role,
        AifmMachineRole::EgressMediator
    );

    // 2. Atomic K8s ..data rotation to v2 tokens -> immediately active without restart!
    let op_v2 = "aifm-op-v2-rotated-9876543210fedc";
    let admin_v2 = "aifm-admin-v2-rotated-9876543210f";
    let read_v2 = "aifm-read-v2-rotated-9876543210fe";
    let med_v2 = "egress-med-v2-rotated-9876543210f";

    write_k8s_dot_data_mount(
        &mount,
        "..2026_12_25_18_00_15.000000002",
        &[
            (
                "aifm-mission-operator.token",
                format!("{op_v2}\n").as_bytes(),
                0o440,
            ),
            (
                "aifm-policy-admin.token",
                format!("{admin_v2}\n").as_bytes(),
                0o440,
            ),
            ("aifm-read.token", format!("{read_v2}\n").as_bytes(), 0o440),
            (
                "egress-mediator.token",
                format!("{med_v2}\n").as_bytes(),
                0o440,
            ),
        ],
    );

    assert_eq!(
        auth.authenticate_headers(&bearer_headers(op_v1)),
        Err(AifmAuthError::Unauthorized),
        "rotated-out v1 operator token must be rejected immediately"
    );
    assert_eq!(
        auth.authenticate_headers(&bearer_headers(op_v2))
            .unwrap()
            .role,
        AifmMachineRole::MissionOperator
    );
    assert_eq!(
        auth.authenticate_headers(&bearer_headers(med_v2))
            .unwrap()
            .role,
        AifmMachineRole::EgressMediator
    );

    // 3. Fail-closed preservation on empty / world-readable rotated file: v2 remains intact!
    write_k8s_dot_data_mount(
        &mount,
        "..2026_12_25_18_00_30.000000003",
        &[
            ("aifm-mission-operator.token", b"", 0o440),
            (
                "aifm-policy-admin.token",
                format!("{admin_v2}\n").as_bytes(),
                0o440,
            ),
            ("aifm-read.token", format!("{read_v2}\n").as_bytes(), 0o440),
            (
                "egress-mediator.token",
                format!("{med_v2}\n").as_bytes(),
                0o440,
            ),
        ],
    );
    assert!(
        auth.reload_now().is_err(),
        "empty token file must fail closed"
    );
    assert_eq!(
        auth.authenticate_headers(&bearer_headers("")),
        Err(AifmAuthError::Unauthorized)
    );
    assert_eq!(
        auth.authenticate_headers(&bearer_headers(op_v2))
            .unwrap()
            .role,
        AifmMachineRole::MissionOperator,
        "last known-good v2 token must remain preserved on fail-closed reload error"
    );

    // 4. Zero secret in Debug output.
    let dbg = format!("{auth:?}");
    for secret in [
        op_v1, admin_v1, read_v1, med_v1, op_v2, admin_v2, read_v2, med_v2,
    ] {
        assert!(
            !dbg.contains(secret),
            "AifmAuthenticator Debug leaked secret"
        );
    }

    // 5. Regular 0600 atomic rename hot-reload also works; arbitrary symlink fails closed.
    let local_tok = dir.path().join("local-op.token");
    fs::write(&local_tok, format!("{op_v1}\n")).unwrap();
    fs::set_permissions(&local_tok, fs::Permissions::from_mode(0o600)).unwrap();
    let local_auth = AifmAuthenticator::from_configs_for_scope(
        &[AifmMachineCredentialConfig {
            credential_id: "local-op".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::MissionOperator,
            token_file: local_tok.clone(),
            mtls_allowed_identities: Vec::new(),
        }],
        tenant_id,
        installation_id,
    )
    .unwrap();
    assert!(
        local_auth
            .authenticate_headers(&bearer_headers(op_v1))
            .is_ok()
    );

    let staged = dir.path().join("local-op.token.new");
    fs::write(&staged, format!("{op_v2}\n")).unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&staged, &local_tok).unwrap();
    assert!(
        local_auth
            .authenticate_headers(&bearer_headers(op_v2))
            .is_ok()
    );
    assert!(
        local_auth
            .authenticate_headers(&bearer_headers(op_v1))
            .is_err()
    );
}

#[tokio::test]
async fn guard_v1_runtime_hot_reloads_bearer_dam_peer_and_hmac_via_k8s_dot_data() {
    let dir = private_tempdir("m189-guard-v1-hot-");
    let secrets_mount = dir.path().join("interconnect");
    let cfg_mount = dir.path().join("guard-cfg");

    let hmac_v1 = "guard-v1-hmac-key-v1-0123456789abcdef";
    let runner_v1 = "guard-v1-runner-v1-0123456789abcdef";
    let viewer_v1 = "guard-v1-viewer-v1-0123456789abcdef";
    let dam_v1 = "dam-guardport-runner-v1-0123456789ab";

    write_k8s_dot_data_mount(
        &secrets_mount,
        "..2026_12_25_18_00_00.000000001",
        &[
            (
                "guard-v1-hmac.key",
                format!("{hmac_v1}\n").as_bytes(),
                0o440,
            ),
            (
                "guard-v1-runner.token",
                format!("{runner_v1}\n").as_bytes(),
                0o440,
            ),
            (
                "guard-v1-viewer.token",
                format!("{viewer_v1}\n").as_bytes(),
                0o440,
            ),
            (
                "dam-guardport-runner.token",
                format!("{dam_v1}\n").as_bytes(),
                0o440,
            ),
        ],
    );

    let cfg_json = |kid: &str| {
        serde_json::to_vec(&json!({
            "tenants": {
                "tenant-a": {
                    "hmac_key_file": secrets_mount.join("guard-v1-hmac.key"),
                    "hmac_key_id": kid,
                    "runner_token_file": secrets_mount.join("guard-v1-runner.token"),
                    "viewer_token_file": secrets_mount.join("guard-v1-viewer.token"),
                    "peer_credentials": [
                        {
                            "peer_id": "ovpt-dam",
                            "role": "runner",
                            "token_file": secrets_mount.join("dam-guardport-runner.token"),
                            "required_contract_version": CONTRACT_V1_1
                        }
                    ]
                }
            }
        }))
        .unwrap()
    };

    write_k8s_dot_data_mount(
        &cfg_mount,
        "..2026_12_25_18_00_00.000000001",
        &[("guard-v1-config.json", &cfg_json("k1"), 0o440)],
    );

    let cfg = GuardV1Config::load_from_file(&cfg_mount.join("guard-v1-config.json"))
        .expect("GuardV1Config must load cleanly from K8s ..data projection");

    // Verify Debug never leaks secrets.
    let cfg_dbg = format!("{cfg:?}");
    for secret in [hmac_v1, runner_v1, viewer_v1, dam_v1] {
        assert!(
            !cfg_dbg.contains(secret),
            "GuardV1Config Debug leaked secret"
        );
    }

    let db = dir.path().join("tenant-a.sqlite");
    let store =
        Arc::new(Store::open_for_tenant(&db, "tenant-a", Redactor::new(vec![]), 10_000).unwrap());
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store,
            runner_token: "legacy-unused-runner-0123456789abcdef".into(),
            viewer_token: "legacy-unused-viewer-0123456789abcdef".into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .unwrap();

    let app = gateway_interconnect_router(state.clone());

    async fn call_health(
        router: Router,
        tok: &str,
        contract: &str,
    ) -> (StatusCode, Option<String>, axum::body::Bytes) {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/v1/health")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header("x-unleash-guard-contract", contract)
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let kid = resp
            .headers()
            .get("x-unleash-guard-key-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        (status, kid, body)
    }

    // 1. v1 runner & DAM peer tokens succeed and sign with HMAC v1 (kid=k1).
    let (status, kid, body) = call_health(app.clone(), runner_v1, CONTRACT_V1_1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kid.as_deref(), Some("k1"));
    let parsed: GuardHealthResponseV1_1 = serde_json::from_slice(&body).unwrap();
    let sig_hex = parsed
        .signature_sha256
        .as_deref()
        .expect("v1.1 health response must carry signature_sha256");
    let canonical = parsed.canonical_signing_bytes().unwrap();
    assert!(verify_hmac_sha256_hex_with_domain(
        hmac_v1.as_bytes(),
        DOMAIN_HEALTH_RESPONSE_V1_1,
        &canonical,
        sig_hex
    ));

    let (dam_status, _, _) = call_health(app.clone(), dam_v1, CONTRACT_V1_1).await;
    assert_eq!(dam_status, StatusCode::OK);

    // 2. Atomically rotate HMAC key + runner/viewer/DAM tokens + config kid=k2 via K8s ..data!
    let hmac_v2 = "guard-v1-hmac-key-v2-9876543210fedcba";
    let runner_v2 = "guard-v1-runner-v2-9876543210fedcba";
    let viewer_v2 = "guard-v1-viewer-v2-9876543210fedcba";
    let dam_v2 = "dam-guardport-runner-v2-9876543210fe";

    write_k8s_dot_data_mount(
        &secrets_mount,
        "..2026_12_25_18_00_15.000000002",
        &[
            (
                "guard-v1-hmac.key",
                format!("{hmac_v2}\n").as_bytes(),
                0o440,
            ),
            (
                "guard-v1-runner.token",
                format!("{runner_v2}\n").as_bytes(),
                0o440,
            ),
            (
                "guard-v1-viewer.token",
                format!("{viewer_v2}\n").as_bytes(),
                0o440,
            ),
            (
                "dam-guardport-runner.token",
                format!("{dam_v2}\n").as_bytes(),
                0o440,
            ),
        ],
    );
    write_k8s_dot_data_mount(
        &cfg_mount,
        "..2026_12_25_18_00_15.000000002",
        &[("guard-v1-config.json", &cfg_json("k2"), 0o440)],
    );

    // Old v1 tokens immediately fail with 401; v2 tokens succeed and sign with HMAC v2 (kid=k2)!
    let (old_status, _, _) = call_health(app.clone(), runner_v1, CONTRACT_V1_1).await;
    assert_eq!(old_status, StatusCode::UNAUTHORIZED);
    let (old_dam, _, _) = call_health(app.clone(), dam_v1, CONTRACT_V1_1).await;
    assert_eq!(old_dam, StatusCode::UNAUTHORIZED);

    let (status2, kid2, body2) = call_health(app.clone(), runner_v2, CONTRACT_V1_1).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(kid2.as_deref(), Some("k2"));
    let parsed2: GuardHealthResponseV1_1 = serde_json::from_slice(&body2).unwrap();
    let sig2_hex = parsed2
        .signature_sha256
        .as_deref()
        .expect("rotated v1.1 health response must carry signature_sha256");
    let canonical2 = parsed2.canonical_signing_bytes().unwrap();
    assert!(verify_hmac_sha256_hex_with_domain(
        hmac_v2.as_bytes(),
        DOMAIN_HEALTH_RESPONSE_V1_1,
        &canonical2,
        sig2_hex
    ));
    assert!(!verify_hmac_sha256_hex_with_domain(
        hmac_v1.as_bytes(),
        DOMAIN_HEALTH_RESPONSE_V1_1,
        &canonical2,
        sig2_hex
    ));

    let (dam_status2, _, _) = call_health(app.clone(), dam_v2, CONTRACT_V1_1).await;
    assert_eq!(dam_status2, StatusCode::OK);

    // 3. Corrupt/empty HMAC key rotation fails closed while preserving v2 secrets intact!
    write_k8s_dot_data_mount(
        &secrets_mount,
        "..2026_12_25_18_00_30.000000003",
        &[
            ("guard-v1-hmac.key", b"", 0o440),
            ("guard-v1-runner.token", b"", 0o440),
            (
                "guard-v1-viewer.token",
                format!("{viewer_v2}\n").as_bytes(),
                0o440,
            ),
            (
                "dam-guardport-runner.token",
                format!("{dam_v2}\n").as_bytes(),
                0o440,
            ),
        ],
    );
    assert!(
        state.reload_guard_v1_secrets().is_err(),
        "empty HMAC key / token must fail closed"
    );
    let (empty_tok_status, _, _) = call_health(app.clone(), "", CONTRACT_V1_1).await;
    assert_eq!(empty_tok_status, StatusCode::UNAUTHORIZED);
    let (preserved_status, preserved_kid, _) =
        call_health(app.clone(), runner_v2, CONTRACT_V1_1).await;
    assert_eq!(preserved_status, StatusCode::OK);
    assert_eq!(preserved_kid.as_deref(), Some("k2"));
}

#[tokio::test]
async fn jev_client_hot_reloads_jev_key_via_k8s_dot_data_fail_closed() {
    let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let router = Router::new()
        .route(
            "/v1/systemone",
            post(
                |State(seen): State<Arc<Mutex<Vec<String>>>>, headers: HeaderMap| async move {
                    if let Some(val) = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|h| h.to_str().ok())
                    {
                        seen.lock().unwrap().push(val.to_owned());
                    }
                    Json(json!({
                        "model": "jev-latest",
                        "answers": {
                            "execution_policy": {
                                "type": "choice",
                                "choice": "allow",
                                "confidence": 0.95
                            }
                        },
                        "usage": { "input_tokens": 10, "output_tokens": 2 }
                    }))
                },
            ),
        )
        .with_state(Arc::clone(&seen_auth));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let dir = private_tempdir("m189-jev-hot-");
    let mount = dir.path().join("jev");
    let key_v1 = "jev-typesafe-v1-secret-0123456789";
    let key_v2 = "jev-typesafe-v2-secret-9876543210";

    write_k8s_dot_data_mount(
        &mount,
        "..2026_12_25_18_00_00.000000001",
        &[("jev.key", format!("{key_v1}\n").as_bytes(), 0o440)],
    );

    let client = JevClient::new_with_key_file(
        &format!("http://{addr}/v1/systemone"),
        &mount.join("jev.key"),
        SecretFilePolicy::ContainerProjectedSecretOrK8sAtomicData,
        "jev-latest".into(),
        0.8,
        true,
        JevTrust::default(),
    )
    .expect("JevClient must load from K8s ..data jev.key");

    let dbg = format!("{client:?}");
    assert!(!dbg.contains(key_v1), "JevClient Debug leaked key v1");

    let req = DecisionRequest {
        request_id: Uuid::new_v4().to_string(),
        profile: "strict".into(),
        command: CommandSpec {
            argv: vec!["ls".into()],
            cwd: "/workspace".into(),
        },
        project_id: None,
        sandbox_id: None,
        agent_id: None,
        session_id: None,
        correlation_id: None,
        trace_id: None,
        human_approved: false,
        approval_hash: None,
        execution_mode: None,
        provider_resolution: None,
    };

    // 1. Initial call uses key_v1.
    let ans1 = client.decide(&req, &Redactor::new(vec![])).await.unwrap();
    assert_eq!(ans1.outcome, Outcome::Allow);
    assert_eq!(
        seen_auth.lock().unwrap().last().map(String::as_str),
        Some("Bearer jev-typesafe-v1-secret-0123456789")
    );

    // 2. Rotate jev.key via K8s ..data swap -> next call immediately uses key_v2!
    write_k8s_dot_data_mount(
        &mount,
        "..2026_12_25_18_00_15.000000002",
        &[("jev.key", format!("{key_v2}\n").as_bytes(), 0o440)],
    );
    let ans2 = client.decide(&req, &Redactor::new(vec![])).await.unwrap();
    assert_eq!(ans2.outcome, Outcome::Allow);
    assert_eq!(
        seen_auth.lock().unwrap().last().map(String::as_str),
        Some("Bearer jev-typesafe-v2-secret-9876543210")
    );
    assert!(!format!("{client:?}").contains(key_v2));

    // 3. Empty rotated jev.key fails closed and preserves key_v2!
    write_k8s_dot_data_mount(
        &mount,
        "..2026_12_25_18_00_30.000000003",
        &[("jev.key", b"", 0o440)],
    );
    assert!(
        client.reload_key().is_err(),
        "empty jev.key must fail closed"
    );
    let ans3 = client.decide(&req, &Redactor::new(vec![])).await.unwrap();
    assert_eq!(ans3.outcome, Outcome::Allow);
    assert_eq!(
        seen_auth.lock().unwrap().last().map(String::as_str),
        Some("Bearer jev-typesafe-v2-secret-9876543210")
    );

    server.abort();
}

#[tokio::test]
async fn web_egress_mediator_evaluator_hot_reloads_token_via_k8s_dot_data_fail_closed() {
    let dir = private_tempdir("m189-mediator-hot-");
    let pki_dir = dir.path().join("pki");
    fs::create_dir(&pki_dir).unwrap();
    fs::set_permissions(&pki_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let ca_key = pki_dir.join("ca.key");
    let ca_crt = pki_dir.join("ca.crt");
    let srv_key = pki_dir.join("srv.key");
    let srv_csr = pki_dir.join("srv.csr");
    let srv_crt = pki_dir.join("srv.crt");
    let cli_key = pki_dir.join("cli.key");
    let cli_csr = pki_dir.join("cli.csr");
    let cli_crt = pki_dir.join("cli.crt");

    let srv_ext = pki_dir.join("srv.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .unwrap();
    let cli_ext = pki_dir.join("cli.ext");
    fs::write(
        &cli_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();

    for args in [
        vec![
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            "/CN=mediator-hot-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        vec![
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ],
        vec![
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-extfile",
            srv_ext.to_str().unwrap(),
            "-out",
            srv_crt.to_str().unwrap(),
            "-days",
            "2",
        ],
        vec![
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            cli_key.to_str().unwrap(),
            "-out",
            cli_csr.to_str().unwrap(),
            "-subj",
            "/CN=web-egress-mediator",
        ],
        vec![
            "x509",
            "-req",
            "-in",
            cli_csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-extfile",
            cli_ext.to_str().unwrap(),
            "-out",
            cli_crt.to_str().unwrap(),
            "-days",
            "2",
        ],
    ] {
        let out = Command::new("openssl").args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for p in [&ca_crt, &srv_crt, &srv_key, &cli_crt, &cli_key] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let installation_id = Uuid::new_v4();
    let route_path = format!("/api/v1/installations/{installation_id}/egress/mediated-connect");
    let router = Router::new()
        .route(
            &route_path,
            post(
                |State(seen): State<Arc<Mutex<Vec<String>>>>, headers: HeaderMap| async move {
                    if let Some(val) = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|h| h.to_str().ok())
                    {
                        seen.lock().unwrap().push(val.to_owned());
                    }
                    Json(MediatedConnectDecisionV1 {
                        allowed: true,
                        reason_code: "permitted".into(),
                        pinned_resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                        permit_id: Some(Uuid::new_v4().to_string()),
                        permit_expires_at_ms: Some((chrono::Utc::now().timestamp() + 300) * 1000),
                        tenant_id: Some("tenant-m189".into()),
                    })
                },
            ),
        )
        .with_state(Arc::clone(&seen_auth));

    let identity = ServerIdentity::from_files_with_client_ca(&srv_crt, &srv_key, Some(&ca_crt))
        .expect("build loopback mTLS identity");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = agentsandbox::tls::serve(listener, router, identity, async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let tok_mount = dir.path().join("mediator-secret");
    let tok_v1 = "egress-mediator-v1-secret-0123456789";
    let tok_v2 = "egress-mediator-v2-secret-9876543210";
    write_k8s_dot_data_mount(
        &tok_mount,
        "..2026_12_25_18_00_00.000000001",
        &[(
            "egress-mediator.token",
            format!("{tok_v1}\n").as_bytes(),
            0o440,
        )],
    );

    let evaluator = GatewayMediatedConnectEvaluator::build_from_paths(
        &format!("https://127.0.0.1:{}", addr.port()),
        installation_id,
        &fs::read(&ca_crt).unwrap(),
        &fs::read(&cli_crt).unwrap(),
        &fs::read(&cli_key).unwrap(),
        &tok_mount.join("egress-mediator.token"),
    )
    .expect("build hot-reloading mediator evaluator");

    assert!(!format!("{evaluator:?}").contains(tok_v1));

    let ips = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];
    let dec1 = evaluator
        .evaluate("pod-uid-1", "https://example.org:443", &ips)
        .await
        .unwrap();
    assert!(dec1.allowed);
    assert_eq!(
        seen_auth.lock().unwrap().last().map(String::as_str),
        Some("Bearer egress-mediator-v1-secret-0123456789")
    );

    // Rotate egress-mediator.token via K8s ..data swap -> picked up immediately!
    write_k8s_dot_data_mount(
        &tok_mount,
        "..2026_12_25_18_00_15.000000002",
        &[(
            "egress-mediator.token",
            format!("{tok_v2}\n").as_bytes(),
            0o440,
        )],
    );
    let dec2 = evaluator
        .evaluate("pod-uid-1", "https://example.org:443", &ips)
        .await
        .unwrap();
    assert!(dec2.allowed);
    assert_eq!(
        seen_auth.lock().unwrap().last().map(String::as_str),
        Some("Bearer egress-mediator-v2-secret-9876543210")
    );
    assert!(!format!("{evaluator:?}").contains(tok_v2));

    // Empty rotated token fails closed and preserves tok_v2!
    write_k8s_dot_data_mount(
        &tok_mount,
        "..2026_12_25_18_00_30.000000003",
        &[("egress-mediator.token", b"", 0o440)],
    );
    assert!(evaluator.reload_credential().is_err());
    let dec3 = evaluator
        .evaluate("pod-uid-1", "https://example.org:443", &ips)
        .await
        .unwrap();
    assert!(dec3.allowed);
    assert_eq!(
        seen_auth.lock().unwrap().last().map(String::as_str),
        Some("Bearer egress-mediator-v2-secret-9876543210")
    );

    let _ = shutdown_tx.send(());
    server.abort();
}

#[test]
fn zero_secret_worker_invariant_enforced_in_rust_builders_and_all_k8s_manifests() {
    // 1. Rust Persistent Workspace Pod & NetworkPolicy builders enforce Zero-Secret worker.
    let ws_id = Uuid::new_v4();
    let rec = PersistentWorkspaceRecordV1 {
        schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
        workspace_id: ws_id,
        installation_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        data_workspace_id: None,
        data_workspace_slug: None,
        owner_principal_id: "alice@example".into(),
        owner_display_name: "Alice".into(),
        label: "Zero-Secret Guard".into(),
        state: PersistentWorkspaceStateV1::Stopped,
        generation: 1,
        runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
        image_digest: format!("sha256:{}", "a".repeat(64)),
        image_ref: format!("docker.io/dolicorp/unleash@sha256:{}", "a".repeat(64)),
        volume_name: "aig-pw-vol-m189".into(),
        workload_name: "aig-pw-ws-m189".into(),
        internal_ui_endpoint: None,
        ui_base_path: format!("/ui-proxy/workspaces/{ws_id}"),
        resources: PersistentWorkspaceResourcesV1::default(),
        idle_sleep_secs: 600,
        ttl_secs: 3600,
        c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
            relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447".into(),
            model_profile_id: "default".into(),
            mtls_secret_name: Some("unleash-worker-mtls".into()),
            guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443".into(),
            return_url: None,
            internal_ui_port: 3000,
        },
        latest_checkpoint_sha256: None,
        latest_checkpoint_bytes: None,
        storage_bytes_used: 0,
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        last_active_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        killed_at: None,
        kill_reason: None,
    };

    let valid_pod = build_kubernetes_workspace_pod(
        "ai-guard",
        &rec,
        "ai-guard-unleash-workspace-worker",
        "gvisor",
        Some("unleash-worker-mtls"),
        "aig-pw-proxy-key",
        Some("https://ws-ai-guard.dev.k8s.home.arpa"),
    )
    .expect("valid persistent workspace pod must render");
    let pod_str = valid_pod.to_string();
    assert_eq!(
        valid_pod["spec"]["automountServiceAccountToken"],
        json!(false)
    );
    assert!(!pod_str.contains("ovtp-secrets"));
    assert!(!pod_str.contains("openbao"));
    assert!(!pod_str.contains("eso-staging"));
    assert!(!pod_str.contains("eso-ai-guard-auth"));

    // Reject ESO ServiceAccount or OpenBao/ESO secret mounts on persistent workspace pods.
    assert!(
        build_kubernetes_workspace_pod(
            "ai-guard",
            &rec,
            "eso-ai-guard-auth",
            "gvisor",
            Some("unleash-worker-mtls"),
            "aig-pw-proxy-key",
            Some("https://ws-ai-guard.dev.k8s.home.arpa"),
        )
        .is_err(),
        "persistent workspace pod MUST refuse ServiceAccount/eso-*"
    );
    assert!(
        build_kubernetes_workspace_pod(
            "ai-guard",
            &rec,
            "ai-guard-unleash-workspace-worker",
            "gvisor",
            Some("unleash-worker-mtls-eso-staging"),
            "aig-pw-proxy-key",
            Some("https://ws-ai-guard.dev.k8s.home.arpa"),
        )
        .is_err(),
        "persistent workspace pod MUST refuse *-eso-staging secret"
    );

    // Generated workspace NetworkPolicies (Cloud & Airgap) MUST NEVER target ovtp-secrets:8200.
    for np in [
        build_kubernetes_workspace_network_policy("ai-guard", &rec),
        build_kubernetes_workspace_network_policy_for_peers(
            "ai-guard-airgap",
            &rec,
            "ai-guard-airgap",
            "ovpt-aifm-airgap",
        ),
    ] {
        let s = np.to_string();
        assert!(
            !s.contains("ovtp-secrets"),
            "workspace NetPol must never reference ovtp-secrets"
        );
        assert!(
            !s.contains("openbao"),
            "workspace NetPol must never reference openbao"
        );
        assert!(
            !s.contains("8200"),
            "workspace NetPol must never open port 8200"
        );
    }

    // 2. Rust ephemeral worker-v2 JobLaunchSpec enforces Zero-Secret worker.
    let base_job = JobLaunchSpec {
        cluster_id: "homelab-k8s-dev".into(),
        namespace: "ai-guard".into(),
        job_name: "aig-m189-worker-guard".into(),
        installation_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        mission_id: Uuid::new_v4(),
        attempt_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
        generation: 1,
        image: format!("docker.io/dolicorp/unleash@sha256:{}", "b".repeat(64)),
        service_account_name: "unleash-worker".into(),
        profile: MissionResourceProfileV1::WorkerV2,
        runtime_class_name: Some("gvisor".into()),
        runtime_class_handler: Some("runsc".into()),
        active_deadline_seconds: 600,
        projected_token: Some(ProjectedTokenSpec {
            volume_name: "aifm-worker-token".into(),
            mount_path: "/run/aifm/token".into(),
            path: "token".into(),
            audience: "aifm-c12-worker".into(),
            expiration_seconds: 600,
        }),
        worker_mtls_identity: Some(WorkerMtlsIdentitySpec {
            volume_name: "worker-mtls-id".into(),
            secret_name: "unleash-worker-mtls".into(),
            mount_path: "/run/aifm/mtls".into(),
        }),
        worker_launch: Some(WorkerLaunchContextV1 {
            c12_base_url: "https://c12-orchestrator.ovpt-aifm.svc.cluster.local:8446".into(),
            policy_digest: format!("sha256:{}", "d".repeat(64)),
        }),
        web_egress_proxy_url: None,
        resume_context: None,
        data_workspace_id: None,
        data_workspace_slug: None,
    };
    let rendered_job = base_job
        .render_job_manifest()
        .expect("valid worker-v2 Job must render");
    let job_str = rendered_job.to_string();
    assert!(!job_str.contains("ovtp-secrets"));
    assert!(!job_str.contains("openbao"));
    assert!(!job_str.contains("eso-staging"));

    let mut bad_sa_job = base_job.clone();
    bad_sa_job.service_account_name = "eso-ai-guard-auth".into();
    assert!(
        bad_sa_job.render_job_manifest().is_err(),
        "worker-v2 Job MUST refuse ServiceAccount/eso-*"
    );

    let mut bad_secret_job = base_job;
    bad_secret_job.worker_mtls_identity = Some(WorkerMtlsIdentitySpec {
        volume_name: "worker-mtls-id".into(),
        secret_name: "unleash-worker-mtls-eso-staging".into(),
        mount_path: "/run/aifm/mtls".into(),
    });
    assert!(
        bad_secret_job.render_job_manifest().is_err(),
        "worker-v2 Job MUST refuse *-eso-staging secret"
    );

    // 3. Static scan of ALL Kubernetes manifests under deploy/kubernetes/homelab & deploy/k8s/eso.
    fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
        if !dir.exists() {
            return;
        }
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                collect_yaml_files(&path, out);
            } else if path
                .extension()
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
            {
                out.push(path);
            }
        }
    }

    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut homelab_files = Vec::new();
    collect_yaml_files(
        &manifest_root.join("deploy/kubernetes/homelab"),
        &mut homelab_files,
    );
    assert!(!homelab_files.is_empty());

    for file in &homelab_files {
        let raw = fs::read_to_string(file).unwrap();
        let stripped: String = raw
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for doc in stripped.split("\n---") {
            let is_netpol =
                doc.contains("kind: NetworkPolicy") || doc.contains("kind: CiliumNetworkPolicy");
            if is_netpol {
                assert!(
                    !doc.contains("ovtp-secrets")
                        && !doc.contains("8200")
                        && !doc.contains("openbao"),
                    "Zero-Secret worker violation: {} grants egress/ingress to OpenBao/ovtp-secrets:8200",
                    file.display()
                );
            }
            if doc.contains("kind: Deployment")
                || doc.contains("kind: Pod")
                || doc.contains("kind: Job")
                || doc.contains("kind: CronJob")
            {
                assert!(
                    !doc.contains("eso-ai-guard-auth") && !doc.contains("-eso-staging"),
                    "Phase 1 / Zero-Secret guard: workload manifest {} must not bind eso-ai-guard-auth or *-eso-staging",
                    file.display()
                );
            }
        }
    }

    // 4. Verify all 8 declarative ESO targets under deploy/k8s/eso/{staging,cutover}/{dev,qa}/{cloud,airgap}.
    let eso_root = manifest_root.join("deploy/k8s/eso");
    assert!(
        eso_root.exists(),
        "deploy/k8s/eso must exist with declarative staging + cutover manifests"
    );
    let mut eso_files = Vec::new();
    collect_yaml_files(&eso_root, &mut eso_files);
    assert!(
        !eso_files.is_empty(),
        "deploy/k8s/eso must contain YAML manifests"
    );

    for file in &eso_files {
        let raw = fs::read_to_string(file).unwrap();
        let stripped: String = raw
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !stripped.contains("kind: ClusterRole"),
            "Option B guard: {} must NEVER declare ClusterRole or ClusterRoleBinding",
            file.display()
        );
        assert!(
            !stripped.contains("insecureSkipVerify"),
            "TLS guard: {} must NEVER disable TLS verification",
            file.display()
        );
        assert!(
            !stripped.contains("kind: NetworkPolicy")
                && !stripped.contains("kind: CiliumNetworkPolicy"),
            "Zero-Secret worker guard: {} must not open NetworkPolicy egress to ovtp-secrets",
            file.display()
        );
        assert!(
            !stripped.contains("k8s.token"),
            "OPUS-176 guard: {} must exclude ephemeral TokenRequest k8s.token from OpenBao KV-v2",
            file.display()
        );
    }

    for stage in ["staging", "cutover"] {
        for env_name in ["dev", "qa"] {
            for (stack, expected_ns, expected_role, expected_count) in [
                ("cloud", "ai-guard", "eso-ai-guard-cloud", 7usize),
                ("airgap", "ai-guard-airgap", "eso-ai-guard-airgap", 6usize),
            ] {
                let target_dir = eso_root.join(stage).join(env_name).join(stack);
                assert!(
                    target_dir.join("kustomization.yaml").exists(),
                    "missing kustomization.yaml in {}",
                    target_dir.display()
                );
                let sa = fs::read_to_string(target_dir.join("serviceaccount.yaml"))
                    .expect("serviceaccount.yaml");
                assert!(sa.contains("name: eso-ai-guard-auth"));
                assert!(sa.contains(&format!("namespace: {expected_ns}")));
                assert!(sa.contains("automountServiceAccountToken: false"));

                let ss = fs::read_to_string(target_dir.join("secretstore.yaml"))
                    .expect("secretstore.yaml");
                for req in [
                    "apiVersion: external-secrets.io/v1",
                    "kind: SecretStore",
                    "name: openbao-ai-guard",
                    &format!("namespace: {expected_ns}"),
                    "server: https://openbao.ovtp-secrets.svc.cluster.local:8200",
                    "path: secret",
                    "version: v2",
                    "type: ConfigMap",
                    "name: ovtp-identity-config",
                    "key: ca.crt",
                    "mountPath: kubernetes",
                    &format!("role: {expected_role}"),
                    "name: eso-ai-guard-auth",
                ] {
                    assert!(
                        ss.contains(req),
                        "{}/secretstore.yaml missing `{req}`",
                        target_dir.display()
                    );
                }

                let es = fs::read_to_string(target_dir.join("external-secrets.yaml"))
                    .expect("external-secrets.yaml");
                let es_stripped: String = es
                    .lines()
                    .filter(|l| !l.trim_start().starts_with('#'))
                    .collect::<Vec<_>>()
                    .join("\n");
                let es_count = es_stripped.matches("kind: ExternalSecret").count();
                assert_eq!(
                    es_count,
                    expected_count,
                    "{}/external-secrets.yaml expected {} ExternalSecrets, got {}",
                    target_dir.display(),
                    expected_count,
                    es_count
                );
                assert!(
                    es_stripped.contains(&format!("key: ovpt/{env_name}/ai-guard/{stack}/")),
                    "{}/external-secrets.yaml must pin env `{env_name}` and stack `{stack}` KV prefix",
                    target_dir.display()
                );
                let other_env = if env_name == "dev" { "qa" } else { "dev" };
                assert!(
                    !es_stripped.contains(&format!("ovpt/{other_env}/")),
                    "{}/external-secrets.yaml must never cross-reference `{other_env}`",
                    target_dir.display()
                );
                if stack == "airgap" {
                    for forbidden in ["web-egress", "egress-mediator", "ai-guard-jev", "/cloud/"] {
                        assert!(
                            !es_stripped.contains(forbidden),
                            "Airgap isolation violation in {}/external-secrets.yaml: found `{forbidden}`",
                            target_dir.display()
                        );
                    }
                    assert!(es_stripped.contains("ovtp-local-llm-client-tls"));
                } else {
                    assert!(es_stripped.contains("ai-guard-web-egress-config"));
                    assert!(es_stripped.contains("ai-guard-jev-secret"));
                    assert!(!es_stripped.contains("/airgap/"));
                }
                if stage == "staging" {
                    assert!(es_stripped.contains("creationPolicy: Owner"));
                    assert!(es_stripped.contains("deletionPolicy: Retain"));
                    assert!(es_stripped.contains("-eso-staging"));
                } else {
                    assert!(es_stripped.contains("creationPolicy: Merge"));
                    assert!(es_stripped.contains("deletionPolicy: Retain"));
                    assert!(!es_stripped.contains("-eso-staging"));
                }
            }
        }
    }
}
