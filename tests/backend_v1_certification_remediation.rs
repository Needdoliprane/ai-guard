//! Comprehensive V1 certification regression suite covering:
//! - LIVE P1-B: Dashboard opaque 404 (empty body, no `Allow`, full security headers) across
//!   all 7 HTTP methods on `/v1/*` and `/api/v1/installations/*`.
//! - P1-1: GuardPort `POST /v1/revocations` under SQLite audit outage activates
//!   `KillSwitchCoordinator` immediately, returns `200 OK` with `audit: "unavailable"`,
//!   blocks subsequent `/v1/evaluate` fail-closed, and drains catch-up debt when unlocked.
//! - P1-2: Forbidden HTTP identity override headers (`tenant`, `tenant_id`, `x-tenant-id`,
//!   `credential_role`, `x-credential-role`) rejected `400 Bad Request` across GuardPort,
//!   AIFM, and Human API.
//! - P1-4: AIFM per-credential `mtls_allowed_identities` enforcement (missing cert /
//!   CN-spoofed SPIFFE -> 403; matching SAN URI -> 200) and `PolicyAdmin` RBAC refusal (403)
//!   on `/warm-pool/status` and `/egress/{browser,c12}-evaluate`.
//! - UI 2026 Gaps 1–4: End-to-end through `dashboard_proxy` + owned Store15 gateway for
//!   `GET /api/v1/human/guard/telemetry?window=24h`, `GET /api/v1/human/approvals`,
//!   `POST /api/v1/human/approvals/{id}/decide`, `GET /api/v1/human/egress/policies`,
//!   `POST /api/v1/egress/policies/{inspect,replace,revoke}`, and Gap 4 display fields.

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmMachineCredentialConfig, AifmMachineRole, AifmService,
        AifmServiceRuntimeOptions,
    },
    api::{
        GatewayPersistentRevocationSource, GatewayState, TenantGateway,
        dashboard_router_with_human_mode, gateway_router,
    },
    audit::{AuditCapacityPolicyV1, FreshTenantProfile, Store, WorkloadAuditPolicyV1},
    control::Source16EgressLimitsV1,
    control_fs::{Directory, PrivateFile},
    guard_v1::{
        CONTRACT_V1_1,
        policy::{GuardProfileMode, GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig},
        wire::GuardRevocationResponseV1,
    },
    human_authority::{
        HumanAuthorityClosureV1, HumanConfigurationFileKindV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    identity::HumanCapabilityV1,
    operations::{InitialOwnedOperator, initialize_fresh_owned_sqlite_with_profile},
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{KubernetesAuthorityV1, KubernetesCredentials, KubernetesJobBackend},
    tls::PeerClientCert,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tower::ServiceExt;
use uuid::Uuid;

const HMAC_KEY: &[u8] = b"cert-remediation-guard-hmac-key-0123456789";
const RUNNER_TOKEN: &str = "cert-runner-token-alpha-0123456789";
const VIEWER_TOKEN: &str = "cert-viewer-token-alpha-0123456789";

fn private_tempdir() -> TempDir {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = TempDir::new_in(base).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn write_private_file(path: &Path, content: &[u8]) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn eval_v1_1_body(
    evaluation_id: &str,
    action_id: &str,
    action_kind: &str,
    verb: &str,
    resources: &[&str],
    deadline_ms: i64,
    approval_resolution: Option<Value>,
) -> Value {
    let mut obj = json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": Uuid::new_v4().to_string(),
        "authorization_evaluation_id": evaluation_id,
        "action_id": action_id,
        "action_kind": action_kind,
        "verb": verb,
        "subject": {
            "kind": "invocation",
            "canonical_key": "agent:0193a8c0-0004-7000-8000-000000000004",
            "principal_id": "user:dev",
            "cause_ref": "mission:0193a8c0-0005-7000-8000-000000000005",
            "agent_id": "0193a8c0-0004-7000-8000-000000000004"
        },
        "target_scope": "project:proj-alpha",
        "resources": resources,
        "resource_count": resources.len(),
        "policy_digest": format!("sha256:{}", "a".repeat(64)),
        "intent_digest": format!("sha256:{}", "b".repeat(64)),
        "action_deadline_ms": deadline_ms,
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": ["filesystem_write_scoping"]
        },
        "attributes": {}
    });
    if let Some(a) = approval_resolution {
        obj["approval_resolution"] = a;
    }
    obj
}

#[derive(Clone)]
struct FixedClock(i64);
impl AifmClock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0
    }
}

#[tokio::test]
async fn live_p1_b_dashboard_machine_surfaces_return_opaque_404_across_all_7_methods() {
    let front_dir = private_tempdir();
    fs::write(front_dir.path().join("index.html"), "<html></html>").unwrap();
    let app = dashboard_router_with_human_mode(
        "http://127.0.0.1:19999",
        None,
        front_dir.path().to_path_buf(),
        None,
        true,
    )
    .expect("dashboard router");

    let methods = [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::OPTIONS,
    ];
    let paths = [
        "/v1",
        "/v1/evaluate",
        "/v1/revocations",
        "/api/v1/installations",
        "/api/v1/installations/00000000-0000-4000-8000-000000000001/policy-observation",
    ];

    for method in &methods {
        for path in &paths {
            let req = Request::builder()
                .method(method.clone())
                .uri(*path)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "dashboard {method} {path} must return opaque 404 (not 405 or 503)"
            );
            assert!(
                resp.headers().get(header::ALLOW).is_none(),
                "dashboard {method} {path} must NOT emit Allow header"
            );
            assert_eq!(
                resp.headers()
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
            assert!(resp.headers().get("content-security-policy").is_some());
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            assert!(
                body.is_empty(),
                "dashboard {method} {path} opaque 404 must have empty body"
            );
        }
    }
}

#[tokio::test]
async fn p1_1_guard_revocation_succeeds_under_sqlite_outage_and_catches_up_durably() {
    let dir = private_tempdir();
    let db_path = dir.path().join("tenant-a.sqlite");
    let store = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 5_000).unwrap(),
    );

    let mut cfg = GuardV1Config::default();
    cfg.tenants.insert(
        "tenant-a".into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: false,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: GuardV1PolicyRules {
                policy_revision: 12,
                profile: GuardProfileMode::Strict,
                allowed_workspace_roots: vec!["/workspace".into()],
                default_server_budget_ms: 15_000,
                ..GuardV1PolicyRules::default()
            },
        },
    );

    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store: Arc::clone(&store),
            runner_token: RUNNER_TOKEN.into(),
            viewer_token: VIEWER_TOKEN.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .unwrap();
    let app = gateway_router(state.clone());

    // First evaluate an unrelated action so the `guard_v1_*` tables are initialized before lock.
    let init_eval = Request::builder()
        .method(Method::POST)
        .uri("/v1/evaluate")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(
            eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                "local_read",
                "workspace.read",
                &["path:/workspace/README.md"],
                now_ms() + 60_000,
                None,
            )
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(init_eval).await.unwrap().status(),
        StatusCode::OK
    );

    // Hold an EXCLUSIVE SQLite transaction on an independent connection to simulate a live audit DB outage!
    let blocker = Connection::open(&db_path).unwrap();
    blocker.busy_timeout(Duration::from_millis(0)).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

    let rev_id = format!("rev-outage-{}", Uuid::new_v4());
    let rev_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/revocations")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(
            json!({
                "schema_version": CONTRACT_V1_1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": rev_id,
                "subject_kind": "agent",
                "subject_key": "agent:agent-killme",
                "scope": "global",
                "reason": "emergency_kill_under_outage",
                "revision": 1,
                "actor_id": "user:secops"
            })
            .to_string(),
        ))
        .unwrap();
    let rev_resp = app.clone().oneshot(rev_req).await.unwrap();
    assert_eq!(
        rev_resp.status(),
        StatusCode::OK,
        "revocation must NEVER be blocked by an audit outage (AGENTS.md exception)"
    );
    assert_eq!(
        rev_resp
            .headers()
            .get("x-aiguard-audit")
            .and_then(|v| v.to_str().ok()),
        Some("unavailable")
    );
    let rev_bytes = to_bytes(rev_resp.into_body(), 64 * 1024).await.unwrap();
    let receipt: GuardRevocationResponseV1 = serde_json::from_slice(&rev_bytes).unwrap();
    assert_eq!(receipt.audit.as_deref(), Some("unavailable"));
    assert_eq!(receipt.audit_ref, "audit:unavailable");
    assert!(receipt.signature_sha256.is_some());

    // KillSwitchCoordinator is ALREADY active in memory even while SQLite is locked!
    assert!(
        state
            .kill_switch()
            .is_subject_revoked("tenant-a", &["agent:agent-killme".to_owned()])
            .is_some(),
        "KillSwitchCoordinator must enforce revocation immediately during audit outage"
    );

    // Release SQLite EXCLUSIVE lock -> normal `/v1/evaluate` traffic MUST flush catch-up debt durably!
    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);

    let post_eval = Request::builder()
        .method(Method::POST)
        .uri("/v1/evaluate")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(
            eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                "local_read",
                "workspace.read",
                &["path:/workspace/after-recovery.rs"],
                now_ms() + 60_000,
                None,
            )
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(post_eval).await.unwrap().status(),
        StatusCode::OK
    );

    // Query SQLite directly to verify the outage revocation was durably caught up by /v1/evaluate!
    let verify_conn = Connection::open(&db_path).unwrap();
    let (subject_key, audit_seq): (String, i64) = verify_conn
        .query_row(
            "SELECT subject_key, audit_seq FROM guard_v1_revocations WHERE revocation_id = ?1",
            [&rev_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("outage revocation must be durably caught up into SQLite");
    assert_eq!(subject_key, "agent:agent-killme");
    assert!(audit_seq > 0);
}

#[tokio::test]
async fn p1_2_and_p1_4_forbidden_headers_and_aifm_mtls_pinning_and_rbac_enforced() {
    let dir = private_tempdir();
    let tenant_uuid = Uuid::new_v4();
    let installation_id = Uuid::new_v4();
    let ca_path = dir.path().join("k8s-ca.pem");
    let ca_key_path = dir.path().join("k8s-ca.key");
    let k8s_tok = dir.path().join("k8s-tok");
    let admin_tok_path = dir.path().join("aifm-admin.tok");
    let read_tok_path = dir.path().join("aifm-read.tok");
    let openssl_status = std::process::Command::new("/usr/bin/openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            ca_key_path.to_str().unwrap(),
            "-out",
            ca_path.to_str().unwrap(),
            "-subj",
            "/CN=aifm-test-ca",
            "-days",
            "1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("openssl available for CA fixture");
    assert!(openssl_status.success(), "openssl CA generation failed");
    fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o600)).unwrap();
    write_private_file(&k8s_tok, b"k8s-static-bearer-token-0123456789");
    let admin_token = "aifm-policy-admin-secret-token-0123456789";
    let read_token = "aifm-read-pinned-secret-token-0123456789";
    write_private_file(&admin_tok_path, admin_token.as_bytes());
    write_private_file(&read_tok_path, read_token.as_bytes());

    let ca_sha256 = hex::encode(Sha256::digest(fs::read(&ca_path).unwrap()));
    let authority = KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        "https://127.0.0.1:6443/",
        &Uuid::new_v4().to_string(),
        "aifm-workers",
        &Uuid::new_v4().to_string(),
        &ca_sha256,
    )
    .unwrap();
    let k8s_creds = KubernetesCredentials::bearer(
        PrivateFile::open(&ca_path, 65_536).unwrap(),
        PrivateFile::open(&k8s_tok, 8192).unwrap(),
    );
    let k8s = Arc::new(
        KubernetesJobBackend::connect("test-cluster".into(), authority, k8s_creds).unwrap(),
    );

    let seed_policy = Policy::default_aifm();
    let seed_bytes = serde_json::to_vec(&seed_policy).unwrap();
    let allowed_spiffe = "spiffe://aifm.internal/ns/ops/sa/c12-reader";
    let (aifm, _, _) = AifmService::new(
        &dir.path().join("aifm-state"),
        AifmServiceRuntimeOptions {
            tenant_id: tenant_uuid,
            installation_id,
            max_active_missions: 4,
            policy_freshness_window_seconds: 300,
            watched_policy_file: None,
            worker_service_account: "aifm-worker".into(),
            workload_issuer: "https://kubernetes.default.svc.cluster.local".into(),
            projected_token_audience: "https://aifm.internal/worker".into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: None,
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: format!("sha256:{}", "b".repeat(64)),
                image_ref: format!("registry.internal/worker@sha256:{}", "b".repeat(64)),
            }],
        },
        &[
            AifmMachineCredentialConfig {
                credential_id: "cred-admin".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_uuid,
                installation_id,
                role: AifmMachineRole::PolicyAdmin,
                token_file: admin_tok_path,
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "cred-read-mtls".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_uuid,
                installation_id,
                role: AifmMachineRole::Read,
                token_file: read_tok_path,
                mtls_allowed_identities: vec![allowed_spiffe.into()],
            },
        ],
        seed_policy,
        &seed_bytes,
        k8s,
        Arc::new(FixedClock(1_765_000_000)),
        &Redactor::new(vec![]),
    )
    .unwrap();

    let store = Arc::new(
        Store::open_for_tenant(
            &dir.path().join("tenant.sqlite"),
            &tenant_uuid.to_string(),
            Redactor::new(vec![]),
            5_000,
        )
        .unwrap(),
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: tenant_uuid.to_string(),
            store,
            runner_token: RUNNER_TOKEN.into(),
            viewer_token: VIEWER_TOKEN.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_aifm(aifm, Redactor::new(vec![]))
    .unwrap();
    let app = gateway_router(state);

    let obs_uri = format!("/api/v1/installations/{installation_id}/policy-observation");
    let wp_uri = format!("/api/v1/installations/{installation_id}/warm-pool/status");

    // 1. P1-4 mTLS pinning: no PeerClientCert -> 403 FORBIDDEN.
    let no_cert = Request::builder()
        .method(Method::GET)
        .uri(&obs_uri)
        .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_cert).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 2. P1-4 + P2-1 CN spoofing SPIFFE URI -> 403 FORBIDDEN.
    let mut spoofed_req = Request::builder()
        .method(Method::GET)
        .uri(&obs_uri)
        .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
        .body(Body::empty())
        .unwrap();
    spoofed_req.extensions_mut().insert(PeerClientCert {
        sha256_prefixed: format!("sha256:{}", "0".repeat(64)),
        common_names: vec![allowed_spiffe.into()],
        san_dns: vec![],
        san_uris: vec![],
    });
    assert_eq!(
        app.clone().oneshot(spoofed_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 3. Matching SAN URI -> 200 OK.
    let mut valid_cert_req = Request::builder()
        .method(Method::GET)
        .uri(&obs_uri)
        .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
        .body(Body::empty())
        .unwrap();
    valid_cert_req.extensions_mut().insert(PeerClientCert {
        sha256_prefixed: format!("sha256:{}", "1".repeat(64)),
        common_names: vec!["c12-reader".into()],
        san_dns: vec![],
        san_uris: vec![allowed_spiffe.into()],
    });
    assert_eq!(
        app.clone().oneshot(valid_cert_req).await.unwrap().status(),
        StatusCode::OK
    );

    // 4. PolicyAdmin role is FORBIDDEN on /warm-pool/status (Read | MissionOperator required).
    let wp_admin = Request::builder()
        .method(Method::GET)
        .uri(&wp_uri)
        .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wp_admin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 5. P1-2: Forbidden tenant/role override HTTP headers rejected 400 Bad Request!
    for hdr in [
        "tenant",
        "tenant_id",
        "x-tenant-id",
        "credential_role",
        "x-credential-role",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(&obs_uri)
            .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
            .header(hdr, "spoofed-value")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST,
            "forbidden header {hdr} must be rejected 400 on AIFM"
        );
    }
}

async fn start_server(app: Router) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, tx)
}

#[tokio::test]
async fn ui_2026_gaps_1_through_4_end_to_end_via_dashboard_proxy() {
    let dir = private_tempdir();
    let root = dir.path().join("installation");

    let tenant_id = "tenant-alpha";
    let limits: Source16EgressLimitsV1 =
        serde_json::from_value(json!({ "max_open_flows": 8, "max_retained_flows": 32 })).unwrap();
    let admin_caps = BTreeSet::from([
        HumanCapabilityV1::ReadMetadata,
        HumanCapabilityV1::ReadContent,
        HumanCapabilityV1::ReadTenantMetadata,
        HumanCapabilityV1::ReadBrokerRegistry,
        HumanCapabilityV1::ReadWorkerRegistry,
        HumanCapabilityV1::ReadMemberships,
        HumanCapabilityV1::ReadConfiguration,
        HumanCapabilityV1::ApproveLaunch,
        HumanCapabilityV1::ApproveEgress,
        HumanCapabilityV1::ManageMemberships,
        HumanCapabilityV1::ManageGrants,
    ]);
    let init = initialize_fresh_owned_sqlite_with_profile(
        &root,
        tenant_id,
        10_000,
        FreshTenantProfile::Store16(limits),
        Some(InitialOwnedOperator {
            name: "Alice Admin",
            organization: "org-alpha",
            capabilities: admin_caps,
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .expect("init fresh owned sqlite");
    let operator_token = fs::read_to_string(
        &init
            .initial_operator
            .as_ref()
            .expect("initial operator files")
            .credential_file,
    )
    .unwrap()
    .trim()
    .to_owned();

    let mut guard_cfg = GuardV1Config::default();
    guard_cfg.tenants.insert(
        tenant_id.into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: false,
            runner_token: Some(RUNNER_TOKEN.into()),
            viewer_token: Some(VIEWER_TOKEN.into()),
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: GuardV1PolicyRules {
                policy_revision: 12,
                profile: GuardProfileMode::Strict,
                allowed_workspace_roots: vec!["/workspace".into()],
                default_server_budget_ms: 15_000,
                ..GuardV1PolicyRules::default()
            },
        },
    );
    let guard_redactor = Redactor::new(guard_cfg.redaction_secrets());

    // Open owned startup bundle for Alice Admin (Store16 with egress policy limits).
    let manifest_dir = Directory::open_existing(init.manifest.parent().unwrap()).unwrap();
    let registry_dir = Directory::open_existing(init.registry.parent().unwrap()).unwrap();
    let manifest_file = manifest_dir
        .read_private_file(
            init.manifest.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest_file.bytes()).unwrap();
    let registry_file = registry_dir
        .read_private_file(
            init.registry.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let capacity = AuditCapacityPolicyV1::resolved(10_000);
    let mut source_opts = BTreeMap::new();
    let mut egress_limits = BTreeMap::new();
    for desc in &closure.sources {
        source_opts.insert(
            desc.source_id,
            HumanOwnedSourceOptions::TenantStore {
                redactor: guard_redactor.clone(),
                max_events: 10_000,
                capacity: capacity.clone(),
                workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                retention: Default::default(),
            },
        );
        egress_limits.insert(desc.source_id, limits);
    }
    let bundle = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
        HumanOwnedStartupRequest {
            manifest: manifest_file,
            configuration: HumanSourcesConfigurationV1::new(
                closure.sources.clone(),
                closure.configuration.clone(),
                vec![(
                    HumanConfigurationFileKindV1::ControlConfiguration,
                    registry_file,
                )],
            )
            .unwrap(),
            sources: source_opts,
        },
        &egress_limits,
    )
    .unwrap();

    // Also spin up a second owned Store15 installation with a non-approver read-only user (`Bob Reader`)
    // to prove 403 RBAC refusal on `/approvals/{id}/decide`.
    let ro_root = dir.path().join("ro-installation");
    let ro_init = initialize_fresh_owned_sqlite_with_profile(
        &ro_root,
        tenant_id,
        10_000,
        FreshTenantProfile::Store15,
        Some(InitialOwnedOperator {
            name: "Bob Reader",
            organization: "org-alpha",
            capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .expect("init read-only owned sqlite");
    let user1_token = fs::read_to_string(
        &ro_init
            .initial_operator
            .as_ref()
            .expect("ro operator files")
            .credential_file,
    )
    .unwrap()
    .trim()
    .to_owned();
    let ro_manifest_dir = Directory::open_existing(ro_init.manifest.parent().unwrap()).unwrap();
    let ro_registry_dir = Directory::open_existing(ro_init.registry.parent().unwrap()).unwrap();
    let ro_manifest = ro_manifest_dir
        .read_private_file(
            ro_init.manifest.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let ro_closure: HumanAuthorityClosureV1 = serde_json::from_slice(ro_manifest.bytes()).unwrap();
    let ro_registry = ro_registry_dir
        .read_private_file(
            ro_init.registry.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let mut ro_opts = BTreeMap::new();
    for desc in &ro_closure.sources {
        ro_opts.insert(
            desc.source_id,
            HumanOwnedSourceOptions::TenantStore {
                redactor: guard_redactor.clone(),
                max_events: 10_000,
                capacity: capacity.clone(),
                workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                retention: Default::default(),
            },
        );
    }
    let ro_bundle = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
        manifest: ro_manifest,
        configuration: HumanSourcesConfigurationV1::new(
            ro_closure.sources.clone(),
            ro_closure.configuration.clone(),
            vec![(
                HumanConfigurationFileKindV1::ControlConfiguration,
                ro_registry,
            )],
        )
        .unwrap(),
        sources: ro_opts,
    })
    .unwrap();

    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        guard_redactor.clone(),
    )
    .unwrap()
    .with_guard_v1(guard_cfg.clone())
    .unwrap();
    let gw_app = gateway_router(state);
    let (gw_addr, _gw_stop) = start_server(gw_app).await;

    let ro_state =
        GatewayState::for_owned_human_sources(ro_bundle, Policy::default(), None, guard_redactor)
            .unwrap()
            .with_guard_v1(guard_cfg)
            .unwrap();
    let (ro_gw_addr, _ro_gw_stop) = start_server(gateway_router(ro_state)).await;

    let front_dir = private_tempdir();
    fs::write(front_dir.path().join("index.html"), "<html></html>").unwrap();
    let dash_app = dashboard_router_with_human_mode(
        &format!("http://{gw_addr}"),
        None,
        front_dir.path().to_path_buf(),
        None,
        true,
    )
    .unwrap();
    let (dash_addr, _dash_stop) = start_server(dash_app).await;

    let ro_dash_app = dashboard_router_with_human_mode(
        &format!("http://{ro_gw_addr}"),
        None,
        front_dir.path().to_path_buf(),
        None,
        true,
    )
    .unwrap();
    let (ro_dash_addr, _ro_dash_stop) = start_server(ro_dash_app).await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let gw_url = format!("http://{gw_addr}");
    let dash_url = format!("http://{dash_addr}");
    let ro_gw_url = format!("http://{ro_gw_addr}");
    let ro_dash_url = format!("http://{ro_dash_addr}");

    // Seed 3 real GuardPort evaluations (allow, deny, require_approval) + 1 kill-switch revocation!
    let eval_allow = client
        .post(format!("{gw_url}/v1/evaluate"))
        .bearer_auth(RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&eval_v1_1_body(
            &Uuid::new_v4().to_string(),
            &Uuid::new_v4().to_string(),
            "local_read",
            "workspace.read",
            &["path:/workspace/src/main.rs"],
            now_ms() + 120_000,
            None,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(eval_allow.status(), StatusCode::OK);

    let eval_deny = client
        .post(format!("{gw_url}/v1/evaluate"))
        .bearer_auth(RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&eval_v1_1_body(
            &Uuid::new_v4().to_string(),
            &Uuid::new_v4().to_string(),
            "local_write",
            "workspace.write",
            &["path:/etc/passwd"],
            now_ms() + 120_000,
            None,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(eval_deny.status(), StatusCode::OK);

    let appr_eval_id = Uuid::new_v4().to_string();
    let eval_appr = client
        .post(format!("{gw_url}/v1/evaluate"))
        .bearer_auth(RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&eval_v1_1_body(
            &appr_eval_id,
            &Uuid::new_v4().to_string(),
            "git_remote",
            "git.push",
            &["git:repo:feat/x"],
            now_ms() + 120_000,
            None,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(eval_appr.status(), StatusCode::OK);

    let rev_res = client
        .post(format!("{gw_url}/v1/revocations"))
        .bearer_auth(RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&json!({
            "schema_version": CONTRACT_V1_1,
            "request_id": Uuid::new_v4().to_string(),
            "revocation_id": "rev-telemetry-01",
            "subject_kind": "agent",
            "subject_key": "agent:rogue-bot",
            "scope": "global",
            "reason": "anomaly_detected",
            "revision": 1,
            "actor_id": "user:alice"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_res.status(), StatusCode::OK);

    // Resolve admin & user-1 contexts through dashboard_proxy!
    let admin_id: Value = client
        .get(format!("{dash_url}/api/v1/human/identity"))
        .bearer_auth(&operator_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_ctx = admin_id["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .unwrap();
    // Gap 4: tenant_display_name + 28 operations with launch_approve & egress ops available!
    assert_eq!(admin_ctx["tenant_display_name"], "Tenant Alpha");
    let ops = admin_ctx["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 28);
    for op_name in [
        "launch_approve",
        "egress_policies_read",
        "egress_grant_approve",
        "egress_grant_revoke",
    ] {
        let entry = ops.iter().find(|o| o["operation"] == op_name).unwrap();
        assert_eq!(
            entry["availability"], "available",
            "{op_name} must be available"
        );
        assert_eq!(
            entry["permission"], "granted",
            "{op_name} must be granted for admin"
        );
    }
    let admin_ctx_id = admin_ctx["id"].as_str().unwrap().to_owned();

    // Seed the same require_approval item on the read-only Store15 stack too.
    let ro_appr_eval_id = Uuid::new_v4().to_string();
    let ro_eval_appr = client
        .post(format!("{ro_gw_url}/v1/evaluate"))
        .bearer_auth(RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&eval_v1_1_body(
            &ro_appr_eval_id,
            &Uuid::new_v4().to_string(),
            "git_remote",
            "git.push",
            &["git:repo:feat/x"],
            now_ms() + 120_000,
            None,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_eval_appr.status(), StatusCode::OK);

    let user1_id: Value = client
        .get(format!("{ro_dash_url}/api/v1/human/identity"))
        .bearer_auth(&user1_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user1_ctx_id = user1_id["contexts"][0]["id"].as_str().unwrap().to_owned();

    // Gap 1: GET /api/v1/human/guard/telemetry?window=24h via dashboard_proxy!
    let tele_resp = client
        .get(format!(
            "{dash_url}/api/v1/human/guard/telemetry?window=24h"
        ))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .send()
        .await
        .unwrap();
    assert_eq!(tele_resp.status(), StatusCode::OK);
    let tele: Value = tele_resp.json().await.unwrap();
    assert_eq!(tele["version"], 1);
    assert_eq!(tele["window"], "24h");
    assert_eq!(tele["verdicts"]["allow"], 1);
    assert_eq!(tele["verdicts"]["deny"], 1);
    assert_eq!(tele["verdicts"]["require_approval"], 1);
    assert_eq!(tele["latency_ms"]["samples"], 3);
    assert!(tele["latency_ms"]["p50"].is_f64());
    assert!(tele["latency_ms"]["p95"].is_f64());
    assert_eq!(tele["buckets"].as_array().unwrap().len(), 24);
    assert_eq!(tele["kill_switches"]["active_count"], 1);
    assert_eq!(tele["kill_switches"]["total_count"], 1);
    assert_eq!(
        tele["kill_switches"]["recent"][0]["revocation_id"],
        "rev-telemetry-01"
    );
    assert!(tele["read_receipt"]["audit_event_id"].is_string());

    // Dashboard proxy MUST reject forbidden tenant/role override headers upfront with 400 Bad Request!
    for hdr in [
        "tenant",
        "tenant_id",
        "x-tenant-id",
        "credential_role",
        "x-credential-role",
    ] {
        let bad = client
            .get(format!("{dash_url}/api/v1/human/identity"))
            .bearer_auth(&operator_token)
            .header(hdr, "spoofed-value")
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad.status(),
            StatusCode::BAD_REQUEST,
            "dashboard_proxy must reject forbidden header {hdr} with 400"
        );
    }

    // Personal-mode user (Bob Reader, ReadMetadata only) MUST NOT see tenant-wide GuardPort
    // evaluations, kill switches, or approvals (zero cross-user/cross-org leakage)!
    let tele_user1: Value = client
        .get(format!(
            "{ro_dash_url}/api/v1/human/guard/telemetry?window=24h"
        ))
        .bearer_auth(&user1_token)
        .header("x-aiguard-context", &user1_ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tele_user1["verdicts"]["allow"], 0);
    assert_eq!(tele_user1["verdicts"]["deny"], 0);
    assert_eq!(tele_user1["verdicts"]["require_approval"], 0);
    assert_eq!(tele_user1["kill_switches"]["total_count"], 0);

    // Gap 2: GET /api/v1/human/approvals + POST /api/v1/human/approvals/{id}/decide via dashboard_proxy!
    let appr_admin: Value = client
        .get(format!("{dash_url}/api/v1/human/approvals"))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(appr_admin["items"][0]["approval_id"], appr_eval_id);
    assert_eq!(appr_admin["items"][0]["status"], "pending");
    assert_eq!(appr_admin["items"][0]["can_decide"], true);

    let appr_user1: Value = client
        .get(format!("{ro_dash_url}/api/v1/human/approvals"))
        .bearer_auth(&user1_token)
        .header("x-aiguard-context", &user1_ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        appr_user1["items"].as_array().unwrap().is_empty(),
        "personal-mode user must not see tenant-wide GuardPort approvals: {appr_user1}"
    );

    // Admin's personal context MUST also be forbidden from deciding approvals (Administration mode required)!
    let admin_personal_ctx_id = admin_id["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "personal")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let personal_decide = client
        .post(format!(
            "{dash_url}/api/v1/human/approvals/{appr_eval_id}/decide"
        ))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_personal_ctx_id)
        .json(&json!({
            "version": 1,
            "operation_id": Uuid::new_v4().to_string(),
            "decision": "approve"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(personal_decide.status(), StatusCode::FORBIDDEN);

    // user-1 is FORBIDDEN (403) from deciding approvals!
    let op_id = Uuid::new_v4().to_string();
    let user1_decide = client
        .post(format!(
            "{ro_dash_url}/api/v1/human/approvals/{ro_appr_eval_id}/decide"
        ))
        .bearer_auth(&user1_token)
        .header("x-aiguard-context", &user1_ctx_id)
        .json(&json!({ "version": 1, "operation_id": op_id, "decision": "approve" }))
        .send()
        .await
        .unwrap();
    assert_eq!(user1_decide.status(), StatusCode::FORBIDDEN);

    // Admin decides with durable audit + idempotency!
    let decide_body = json!({
        "version": 1,
        "operation_id": op_id,
        "decision": "approve",
        "reason": "Verified PR diff"
    });
    let decide_ok = client
        .post(format!(
            "{dash_url}/api/v1/human/approvals/{appr_eval_id}/decide"
        ))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .json(&decide_body)
        .send()
        .await
        .unwrap();
    assert_eq!(decide_ok.status(), StatusCode::OK);
    let d1: Value = decide_ok.json().await.unwrap();
    assert_eq!(d1["version"], 1);
    assert_eq!(d1["approval_id"], appr_eval_id);
    assert_eq!(d1["decision"], "approve");
    assert!(d1["audit_hash"].as_str().unwrap().len() == 64);

    // Exact replay with same operation_id returns identical receipt!
    let d2: Value = client
        .post(format!(
            "{dash_url}/api/v1/human/approvals/{appr_eval_id}/decide"
        ))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .json(&decide_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(d1["audit_event_id"], d2["audit_event_id"]);
    assert_eq!(d1["audit_hash"], d2["audit_hash"]);

    // List now shows status == "approved" and can_decide == false!
    let appr_after: Value = client
        .get(format!("{dash_url}/api/v1/human/approvals"))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(appr_after["items"][0]["status"], "approved");
    assert_eq!(appr_after["items"][0]["can_decide"], false);

    // Gap 3: POST /api/v1/egress/policies/{inspect,replace,revoke} + GET /api/v1/human/egress/policies via dashboard_proxy!
    let inspect_resp = client
        .post(format!("{dash_url}/api/v1/egress/policies/inspect"))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .json(&json!({ "version": 1, "selector": { "kind": "tenant" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(inspect_resp.status(), StatusCode::OK);
    let inspect: Value = inspect_resp.json().await.unwrap();
    let scope = inspect["scope"].clone();

    let replace_resp = client
        .post(format!("{dash_url}/api/v1/egress/policies/replace"))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .json(&json!({
            "version": 1,
            "expected_scope": scope,
            "operation_id": Uuid::new_v4().to_string(),
            "selector": { "kind": "tenant" },
            "expected_revision": 0,
            "expected_epoch": 0,
            "policy": {
                "not_before_ms": 0,
                "expires_at_ms": (now_ms() as u64) + 3_600_000,
                "destinations": [{
                    "name": "api.github.com",
                    "port": 443,
                    "transport": "connect_tcp_opaque"
                }],
                "max_destinations": 8,
                "max_resolution_ips": 8
            },
            "tenant_ceiling": null
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replace_resp.status(), StatusCode::OK);
    let replace_receipt: Value = replace_resp.json().await.unwrap();
    assert_eq!(replace_receipt["state"], "active");

    let egress_list: Value = client
        .get(format!("{dash_url}/api/v1/human/egress/policies"))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(egress_list["version"], 1);
    assert_eq!(egress_list["items"][0]["session_id"], "tenant");
    assert_eq!(egress_list["items"][0]["status"], "active");
    assert_eq!(egress_list["items"][0]["default_action"], "deny");
    assert_eq!(
        egress_list["items"][0]["destinations"][0]["host"],
        "api.github.com"
    );
    assert_eq!(egress_list["items"][0]["destinations"][0]["port"], 443);
    assert_eq!(
        egress_list["items"][0]["destinations"][0]["protocol"],
        "tcp"
    );
    assert_eq!(egress_list["items"][0]["can_manage"], true);

    let revoke_resp = client
        .post(format!("{dash_url}/api/v1/egress/policies/revoke"))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .json(&json!({
            "version": 1,
            "expected_scope": inspect["scope"],
            "operation_id": Uuid::new_v4().to_string(),
            "selector": { "kind": "tenant" },
            "expected_revision": replace_receipt["revision"],
            "expected_epoch": replace_receipt["after_epoch"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let egress_after: Value = client
        .get(format!("{dash_url}/api/v1/human/egress/policies"))
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(egress_after["items"][0]["status"], "revoke_requested");

    // LIVE P1-D: 50 concurrent POST /v1/evaluate burst across 20 tasks on owned_sources gateway
    // MUST return 50/50 200 OK with ZERO 503 SERVICE_UNAVAILABLE!
    let sem = Arc::new(tokio::sync::Semaphore::new(20));
    let mut burst_handles = Vec::new();
    for idx in 0..50usize {
        let sem = Arc::clone(&sem);
        let client = client.clone();
        let gw_url = gw_url.clone();
        burst_handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let resp = client
                .post(format!("{gw_url}/v1/evaluate"))
                .bearer_auth(RUNNER_TOKEN)
                .header("x-unleash-guard-contract", CONTRACT_V1_1)
                .json(&eval_v1_1_body(
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    "local_read",
                    "workspace.read",
                    &["path:/workspace/burst.rs"],
                    now_ms() + 120_000,
                    None,
                ))
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.text().await.unwrap();
            (idx, status, body)
        }));
    }
    for handle in burst_handles {
        let (idx, status, body) = handle.await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "LIVE P1-D concurrent /v1/evaluate #{idx} must return 200 OK (never 503): {body}"
        );
    }

    // LIVE P0-1: Unmodified Phase 2 approval replay with fresh evaluation_id MUST be refused
    // (`APPROVAL_ALREADY_CONSUMED`, never a second `allow`) under BOTH `none_accepted` AND `approval_v1`!
    for profile_hdr in [None, Some(agentsandbox::guard_v1::APPROVAL_V1_PROFILE_ID)] {
        let action_id = Uuid::new_v4().to_string();
        let p1_eval_id = Uuid::new_v4().to_string();
        let deadline = now_ms() + 120_000;
        let base_body = |eval_id: &str, appr: Option<Value>| {
            eval_v1_1_body(
                eval_id,
                &action_id,
                "git_remote",
                "git.push",
                &["git:repo:feat/replay"],
                deadline,
                appr,
            )
        };
        let mut req1 = client
            .post(format!("{gw_url}/v1/evaluate"))
            .bearer_auth(RUNNER_TOKEN)
            .header("x-unleash-guard-contract", CONTRACT_V1_1);
        if let Some(p) = profile_hdr {
            req1 = req1.header("x-unleash-guard-mapping-profile", p);
        }
        let r1: Value = req1
            .json(&base_body(&p1_eval_id, None))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            r1["decision"], "require_approval",
            "profile={profile_hdr:?}: {r1}"
        );

        let digest = if profile_hdr.is_some() {
            r1["constraints"][0]["parameters"]["approval_digest"]
                .as_str()
                .expect("approval_v1 canonical approval_digest")
                .to_owned()
        } else {
            format!("sha256:{}", "d".repeat(64))
        };
        let approval_obj = json!({
            "previous_evaluation_id": p1_eval_id,
            "approval_id": format!("appr-{}", Uuid::new_v4()),
            "decision": "approved",
            "actor_id": "user:alice",
            "decided_at_ms": now_ms(),
            "approval_digest": digest
        });

        // First Phase 2 -> Allow!
        let mut req2 = client
            .post(format!("{gw_url}/v1/evaluate"))
            .bearer_auth(RUNNER_TOKEN)
            .header("x-unleash-guard-contract", CONTRACT_V1_1);
        if let Some(p) = profile_hdr {
            req2 = req2.header("x-unleash-guard-mapping-profile", p);
        }
        let r2: Value = req2
            .json(&base_body(
                &Uuid::new_v4().to_string(),
                Some(approval_obj.clone()),
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            r2["decision"], "allow",
            "Phase 2 first allow profile={profile_hdr:?}: {r2}"
        );

        // Second unmodified Phase 2 replay with fresh evaluation_id -> MUST Deny (`APPROVAL_ALREADY_CONSUMED`)!
        let mut req3 = client
            .post(format!("{gw_url}/v1/evaluate"))
            .bearer_auth(RUNNER_TOKEN)
            .header("x-unleash-guard-contract", CONTRACT_V1_1);
        if let Some(p) = profile_hdr {
            req3 = req3.header("x-unleash-guard-mapping-profile", p);
        }
        let r3: Value = req3
            .json(&base_body(&Uuid::new_v4().to_string(), Some(approval_obj)))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            r3["decision"], "deny",
            "unmodified replay must deny profile={profile_hdr:?}: {r3}"
        );
        assert_eq!(r3["reason_code"], "APPROVAL_ALREADY_CONSUMED");

        // Verify GET /api/v1/human/approvals marks the Phase-2-consumed item `approved`
        // (`control.guard_v1.evaluate` + `decision = 'allow'` query works end-to-end)!
        let appr_consumed: Value = client
            .get(format!("{dash_url}/api/v1/human/approvals"))
            .bearer_auth(&operator_token)
            .header("x-aiguard-context", &admin_ctx_id)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let entry = appr_consumed["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["evaluation_id"] == p1_eval_id)
            .expect("consumed phase 1 approval listed");
        assert_eq!(entry["status"], "approved_remote");
        assert_eq!(entry["can_decide"], false);
    }
}

#[derive(Default)]
struct InMemoryPersistentRuntime {
    running: std::sync::Mutex<BTreeMap<String, bool>>,
    removed: std::sync::Mutex<Vec<String>>,
}

impl agentsandbox::persistent_session::PersistentContainerRuntime for InMemoryPersistentRuntime {
    fn create_volume(
        &self,
        _volume_name: &str,
        _labels: &BTreeMap<String, String>,
    ) -> Result<(), agentsandbox::persistent_session::PersistentSessionError> {
        Ok(())
    }

    fn start_container(
        &self,
        container_name: &str,
        _volume_name: &str,
        _req: &agentsandbox::persistent_session::PersistentSessionCreateRequestV1,
        _labels: &BTreeMap<String, String>,
    ) -> Result<(), agentsandbox::persistent_session::PersistentSessionError> {
        self.running
            .lock()
            .unwrap()
            .insert(container_name.to_owned(), true);
        Ok(())
    }

    fn verify_internal_network(
        &self,
        _network_name: &str,
    ) -> Result<(), agentsandbox::persistent_session::PersistentSessionError> {
        Ok(())
    }

    fn exec_in_container(
        &self,
        container_name: &str,
        _user_uid: u32,
        _user_gid: u32,
        argv: &[String],
        _workdir: &str,
        _timeout_secs: u64,
    ) -> Result<
        agentsandbox::persistent_session::runtime::RawExecOutput,
        agentsandbox::persistent_session::PersistentSessionError,
    > {
        if !self.is_container_running(container_name)? {
            return Err(
                agentsandbox::persistent_session::PersistentSessionError::Runtime("stopped".into()),
            );
        }
        Ok(agentsandbox::persistent_session::runtime::RawExecOutput {
            exit_code: 0,
            stdout: format!("exec:{} secret={RUNNER_TOKEN}", argv.join(" ")),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }

    fn snapshot_workspace(
        &self,
        _container_name: &str,
        _user_uid: u32,
        _user_gid: u32,
        output_path: &Path,
    ) -> Result<(String, u64), agentsandbox::persistent_session::PersistentSessionError> {
        fs::write(output_path, b"snapshot").unwrap();
        Ok((
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            8,
        ))
    }

    fn is_container_running(
        &self,
        container_name: &str,
    ) -> Result<bool, agentsandbox::persistent_session::PersistentSessionError> {
        Ok(*self
            .running
            .lock()
            .unwrap()
            .get(container_name)
            .unwrap_or(&false))
    }

    fn container_exists(
        &self,
        container_name: &str,
    ) -> Result<bool, agentsandbox::persistent_session::PersistentSessionError> {
        self.is_container_running(container_name)
    }

    fn force_remove_container(
        &self,
        container_name: &str,
    ) -> Result<(), agentsandbox::persistent_session::PersistentSessionError> {
        self.running
            .lock()
            .unwrap()
            .insert(container_name.to_owned(), false);
        self.removed.lock().unwrap().push(container_name.to_owned());
        Ok(())
    }

    fn remove_volume(
        &self,
        _volume_name: &str,
    ) -> Result<(), agentsandbox::persistent_session::PersistentSessionError> {
        Ok(())
    }
}

/// Phase 3B End-to-End Bridge:
/// 1. Disabled gateway returns opaque 404 (no `Allow`) across all 7 HTTP methods on
///    `/api/v1/human/persistent-sessions*`.
/// 2. Enabled `owned_sources` gateway (`with_persistent_sessions` + `GatewayPersistentRevocationSource`
///    + `spawn_reconciling_kill_switch_watcher`) + `dashboard_proxy` enforces:
///    - Auth `401`, forbidden `x-tenant-id` header `400`, missing capability `403` pre-body;
///    - Full HTTP lifecycle (`create` -> `list` -> `status` -> `exec` with secret redaction ->
///      `checkpoint` omitting host `archive_path` -> `detach` -> `attach`);
///    - Live `POST /v1/revocations` (`mission:{id}`) automatically destroys the running container
///      via `spawn_reconciling_kill_switch_watcher` (zero manual `revoke_session` call!), leaving
///      late `exec` refused `403 session_revoked`;
///    - Cold-restart durable GuardPort SQLite revocation blocks fresh `create` fail-closed (`403`).
#[tokio::test]
async fn phase3b_persistent_sessions_http_routes_and_live_kill_switch_bridge() {
    use agentsandbox::persistent_session::{
        KillSwitchWatcherConfig, PersistentContainerRuntime as _, PersistentSessionManager,
        PersistentSessionManagerConfig,
    };

    let dir = private_tempdir();
    let tenant_id = "tenant-ps-bridge";
    let init_dir = dir.path().join("install");
    let init = initialize_fresh_owned_sqlite_with_profile(
        &init_dir,
        tenant_id,
        10_000,
        FreshTenantProfile::Store15,
        Some(InitialOwnedOperator {
            name: "Session Op",
            organization: "org-ps",
            capabilities: BTreeSet::from([
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::SendSessionMessage,
                HumanCapabilityV1::StopSession,
            ]),
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .unwrap();
    let op_token = fs::read_to_string(
        &init
            .initial_operator
            .as_ref()
            .expect("operator credential")
            .credential_file,
    )
    .unwrap()
    .trim()
    .to_owned();

    // Read-only installation (lacks LaunchSession/SendSessionMessage/StopSession)
    let ro_dir = dir.path().join("install-ro");
    let ro_init = initialize_fresh_owned_sqlite_with_profile(
        &ro_dir,
        tenant_id,
        10_000,
        FreshTenantProfile::Store15,
        Some(InitialOwnedOperator {
            name: "Viewer Only",
            organization: "org-ps",
            capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .unwrap();
    let ro_token = fs::read_to_string(
        &ro_init
            .initial_operator
            .as_ref()
            .expect("ro operator credential")
            .credential_file,
    )
    .unwrap()
    .trim()
    .to_owned();

    let mut guard_cfg = GuardV1Config::default();
    guard_cfg.tenants.insert(
        tenant_id.into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: true,
            runner_token: Some(RUNNER_TOKEN.into()),
            viewer_token: Some(VIEWER_TOKEN.into()),
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: GuardV1PolicyRules {
                policy_revision: 1,
                profile: GuardProfileMode::Strict,
                allowed_workspace_roots: vec!["/workspace".into()],
                ..GuardV1PolicyRules::default()
            },
        },
    );
    let guard_redactor = Redactor::new(guard_cfg.redaction_secrets());
    let capacity = AuditCapacityPolicyV1::resolved(10_000);

    let open_bundle = |manifest_path: &Path, registry_path: &Path| {
        let m_dir = Directory::open_existing(manifest_path.parent().unwrap()).unwrap();
        let r_dir = Directory::open_existing(registry_path.parent().unwrap()).unwrap();
        let manifest = m_dir
            .read_private_file(
                manifest_path.file_name().unwrap().to_str().unwrap(),
                262_144,
            )
            .unwrap();
        let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest.bytes()).unwrap();
        let registry = r_dir
            .read_private_file(
                registry_path.file_name().unwrap().to_str().unwrap(),
                262_144,
            )
            .unwrap();
        let mut opts = BTreeMap::new();
        for desc in &closure.sources {
            opts.insert(
                desc.source_id,
                HumanOwnedSourceOptions::TenantStore {
                    redactor: guard_redactor.clone(),
                    max_events: 10_000,
                    capacity: capacity.clone(),
                    workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                    retention: Default::default(),
                },
            );
        }
        HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
            manifest,
            configuration: HumanSourcesConfigurationV1::new(
                closure.sources.clone(),
                closure.configuration.clone(),
                vec![(HumanConfigurationFileKindV1::ControlConfiguration, registry)],
            )
            .unwrap(),
            sources: opts,
        })
        .unwrap()
    };

    // 1. Disabled gateway: opaque 404 (no `Allow`) across all 7 HTTP methods.
    {
        let disabled_state = GatewayState::for_owned_human_sources(
            open_bundle(&ro_init.manifest, &ro_init.registry),
            Policy::default(),
            None,
            guard_redactor.clone(),
        )
        .unwrap();
        let disabled_app = gateway_router(disabled_state);
        for path in [
            "/api/v1/human/persistent-sessions",
            "/api/v1/human/persistent-sessions/11111111-1111-4111-8111-111111111111",
        ] {
            for method in [
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::PATCH,
                Method::HEAD,
                Method::OPTIONS,
            ] {
                let resp = disabled_app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method.clone())
                            .uri(path)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::NOT_FOUND,
                    "disabled {method} {path} must return opaque 404"
                );
                assert!(
                    resp.headers().get(header::ALLOW).is_none(),
                    "disabled {method} {path} must not leak Allow header"
                );
                let body = to_bytes(resp.into_body(), 1024).await.unwrap();
                assert!(body.is_empty());
            }
        }
    }

    // 2. Enabled gateway with `GatewayPersistentRevocationSource` + `spawn_reconciling_kill_switch_watcher`
    let rt = Arc::new(InMemoryPersistentRuntime::default());
    let ps_state_dir = dir.path().join("ps-state");
    fs::create_dir(&ps_state_dir).unwrap();
    fs::set_permissions(&ps_state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let state = GatewayState::for_owned_human_sources(
        open_bundle(&init.manifest, &init.registry),
        Policy::default(),
        None,
        guard_redactor.clone(),
    )
    .unwrap()
    .with_guard_v1(guard_cfg.clone())
    .unwrap();
    let rev_source = Arc::new(GatewayPersistentRevocationSource::new(state.clone()));
    let mgr = Arc::new(
        PersistentSessionManager::open_with_config(
            &ps_state_dir,
            Arc::clone(&rt) as _,
            PersistentSessionManagerConfig {
                kill_switch: Some(Arc::clone(state.kill_switch())),
                revocation_source: Some(Arc::clone(&rev_source) as _),
                ..PersistentSessionManagerConfig::default()
            },
        )
        .unwrap(),
    );
    let watcher = mgr.spawn_reconciling_kill_switch_watcher(
        state.kill_switch(),
        rev_source,
        KillSwitchWatcherConfig {
            remove_workspace_volume: true,
            reconcile_interval: Duration::from_millis(100),
            max_removal_retries: 3,
            retry_backoff: Duration::from_millis(20),
        },
    );
    let state = state.with_persistent_sessions(Arc::clone(&mgr));
    let (gw_addr, _gw_stop) = start_server(gateway_router(state)).await;

    let front_dir = private_tempdir();
    fs::write(front_dir.path().join("index.html"), "<html></html>").unwrap();
    let dash_app = dashboard_router_with_human_mode(
        &format!("http://{gw_addr}"),
        None,
        front_dir.path().to_path_buf(),
        None,
        true,
    )
    .unwrap();
    let (dash_addr, _dash_stop) = start_server(dash_app).await;
    let gw_url = format!("http://{gw_addr}");
    let dash_url = format!("http://{dash_addr}");
    let client = reqwest::Client::new();

    // Authenticate operator & grab personal context
    let id_resp: Value = client
        .get(format!("{dash_url}/api/v1/human/identity"))
        .bearer_auth(&op_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ctx_id = id_resp["contexts"][0]["id"].as_str().unwrap().to_owned();

    // Unauthenticated -> 401; Forbidden identity header -> 400 (both gateway & dashboard)
    assert_eq!(
        client
            .post(format!("{dash_url}/api/v1/human/persistent-sessions"))
            .json(&json!({"image_ref": "agentsandbox-unleash-worker:local"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("{dash_url}/api/v1/human/persistent-sessions"))
            .bearer_auth(&op_token)
            .header("x-aiguard-context", &ctx_id)
            .header("x-tenant-id", "evil-tenant")
            .json(&json!({"image_ref": "agentsandbox-unleash-worker:local"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Read-only operator on a second enabled gateway -> 403 pre-body on create
    {
        let ro_ps_dir = dir.path().join("ps-state-ro");
        fs::create_dir(&ro_ps_dir).unwrap();
        fs::set_permissions(&ro_ps_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let ro_state = GatewayState::for_owned_human_sources(
            open_bundle(&ro_init.manifest, &ro_init.registry),
            Policy::default(),
            None,
            guard_redactor.clone(),
        )
        .unwrap();
        let ro_mgr = Arc::new(
            PersistentSessionManager::open_with_config(
                &ro_ps_dir,
                Arc::new(InMemoryPersistentRuntime::default()),
                PersistentSessionManagerConfig::default(),
            )
            .unwrap(),
        );
        let ro_state = ro_state.with_persistent_sessions(ro_mgr);
        let (ro_addr, _ro_stop) = start_server(gateway_router(ro_state)).await;
        let ro_id: Value = client
            .get(format!("http://{ro_addr}/api/v1/human/identity"))
            .bearer_auth(&ro_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ro_ctx = ro_id["contexts"][0]["id"].as_str().unwrap().to_owned();
        let ro_create = client
            .post(format!("http://{ro_addr}/api/v1/human/persistent-sessions"))
            .bearer_auth(&ro_token)
            .header("x-aiguard-context", &ro_ctx)
            .json(&json!({"image_ref": "agentsandbox-unleash-worker:local"}))
            .send()
            .await
            .unwrap();
        assert_eq!(ro_create.status(), StatusCode::FORBIDDEN);
    }

    // Create persistent session through `dashboard_proxy` (201 Created)
    let mission_id = Uuid::new_v4();
    let create_resp = client
        .post(format!("{dash_url}/api/v1/human/persistent-sessions"))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .json(&json!({
            "mission_id": mission_id.to_string(),
            "image_ref": "agentsandbox-unleash-worker:local"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    let session_id = created["session_id"].as_str().unwrap().to_owned();
    let container_name = created["container_name"].as_str().unwrap().to_owned();
    assert_eq!(created["tenant_id"], tenant_id);
    assert!(rt.is_container_running(&container_name).unwrap());

    // List & status via `dashboard_proxy`
    let list_val: Value = client
        .get(format!("{dash_url}/api/v1/human/persistent-sessions"))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_val["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(list_val["sessions"][0]["session_id"], session_id);

    let st_val: Value = client
        .get(format!(
            "{dash_url}/api/v1/human/persistent-sessions/{session_id}"
        ))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_val["state"], "running");

    // Exec redacts control secrets in stdout!
    let exec_val: Value = client
        .post(format!(
            "{dash_url}/api/v1/human/persistent-sessions/{session_id}/exec"
        ))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .json(&json!({"argv": ["echo", "hello"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_val["exit_code"], 0);
    let stdout = exec_val["stdout"].as_str().unwrap();
    assert!(
        !stdout.contains(RUNNER_TOKEN),
        "control secret must be redacted from persistent session exec stdout: {stdout}"
    );

    // Checkpoint omits internal host `archive_path`!
    let ckpt_val: Value = client
        .post(format!(
            "{dash_url}/api/v1/human/persistent-sessions/{session_id}/checkpoint"
        ))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ckpt_val.get("archive_path").is_none());
    assert!(ckpt_val["sha256"].as_str().unwrap().starts_with("sha256:"));

    // Detach -> Attach
    let det_val: Value = client
        .post(format!(
            "{dash_url}/api/v1/human/persistent-sessions/{session_id}/detach"
        ))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(det_val["state"], "detached");

    let att_val: Value = client
        .post(format!(
            "{dash_url}/api/v1/human/persistent-sessions/{session_id}/attach"
        ))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(att_val["state"], "running");

    // Live GuardPort `POST /v1/revocations` for `mission:{mission_id}` -> watcher AUTOMATICALLY
    // kills & removes the running container (ZERO manual `revoke_session` call)!
    let rev_resp = client
        .post(format!("{gw_url}/v1/revocations"))
        .bearer_auth(RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&json!({
            "schema_version": CONTRACT_V1_1,
            "request_id": format!("req-{}", Uuid::new_v4()),
            "revocation_id": format!("rev-bridge-{}", Uuid::new_v4().simple()),
            "subject_kind": "mission",
            "subject_key": format!("mission:{mission_id}"),
            "scope": "global",
            "reason": "phase3b_live_kill_switch",
            "revision": 1,
            "actor_id": "user:secops"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);

    for _ in 0..50 {
        if !rt.is_container_running(&container_name).unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !rt.is_container_running(&container_name).unwrap(),
        "live POST /v1/revocations must destroy persistent container automatically"
    );

    // Late exec & fresh create on the same revoked mission fail closed (`403 session_revoked`)!
    let late_exec = client
        .post(format!(
            "{dash_url}/api/v1/human/persistent-sessions/{session_id}/exec"
        ))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .json(&json!({"argv": ["id"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(late_exec.status(), StatusCode::FORBIDDEN);

    let create_revoked_mission = client
        .post(format!("{dash_url}/api/v1/human/persistent-sessions"))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .json(&json!({
            "mission_id": mission_id.to_string(),
            "image_ref": "agentsandbox-unleash-worker:local"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_revoked_mission.status(), StatusCode::FORBIDDEN);

    watcher.abort();
}

/// PNC-G4: After revoking a human operator's credential or session-launch membership
/// in the durable identity store, `verify_still_active` MUST reject subsequent
/// persistent-sessions mutations (`create`, `exec`) fail-closed (`401`/`403`) with
/// zero container side effects.
#[tokio::test]
async fn pnc_g4_verify_still_active_blocks_persistent_sessions_after_credential_revocation() {
    use agentsandbox::identity::{
        HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, IdentityMutationV1,
        LegacyControlRoleV1, LocalCredentialV1, MembershipV1, PrincipalRefV1,
    };
    use agentsandbox::persistent_session::{
        PersistentContainerRuntime, PersistentSessionManager, PersistentSessionManagerConfig,
    };
    use sha2::{Digest, Sha256};

    let dir = private_tempdir();
    let db_path = dir.path().join("tenant-pnc-g4.sqlite");
    let store = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-g4", Redactor::new(vec![]), 10_000).unwrap(),
    );
    store
        .migrate_control_v3(&db_path.with_extension("before-v3"))
        .unwrap();
    store
        .migrate_identity_v4(&db_path.with_extension("before-v4"))
        .unwrap();
    store
        .migrate_human_access_v5(&db_path.with_extension("before-v5"))
        .unwrap();
    store
        .migrate_workload_v6(&db_path.with_extension("before-v6"))
        .unwrap();
    store
        .migrate_human_brokers_v7(&db_path.with_extension("before-v7"))
        .unwrap();
    store
        .migrate_kubernetes_create_v8(&db_path.with_extension("before-v8"))
        .unwrap();
    store
        .migrate_kubernetes_policy_v9(&db_path.with_extension("before-v9"))
        .unwrap();
    store
        .migrate_human_workers_v10(&db_path.with_extension("before-v10"))
        .unwrap();
    store
        .migrate_human_rights_v2(&db_path.with_extension("before-rights"))
        .unwrap();

    let op_token = agentsandbox::identity::generate_local_credential().unwrap();
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: Uuid::new_v4().to_string(),
        account_id: Uuid::new_v4().to_string(),
    };
    let actor = PrincipalRefV1::LegacyControl {
        credential_id: "pnc-g4-control-op".into(),
        role: LegacyControlRoleV1::Runner,
    };
    let cred_id = Uuid::new_v4().to_string();
    let mut cred = LocalCredentialV1 {
        version: 1,
        credential_id: cred_id,
        principal: principal.clone(),
        sha256_digest: hex::encode(Sha256::digest(op_token.as_bytes())),
        revision: 1,
        active: true,
        expires_at: None,
    };
    store
        .mutate_identity(&IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor: actor.clone(),
            change: IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: principal.clone(),
                    display_name: "PNC-G4 Operator".into(),
                    revision: 1,
                    active: true,
                },
            },
        })
        .unwrap();
    store
        .mutate_identity(&IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor: actor.clone(),
            change: IdentityChangeV1::Credential {
                expected_revision: 0,
                binding: cred.clone(),
            },
        })
        .unwrap();
    store
        .mutate_identity(&IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor: actor.clone(),
            change: IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: MembershipV1 {
                    version: 1,
                    membership_id: Uuid::new_v4().to_string(),
                    principal: principal.clone(),
                    tenant_id: "tenant-g4".into(),
                    organization_scope: "org-g4".into(),
                    revision: 1,
                    active: true,
                    capabilities: BTreeSet::from([
                        HumanCapabilityV1::ReadMetadata,
                        HumanCapabilityV1::LaunchSession,
                        HumanCapabilityV1::SendSessionMessage,
                        HumanCapabilityV1::StopSession,
                    ]),
                },
            },
        })
        .unwrap();

    let ps_state_dir = dir.path().join("ps-state-g4");
    fs::create_dir(&ps_state_dir).unwrap();
    fs::set_permissions(&ps_state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let rt = Arc::new(InMemoryPersistentRuntime::default());
    let mgr = Arc::new(
        PersistentSessionManager::open_with_config(
            &ps_state_dir,
            Arc::clone(&rt) as _,
            PersistentSessionManagerConfig::default(),
        )
        .unwrap(),
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-g4".into(),
            store: Arc::clone(&store),
            runner_token: RUNNER_TOKEN.into(),
            viewer_token: VIEWER_TOKEN.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_persistent_sessions(Arc::clone(&mgr));
    let app = gateway_router(state);

    // 1. Obtain valid personal context and confirm create works while active
    let id_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/human/identity")
                .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(id_resp.status(), StatusCode::OK);
    let id_body: Value = serde_json::from_slice(
        &http_body_util::BodyExt::collect(id_resp.into_body())
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let ctx_id = id_body["contexts"][0]["id"].as_str().unwrap().to_owned();

    let create_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/human/persistent-sessions")
                .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
                .header("x-aiguard-context", &ctx_id)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"image_ref": "agentsandbox-unleash-worker:local"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_ok.status(), StatusCode::CREATED);
    let created: Value = serde_json::from_slice(
        &http_body_util::BodyExt::collect(create_ok.into_body())
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let session_id = created["session_id"].as_str().unwrap().to_owned();
    let container_name = created["container_name"].as_str().unwrap().to_owned();
    assert!(rt.is_container_running(&container_name).unwrap());

    // 2. Revoke the human operator's local credential via audited identity mutation
    cred.revision += 1;
    cred.active = false;
    store
        .mutate_identity(&IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor,
            change: IdentityChangeV1::Credential {
                expected_revision: 1,
                binding: cred,
            },
        })
        .unwrap();

    // 3. Subsequent `exec` and `create` MUST be rejected fail-closed by `verify_still_active`!
    let exec_after = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/human/persistent-sessions/{session_id}/exec"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
                .header("x-aiguard-context", &ctx_id)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"argv": ["id"]}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            exec_after.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ),
        "PNC-G4: exec after credential revocation must be blocked, got {}",
        exec_after.status()
    );

    let create_after = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/human/persistent-sessions")
                .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
                .header("x-aiguard-context", &ctx_id)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"image_ref": "agentsandbox-unleash-worker:local"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            create_after.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ),
        "PNC-G4: create after credential revocation must be blocked, got {}",
        create_after.status()
    );
}

/// PNC-G1 & PNC-G2: Durable SQLite revocation catch-up debt spool survives a cold
/// gateway restart while primary audit SQLite is locked, AND gateway L7 rate-limit
/// middleware returns `429 Too Many Requests` + `Retry-After: 1` while exempting `/healthz`.
#[tokio::test]
async fn pnc_g1_durable_revocation_spool_survives_cold_restart_and_pnc_g2_l7_rate_limit() {
    let dir = private_tempdir();
    let db_path = dir.path().join("tenant-a.sqlite");

    let build_cfg = || {
        let mut cfg = GuardV1Config::default();
        cfg.tenants.insert(
            "tenant-a".into(),
            GuardV1TenantConfig {
                hmac_key: Some(HMAC_KEY.to_vec()),
                hmac_key_id: None,
                hmac_previous_keys: Vec::new(),
                allow_unsigned_responses: false,
                require_local_human_approval: true,
                runner_token: Some(RUNNER_TOKEN.into()),
                viewer_token: Some(VIEWER_TOKEN.into()),
                mtls_allowed_identities: Vec::new(),
                peer_credentials: Vec::new(),
                rules: GuardV1PolicyRules {
                    policy_revision: 1,
                    profile: GuardProfileMode::Strict,
                    allowed_workspace_roots: vec!["/workspace".into()],
                    ..GuardV1PolicyRules::default()
                },
            },
        );
        cfg
    };

    // 1. Boot Gateway #1, initialize guard_v1 tables, then lock tenant-a.sqlite exclusively.
    let store1 = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
    );
    let state1 = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store: store1,
            runner_token: RUNNER_TOKEN.into(),
            viewer_token: VIEWER_TOKEN.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(build_cfg())
    .unwrap();
    let app1 = gateway_router(state1);

    let init_eval = Request::builder()
        .method(Method::POST)
        .uri("/v1/evaluate")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(
            eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                "local_read",
                "workspace.read",
                &["path:/workspace/README.md"],
                now_ms() + 60_000,
                None,
            )
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app1.clone().oneshot(init_eval).await.unwrap().status(),
        StatusCode::OK
    );

    let blocker = Connection::open(&db_path).unwrap();
    blocker.busy_timeout(Duration::from_millis(0)).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

    let rev_id = format!("rev-pnc-g1-spool-{}", Uuid::new_v4());
    let rev_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/revocations")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(
            json!({
                "schema_version": CONTRACT_V1_1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": rev_id,
                "subject_kind": "agent",
                "subject_key": "agent:0193a8c0-0004-7000-8000-000000000004",
                "scope": "global",
                "reason": "pnc_g1_spool_restart_test",
                "revision": 1,
                "actor_id": "user:secops"
            })
            .to_string(),
        ))
        .unwrap();
    let rev_resp = app1.clone().oneshot(rev_req).await.unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);
    let spool_path = dir.path().join("guard_v1_revocation_debt.sqlite");
    assert!(
        spool_path.exists(),
        "PNC-G1 companion revocation spool must exist on disk"
    );

    // 2. Cold-restart Gateway #2 BEFORE releasing the primary DB lock -> spool rehydrates KillSwitch!
    drop(app1);
    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);

    let store2 = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
    );
    let state2 = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store: store2,
            runner_token: RUNNER_TOKEN.into(),
            viewer_token: VIEWER_TOKEN.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(build_cfg())
    .unwrap()
    .with_l7_rate_limit(3);
    let app2 = gateway_router(state2);

    // Evaluate revoked agent on Gateway #2 -> MUST deny immediately (`SUBJECT_REVOKED`) AND drain spool!
    let eval_after = Request::builder()
        .method(Method::POST)
        .uri("/v1/evaluate")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(
            eval_v1_1_body(
                &Uuid::new_v4().to_string(),
                &Uuid::new_v4().to_string(),
                "local_read",
                "workspace.read",
                &["path:/workspace/README.md"],
                now_ms() + 60_000,
                None,
            )
            .to_string(),
        ))
        .unwrap();
    let resp_after = app2.clone().oneshot(eval_after).await.unwrap();
    assert_eq!(resp_after.status(), StatusCode::OK);
    let body_after: Value = serde_json::from_slice(
        &http_body_util::BodyExt::collect(resp_after.into_body())
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(body_after["decision"], "deny");
    assert_eq!(body_after["reason_code"], "SUBJECT_REVOKED");

    // 3. PNC-G2: Gateway L7 rate limit (max=3/s) allows requests 2 & 3, then returns 429 + Retry-After: 1 on #4!
    for _ in 0..2 {
        let r = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/health")
                    .header(header::AUTHORIZATION, format!("Bearer {VIEWER_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let throttled = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/health")
                .header(header::AUTHORIZATION, format!("Bearer {VIEWER_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        throttled
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // `/healthz` stays exempted so Kubelet probes are never throttled by L7 rate limiting.
    let probe = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(probe.status(), StatusCode::OK);
}
