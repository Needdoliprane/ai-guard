//! Wave 2 integration & security regression suite:
//! - Adaptive deployment modes (`/api/v1/status`, `/api/v1/gateway/status`, `/api/v1/human/capabilities`)
//! - Dry-run policy & action simulator (`POST /api/v1/human/policy/simulate`)
//! - Opt-in safe AI policy explanation & fix proposal (`POST /api/v1/human/policy/explain`)
//!   including Zero-Secret refusal, server-side SSRF revalidation on AI proposals,
//!   zero silent auto-apply, and offline deterministic fallback.
//! - Red-Team regressions RT-01, RT-02, RT-03, RT-04.

#![cfg(unix)]

use agentsandbox::{
    api::{
        GatewayState,
        ai_assistant::{AiAssistantClient, AiAssistantConfig},
        dashboard_router_with_options, gateway_router,
    },
    audit::{AuditCapacityPolicyV1, FreshTenantProfile, WorkloadAuditPolicyV1},
    build_identity::DeploymentMode,
    control::{
        Source16EgressLimitsV1,
        egress_policy::{
            EgressPolicyExpectedScopeV1, EgressPolicyInputV1, EgressPolicySelectorV1,
            EgressReplacePolicyRequestV1,
        },
    },
    control_fs::Directory,
    egress::{Authority, EgressTransport, PolicyLimits},
    guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope},
    human_authority::{
        HumanAuthorityClosureV1, HumanConfigurationFileKindV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    identity::HumanCapabilityV1,
    jev::JevTrust,
    operations::{InitialOwnedOperator, initialize_fresh_owned_sqlite_with_profile},
    policy::Policy,
    redaction::Redactor,
};
use axum::{
    Json, Router,
    http::{Method, StatusCode},
    routing::post,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use tokio::sync::oneshot;
use uuid::Uuid;

fn private_tempdir() -> TempDir {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = TempDir::new_in(base).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn now_ms_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn start_server(app: Router) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    (addr, tx)
}

fn open_bundle_with_limits(
    manifest: &Path,
    registry: &Path,
    redactor: &Redactor,
) -> (HumanOwnedStartupBundle, String) {
    let manifest_dir = Directory::open_existing(manifest.parent().unwrap()).unwrap();
    let registry_dir = Directory::open_existing(registry.parent().unwrap()).unwrap();
    let manifest_file = manifest_dir
        .read_private_file(manifest.file_name().unwrap().to_str().unwrap(), 262_144)
        .unwrap();
    let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest_file.bytes()).unwrap();
    let registry_file = registry_dir
        .read_private_file(registry.file_name().unwrap().to_str().unwrap(), 262_144)
        .unwrap();
    let capacity = AuditCapacityPolicyV1::resolved(10_000);
    let limits: Source16EgressLimitsV1 =
        serde_json::from_value(json!({ "max_open_flows": 8, "max_retained_flows": 32 })).unwrap();
    let mut source_opts = BTreeMap::new();
    let mut egress_limits = BTreeMap::new();
    for desc in &closure.sources {
        source_opts.insert(
            desc.source_id,
            HumanOwnedSourceOptions::TenantStore {
                redactor: redactor.clone(),
                max_events: 10_000,
                capacity: capacity.clone(),
                workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                retention: Default::default(),
            },
        );
        egress_limits.insert(desc.source_id, limits);
    }
    let namespace_uuid = closure.installation_id.to_string();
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
    (bundle, namespace_uuid)
}

struct TestStack {
    _dir: TempDir,
    _gw_stop: oneshot::Sender<()>,
    _dash_stop: oneshot::Sender<()>,
    gw_url: String,
    dash_url: String,
    admin_token: String,
    admin_ctx: String,
    personal_ctx: String,
    tenant_id: String,
    state: GatewayState,
}

async fn boot_stack(
    deployment_mode: Option<DeploymentMode>,
    ai_assistant: Option<AiAssistantClient>,
    persistent_sessions_dash: bool,
) -> TestStack {
    let dir = private_tempdir();
    let tenant_id = "tenant-wave2".to_owned();
    let limits: Source16EgressLimitsV1 =
        serde_json::from_value(json!({ "max_open_flows": 8, "max_retained_flows": 32 })).unwrap();
    let init = initialize_fresh_owned_sqlite_with_profile(
        &dir.path().join("installation"),
        &tenant_id,
        10_000,
        FreshTenantProfile::Store16(limits),
        Some(InitialOwnedOperator {
            name: "Alice Admin",
            organization: "org-wave2",
            capabilities: HumanCapabilityV1::ALL.into_iter().collect::<BTreeSet<_>>(),
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .expect("init owned store15");
    let admin_token = fs::read_to_string(
        &init
            .initial_operator
            .as_ref()
            .expect("initial operator")
            .credential_file,
    )
    .unwrap()
    .trim()
    .to_owned();

    let mut redactor = Redactor::new(vec!["super-secret-gateway-literal-987654321".into()]);
    if let Some(client) = &ai_assistant {
        redactor = redactor.union(&Redactor::new(client.redaction_secrets()));
    }
    let (bundle, _namespace_uuid) =
        open_bundle_with_limits(&init.manifest, &init.registry, &redactor);
    let mut state =
        GatewayState::for_owned_human_sources(bundle, Policy::default(), None, redactor)
            .unwrap()
            .with_worker_images(vec!["registry.internal/custom-worker:1.2".into()]);
    if let Some(mode) = deployment_mode {
        state = state.with_deployment_mode(mode);
    }
    if let Some(client) = ai_assistant {
        state = state.with_ai_assistant(client).unwrap();
    }
    let gw_state = state.clone();
    let (gw_addr, gw_stop) = start_server(gateway_router(state)).await;
    let front_dir = dir.path().join("front");
    fs::create_dir(&front_dir).unwrap();
    fs::write(front_dir.join("index.html"), "<html></html>").unwrap();
    let dash_mode = deployment_mode.unwrap_or(DeploymentMode::LocalCompose);
    let dash_router = dashboard_router_with_options(
        &format!("http://{gw_addr}"),
        None,
        front_dir,
        None,
        true,
        dash_mode,
        persistent_sessions_dash,
    )
    .unwrap();
    let (dash_addr, dash_stop) = start_server(dash_router).await;
    let gw_url = format!("http://{gw_addr}");
    let dash_url = format!("http://{dash_addr}");

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let id_body: Value = http
        .get(format!("{dash_url}/api/v1/human/identity"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let contexts = id_body["contexts"].as_array().unwrap();
    let admin_ctx = contexts
        .iter()
        .find(|c| c["mode"] == "administration")
        .expect("admin context")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let personal_ctx = contexts
        .iter()
        .find(|c| c["mode"] == "personal")
        .expect("personal context")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    TestStack {
        _dir: dir,
        _gw_stop: gw_stop,
        _dash_stop: dash_stop,
        gw_url,
        dash_url,
        admin_token,
        admin_ctx,
        personal_ctx,
        tenant_id,
        state: gw_state,
    }
}

#[tokio::test]
async fn wave2_capabilities_status_modes_and_rbac_scoping() {
    let stack = boot_stack(None, None, false).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. /api/v1/status & /api/v1/gateway/status preserve all 5 fields + deployment_mode
    for url in [
        format!("{}/api/v1/status", stack.gw_url),
        format!("{}/api/v1/status", stack.dash_url),
        format!("{}/api/v1/gateway/status", stack.dash_url),
    ] {
        let status: Value = http
            .get(&url)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["schema_version"], 1);
        assert_eq!(status["product"], "ai-guard");
        assert_eq!(status["deployment_mode"], "local_compose");
        assert!(status["build"].is_object());
    }

    // 2. Unauthenticated -> 401; missing context -> 403; forbidden header -> 400; query -> 400
    assert_eq!(
        http.get(format!("{}/api/v1/human/capabilities", stack.dash_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.get(format!("{}/api/v1/human/capabilities", stack.dash_url))
            .bearer_auth(&stack.admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.get(format!("{}/api/v1/human/capabilities", stack.dash_url))
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .header("x-tenant-id", "other-tenant")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        http.get(format!(
            "{}/api/v1/human/capabilities?tenant_id=evil",
            stack.dash_url
        ))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::BAD_REQUEST
    );

    // 3. Admin context capabilities
    let admin_caps: Value = http
        .get(format!("{}/api/v1/human/capabilities", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_caps["version"], 1);
    assert_eq!(admin_caps["deployment_mode"], "local_compose");
    assert_eq!(admin_caps["caller_role"], "admin");
    assert_eq!(admin_caps["features"]["guard_v1_enabled"], false);
    assert_eq!(admin_caps["features"]["aifm_mode2_enabled"], false);
    assert_eq!(admin_caps["features"]["persistent_sessions_enabled"], false);
    assert_eq!(admin_caps["features"]["multi_tenant_enabled"], false);
    assert_eq!(admin_caps["features"]["kubernetes_enabled"], false);
    assert_eq!(admin_caps["features"]["ai_assistant_enabled"], false);
    assert!(admin_caps["features"]["ai_assistant_provider_label"].is_null());
    assert_eq!(
        admin_caps["catalog"]["security_presets"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(
        admin_caps["catalog"]["worker_images"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["image"] == "registry.internal/custom-worker:1.2"
                && i["source"] == "configured")
    );
    assert!(
        admin_caps["catalog"]["action_kinds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["id"] == "network_connect"
                && k["aliases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a == "network_egress")),
        "DEFECT-B5: catalog primary id must be network_connect with network_egress alias"
    );
    assert_eq!(
        admin_caps["catalog"]["tenants"].as_array().unwrap().len(),
        1
    );
    assert_eq!(admin_caps["catalog"]["tenants"][0]["id"], stack.tenant_id);
    assert_eq!(admin_caps["catalog"]["roles"].as_array().unwrap().len(), 2);
    assert!(admin_caps["read_receipt"]["audit_event_id"].is_string());

    // 4. Personal (user) context strictly hides admin role
    let user_caps: Value = http
        .get(format!("{}/api/v1/human/capabilities", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.personal_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(user_caps["caller_role"], "user");
    let user_roles = user_caps["catalog"]["roles"].as_array().unwrap();
    assert_eq!(user_roles.len(), 1);
    assert_eq!(user_roles[0]["id"], "user");

    // 5. Explicit kubernetes deployment mode propagates to /status & /capabilities
    let k8s_stack = boot_stack(Some(DeploymentMode::Kubernetes), None, false).await;
    let k8s_status: Value = http
        .get(format!("{}/api/v1/gateway/status", k8s_stack.dash_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(k8s_status["deployment_mode"], "kubernetes");
}

#[tokio::test]
async fn wave2_policy_simulator_actions_egress_preview_ssrf_and_kill_switch() {
    let stack = boot_stack(None, None, false).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let sim_url = format!("{}/api/v1/human/policy/simulate", stack.dash_url);

    // Pre-body auth (401), missing context (403), forbidden header (400), unknown field (400),
    // duplicate JSON key (400), >64 KiB body (413), secret in target (400 secret_rejected).
    assert_eq!(
        http.post(&sim_url)
            .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/a"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/a"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .header("x-tenant-id", "evil")
            .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/a"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        http.post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/a","extra_field":true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        http.post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .header("content-type", "application/json")
            .body(r#"{"version":1,"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/a"}"#)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let oversized = format!(
        r#"{{"version":1,"kind":"action","action_kind":"file_read","target":"{}"}}"#,
        "a".repeat(70_000)
    );
    assert_eq!(
        http.post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .header("content-type", "application/json")
            .body(oversized)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let secret_sim = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "kind": "action",
            "action_kind": "shell_exec",
            "target": "curl -H 'Authorization: Bearer sk-live-secret1234567890abcdef'"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(secret_sim.status(), StatusCode::BAD_REQUEST);
    let secret_err: Value = secret_sim.json().await.unwrap();
    assert_eq!(secret_err["error"]["code"], "secret_rejected");

    // Action simulations: allow, deny secret path, deny executable, deny SSRF (IPv4 & IPv6 NAT64)
    let file_ok: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/README.md"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(file_ok["verdict"], "allow");
    assert_eq!(file_ok["dry_run"], true);

    let env_deny: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"secret_access","target":"/workspace/.env"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(env_deny["verdict"], "deny");

    let sudo_deny: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"shell_exec","target":"sudo rm -rf /"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sudo_deny["verdict"], "deny");
    assert_eq!(sudo_deny["reason_code"], "POLICY_DENY_EXECUTABLE");

    for ssrf_target in [
        "169.254.169.254:80",
        "64:ff9b::169.254.169.254:443",
        "::ffff:127.0.0.1:443",
        "metadata.google.internal:80",
    ] {
        let resp: Value = http
            .post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .json(&json!({
                "version": 1,
                "kind": "action",
                "action_kind": "network_connect",
                "target": ssrf_target
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            resp["verdict"], "deny",
            "SSRF target {ssrf_target} must be denied"
        );
        assert_eq!(resp["reason_code"], "SSRF_DENIED");
    }

    // Before tenant egress policy exists, api.github.com:443 is denied by default
    let gh_before: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"network_connect","target":"api.github.com:443"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gh_before["verdict"], "deny");
    assert_eq!(gh_before["reason_code"], "TENANT_EGRESS_POLICY_INACTIVE");

    // Egress policy preview: catch SSRF, wildcard, URL, duplicate, port 0
    let dirty_preview: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "kind": "egress_policy_preview",
            "selector": "tenant",
            "ttl_hours": 24,
            "destinations": [
                { "host": "api.github.com", "port": 443, "protocol": "https" },
                { "host": "API.GITHUB.COM", "port": 443, "protocol": "https" },
                { "host": "169.254.169.254", "port": 80, "protocol": "http" },
                { "host": "64:ff9b::10.0.0.1", "port": 443, "protocol": "https" },
                { "host": "*.github.com", "port": 443, "protocol": "https" },
                { "host": "https://crates.io/api", "port": 443, "protocol": "https" },
                { "host": "pypi.org", "port": 0, "protocol": "https" }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dirty_preview["valid"], false);
    assert_eq!(dirty_preview["verdict"], "deny");
    let codes: Vec<&str> = dirty_preview["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["code"].as_str())
        .collect();
    assert!(codes.contains(&"DUPLICATE_DESTINATION"));
    assert!(codes.contains(&"SSRF_FORBIDDEN_HOST"));
    assert!(codes.contains(&"WILDCARD_FORBIDDEN"));
    assert!(codes.contains(&"INVALID_HOST"));
    assert!(codes.contains(&"INVALID_PORT"));

    // Personal (non-admin) context is forbidden from previewing tenant policy
    assert_eq!(
        http.post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.personal_ctx)
            .json(&json!({
                "version": 1,
                "kind": "egress_policy_preview",
                "selector": "tenant",
                "ttl_hours": 24,
                "destinations": []
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Activate a real tenant egress policy allowing api.github.com:443
    let inspect_resp: Value = http
        .post(format!("{}/api/v1/egress/policies/inspect", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({ "version": 1, "selector": { "kind": "tenant" } }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let control_ns = inspect_resp["scope"]["control_namespace_uuid"]
        .as_str()
        .expect("control_namespace_uuid")
        .to_owned();
    let now = now_ms_u64();
    let policy_input = EgressPolicyInputV1::new(
        now.saturating_sub(1_000),
        now + 3_600_000,
        &[Authority::new("api.github.com", 443, EgressTransport::ConnectTcpOpaque).unwrap()],
        PolicyLimits::default(),
    )
    .unwrap();
    let replace_req = EgressReplacePolicyRequestV1::new(
        Uuid::new_v4(),
        EgressPolicyExpectedScopeV1::new(&stack.tenant_id, &control_ns).unwrap(),
        EgressPolicySelectorV1::Tenant,
        0,
        0,
        policy_input,
        None,
    )
    .unwrap();
    let replace_resp = http
        .post(format!("{}/api/v1/egress/policies/replace", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .header("content-type", "application/json")
        .body(replace_req.canonical_bytes().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(replace_resp.status(), StatusCode::OK);

    // Re-simulate api.github.com:443 -> now ALLOWED! evil.example.com:443 -> still DENIED!
    let gh_after: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"network_connect","target":"api.github.com:443"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gh_after["verdict"], "allow");
    assert_eq!(gh_after["reason_code"], "EGRESS_POLICY_ALLOW");

    let evil_after: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"network_connect","target":"evil.example.com:443"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(evil_after["verdict"], "deny");
    assert_eq!(
        evil_after["reason_code"],
        "DESTINATION_NOT_ALLOWED_BY_TENANT"
    );

    // Session egress preview exceeding active tenant ceiling -> EXCEEDS_TENANT_CEILING
    let session_preview: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "kind": "egress_policy_preview",
            "selector": "session",
            "session_id": Uuid::new_v4().to_string(),
            "ttl_hours": 1,
            "destinations": [
                { "host": "api.github.com", "port": 443, "protocol": "https" },
                { "host": "crates.io", "port": 443, "protocol": "https" }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(session_preview["valid"], false);
    assert!(
        session_preview["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["code"] == "EXCEEDS_TENANT_CEILING")
    );

    // DEFECT-B3: Non-admin (personal_ctx) cannot probe arbitrary subject_key kill-switches (403)
    // and never observes privileged kill-switch reasons on tenant emergency stops.
    stack.state.kill_switch().activate(KillSwitchRecord {
        revocation_id: "rev-wave2-subject-secret".into(),
        scope: KillSwitchScope::Subject {
            tenant_id: stack.tenant_id.clone(),
            subject_kind: "agent".into(),
            subject_key: "agent:other-secret-worker".into(),
        },
        reason: "secret-incident-subject-99".into(),
        actor_id: "operator".into(),
        revoked_at_ms: now as i64,
    });
    assert_eq!(
        http.post(&sim_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.personal_ctx)
            .json(&json!({
                "version": 1,
                "kind": "action",
                "action_kind": "file_read",
                "target": "/workspace/README.md",
                "subject_key": "agent:other-secret-worker"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // Non-admin simulating own action without subject_key is unaffected by other subject's revocation
    let personal_unaffected: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.personal_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/README.md"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(personal_unaffected["verdict"], "allow");
    assert!(
        !personal_unaffected
            .to_string()
            .contains("secret-incident-subject-99")
    );

    // Activate live kill-switch on tenant -> even local file_read is immediately DENIED
    stack.state.kill_switch().activate(KillSwitchRecord {
        revocation_id: "rev-wave2-test".into(),
        scope: KillSwitchScope::Tenant {
            tenant_id: stack.tenant_id.clone(),
        },
        reason: "emergency stop secret ticket 777".into(),
        actor_id: "operator".into(),
        revoked_at_ms: now as i64,
    });
    let ks_deny: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/README.md"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ks_deny["verdict"], "deny");
    assert_eq!(ks_deny["reason_code"], "KILL_SWITCH_ACTIVE");
    assert!(
        ks_deny["summary_en"]
            .as_str()
            .unwrap()
            .contains("emergency stop secret ticket 777")
    );

    // Non-admin still gets KILL_SWITCH_ACTIVE deny on tenant stop, WITHOUT privileged reason leak!
    let personal_ks_deny: Value = http
        .post(&sim_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.personal_ctx)
        .json(&json!({"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/README.md"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(personal_ks_deny["verdict"], "deny");
    assert_eq!(personal_ks_deny["reason_code"], "KILL_SWITCH_ACTIVE");
    assert!(
        !personal_ks_deny
            .to_string()
            .contains("emergency stop secret ticket 777"),
        "non-admin simulate must never leak privileged kill-switch reason"
    );
}

#[tokio::test]
async fn wave2_policy_explain_zero_secret_deterministic_fallback_and_ai_revalidation() {
    // Part A: Offline deterministic fallback (no AI assistant configured)
    let stack = boot_stack(None, None, false).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let explain_url = format!("{}/api/v1/human/policy/explain", stack.dash_url);

    // Zero-secret strict refusal on multiple secret patterns
    for secret_payload in [
        json!({"version":1,"mode":"general_error","error_message":"token sk-live-secret1234567890abcdef failed"}),
        json!({"version":1,"mode":"general_error","error_message":"ghp_1234567890abcdef123456"}),
        json!({"version":1,"mode":"general_error","error_message":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}),
        json!({"version":1,"mode":"action_denial","target":"https://alice:hunter2@api.github.com/repos"}),
        json!({"version":1,"mode":"general_error","error_message":"super-secret-gateway-literal-987654321"}),
    ] {
        let resp = http
            .post(&explain_url)
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .json(&secret_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "secret_rejected");
    }

    // Deterministic cleanup of dirty egress draft
    let det_resp: Value = http
        .post(&explain_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "locale": "fr",
            "mode": "egress_policy",
            "selector": "tenant",
            "ttl_hours": 24,
            "destinations": [
                { "host": "https://api.github.com/v3", "port": 443, "protocol": "https" },
                { "host": "169.254.169.254", "port": 80, "protocol": "http" },
                { "host": "*.crates.io", "port": 443, "protocol": "https" }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(det_resp["source"], "deterministic_analyzer");
    assert!(det_resp["provider_label"].is_null());
    assert_eq!(det_resp["auto_applied"], false);
    assert_eq!(det_resp["server_validation"]["valid"], true);
    let proposed = det_resp["proposed_destinations"].as_array().unwrap();
    assert_eq!(proposed.len(), 1);
    assert_eq!(proposed[0]["host"], "api.github.com");
    assert_eq!(proposed[0]["port"], 443);

    // Non-admin RBAC boundary on explain: tenant egress preview refused with 403,
    // and action_denial never leaks active tenant allowlist entries to personal (non-admin) callers.
    let user_tenant_explain = http
        .post(&explain_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.personal_ctx)
        .json(&json!({
            "version": 1,
            "mode": "egress_policy",
            "selector": "tenant",
            "destinations": [{ "host": "api.github.com", "port": 443, "protocol": "https" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(user_tenant_explain.status(), StatusCode::FORBIDDEN);

    let now_explain = now_ms_u64();
    let inspect_explain: Value = http
        .post(format!("{}/api/v1/egress/policies/inspect", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({"version": 1, "selector": {"kind": "tenant"}}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let explain_ns = inspect_explain["scope"]["control_namespace_uuid"]
        .as_str()
        .expect("control_namespace_uuid")
        .to_owned();
    let explain_policy_input = EgressPolicyInputV1::new(
        now_explain.saturating_sub(1_000),
        now_explain + 3_600_000,
        &[Authority::new(
            "secret-partner.example.org",
            443,
            EgressTransport::ConnectTcpOpaque,
        )
        .unwrap()],
        PolicyLimits::default(),
    )
    .unwrap();
    let explain_policy_req = EgressReplacePolicyRequestV1::new(
        Uuid::new_v4(),
        EgressPolicyExpectedScopeV1::new(&stack.tenant_id, &explain_ns).unwrap(),
        EgressPolicySelectorV1::Tenant,
        0,
        0,
        explain_policy_input,
        None,
    )
    .unwrap();
    http.post(format!("{}/api/v1/egress/policies/replace", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .header("content-type", "application/json")
        .body(explain_policy_req.canonical_bytes().unwrap())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let user_denial_explain: Value = http
        .post(&explain_url)
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.personal_ctx)
        .json(&json!({
            "version": 1,
            "mode": "action_denial",
            "error_code": "DESTINATION_NOT_ALLOWED_BY_TENANT",
            "action_kind": "network_egress",
            "target": "docs.rs:443"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_proposed = user_denial_explain["proposed_destinations"]
        .as_array()
        .unwrap();
    assert_eq!(user_proposed.len(), 1);
    assert_eq!(user_proposed[0]["host"], "docs.rs");
    assert!(
        !user_denial_explain
            .to_string()
            .contains("secret-partner.example.org"),
        "non-admin explain must never leak active tenant allowlist hosts"
    );

    // Part B: Configured local mock AI assistant returning a HALLUCINATED SSRF host,
    // a clean proposal, and an HTTP 500 failure (verifying honest deterministic fallback).
    let ai_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&ai_hits);
    let mock_ai = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(req): Json<Value>| {
            let hits = Arc::clone(&hits_clone);
            async move {
                let n = hits.fetch_add(1, Ordering::SeqCst);
                let serialized = req.to_string();
                assert!(!serialized.contains("super-secret-gateway-literal"));
                assert!(!serialized.contains("ai-assistant-api-key-99999"));
                if n >= 2 {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": "upstream model overloaded"})),
                    );
                }
                let content = if n == 0 {
                    // Hallucinated unsafe proposal with metadata IP, wildcard, raw port 0 / empty host / bad protocol / bad TTL (DEFECT-B2)
                    json!({
                        "explanation_fr": "Explication IA locale.",
                        "explanation_en": "Local AI explanation.",
                        "proposed_destinations": [
                            {"host": "169.254.169.254", "port": 80, "protocol": "http"},
                            {"host": "*.github.com", "port": 443, "protocol": "https"},
                            {"host": "", "port": 0, "protocol": "ftp"}
                        ],
                        "recommended_ttl_hours": 0
                    })
                    .to_string()
                } else {
                    // Clean safe proposal replacing api.github.com with CRATES.IO using raw connect_tcp_opaque (DEFECT-B1 & B2)
                    json!({
                        "explanation_fr": "Remplacez par crates.io uniquement.",
                        "explanation_en": "Replace with crates.io only.",
                        "proposed_destinations": [
                            {"host": "CRATES.IO", "port": 443, "protocol": "connect_tcp_opaque"}
                        ],
                        "recommended_ttl_hours": 48
                    })
                    .to_string()
                };
                (
                    StatusCode::OK,
                    Json(json!({
                        "model": "qwen2.5-3b",
                        "choices": [{
                            "index": 0,
                            "finish_reason": "stop",
                            "message": { "role": "assistant", "content": content }
                        }]
                    })),
                )
            }
        }),
    );
    let (ai_addr, _ai_stop) = start_server(mock_ai).await;
    let ai_client = AiAssistantClient::new(AiAssistantConfig {
        endpoint: format!("http://{ai_addr}/v1/chat/completions"),
        model: "qwen2.5-3b".into(),
        api_key: Some("ai-assistant-api-key-99999".into()),
        allow_local_http: true,
        trust: JevTrust::default(),
        timeout_seconds: 5,
    })
    .unwrap();
    let ai_stack = boot_stack(None, Some(ai_client), false).await;

    // Capabilities advertises ai_assistant_enabled = true & safe label (no URL/secret)
    let caps: Value = http
        .get(format!("{}/api/v1/human/capabilities", ai_stack.dash_url))
        .bearer_auth(&ai_stack.admin_token)
        .header("x-aiguard-context", &ai_stack.admin_ctx)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(caps["features"]["ai_assistant_enabled"], true);
    assert_eq!(
        caps["features"]["ai_assistant_provider_label"],
        "local-openai (qwen2.5-3b)"
    );

    // First call: AI hallucinates SSRF + wildcard -> server re-validation catches BOTH!
    let hallucinated: Value = http
        .post(format!("{}/api/v1/human/policy/explain", ai_stack.dash_url))
        .bearer_auth(&ai_stack.admin_token)
        .header("x-aiguard-context", &ai_stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "mode": "egress_policy",
            "selector": "tenant",
            "destinations": [{ "host": "api.github.com", "port": 443, "protocol": "https" }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hallucinated["source"], "ai_assistant");
    assert_eq!(hallucinated["auto_applied"], false);
    assert_eq!(hallucinated["server_validation"]["valid"], false);
    let err_codes: Vec<&str> = hallucinated["server_validation"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["code"].as_str())
        .collect();
    assert!(err_codes.contains(&"SSRF_FORBIDDEN_HOST"));
    assert!(err_codes.contains(&"WILDCARD_FORBIDDEN"));
    assert!(err_codes.contains(&"INVALID_PORT"));
    assert!(err_codes.contains(&"INVALID_PROTOCOL"));
    assert!(err_codes.contains(&"INVALID_HOST"));
    assert!(err_codes.contains(&"INVALID_TTL"));
    // DEFECT-B1 & DEFECT-B2: Invalid AI proposals emit empty proposed_destinations/patch and drop invalid TTL=0
    assert_eq!(
        hallucinated["proposed_destinations"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        hallucinated["proposed_patch"]["remove_hosts"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        hallucinated["proposed_patch"]["add_destinations"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(hallucinated["proposed_patch"]["recommended_ttl_hours"].is_null());

    // Second call: AI proposes CRATES.IO:443 (connect_tcp_opaque, 48h) replacing api.github.com:443 ->
    // normalized to lowercase https AND proposed_patch matches the exact AI diff (DEFECT-B1 & B2)!
    let clean_ai: Value = http
        .post(format!("{}/api/v1/human/policy/explain", ai_stack.dash_url))
        .bearer_auth(&ai_stack.admin_token)
        .header("x-aiguard-context", &ai_stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "mode": "egress_policy",
            "selector": "tenant",
            "destinations": [{ "host": "api.github.com", "port": 443, "protocol": "https" }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clean_ai["source"], "ai_assistant");
    assert_eq!(clean_ai["auto_applied"], false);
    assert_eq!(clean_ai["server_validation"]["valid"], true);
    assert_eq!(
        clean_ai["proposed_destinations"],
        json!([{"host": "crates.io", "port": 443, "protocol": "https"}])
    );
    assert_eq!(
        clean_ai["proposed_patch"]["remove_hosts"],
        json!(["api.github.com"])
    );
    assert_eq!(
        clean_ai["proposed_patch"]["add_destinations"],
        json!([{"host": "crates.io", "port": 443, "protocol": "https"}])
    );
    assert_eq!(clean_ai["proposed_patch"]["recommended_ttl_hours"], 48);
    assert_eq!(ai_hits.load(Ordering::SeqCst), 2);

    // DEFECT-B4: Gateway enforces auth (401) + context (403) BEFORE query rejection (400);
    // selector="tenant" with session_id -> 400; whitespace-only error_code never emits "".
    for ep in [
        "/api/v1/human/policy/simulate",
        "/api/v1/human/policy/explain",
    ] {
        assert_eq!(
            http.post(format!("{}{ep}?foo=bar", ai_stack.gw_url))
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated query on {ep} must return 401 before 400"
        );
        assert_eq!(
            http.post(format!("{}{ep}?foo=bar", ai_stack.gw_url))
                .bearer_auth(&ai_stack.admin_token)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "missing context with query on {ep} must return 403 before 400"
        );
        assert_eq!(
            http.post(format!("{}{ep}?foo=bar", ai_stack.gw_url))
                .bearer_auth(&ai_stack.admin_token)
                .header("x-aiguard-context", &ai_stack.admin_ctx)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST,
            "authenticated query with valid context on {ep} must return 400"
        );
    }
    assert_eq!(
        http.post(format!("{}/api/v1/human/policy/explain", stack.dash_url))
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .json(&json!({
                "version": 1,
                "mode": "egress_policy",
                "selector": "tenant",
                "session_id": Uuid::new_v4().to_string(),
                "destinations": []
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    for (mode, expected_code) in [
        ("action_denial", "POLICY_DENY"),
        ("general_error", "GENERAL_POLICY_ERROR"),
    ] {
        let ws_code_resp: Value = http
            .post(format!("{}/api/v1/human/policy/explain", stack.dash_url))
            .bearer_auth(&stack.admin_token)
            .header("x-aiguard-context", &stack.admin_ctx)
            .json(&json!({
                "version": 1,
                "mode": mode,
                "error_code": "   "
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ws_code_resp["root_causes"][0]["code"], expected_code);
    }

    // Third call: AI upstream returns HTTP 500 -> graceful honest deterministic fallback!
    let fallback_ai: Value = http
        .post(format!("{}/api/v1/human/policy/explain", ai_stack.dash_url))
        .bearer_auth(&ai_stack.admin_token)
        .header("x-aiguard-context", &ai_stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "mode": "egress_policy",
            "selector": "tenant",
            "destinations": [{ "host": "https://api.github.com", "port": 443, "protocol": "https" }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fallback_ai["source"], "deterministic_analyzer");
    assert!(fallback_ai["provider_label"].is_null());
    assert_eq!(fallback_ai["auto_applied"], false);
    assert_eq!(fallback_ai["server_validation"]["valid"], true);
    assert!(
        fallback_ai["server_validation"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "AI_ASSISTANT_UNAVAILABLE_FALLBACK")
    );
    assert_eq!(ai_hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn wave2_redteam_regressions_rt01_rt02_rt03_rt04() {
    let stack = boot_stack(None, None, false).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // RT-01: Opaque empty 404 (no Allow header, no 401/503) on disabled persistent-sessions,
    // repeated slashes //v1/*, uppercase /V1/*, and /api/v1/Installations/* on Dashboard!
    for (method, path) in [
        (Method::GET, "/api/v1/human/persistent-sessions"),
        (Method::POST, "/api/v1/human/persistent-sessions"),
        (Method::PUT, "/api/v1/human/persistent-sessions"),
        (Method::DELETE, "/api/v1/human/persistent-sessions"),
        (Method::OPTIONS, "/api/v1/human/persistent-sessions"),
        (Method::GET, "/api/v1/human/persistent-sessions/"),
        (Method::POST, "//v1/evaluate"),
        (Method::POST, "/V1/evaluate"),
        (
            Method::GET,
            "/api/v1/Installations/inst-1/mission-operations",
        ),
        (
            Method::POST,
            "/api/v1/Installations/inst-1/mission-operations",
        ),
    ] {
        let resp = http
            .request(method.clone(), format!("{}{path}", stack.dash_url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "RT-01 failed for {method} {path}"
        );
        assert!(
            !resp.headers().contains_key("allow"),
            "RT-01 leaked Allow header on {method} {path}"
        );
        assert!(
            resp.bytes().await.unwrap().is_empty(),
            "RT-01 leaked non-empty body on {method} {path}"
        );
    }

    // RT-02: Unexpected query-string override parameters rejected 400 on ALL human GET routes
    for path in [
        "/api/v1/human/identity",
        "/api/v1/human/capabilities",
        "/api/v1/human/admin/configuration",
        "/api/v1/human/admin/integrity",
        "/api/v1/human/admin/quota",
    ] {
        for base in [&stack.gw_url, &stack.dash_url] {
            let resp = http
                .get(format!(
                    "{base}{path}?tenant=evil&tenant_id=evil&credential_role=admin"
                ))
                .bearer_auth(&stack.admin_token)
                .header("x-aiguard-context", &stack.admin_ctx)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "RT-02 failed for {base}{path}"
            );
        }
    }

    // RT-03: Forbidden identity override headers rejected 400 on /auth/oidc/* (GW & DASH)
    for header_name in [
        "tenant",
        "tenant_id",
        "x-tenant-id",
        "credential_role",
        "x-credential-role",
    ] {
        for base in [&stack.gw_url, &stack.dash_url] {
            let resp = http
                .get(format!("{base}/auth/oidc/status"))
                .header(header_name, "evil")
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "RT-03 failed for {base}/auth/oidc/status with {header_name}"
            );
        }
    }

    // RT-04: GET /api/v1/human/admin/grants enforces context/RBAC (403) BEFORE query validation (400)
    let no_ctx = http
        .get(format!("{}/api/v1/human/admin/grants", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(no_ctx.status(), StatusCode::FORBIDDEN);

    let personal = http
        .get(format!("{}/api/v1/human/admin/grants", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.personal_ctx)
        .send()
        .await
        .unwrap();
    assert_eq!(personal.status(), StatusCode::FORBIDDEN);

    // RT-05: Unicode bidi formatting controls (Trojan Source: U+202E RLO, U+2066 LRI, U+200E, U+061C)
    // rejected fail-closed across approval decide, policy simulate/explain, and GuardPort wire validators.
    let bidi_approval = http
        .post(format!(
            "{}/api/v1/human/approvals/approval-bidi-test/decide",
            stack.dash_url
        ))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "operation_id": Uuid::new_v4().to_string(),
            "decision": "approve",
            "reason": "looks safe \u{202E}yned\u{202C}"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bidi_approval.status(), StatusCode::BAD_REQUEST);

    let bidi_simulate = http
        .post(format!("{}/api/v1/human/policy/simulate", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "kind": "action",
            "action_kind": "file_read",
            "target": "/workspace/safe\u{202E}vne."
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bidi_simulate.status(), StatusCode::BAD_REQUEST);

    let bidi_explain = http
        .post(format!("{}/api/v1/human/policy/explain", stack.dash_url))
        .bearer_auth(&stack.admin_token)
        .header("x-aiguard-context", &stack.admin_ctx)
        .json(&json!({
            "version": 1,
            "mode": "general_error",
            "error_message": "policy failed \u{2066}spoofed\u{2069}"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bidi_explain.status(), StatusCode::BAD_REQUEST);

    let empty_redactor = Redactor::new(Vec::new());
    for bidi_sample in [
        "reason \u{202E}rlo",
        "reason \u{202C}pdf",
        "reason \u{2066}lri",
        "reason \u{200F}rlm",
        "reason \u{061C}alm",
    ] {
        assert!(
            agentsandbox::guard_v1::wire::check_no_sensitive_text(bidi_sample, &empty_redactor)
                .is_err(),
            "check_no_sensitive_text must reject bidi sample"
        );
        assert!(
            agentsandbox::guard_v1::wire::validate_non_empty_wire_field(bidi_sample, 256).is_err(),
            "validate_non_empty_wire_field must reject bidi sample"
        );
        let sanitized =
            agentsandbox::guard_v1::wire::sanitize_response_text(bidi_sample, &empty_redactor);
        assert!(
            !sanitized
                .chars()
                .any(agentsandbox::guard_v1::wire::is_forbidden_bidi_char),
            "sanitize_response_text must strip bidi controls"
        );
    }
    let mut attrs = std::collections::BTreeMap::new();
    attrs.insert("note".to_owned(), "spoofed \u{202E}allow".to_owned());
    assert!(agentsandbox::guard_v1::wire::validate_attributes(&attrs, &empty_redactor).is_err());
}
