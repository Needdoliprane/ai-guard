//! Integration & security contract tests for the 5 newly wired human egress routes:
//! - `GET /api/v1/human/egress/attempts`
//! - `GET /api/v1/human/egress/grants`
//! - `GET /api/v1/human/egress/coverage`
//! - `GET /api/v1/human/egress/summary`
//! - `POST /api/v1/human/egress/simulate`
//!
//! Verified end-to-end through the real `dashboard_router` proxy -> `gateway_router` -> Store16.

#![cfg(unix)]

use agentsandbox::{
    api::{GatewayState, dashboard_router_with_options, gateway_router},
    audit::{AuditCapacityPolicyV1, FreshTenantProfile, WorkloadAuditPolicyV1},
    build_identity::DeploymentMode,
    control::Source16EgressLimitsV1,
    control_fs::Directory,
    human_authority::{
        HumanAuthorityClosureV1, HumanConfigurationFileKindV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    identity::HumanCapabilityV1,
    operations::{InitialOwnedOperator, initialize_fresh_owned_sqlite_with_profile},
    policy::Policy,
    redaction::Redactor,
};
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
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

async fn start_server(app: axum::Router) -> (SocketAddr, oneshot::Sender<()>) {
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

fn open_bundle(manifest: &Path, registry: &Path, redactor: &Redactor) -> HumanOwnedStartupBundle {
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
    HumanOwnedStartupBundle::open_native_sqlite_with_limits(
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
    .unwrap()
}

#[tokio::test]
async fn all_seven_egress_operations_and_five_new_routes_work_end_to_end_via_dashboard_proxy() {
    let dir = private_tempdir();
    let limits: Source16EgressLimitsV1 =
        serde_json::from_value(json!({ "max_open_flows": 8, "max_retained_flows": 32 })).unwrap();
    let init = initialize_fresh_owned_sqlite_with_profile(
        &dir.path().join("installation"),
        "tenant-egress-suite",
        10_000,
        FreshTenantProfile::Store16(limits),
        Some(InitialOwnedOperator {
            name: "Alice Admin",
            organization: "org-egress",
            capabilities: HumanCapabilityV1::ALL.into_iter().collect::<BTreeSet<_>>(),
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .expect("init owned store16");
    let token = fs::read_to_string(&init.initial_operator.as_ref().unwrap().credential_file)
        .unwrap()
        .trim()
        .to_owned();
    let redactor = Redactor::new(vec![]);
    let bundle = open_bundle(&init.manifest, &init.registry, &redactor);
    let state =
        GatewayState::for_owned_human_sources(bundle, Policy::default(), None, redactor).unwrap();
    let (gw_addr, _gw_stop) = start_server(gateway_router(state)).await;
    let front_dir = dir.path().join("front");
    fs::create_dir(&front_dir).unwrap();
    fs::write(front_dir.join("index.html"), "<html></html>").unwrap();
    let dash_router = dashboard_router_with_options(
        &format!("http://{gw_addr}"),
        None,
        front_dir,
        None,
        true,
        DeploymentMode::LocalCompose,
        false,
    )
    .unwrap();
    let (dash_addr, _dash_stop) = start_server(dash_router).await;
    let dash = format!("http://{dash_addr}");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Identity catalogue exposes all 7 egress_* operations as `available`
    let id_body: Value = http
        .get(format!("{dash}/api/v1/human/identity"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin = id_body["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .expect("admin context");
    let admin_ctx = admin["id"].as_str().unwrap();
    let ops = admin["operations"].as_array().unwrap();
    for expected_op in [
        "egress_policies_read",
        "egress_attempts_read",
        "egress_grants_read",
        "egress_coverage_read",
        "egress_summary_read",
        "egress_grant_approve",
        "egress_grant_revoke",
    ] {
        let entry = ops
            .iter()
            .find(|o| o["operation"] == expected_op)
            .unwrap_or_else(|| panic!("missing operation {expected_op}"));
        assert_eq!(entry["permission"], "granted", "{expected_op} permission");
        assert_eq!(
            entry["availability"], "available",
            "{expected_op} availability"
        );
    }

    // 2. Unauthenticated requests fail closed with 401
    for path in [
        "/api/v1/human/egress/attempts",
        "/api/v1/human/egress/grants",
        "/api/v1/human/egress/coverage",
        "/api/v1/human/egress/summary",
    ] {
        let res = http.get(format!("{dash}{path}")).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{path}");
    }

    // 3. Coverage reports opaque CONNECT tunnel and strict platform honesty
    let cov: Value = http
        .get(format!("{dash}/api/v1/human/egress/coverage"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cov["version"], 1);
    assert_eq!(cov["default_policy"], "deny_all");
    assert_eq!(cov["tls_inspection"]["mode"], "opaque_connect_tunnel");
    assert_eq!(cov["tls_inspection"]["inspects_payload"], false);
    assert!(cov["read_receipt"]["audit_event_id"].is_string());
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(
            cov["direct_attempt_sensor"]["status"],
            "direct_attempts_unobserved"
        );
        assert_eq!(cov["direct_attempt_sensor"]["backend"], "unsupported_macos");
    }

    // 4. Simulate before policy -> default_deny, zero mutation; SSRF -> ssrf_blocked
    let sim_default: Value = http
        .post(format!("{dash}/api/v1/human/egress/simulate"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .json(&json!({
            "version": 1,
            "host": "api.github.com",
            "port": 443,
            "protocol": "tcp"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sim_default["verdict"], "deny");
    assert_eq!(sim_default["reason_code"], "default_deny");
    assert_eq!(sim_default["mutated"], false);
    assert_eq!(sim_default["ssrf_blocked"], false);

    let sim_ssrf: Value = http
        .post(format!("{dash}/api/v1/human/egress/simulate"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .json(&json!({
            "version": 1,
            "host": "localhost",
            "port": 443
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sim_ssrf["verdict"], "deny");
    assert_eq!(sim_ssrf["reason_code"], "ssrf_blocked");
    assert_eq!(sim_ssrf["ssrf_blocked"], true);
    assert_eq!(sim_ssrf["mutated"], false);

    // 5. Activate a tenant egress policy for api.github.com:443 -> simulate allows, grants & summary reflect it
    let inspect: Value = http
        .post(format!("{dash}/api/v1/egress/policies/inspect"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .json(&json!({
            "version": 1,
            "selector": { "kind": "tenant" }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let replace: Value = http
        .post(format!("{dash}/api/v1/egress/policies/replace"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .json(&json!({
            "version": 1,
            "expected_scope": inspect["scope"],
            "operation_id": Uuid::new_v4().to_string(),
            "selector": { "kind": "tenant" },
            "expected_revision": 0,
            "expected_epoch": 0,
            "policy": {
                "not_before_ms": 0,
                "expires_at_ms": now_ms_u64() + 3_600_000,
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
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replace["state"], "active");

    let sim_allowed: Value = http
        .post(format!("{dash}/api/v1/human/egress/simulate"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .json(&json!({
            "version": 1,
            "host": "api.github.com",
            "port": 443,
            "protocol": "https"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sim_allowed["verdict"], "allow");
    assert_eq!(sim_allowed["reason_code"], "allowed_by_policy");
    assert!(sim_allowed["matched_policy_id"].is_string());
    assert_eq!(sim_allowed["mutated"], false);

    let grants: Value = http
        .get(format!("{dash}/api/v1/human/egress/grants?status=active"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grants["items"].as_array().unwrap().len(), 1);
    assert_eq!(grants["items"][0]["status"], "active");
    assert_eq!(grants["items"][0]["can_revoke"], true);

    let summary: Value = http
        .get(format!("{dash}/api/v1/human/egress/summary"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary["active_policies"], 1);
    assert_eq!(summary["default_deny_active"], true);

    let attempts: Value = http
        .get(format!("{dash}/api/v1/human/egress/attempts?limit=25"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(attempts["version"], 1);
    assert_eq!(attempts["has_more"], false);
    assert!(attempts["read_receipt"]["audit_event_id"].is_string());

    // Invalid query rejected fail-closed with 400
    let bad = http
        .get(format!("{dash}/api/v1/human/egress/attempts?limit=0"))
        .bearer_auth(&token)
        .header("x-aiguard-context", admin_ctx)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}
