//! Integration test suite for Unleash GuardPort v1 / v1.1 (`EXT-GUARD`).
//!
//! Covers acceptance scenarios `AIG-V1-01` through `AIG-V1-13`, formal Draft 2020-12
//! JSON Schema checks under `schemas/`, deterministic RFC 8785 JCS + HMAC-SHA256
//! test vectors, real TLS 1.3 + mTLS handshakes, and non-regression of legacy
//! `/healthz`, `/api/v1/decide`, and `Store::validate_schema`.

use agentsandbox::{
    api::{GatewayState, TenantGateway, gateway_router},
    audit::{EventQuery, Store},
    gateway_server::GatewayServer,
    guard_v1::{
        APPROVAL_V1_PROFILE_ID, CONTRACT_V1, CONTRACT_V1_1, DOMAIN_AUDIT_RESPONSE_V1,
        DOMAIN_CAPABILITIES_RESPONSE_V1, DOMAIN_EVALUATE_RESPONSE_V1,
        DOMAIN_EVALUATE_RESPONSE_V1_1, DOMAIN_HEALTH_RESPONSE_V1, DOMAIN_HEALTH_RESPONSE_V1_1,
        DOMAIN_POLICY_SUMMARY_RESPONSE_V1, DOMAIN_REVOCATION_RESPONSE_V1,
        GUARD_PORT_PROTOCOL_VERSION, NONE_ACCEPTED_PROFILE_ID, jcs,
        policy::{GuardProfileMode, GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig},
        wire::{
            GuardAuditReferenceResponseV1, GuardCapabilitiesResponseV1, GuardErrorCodeV1,
            GuardErrorResponseV1, GuardEvaluateResponseV1, GuardEvaluateResponseV1_1,
            GuardHealthResponseV1, GuardHealthResponseV1_1, GuardPolicySummaryResponseV1,
            GuardRevocationResponseV1, WireGuardDecision, WireHealthStatus,
        },
    },
    jev::{JevBackend, JevClient, SelectionSource},
    policy::Policy,
    redaction::Redactor,
    tls::ServerIdentity,
};
use axum::{
    Json, Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    routing::post,
};
use http_body_util::BodyExt;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tower::ServiceExt;
use uuid::Uuid;

const HMAC_KEY_A: &[u8] = b"tenant-a-guard-v1-hmac-key-0123456789";
const HMAC_KEY_B: &[u8] = b"tenant-b-guard-v1-hmac-key-9876543210";
const RUNNER_A: &str = "runner-a-guard-v1-token-alpha-01";
const VIEWER_A: &str = "viewer-a-guard-v1-token-alpha-02";
const RUNNER_B: &str = "runner-b-guard-v1-token-bravo-01";
const VIEWER_B: &str = "viewer-b-guard-v1-token-bravo-02";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn future_deadline_ms() -> i64 {
    now_ms() + 120_000
}

fn default_test_rules() -> GuardV1PolicyRules {
    GuardV1PolicyRules {
        policy_revision: 12,
        profile: GuardProfileMode::Strict,
        allowed_workspace_roots: vec!["/projects/alpha".into(), "/workspace".into()],
        allowed_connectors: vec!["linear".into()],
        denied_connectors: vec!["evil_connector".into()],
        allowed_egress_hosts: vec!["api.github.com".into(), "*.trusted.example".into()],
        denied_egress_hosts: vec!["blocked.example".into()],
        allowed_model_providers: vec!["ollama".into()],
        model_local_only: true,
        ..GuardV1PolicyRules::default()
    }
}

fn private_tempdir() -> TempDir {
    let dir = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn single_tenant_app(
    rules: GuardV1PolicyRules,
    jev: Option<JevBackend>,
) -> (TempDir, PathBuf, Arc<Store>, Router) {
    let dir = private_tempdir();
    let db_path = dir.path().join("tenant-a.sqlite");
    let store = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
    );
    let mut cfg = GuardV1Config::default();
    cfg.tenants.insert(
        "tenant-a".into(),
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
            rules,
        },
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store: Arc::clone(&store),
            runner_token: RUNNER_A.into(),
            viewer_token: VIEWER_A.into(),
        }],
        Policy::default(),
        jev,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .unwrap();
    (dir, db_path, store, gateway_router(state))
}

#[allow(clippy::too_many_arguments)]
async fn send_req(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    contract: Option<&str>,
    req_id_hdr: Option<&str>,
    extra_headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: Option<Vec<u8>>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::ACCEPT, "application/json");
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(c) = contract {
        builder = builder.header("x-unleash-guard-contract", c);
    }
    if let Some(rid) = req_id_hdr {
        builder = builder.header("x-unleash-request-id", rid);
    }
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Body::from(body.unwrap_or_default())).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

#[allow(clippy::too_many_arguments)]
fn eval_v1_body(
    request_id: &str,
    evaluation_id: &str,
    action_id: &str,
    action_kind: &str,
    verb: &str,
    target_scope: &str,
    intent_digest: &str,
    isolation_mode: &str,
    resources: &[&str],
    extra_attrs: &[(&str, &str)],
) -> Value {
    let mut attrs = serde_json::Map::new();
    attrs.insert("evaluation_id".into(), json!(evaluation_id));
    attrs.insert("verb".into(), json!(verb));
    attrs.insert("subject_kind".into(), json!("invocation"));
    attrs.insert("principal_id".into(), json!("user:operator-1"));
    attrs.insert(
        "cause_ref".into(),
        json!("mission:0193a8c0-0005-7000-8000-000000000005"),
    );
    attrs.insert(
        "action_deadline_ms".into(),
        json!(future_deadline_ms().to_string()),
    );
    attrs.insert("isolation_mode".into(), json!(isolation_mode));
    attrs.insert("resource_count".into(), json!(resources.len().to_string()));
    attrs.insert(
        "agent_id".into(),
        json!("0193a8c0-0004-7000-8000-000000000004"),
    );
    attrs.insert("role_id".into(), json!("developer"));
    attrs.insert("role_version".into(), json!("2"));
    for (i, r) in resources.iter().enumerate() {
        attrs.insert(format!("resource_ref_{i}"), json!(r));
    }
    for (k, v) in extra_attrs {
        attrs.insert((*k).into(), json!(v));
    }
    json!({
        "schema_version": CONTRACT_V1,
        "request_id": request_id,
        "action_id": action_id,
        "action_kind": action_kind,
        "target_scope": target_scope,
        "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "intent_digest": intent_digest,
        "attributes": Value::Object(attrs),
    })
}

// =========================================================================
// AIG-V1-01: GET /v1/health strict v1 + negotiated v1.1 + legacy /healthz
// =========================================================================
#[tokio::test]
async fn aig_v1_01_health_strict_v1_and_negotiated_v1_1() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);

    // Unauthenticated -> 401 UNAUTHORIZED
    let (status, headers, bytes) = send_req(
        &app,
        Method::GET,
        "/v1/health",
        None,
        Some(CONTRACT_V1),
        Some("req-health-unauth"),
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "application/json; charset=utf-8"
    );
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(
        headers.get("x-unleash-request-id").unwrap(),
        "req-health-unauth"
    );
    let err: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::Unauthorized);

    // Authenticated Viewer under strict unleash.guard.v1 -> exact 6 fields ONLY
    let (status, headers, bytes) = send_req(
        &app,
        Method::GET,
        "/v1/health",
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        Some("req-health-v1"),
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("x-unleash-guard-contract").unwrap(),
        CONTRACT_V1
    );
    assert_eq!(
        headers.get("x-unleash-request-id").unwrap(),
        "req-health-v1"
    );
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    let keys: BTreeSet<&str> = raw
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "schema_version",
            "status",
            "contract_version",
            "policy_version",
            "checked_at_ms",
            "signature_sha256"
        ]),
        "unleash.guard.v1 health MUST contain zero extra root fields"
    );
    let parsed: GuardHealthResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.schema_version, CONTRACT_V1);
    assert_eq!(parsed.contract_version, CONTRACT_V1);
    assert_eq!(parsed.status, WireHealthStatus::Healthy);
    assert_eq!(parsed.policy_version.parse::<u64>().unwrap(), 12);
    assert!(parsed.checked_at_ms > 0);
    let canonical = parsed.canonical_signing_bytes().unwrap();
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_HEALTH_RESPONSE_V1,
        &canonical,
        parsed.signature_sha256.as_deref().unwrap(),
    ));

    // Negotiated unleash.guard.v1.1 -> includes policy_revision, policy_digest, capabilities
    let (status, headers, bytes) = send_req(
        &app,
        Method::GET,
        "/v1/health",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        Some("req-health-v11"),
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("x-unleash-guard-contract").unwrap(),
        CONTRACT_V1_1
    );
    let parsed11: GuardHealthResponseV1_1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed11.policy_revision, 12);
    assert!(parsed11.policy_digest.starts_with("sha256:"));
    assert!(parsed11.capabilities.supports_revocation);
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_HEALTH_RESPONSE_V1_1,
        &parsed11.canonical_signing_bytes().unwrap(),
        parsed11.signature_sha256.as_deref().unwrap(),
    ));

    // Unsupported contract version -> 400 UNSUPPORTED_CONTRACT_VERSION
    let (status, _, bytes) = send_req(
        &app,
        Method::GET,
        "/v1/health",
        Some(RUNNER_A),
        Some("unleash.guard.v99"),
        Some("req-bad-ver"),
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::UnsupportedContractVersion);

    // Legacy /healthz remains untouched and unauthenticated
    let (status, _, bytes) = send_req(
        &app,
        Method::GET,
        "/healthz",
        None,
        None,
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let legacy: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(legacy["status"], "ok");
    assert_eq!(legacy["service"], "gateway");
}

// =========================================================================
// AIG-V1-02: GET /v1/capabilities
// =========================================================================
#[tokio::test]
async fn aig_v1_02_capabilities_contract_and_hmac() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let (status, _, bytes) = send_req(
        &app,
        Method::GET,
        "/v1/capabilities",
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        Some("req-cap-1"),
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cap: GuardCapabilitiesResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(cap.protocol_version, GUARD_PORT_PROTOCOL_VERSION);
    assert_eq!(cap.contract_versions, vec![CONTRACT_V1, CONTRACT_V1_1]);
    assert_eq!(
        cap.mapping_profiles,
        vec![NONE_ACCEPTED_PROFILE_ID, APPROVAL_V1_PROFILE_ID]
    );
    assert_eq!(cap.default_mapping_profile, NONE_ACCEPTED_PROFILE_ID);
    assert!(cap.supports_revocation);
    assert!(!cap.supports_suspend_resume);
    assert!(!cap.supports_execute_authorized_action);
    assert!(cap.supports_remote_approval);
    assert!(!cap.supports_remote_policy_write);
    assert!(cap.supports_policy_summary);
    assert!(cap.supports_audit_reference);
    assert!(cap.supported_obligations.is_empty());
    assert_eq!(cap.supported_effect_classes.len(), 10);
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_CAPABILITIES_RESPONSE_V1,
        &cap.canonical_signing_bytes().unwrap(),
        cap.signature_sha256.as_deref().unwrap(),
    ));
}

// =========================================================================
// AIG-V1-03: All 10 EffectsClass + local_read + unknown class rejection
// =========================================================================
#[tokio::test]
async fn aig_v1_03_all_ten_effect_classes_and_local_read() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);

    type EffectCase<'a> = (
        &'a str,
        &'a str,
        &'a str,
        Vec<&'a str>,
        Vec<(&'a str, &'a str)>,
        WireGuardDecision,
        &'a str,
    );
    let cases: Vec<EffectCase<'_>> = vec![
        // local_read
        (
            "local_read",
            "fs.read_file",
            "strict",
            vec!["path:/projects/alpha/README.md"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        // 1. local_write (non-/workspace custom root allowed; sensitive path denied)
        (
            "local_write",
            "fs.write_file",
            "strict",
            vec!["path:/projects/alpha/src/lib.rs"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "local_write",
            "fs.write_file",
            "strict",
            vec!["path:/etc/passwd"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_RESOURCE",
        ),
        (
            "local_write",
            "fs.write_file",
            "strict",
            vec!["path:/projects/alpha/.env"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_RESOURCE",
        ),
        // 2. process_exec
        (
            "process_exec",
            "process.exec",
            "strict",
            vec!["path:/projects/alpha"],
            vec![("executable", "cargo")],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "process_exec",
            "process.exec",
            "strict",
            vec!["path:/projects/alpha"],
            vec![("executable", "sudo")],
            WireGuardDecision::Deny,
            "POLICY_DENY_EXECUTABLE",
        ),
        (
            "process_exec",
            "process.exec",
            "standard",
            vec!["path:/projects/alpha"],
            vec![("executable", "cargo")],
            WireGuardDecision::Deny,
            "POLICY_DENY_ISOLATION",
        ),
        // 3. terminal_input
        (
            "terminal_input",
            "terminal.write",
            "strict",
            vec!["terminal:0193a8c0-0099-7000-8000-000000000001"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        // 4. git_local_write
        (
            "git_local_write",
            "git.commit",
            "strict",
            vec!["git:repo:feat/task-1"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "git_local_write",
            "git.reset",
            "strict",
            vec!["git:repo:main"],
            vec![],
            WireGuardDecision::RequireApproval,
            "POLICY_APPROVAL_REQUIRED",
        ),
        // 5. git_remote
        (
            "git_remote",
            "git.fetch",
            "strict",
            vec!["git:repo:feat/task-1"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "git_remote",
            "git.push",
            "strict",
            vec!["git:repo:feat/task-1"],
            vec![],
            WireGuardDecision::RequireApproval,
            "POLICY_APPROVAL_REQUIRED",
        ),
        (
            "git_remote",
            "git.force_push",
            "strict",
            vec!["git:repo:main"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_ACTION_CLASS",
        ),
        // 6. connector_read
        (
            "connector_read",
            "connector.query",
            "strict",
            vec!["connector:linear:proj-1"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "connector_read",
            "connector.query",
            "strict",
            vec!["connector:evil_connector:proj-1"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_RESOURCE",
        ),
        // 7. connector_write
        (
            "connector_write",
            "connector.send_message",
            "strict",
            vec!["connector:slack:chan-1"],
            vec![],
            WireGuardDecision::RequireApproval,
            "POLICY_APPROVAL_REQUIRED",
        ),
        // 8. browser_action
        (
            "browser_action",
            "browser.navigate",
            "strict",
            vec!["net:api.github.com:443"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "browser_action",
            "browser.navigate",
            "strict",
            vec!["net:169.254.169.254:80"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_NETWORK",
        ),
        (
            "browser_action",
            "browser.submit",
            "strict",
            vec!["net:api.github.com:443"],
            vec![],
            WireGuardDecision::RequireApproval,
            "POLICY_APPROVAL_REQUIRED",
        ),
        // 9. model_dispatch
        (
            "model_dispatch",
            "model.invoke",
            "strict",
            vec!["model:ollama:qwen2.5:local_only"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "model_dispatch",
            "model.invoke",
            "strict",
            vec!["model:ollama:qwen2.5:local"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_RESOURCE",
        ),
        (
            "model_dispatch",
            "model.invoke",
            "strict",
            vec!["model:openai:gpt-5:cloud"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_RESOURCE",
        ),
        // 10. network_egress
        (
            "network_egress",
            "http.request",
            "strict",
            vec!["net:api.github.com:443"],
            vec![],
            WireGuardDecision::Allow,
            "POLICY_ALLOW",
        ),
        (
            "network_egress",
            "http.request",
            "strict",
            vec!["net:10.0.0.10:8080"],
            vec![],
            WireGuardDecision::Deny,
            "POLICY_DENY_NETWORK",
        ),
    ];

    for (idx, (kind, verb, iso, resources, extra, expected_dec, expected_code)) in
        cases.into_iter().enumerate()
    {
        let req_id = Uuid::new_v4().to_string();
        let eval_id = Uuid::new_v4().to_string();
        let action_id = Uuid::new_v4().to_string();
        let body = eval_v1_body(
            &req_id,
            &eval_id,
            &action_id,
            kind,
            verb,
            "project:proj-alpha|scope_rev:1|policy_rev:12",
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            iso,
            &resources,
            &extra,
        );
        let (status, _, bytes) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            Some(CONTRACT_V1),
            Some(&req_id),
            &[],
            Some("application/json"),
            Some(serde_json::to_vec(&body).unwrap()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "case #{idx} ({kind}/{verb}) failed: {}",
            String::from_utf8_lossy(&bytes)
        );
        let parsed: GuardEvaluateResponseV1 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.decision, expected_dec, "case #{idx} ({kind}/{verb})");
        assert_eq!(
            parsed.reason_code, expected_code,
            "case #{idx} ({kind}/{verb})"
        );
        assert!(
            parsed.constraints.is_empty(),
            "none_accepted requires empty constraints"
        );
        assert_eq!(parsed.request_id, req_id);
        assert_eq!(parsed.evaluation_id, eval_id);
        assert_eq!(parsed.policy_version, "12");
        if expected_dec == WireGuardDecision::Allow {
            assert!(parsed.expires_at_ms.unwrap() > now_ms());
        } else if expected_dec == WireGuardDecision::Deny {
            assert!(parsed.expires_at_ms.is_none());
            // Verify expires_at_ms key is OMITTED from raw JSON on Deny
            let raw: Value = serde_json::from_slice(&bytes).unwrap();
            assert!(raw.get("expires_at_ms").is_none());
        }
        assert!(jcs::verify_hmac_sha256_hex_with_domain(
            HMAC_KEY_A,
            DOMAIN_EVALUATE_RESPONSE_V1,
            &parsed.canonical_signing_bytes().unwrap(),
            parsed.signature_sha256.as_deref().unwrap(),
        ));
    }

    // Unknown action_kind -> 400 INVALID_REQUEST
    let bad = eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        "unknown_effect_class",
        "bad.verb",
        "project:proj-alpha|scope_rev:1|policy_rev:12",
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "strict",
        &[],
        &[],
    );
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&bad).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::InvalidRequest);
}

// =========================================================================
// AIG-V1-04: Two-phase require_approval (v1 + v1.1)
// =========================================================================
#[tokio::test]
async fn aig_v1_04_two_phase_require_approval_v1_and_v1_1() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);

    let action_id = Uuid::new_v4().to_string();
    let phase1_eval_id = Uuid::new_v4().to_string();
    let phase1_req_id = Uuid::new_v4().to_string();
    let scope = "project:proj-alpha|scope_rev:1|policy_rev:12";
    let intent = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    let p1 = eval_v1_body(
        &phase1_req_id,
        &phase1_eval_id,
        &action_id,
        "git_remote",
        "git.push",
        scope,
        intent,
        "strict",
        &["git:repo:feat/x"],
        &[],
    );
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&phase1_req_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&p1).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let r1: GuardEvaluateResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(r1.decision, WireGuardDecision::RequireApproval);
    assert_eq!(r1.evaluation_id, phase1_eval_id);
    assert!(r1.constraints.is_empty());

    // Phase 2 approved (v1 attributes) -> Allow APPROVAL_GRANTED
    let p2_ok_req = Uuid::new_v4().to_string();
    let p2_ok_eval = Uuid::new_v4().to_string();
    let p2_ok = eval_v1_body(
        &p2_ok_req,
        &p2_ok_eval,
        &action_id,
        "git_remote",
        "git.push",
        scope,
        intent,
        "strict",
        &["git:repo:feat/x"],
        &[
            ("previous_evaluation_id", &phase1_eval_id),
            ("approval_id", "appr-001"),
            ("approval_decision", "approved"),
            ("approval_actor_id", "user:approver"),
            (
                "approval_digest",
                "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            ),
        ],
    );
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&p2_ok_req),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_ok).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let r2: GuardEvaluateResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(r2.decision, WireGuardDecision::Allow);
    assert_eq!(r2.reason_code, "APPROVAL_GRANTED");
    assert!(r2.expires_at_ms.unwrap() > now_ms());
    assert!(r2.constraints.is_empty());

    // Phase 2 denied (v1.1 structured envelope) -> Deny APPROVAL_DENIED
    let p2_deny_req = Uuid::new_v4().to_string();
    let p2_deny_eval = Uuid::new_v4().to_string();
    let p2_deny_body = json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": p2_deny_req,
        "authorization_evaluation_id": p2_deny_eval,
        "action_id": action_id,
        "action_kind": "git_remote",
        "verb": "git.push",
        "subject": {
            "kind": "invocation",
            "canonical_key": "agent:0193a8c0-0004-7000-8000-000000000004",
            "principal_id": "user:operator-1",
            "cause_ref": "mission:0193a8c0-0005-7000-8000-000000000005",
            "agent_id": "0193a8c0-0004-7000-8000-000000000004"
        },
        "target_scope": scope,
        "resources": ["git:repo:feat/x"],
        "resource_count": 1,
        "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "intent_digest": intent,
        "action_deadline_ms": future_deadline_ms(),
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": ["filesystem_write_scoping"]
        },
        "approval_resolution": {
            "approval_id": "appr-002",
            "previous_evaluation_id": phase1_eval_id,
            "decision": "denied",
            "actor_id": "user:approver",
            "decided_at_ms": now_ms(),
            "note": "Rejected by operator",
            "approval_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
        },
        "attributes": {}
    });
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        Some(&p2_deny_req),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_deny_body).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let r2_deny: GuardEvaluateResponseV1_1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(r2_deny.decision, WireGuardDecision::Deny);
    assert_eq!(r2_deny.reason_code, "APPROVAL_DENIED");
    assert!(r2_deny.audit_ref.starts_with("audit:tenant-a:seq:"));
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_EVALUATE_RESPONSE_V1_1,
        &r2_deny.canonical_signing_bytes().unwrap(),
        r2_deny.signature_sha256.as_deref().unwrap(),
    ));

    // Phase 2 with tampered intent_digest -> 409 APPROVAL_STATE_CONFLICT
    let p2_tampered = eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &action_id,
        "git_remote",
        "git.push",
        scope,
        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "strict",
        &["git:repo:feat/x"],
        &[
            ("previous_evaluation_id", &phase1_eval_id),
            ("approval_id", "appr-003"),
            ("approval_decision", "approved"),
            ("approval_actor_id", "user:approver"),
            (
                "approval_digest",
                "sha256:4444444444444444444444444444444444444444444444444444444444444444",
            ),
        ],
    );
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_tampered).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let err: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::ApprovalStateConflict);
}

// =========================================================================
// AIG-V1-05: Dual idempotency (request_id + evaluation_id) & 409 Conflict
// =========================================================================
#[tokio::test]
async fn aig_v1_05_dual_idempotency_and_409_conflict() {
    let (_dir, _db, store, app) = single_tenant_app(default_test_rules(), None);

    let req1_id = Uuid::new_v4().to_string();
    let eval_id = Uuid::new_v4().to_string();
    let action_id = Uuid::new_v4().to_string();
    let body1 = eval_v1_body(
        &req1_id,
        &eval_id,
        &action_id,
        "local_write",
        "fs.write_file",
        "project:proj-alpha|scope_rev:1|policy_rev:12",
        "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        "strict",
        &["path:/projects/alpha/file.rs"],
        &[],
    );

    let (st1, _, b1) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&req1_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&body1).unwrap()),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let r1: GuardEvaluateResponseV1 = serde_json::from_slice(&b1).unwrap();
    let count_after_first = store.events(&EventQuery::default()).unwrap().len();

    // Replay exact same request_id + payload -> identical response, zero new audit writes
    let (st2, _, b2) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&req1_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&body1).unwrap()),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let r2: GuardEvaluateResponseV1 = serde_json::from_slice(&b2).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(
        store.events(&EventQuery::default()).unwrap().len(),
        count_after_first
    );

    // Replay same evaluation_id with NEW request_id + identical canonical payload -> re-signed HMAC with new request_id
    let req2_id = Uuid::new_v4().to_string();
    let mut body2 = body1.clone();
    body2["request_id"] = json!(req2_id);
    let (st3, _, b3) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&req2_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&body2).unwrap()),
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    let r3: GuardEvaluateResponseV1 = serde_json::from_slice(&b3).unwrap();
    assert_eq!(r3.request_id, req2_id);
    assert_eq!(r3.evaluation_id, r1.evaluation_id);
    assert_eq!(r3.decision, r1.decision);
    assert_eq!(r3.expires_at_ms, r1.expires_at_ms);
    assert_ne!(r3.signature_sha256, r1.signature_sha256);
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_EVALUATE_RESPONSE_V1,
        &r3.canonical_signing_bytes().unwrap(),
        r3.signature_sha256.as_deref().unwrap(),
    ));
    // Secondary replay request_id commits one durable alias event without duplicating the decision.
    let events_after_secondary = store.events(&EventQuery::default()).unwrap();
    assert_eq!(events_after_secondary.len(), count_after_first + 1);
    assert_eq!(
        events_after_secondary
            .iter()
            .filter(|e| e.event.kind == "control.guard_v1.evaluate")
            .count(),
        1
    );
    assert_eq!(
        events_after_secondary
            .iter()
            .filter(|e| e.event.kind == "control.guard_v1.request_alias")
            .count(),
        1
    );

    // Divergent intent_digest under same request_id -> 409 IDEMPOTENCY_CONFLICT
    let mut conflict1 = body1.clone();
    conflict1["intent_digest"] =
        json!("sha256:6666666666666666666666666666666666666666666666666666666666666666");
    let (st4, _, b4) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&req1_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&conflict1).unwrap()),
    )
    .await;
    assert_eq!(st4, StatusCode::CONFLICT);
    let err4: GuardErrorResponseV1 = serde_json::from_slice(&b4).unwrap();
    assert_eq!(err4.error.code, GuardErrorCodeV1::IdempotencyConflict);
    assert!(err4.error.audit_ref.is_some());
    assert!(err4.error.existing_request_hash.is_some());

    // Divergent target_scope under same evaluation_id with new request_id -> 409 IDEMPOTENCY_CONFLICT
    let mut conflict2 = body1.clone();
    conflict2["request_id"] = json!(Uuid::new_v4().to_string());
    conflict2["target_scope"] = json!("project:proj-beta|scope_rev:9|policy_rev:12");
    let (st5, _, b5) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&conflict2).unwrap()),
    )
    .await;
    assert_eq!(st5, StatusCode::CONFLICT);
    let err5: GuardErrorResponseV1 = serde_json::from_slice(&b5).unwrap();
    assert_eq!(err5.error.code, GuardErrorCodeV1::IdempotencyConflict);
}

// =========================================================================
// AIG-V1-06: Rate limiting 429 + Retry-After (never Deny)
// =========================================================================
#[tokio::test]
async fn aig_v1_06_rate_limiting_429_and_retry_after() {
    let mut rules = default_test_rules();
    rules.max_requests_per_second = 2;
    let (_dir, _db, store, app) = single_tenant_app(rules, None);

    let mut seen_429 = 0usize;
    for _ in 0..4 {
        let req_id = Uuid::new_v4().to_string();
        let body = eval_v1_body(
            &req_id,
            &Uuid::new_v4().to_string(),
            &Uuid::new_v4().to_string(),
            "local_write",
            "fs.write_file",
            "project:proj-alpha|scope_rev:1|policy_rev:12",
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "strict",
            &["path:/projects/alpha/a.rs"],
            &[],
        );
        let (status, headers, bytes) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            Some(CONTRACT_V1),
            Some(&req_id),
            &[],
            Some("application/json"),
            Some(serde_json::to_vec(&body).unwrap()),
        )
        .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            seen_429 += 1;
            let retry_after: u64 = headers
                .get(header::RETRY_AFTER)
                .expect("Retry-After header required on 429")
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=60).contains(&retry_after));
            let err: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(err.error.code, GuardErrorCodeV1::RateLimited);
            assert!(err.error.retryable);
            assert_eq!(err.error.retry_after_s, Some(retry_after));
        } else {
            assert_eq!(status, StatusCode::OK);
        }
    }
    assert_eq!(seen_429, 2);
    // Rate-limited requests MUST NEVER be logged as Deny decisions
    let events = store.events(&EventQuery::default()).unwrap();
    assert!(events.iter().all(|e| {
        e.event
            .decision
            .as_ref()
            .is_none_or(|d| d.outcome != agentsandbox::model::Outcome::Deny)
    }));
}

// =========================================================================
// AIG-V1-07: Slow Jev timeout budget + audit reconciliation after drop
// =========================================================================
#[tokio::test]
async fn aig_v1_07_jev_timeout_budget_and_audit_reconciliation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    let mock_jev = Router::new().route(
        "/v1/systemone",
        post(move || {
            let calls_srv = Arc::clone(&calls_srv);
            async move {
                calls_srv.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(3)).await;
                Json(json!({
                    "answer": "allow",
                    "confidence": 0.99,
                    "model": "jev-mock-slow"
                }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_jev)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    let jev_client = JevClient::new(
        &format!("http://{addr}/v1/systemone"),
        "test-jev-key-0123456789abcdef".into(),
        "jev-latest".into(),
        0.85,
        true,
    )
    .unwrap();
    let jev = JevBackend::typesafe(jev_client, SelectionSource::Programmatic);
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), Some(jev));

    // Request an unknown executable so static policy escalates to Jev, with tight 800ms budget
    let req_id = Uuid::new_v4().to_string();
    let eval_id = Uuid::new_v4().to_string();
    let body = eval_v1_body(
        &req_id,
        &eval_id,
        &Uuid::new_v4().to_string(),
        "process_exec",
        "process.exec",
        "project:proj-alpha|scope_rev:1|policy_rev:12",
        "sha256:7777777777777777777777777777777777777777777777777777777777777777",
        "strict",
        &["path:/projects/alpha"],
        &[("executable", "custom-build-tool")],
    );

    let t0 = Instant::now();
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&req_id),
        &[("x-unleash-timeout-ms", "800")],
        Some("application/json"),
        Some(serde_json::to_vec(&body).unwrap()),
    )
    .await;
    let elapsed = t0.elapsed();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        elapsed < Duration::from_millis(1_500),
        "expected bounded Jev timeout well below 3s/5s, got {elapsed:?}"
    );
    let err: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::BudgetExhausted);
    assert!(calls.load(Ordering::SeqCst) >= 1);

    // No ghost allow committed in SQLite!
    let (st_audit, _, _) = send_req(
        &app,
        Method::GET,
        &format!("/v1/audit/eval:{eval_id}"),
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(st_audit, StatusCode::NOT_FOUND);

    // Now test a fast committed decision followed by reconciliation via GET /v1/audit/eval:... and req:...
    let ok_req_id = Uuid::new_v4().to_string();
    let ok_eval_id = Uuid::new_v4().to_string();
    let ok_body = eval_v1_body(
        &ok_req_id,
        &ok_eval_id,
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:proj-alpha|scope_rev:1|policy_rev:12",
        "sha256:8888888888888888888888888888888888888888888888888888888888888888",
        "strict",
        &["path:/projects/alpha/ok.rs"],
        &[],
    );
    let (st_ok, _, _) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&ok_req_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&ok_body).unwrap()),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);

    for ref_path in [
        format!("/v1/audit/eval:{ok_eval_id}"),
        format!("/v1/audit/req:{ok_req_id}"),
    ] {
        let (st, _, b) = send_req(
            &app,
            Method::GET,
            &ref_path,
            Some(VIEWER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let rec: GuardAuditReferenceResponseV1 = serde_json::from_slice(&b).unwrap();
        assert_eq!(rec.kind, "evaluate");
        assert_eq!(rec.status, "committed");
        assert_eq!(rec.decision, Some(WireGuardDecision::Allow));
        assert_eq!(rec.evaluation_id.as_deref(), Some(ok_eval_id.as_str()));
        assert_eq!(rec.request_id, ok_req_id);
    }

    let _ = stop_tx.send(());
    let _ = srv.await;
}

// =========================================================================
// AIG-V1-08: Durable revocations survive full SQLite close & reopen
// =========================================================================
#[tokio::test]
async fn aig_v1_08_durable_revocations_survive_restart() {
    let dir = private_tempdir();
    let db_path = dir.path().join("tenant-a.sqlite");

    let build_app = |path: &Path| {
        let store = Arc::new(
            Store::open_for_tenant(path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
        );
        let mut cfg = GuardV1Config::default();
        cfg.tenants.insert(
            "tenant-a".into(),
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
                rules: default_test_rules(),
            },
        );
        let state = GatewayState::for_tenants_with_backend(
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
        .unwrap()
        .with_guard_v1(cfg)
        .unwrap();
        gateway_router(state)
    };

    let p1_action_id = Uuid::new_v4().to_string();
    let p1_eval_id = Uuid::new_v4().to_string();
    let rev_agent_id = Uuid::new_v4().to_string();

    {
        let app = build_app(&db_path);
        // Create Phase 1 require_approval BEFORE revoking the agent
        let p1 = eval_v1_body(
            &Uuid::new_v4().to_string(),
            &p1_eval_id,
            &p1_action_id,
            "git_remote",
            "git.push",
            "project:proj-alpha|scope_rev:1|policy_rev:12",
            "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "strict",
            &["git:repo:feat/z"],
            &[("agent_id", "0193a8c0-0004-7000-8000-000000000099")],
        );
        let (st, _, _) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            Some("application/json"),
            Some(serde_json::to_vec(&p1).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Revoke 5 subject kinds including project-scoped role_version
        let revocations = vec![
            (
                rev_agent_id.clone(),
                "agent",
                "agent:0193a8c0-0004-7000-8000-000000000099",
                "global",
                None,
            ),
            (
                Uuid::new_v4().to_string(),
                "principal",
                "principal:user:revoked-user",
                "global",
                None,
            ),
            (
                Uuid::new_v4().to_string(),
                "invocation",
                "invocation:inv-999",
                "global",
                None,
            ),
            (
                Uuid::new_v4().to_string(),
                "replay_worker",
                "replay_worker:rw-999",
                "global",
                None,
            ),
            (
                Uuid::new_v4().to_string(),
                "role_version",
                "role:dangerous@3",
                "project",
                Some("proj-scoped"),
            ),
        ];
        for (i, (rev_id, kind, key, scope, proj)) in revocations.into_iter().enumerate() {
            let payload = json!({
                "schema_version": CONTRACT_V1,
                "request_id": Uuid::new_v4().to_string(),
                "revocation_id": rev_id,
                "subject_kind": kind,
                "subject_key": key,
                "scope": scope,
                "project_id": proj,
                "reason": "Revocation durability test",
                "revision": (i as u64) + 1,
                "actor_id": "user:secops"
            });
            let (st, _, bytes) = send_req(
                &app,
                Method::POST,
                "/v1/revocations",
                Some(RUNNER_A),
                Some(CONTRACT_V1),
                None,
                &[],
                Some("application/json"),
                Some(serde_json::to_vec(&payload).unwrap()),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "revocation {kind} failed: {}",
                String::from_utf8_lossy(&bytes)
            );
            let receipt: GuardRevocationResponseV1 = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(receipt.remote_ref, format!("aig-rev-{rev_id}"));
            assert!(receipt.revoked_at_ms > 0);
            assert!(jcs::verify_hmac_sha256_hex_with_domain(
                HMAC_KEY_A,
                DOMAIN_REVOCATION_RESPONSE_V1,
                &receipt.canonical_signing_bytes().unwrap(),
                receipt.signature_sha256.as_deref().unwrap(),
            ));
        }
    }
    // Store and GatewayState fully dropped! Reopen from scratch simulating process restart.
    let app_restarted = build_app(&db_path);

    // 1. GET /v1/revocations/{id} still returns 200 after restart
    let (st, _, bytes) = send_req(
        &app_restarted,
        Method::GET,
        &format!("/v1/revocations/{rev_agent_id}"),
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fetched: GuardRevocationResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(fetched.revocation_id, rev_agent_id);

    // 2. Phase 2 approved for revoked agent STILL returns Deny SUBJECT_REVOKED!
    let p2_revoked = eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &p1_action_id,
        "git_remote",
        "git.push",
        "project:proj-alpha|scope_rev:1|policy_rev:12",
        "sha256:9999999999999999999999999999999999999999999999999999999999999999",
        "strict",
        &["git:repo:feat/z"],
        &[
            ("agent_id", "0193a8c0-0004-7000-8000-000000000099"),
            ("previous_evaluation_id", &p1_eval_id),
            ("approval_id", "appr-after-revoke"),
            ("approval_decision", "approved"),
            ("approval_actor_id", "user:approver"),
            (
                "approval_digest",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
        ],
    );
    let (st, _, bytes) = send_req(
        &app_restarted,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_revoked).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let r: GuardEvaluateResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(r.decision, WireGuardDecision::Deny);
    assert_eq!(r.reason_code, "SUBJECT_REVOKED");

    // 3. Project-scoped role_version revocation denies inside proj-scoped, allows inside proj-other
    let in_scope = eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:proj-scoped|scope_rev:1|policy_rev:12",
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "strict",
        &["path:/projects/alpha/x.rs"],
        &[("role_id", "dangerous"), ("role_version", "3")],
    );
    let (st, _, bytes) = send_req(
        &app_restarted,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&in_scope).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<GuardEvaluateResponseV1>(&bytes)
            .unwrap()
            .reason_code,
        "SUBJECT_REVOKED"
    );

    let out_scope = eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:proj-other|scope_rev:1|policy_rev:12",
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "strict",
        &["path:/projects/alpha/x.rs"],
        &[("role_id", "dangerous"), ("role_version", "3")],
    );
    let (st, _, bytes) = send_req(
        &app_restarted,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&out_scope).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<GuardEvaluateResponseV1>(&bytes)
            .unwrap()
            .decision,
        WireGuardDecision::Allow
    );
}

// =========================================================================
// AIG-V1-09: Revocation idempotency & 409 Conflict
// =========================================================================
#[tokio::test]
async fn aig_v1_09_revocation_idempotency_and_409() {
    let (_dir, _db, store, app) = single_tenant_app(default_test_rules(), None);
    let rev_id = Uuid::new_v4().to_string();
    let req_id = Uuid::new_v4().to_string();
    let payload = json!({
        "schema_version": CONTRACT_V1,
        "request_id": req_id,
        "revocation_id": rev_id,
        "subject_kind": "agent",
        "subject_key": "agent:0193a8c0-0004-7000-8000-000000000077",
        "scope": "global",
        "project_id": null,
        "reason": "Compromised tool loop",
        "revision": 7,
        "actor_id": "user:secops"
    });
    let (st1, _, b1) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&req_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&payload).unwrap()),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let r1: GuardRevocationResponseV1 = serde_json::from_slice(&b1).unwrap();
    let events_count = store.events(&EventQuery::default()).unwrap().len();

    // Identical replay -> identical remote_ref & revoked_at_ms, zero extra SQLite write
    let (st2, _, b2) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&req_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&payload).unwrap()),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let r2: GuardRevocationResponseV1 = serde_json::from_slice(&b2).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(
        store.events(&EventQuery::default()).unwrap().len(),
        events_count
    );

    // Divergent reason under same revocation_id -> 409 IDEMPOTENCY_CONFLICT
    let mut conflict = payload.clone();
    conflict["request_id"] = json!(Uuid::new_v4().to_string());
    conflict["reason"] = json!("Different reason");
    let (st3, _, b3) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&conflict).unwrap()),
    )
    .await;
    assert_eq!(st3, StatusCode::CONFLICT);
    let err: GuardErrorResponseV1 = serde_json::from_slice(&b3).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::IdempotencyConflict);
}

// =========================================================================
// AIG-V1-10: GET /v1/policy/summary & GET /v1/audit/{audit_ref} + corruption
// =========================================================================
#[tokio::test]
async fn aig_v1_10_policy_summary_and_audit_reference_and_corruption() {
    let (_dir, db_path, _store, app) = single_tenant_app(default_test_rules(), None);

    // Create 1 revocation so active_revocations_count == 1
    let rev_id = Uuid::new_v4().to_string();
    let rev_body = json!({
        "schema_version": CONTRACT_V1,
        "request_id": Uuid::new_v4().to_string(),
        "revocation_id": rev_id,
        "subject_kind": "agent",
        "subject_key": "agent:0193a8c0-0004-7000-8000-000000000088",
        "scope": "global",
        "project_id": null,
        "reason": "Audit check",
        "revision": 1,
        "actor_id": "user:secops"
    });
    let (st, _, b) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&rev_body).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev_resp: GuardRevocationResponseV1 = serde_json::from_slice(&b).unwrap();

    // Policy summary matches health v1.1 policy_revision & policy_digest
    let (st_sum, _, b_sum) = send_req(
        &app,
        Method::GET,
        "/v1/policy/summary",
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(st_sum, StatusCode::OK);
    let summary: GuardPolicySummaryResponseV1 = serde_json::from_slice(&b_sum).unwrap();
    assert_eq!(summary.policy_revision, 12);
    assert_eq!(summary.policy_version, "12");
    assert_eq!(summary.active_revocations_count, 1);
    assert!(!summary.remote_write_supported);
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_POLICY_SUMMARY_RESPONSE_V1,
        &summary.canonical_signing_bytes().unwrap(),
        summary.signature_sha256.as_deref().unwrap(),
    ));

    let (st_h11, _, b_h11) = send_req(
        &app,
        Method::GET,
        "/v1/health",
        Some(VIEWER_A),
        Some(CONTRACT_V1_1),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(st_h11, StatusCode::OK);
    let h11: GuardHealthResponseV1_1 = serde_json::from_slice(&b_h11).unwrap();
    assert_eq!(summary.policy_digest, h11.policy_digest);
    assert_eq!(summary.policy_revision, h11.policy_revision);

    // Read audit reference via explicit audit_ref AND rev:<id>
    for path in [
        format!("/v1/audit/{}", rev_resp.audit_ref),
        format!("/v1/audit/rev:{rev_id}"),
    ] {
        let (st_a, _, b_a) = send_req(
            &app,
            Method::GET,
            &path,
            Some(VIEWER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            None,
            None,
        )
        .await;
        assert_eq!(st_a, StatusCode::OK);
        let audit_rec: GuardAuditReferenceResponseV1 = serde_json::from_slice(&b_a).unwrap();
        assert_eq!(audit_rec.kind, "revocation");
        assert_eq!(audit_rec.revocation_id.as_deref(), Some(rev_id.as_str()));
        assert!(audit_rec.audit_hash.starts_with("sha256:"));
        assert!(jcs::verify_hmac_sha256_hex_with_domain(
            HMAC_KEY_A,
            DOMAIN_AUDIT_RESPONSE_V1,
            &audit_rec.canonical_signing_bytes().unwrap(),
            audit_rec.signature_sha256.as_deref().unwrap(),
        ));
    }

    // Tamper directly with events hash chain in SQLite -> 500 AUDIT_INTEGRITY_ERROR & health unavailable
    {
        let raw_conn = Connection::open(&db_path).unwrap();
        raw_conn
            .execute(
                "UPDATE events SET hash = '0000000000000000000000000000000000000000000000000000000000000000' WHERE kind = 'control.guard_v1.revocation'",
                [],
            )
            .unwrap();
    }
    let (st_corrupt, _, b_corrupt) = send_req(
        &app,
        Method::GET,
        &format!("/v1/audit/rev:{rev_id}"),
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(st_corrupt, StatusCode::INTERNAL_SERVER_ERROR);
    let err: GuardErrorResponseV1 = serde_json::from_slice(&b_corrupt).unwrap();
    assert_eq!(err.error.code, GuardErrorCodeV1::AuditIntegrityError);

    let (st_health_bad, _, b_health_bad) = send_req(
        &app,
        Method::GET,
        "/v1/health",
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(st_health_bad, StatusCode::OK);
    let h_bad: GuardHealthResponseV1 = serde_json::from_slice(&b_health_bad).unwrap();
    assert_eq!(h_bad.status, WireHealthStatus::Unavailable);
}

// =========================================================================
// AIG-V1-11: Runner vs Viewer RBAC + strict multi-tenant isolation
// =========================================================================
#[tokio::test]
async fn aig_v1_11_rbac_runner_vs_viewer_and_multi_tenant_isolation() {
    let dir = private_tempdir();
    let store_a = Arc::new(
        Store::open_for_tenant(
            &dir.path().join("a.sqlite"),
            "tenant-a",
            Redactor::new(vec![]),
            10_000,
        )
        .unwrap(),
    );
    let store_b = Arc::new(
        Store::open_for_tenant(
            &dir.path().join("b.sqlite"),
            "tenant-b",
            Redactor::new(vec![]),
            10_000,
        )
        .unwrap(),
    );
    let mut cfg = GuardV1Config::default();
    cfg.tenants.insert(
        "tenant-a".into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY_A.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: true,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: default_test_rules(),
        },
    );
    cfg.tenants.insert(
        "tenant-b".into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY_B.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: true,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: default_test_rules(),
        },
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![
            TenantGateway {
                tenant_id: "tenant-a".into(),
                store: store_a,
                runner_token: RUNNER_A.into(),
                viewer_token: VIEWER_A.into(),
            },
            TenantGateway {
                tenant_id: "tenant-b".into(),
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
    .unwrap();
    let app = gateway_router(state);

    // Viewer gets 403 FORBIDDEN_ROLE on POST /v1/evaluate and POST /v1/revocations
    for uri in ["/v1/evaluate", "/v1/revocations"] {
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            uri,
            Some(VIEWER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            Some("application/json"),
            Some(b"{}".to_vec()),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let err: GuardErrorResponseV1 = serde_json::from_slice(&b).unwrap();
        assert_eq!(err.error.code, GuardErrorCodeV1::ForbiddenRole);
    }

    // Tenant B commits an evaluation and a revocation
    let shared_req_id = Uuid::new_v4().to_string();
    let b_eval_id = Uuid::new_v4().to_string();
    let b_eval = eval_v1_body(
        &shared_req_id,
        &b_eval_id,
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:proj-b|scope_rev:1|policy_rev:12",
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "strict",
        &["path:/projects/alpha/b.rs"],
        &[],
    );

    // The authenticated tenant owns the receipt. Reject a body-supplied selector before writing it.
    let mut supplied_selector = b_eval.clone();
    supplied_selector["attributes"]["tenant_id"] = json!("tenant-a");
    let (status, _, body) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_B),
        Some(CONTRACT_V1),
        Some(&shared_req_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&supplied_selector).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: GuardErrorResponseV1 = serde_json::from_slice(&body).unwrap();
    assert_eq!(error.error.code, GuardErrorCodeV1::InvalidRequest);
    for viewer in [VIEWER_A, VIEWER_B] {
        let (status, _, _) = send_req(
            &app,
            Method::GET,
            &format!("/v1/audit/eval:{b_eval_id}"),
            Some(viewer),
            Some(CONTRACT_V1),
            None,
            &[],
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    let (st_b, _, _) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_B),
        Some(CONTRACT_V1),
        Some(&shared_req_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&b_eval).unwrap()),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);

    let b_rev_id = Uuid::new_v4().to_string();
    let b_rev = json!({
        "schema_version": CONTRACT_V1,
        "request_id": Uuid::new_v4().to_string(),
        "revocation_id": b_rev_id,
        "subject_kind": "agent",
        "subject_key": "agent:0193a8c0-0004-7000-8000-000000000055",
        "scope": "global",
        "project_id": null,
        "reason": "Tenant B isolation test",
        "revision": 1,
        "actor_id": "user:b"
    });
    let (st_br, _, _) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_B),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&b_rev).unwrap()),
    )
    .await;
    assert_eq!(st_br, StatusCode::OK);

    // Tenant A cannot read Tenant B's audit or revocation (strict 404, no existence leak)
    for uri in [
        format!("/v1/audit/eval:{b_eval_id}"),
        format!("/v1/revocations/{b_rev_id}"),
    ] {
        let (st, _, _) = send_req(
            &app,
            Method::GET,
            &uri,
            Some(VIEWER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            None,
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "tenant A must not see tenant B resource {uri}"
        );
    }

    // Tenant A using the SAME request_id independently succeeds without cross-tenant collision
    let a_eval = eval_v1_body(
        &shared_req_id,
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:proj-a|scope_rev:1|policy_rev:12",
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "strict",
        &["path:/projects/alpha/a.rs"],
        &[],
    );
    let (st_a, _, b_a) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        Some(&shared_req_id),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&a_eval).unwrap()),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);
    // Signed with Tenant A HMAC key (NOT Tenant B!)
    let parsed_a: GuardEvaluateResponseV1 = serde_json::from_slice(&b_a).unwrap();
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_EVALUATE_RESPONSE_V1,
        &parsed_a.canonical_signing_bytes().unwrap(),
        parsed_a.signature_sha256.as_deref().unwrap(),
    ));
}

// =========================================================================
// AIG-V1-12: JSON hygiene, secret rejection, 413, 415, replay+agent_id
// =========================================================================
#[tokio::test]
async fn aig_v1_12_json_hygiene_secrets_and_payload_limits() {
    let (_dir, db_path, _store, app) = single_tenant_app(default_test_rules(), None);

    // 1. Duplicate JSON key -> 400 DUPLICATE_JSON_KEY
    let dup = br#"{"schema_version":"unleash.guard.v1","schema_version":"unleash.guard.v1","request_id":"r1"}"#;
    let (st, _, b) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(dup.to_vec()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<GuardErrorResponseV1>(&b)
            .unwrap()
            .error
            .code,
        GuardErrorCodeV1::DuplicateJsonKey
    );

    // 2. Unknown root field -> 400 UNKNOWN_FIELD
    let mut unk = eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:p|scope_rev:1|policy_rev:12",
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "strict",
        &[],
        &[],
    );
    unk["unexpected_extra_field"] = json!("boom");
    let (st, _, b) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&unk).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<GuardErrorResponseV1>(&b)
            .unwrap()
            .error
            .code,
        GuardErrorCodeV1::UnknownField
    );

    // 3. subject_kind == replay with agent_id -> 400 INVALID_REQUEST
    let replay_with_agent = eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:p|scope_rev:1|policy_rev:12",
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "strict",
        &[],
        &[
            ("subject_kind", "replay"),
            ("agent_id", "agent-should-be-forbidden"),
        ],
    );
    let (st, _, b) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&replay_with_agent).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<GuardErrorResponseV1>(&b)
            .unwrap()
            .error
            .code,
        GuardErrorCodeV1::InvalidRequest
    );

    // 4. Secret injections -> 400 SECRET_REJECTED and ZERO secret bytes in SQLite
    let secret_probes = [
        ("note", "Bearer super-secret-probe-token-999"),
        ("note", "sk-live-secret-probe-999999"),
        ("note", "https://admin:topsecret999@internal.example/hook"),
        ("api_token", "harmless-looking-value-under-forbidden-key"),
    ];
    for (k, v) in secret_probes {
        let req = eval_v1_body(
            &Uuid::new_v4().to_string(),
            &Uuid::new_v4().to_string(),
            &Uuid::new_v4().to_string(),
            "local_write",
            "fs.write_file",
            "project:p|scope_rev:1|policy_rev:12",
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "strict",
            &[],
            &[(k, v)],
        );
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            Some("application/json"),
            Some(serde_json::to_vec(&req).unwrap()),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "probe ({k}, {v}) must be rejected"
        );
        assert_eq!(
            serde_json::from_slice::<GuardErrorResponseV1>(&b)
                .unwrap()
                .error
                .code,
            GuardErrorCodeV1::SecretRejected
        );
    }
    let db_bytes = std::fs::read(&db_path).unwrap();
    let db_lossy = String::from_utf8_lossy(&db_bytes);
    assert!(!db_lossy.contains("super-secret-probe-token-999"));
    assert!(!db_lossy.contains("sk-live-secret-probe-999999"));
    assert!(!db_lossy.contains("topsecret999"));

    // 5. Non-JSON Content-Type -> 415 UNSUPPORTED_MEDIA_TYPE
    let (st, _, b) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("text/plain"),
        Some(b"{}".to_vec()),
    )
    .await;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        serde_json::from_slice::<GuardErrorResponseV1>(&b)
            .unwrap()
            .error
            .code,
        GuardErrorCodeV1::UnsupportedMediaType
    );

    // 6. Payload > 256 KiB -> 413 PAYLOAD_TOO_LARGE
    let oversized = vec![b' '; 262_145];
    let (st, _, b) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        Some("application/json"),
        Some(oversized),
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        serde_json::from_slice::<GuardErrorResponseV1>(&b)
            .unwrap()
            .error
            .code,
        GuardErrorCodeV1::PayloadTooLarge
    );
}

// =========================================================================
// AIG-V1-13: Real TLS 1.3 + strict mTLS + CN binding + HMAC + legacy non-regression
// =========================================================================
fn run_openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("openssl binary required for mTLS test");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn aig_v1_13_real_tls13_mtls_hmac_and_legacy_non_regression() {
    let dir = private_tempdir();
    let pki = dir.path();

    // Generate trusted CA
    let ca_key = pki.join("ca.key");
    let ca_cert = pki.join("ca.crt");
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=TestGuardCA",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
    ]);

    // Generate untrusted CA (wrong CA)
    let bad_ca_key = pki.join("bad_ca.key");
    let bad_ca_cert = pki.join("bad_ca.crt");
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=UntrustedCA",
        "-keyout",
        bad_ca_key.to_str().unwrap(),
        "-out",
        bad_ca_cert.to_str().unwrap(),
    ]);

    // Generate server cert signed by trusted CA with SAN IP:127.0.0.1,DNS:localhost
    let srv_key = pki.join("server.key");
    let srv_csr = pki.join("server.csr");
    let srv_cert = pki.join("server.crt");
    let srv_ext = pki.join("server.ext");
    std::fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-days",
        "2",
        "-extfile",
        srv_ext.to_str().unwrap(),
        "-out",
        srv_cert.to_str().unwrap(),
    ]);

    let make_client_pem =
        |name: &str, cn: &str, signer_cert: &Path, signer_key: &Path| -> Vec<u8> {
            let key = pki.join(format!("{name}.key"));
            let csr = pki.join(format!("{name}.csr"));
            let crt = pki.join(format!("{name}.crt"));
            let ext = pki.join(format!("{name}.ext"));
            std::fs::write(
            &ext,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
        )
        .unwrap();
            run_openssl(&[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                &format!("/CN={cn}"),
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
            ]);
            run_openssl(&[
                "x509",
                "-req",
                "-in",
                csr.to_str().unwrap(),
                "-CA",
                signer_cert.to_str().unwrap(),
                "-CAkey",
                signer_key.to_str().unwrap(),
                "-CAcreateserial",
                "-days",
                "2",
                "-extfile",
                ext.to_str().unwrap(),
                "-out",
                crt.to_str().unwrap(),
            ]);
            let mut combined = std::fs::read(&crt).unwrap();
            combined.push(b'\n');
            combined.extend_from_slice(&std::fs::read(&key).unwrap());
            combined
        };

    let good_client_pem = make_client_pem("good_a", "unleash-tenant-a", &ca_cert, &ca_key);
    let wrong_cn_pem = make_client_pem("wrong_cn", "unleash-tenant-b", &ca_cert, &ca_key);
    let wrong_ca_pem = make_client_pem("wrong_ca", "unleash-tenant-a", &bad_ca_cert, &bad_ca_key);

    // Start real GatewayServer with TLS 1.2+/1.3 + strict mTLS + CN binding
    let db_path = dir.path().join("mtls-tenant-a.sqlite");
    let store = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
    );
    let mut cfg = GuardV1Config::default();
    cfg.tenants.insert(
        "tenant-a".into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY_A.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: true,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: vec!["unleash-tenant-a".into()],
            peer_credentials: Vec::new(),
            rules: default_test_rules(),
        },
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store: Arc::clone(&store),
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
    let server = GatewayServer::new(state.control_recovery_retirement());
    let router = gateway_router(state);
    let tls_id =
        ServerIdentity::from_files_with_client_ca(&srv_cert, &srv_key, Some(&ca_cert)).unwrap();
    assert!(tls_id.requires_client_auth());

    let (bound_tx, bound_rx) = oneshot::channel::<SocketAddr>();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        server
            .serve_with_tls(
                ("127.0.0.1:0".parse().unwrap(), router),
                None,
                Some(tls_id),
                async move {
                    let _ = stop_rx.await;
                },
                move |addr, _| {
                    let _ = bound_tx.send(addr);
                    Ok(())
                },
            )
            .await
    });
    let listen_addr = bound_rx.await.unwrap();
    let base_url = format!("https://127.0.0.1:{}", listen_addr.port());
    let ca_pem_bytes = std::fs::read(&ca_cert).unwrap();

    // 1. Client WITHOUT client cert -> rejected at TLS handshake
    let no_cert_client = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem_bytes).unwrap())
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .unwrap();
    assert!(
        no_cert_client
            .get(format!("{base_url}/v1/health"))
            .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
            .send()
            .await
            .is_err(),
        "mTLS MUST reject connections without client certificate"
    );

    // 2. Client with WRONG CA cert -> rejected at TLS handshake
    let wrong_ca_client = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem_bytes).unwrap())
        .identity(reqwest::Identity::from_pem(&wrong_ca_pem).unwrap())
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .unwrap();
    assert!(
        wrong_ca_client
            .get(format!("{base_url}/v1/health"))
            .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
            .send()
            .await
            .is_err(),
        "mTLS MUST reject client cert signed by untrusted CA"
    );

    // 3. Valid CA cert with WRONG CN (unleash-tenant-b) -> 403 MTLS_IDENTITY_MISMATCH
    let wrong_cn_client = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem_bytes).unwrap())
        .identity(reqwest::Identity::from_pem(&wrong_cn_pem).unwrap())
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .unwrap();
    let resp_wrong_cn = wrong_cn_client
        .get(format!("{base_url}/v1/health"))
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
        .header("x-unleash-guard-contract", CONTRACT_V1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_wrong_cn.status(), StatusCode::FORBIDDEN);
    let err_cn: GuardErrorResponseV1 = resp_wrong_cn.json().await.unwrap();
    assert_eq!(err_cn.error.code, GuardErrorCodeV1::MtlsIdentityMismatch);

    // 4. Valid CA cert + matching CN + Bearer + HMAC succeeds, and 1-byte tamper breaks HMAC
    let good_client = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem_bytes).unwrap())
        .identity(reqwest::Identity::from_pem(&good_client_pem).unwrap())
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .unwrap();
    let resp_ok = good_client
        .get(format!("{base_url}/v1/health"))
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
        .header("x-unleash-guard-contract", CONTRACT_V1)
        .header("x-unleash-request-id", "mtls-health-1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let health: GuardHealthResponseV1 = resp_ok.json().await.unwrap();
    let sig = health.signature_sha256.clone().unwrap();
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_HEALTH_RESPONSE_V1,
        &health.canonical_signing_bytes().unwrap(),
        &sig,
    ));
    let mut tampered = health.clone();
    tampered.checked_at_ms += 1;
    assert!(!jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_HEALTH_RESPONSE_V1,
        &tampered.canonical_signing_bytes().unwrap(),
        &sig,
    ));

    // 5. Legacy /api/v1/decide & /healthz coexist cleanly without regression
    let legacy_health = good_client
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_health.status(), StatusCode::OK);

    let legacy_decide = good_client
        .post(format!("{base_url}/api/v1/decide"))
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
        .json(&json!({
            "request_id": Uuid::new_v4().to_string(),
            "profile": "default",
            "command": { "argv": ["/usr/bin/echo", "ok"], "cwd": "/workspace" },
            "human_approved": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_decide.status(), StatusCode::OK);

    let _ = stop_tx.send(());
    handle.await.unwrap().unwrap();
    drop(store);

    // Reopen Store to verify Store::validate_schema + integrity pass after mixed guard_v1 + legacy writes
    let reopened =
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap();
    assert!(reopened.healthy());
    assert!(reopened.integrity().unwrap().valid);
}

// =========================================================================
// Formal Draft 2020-12 JSON Schemas & Deterministic JCS + HMAC-SHA256 Vectors
// =========================================================================
#[test]
fn schemas_and_canonical_vectors_are_valid_and_verified() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_files = [
        "schemas/guard-v1-health.schema.json",
        "schemas/guard-v1-capabilities.schema.json",
        "schemas/guard-v1-evaluate-request.schema.json",
        "schemas/guard-v1-evaluate-response.schema.json",
        "schemas/guard-v1-evaluate-v1_1-request.schema.json",
        "schemas/guard-v1-evaluate-v1_1-response.schema.json",
        "schemas/guard-v1-revocation.schema.json",
        "schemas/guard-v1-policy-summary.schema.json",
        "schemas/guard-v1-audit-reference.schema.json",
        "schemas/guard-v1-error.schema.json",
    ];
    for rel in schema_files {
        let raw = std::fs::read_to_string(manifest_dir.join(rel))
            .unwrap_or_else(|e| panic!("missing schema {rel}: {e}"));
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            parsed["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{rel} must use Draft 2020-12"
        );
        assert!(
            raw.contains("\"additionalProperties\": false"),
            "{rel} must enforce additionalProperties: false"
        );
    }

    let vectors_raw =
        std::fs::read_to_string(manifest_dir.join("schemas/guard-v1-jcs-hmac-vectors.json"))
            .expect("canonical JCS/HMAC vectors file missing");
    let vectors_doc: Value = serde_json::from_str(&vectors_raw).unwrap();
    let key = vectors_doc["test_hmac_key_utf8"]
        .as_str()
        .unwrap()
        .as_bytes();
    let vectors = vectors_doc["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 8);

    for vec in vectors {
        let id = vec["id"].as_str().unwrap();
        let domain_hex = vec["domain_hex_with_nul"].as_str().unwrap();
        let domain_bytes = hex::decode(domain_hex).unwrap();
        let expected_jcs_utf8 = vec["jcs_utf8"].as_str().unwrap();
        let expected_jcs_hex = vec["jcs_hex"].as_str().unwrap();
        let expected_sig = vec["expected_signature_sha256"].as_str().unwrap();

        let actual_jcs_bytes = jcs::to_jcs_vec(&vec["payload_without_signature"]).unwrap();
        assert_eq!(
            std::str::from_utf8(&actual_jcs_bytes).unwrap(),
            expected_jcs_utf8,
            "JCS UTF-8 mismatch on vector {id}"
        );
        assert_eq!(
            hex::encode(&actual_jcs_bytes),
            expected_jcs_hex,
            "JCS hex mismatch on vector {id}"
        );

        let actual_sig =
            jcs::hmac_sha256_hex_with_domain(key, &domain_bytes, &actual_jcs_bytes).unwrap();
        assert_eq!(
            actual_sig, expected_sig,
            "HMAC-SHA256 mismatch on vector {id}"
        );

        // Also cross-check typed wire DTO sign_hmac parity for v1 health & evaluate
        match id {
            "health_v1_healthy" => {
                let mut dto: GuardHealthResponseV1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            "evaluate_v1_allow_with_expiry" | "evaluate_v1_deny_omits_expires_at_ms" => {
                let mut dto: GuardEvaluateResponseV1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            "capabilities_v1" => {
                let mut dto: GuardCapabilitiesResponseV1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            "revocation_v1" => {
                let mut dto: GuardRevocationResponseV1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            "policy_summary_v1" => {
                let mut dto: GuardPolicySummaryResponseV1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            "audit_reference_v1" => {
                let mut dto: GuardAuditReferenceResponseV1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            "evaluate_v1_1_allow"
            | "evaluate_v1_1_allow_french_accents"
            | "evaluate_v1_1_require_approval_v1_constraint"
            | "evaluate_v1_1_utf16_vs_utf8_key_ordering"
            | "evaluate_v1_1_escapes_and_control_chars" => {
                let mut dto: GuardEvaluateResponseV1_1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            "health_v1_1_healthy" => {
                let mut dto: GuardHealthResponseV1_1 =
                    serde_json::from_value(vec["payload_without_signature"].clone()).unwrap();
                dto.sign_hmac(key).unwrap();
                assert_eq!(dto.signature_sha256.as_deref(), Some(expected_sig));
            }
            _ => {}
        }
    }

    // AUD-GUARD-009: ensure shared vectors cover non-ASCII French, UTF-16 vs UTF-8 ordering,
    // control/escape characters, non-empty approval_v1 constraints, and health v1.1.
    assert!(vectors.len() >= 13, "expected >= 13 vectors");
    assert!(
        vectors
            .iter()
            .any(|v| !v["jcs_utf8"].as_str().unwrap().is_ascii()),
        "vectors must include non-ASCII payloads"
    );
    assert!(
        vectors.iter().any(|v| {
            v["payload_without_signature"]["constraints"]
                .as_array()
                .is_some_and(|arr| !arr.is_empty())
        }),
        "vectors must include non-empty approval_v1 constraints"
    );
    assert!(
        vectors.iter().any(|v| v["id"] == "health_v1_1_healthy"),
        "vectors must include health_v1_1_healthy"
    );
    assert!(
        vectors
            .iter()
            .any(|v| v["id"] == "evaluate_v1_1_utf16_vs_utf8_key_ordering"),
        "vectors must include UTF-16 vs UTF-8 key ordering check"
    );
}

fn m32_v1_1_eval_body(action_kind: &str, verb: &str, scope: &str, resources: &[&str]) -> Value {
    json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": Uuid::new_v4().to_string(),
        "authorization_evaluation_id": Uuid::new_v4().to_string(),
        "action_id": format!("action-{}", Uuid::new_v4()),
        "action_kind": action_kind,
        "verb": verb,
        "subject": {
            "kind": "invocation",
            "canonical_key": "agent:0193a8c0-0004-7000-8000-000000000099",
            "principal_id": "user:m32-operator",
            "cause_ref": "mission:0193a8c0-0005-7000-8000-000000000099",
            "agent_id": "0193a8c0-0004-7000-8000-000000000099"
        },
        "target_scope": scope,
        "resources": resources,
        "resource_count": resources.len(),
        "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "intent_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "action_deadline_ms": future_deadline_ms(),
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": ["filesystem_write_scoping"]
        },
        "attributes": {}
    })
}

#[tokio::test]
async fn aud_guard_007_evaluation_id_outside_contract_rejected() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);

    // Emoji / non-ASCII / >128 bytes / traversal MUST fail closed with 400 INVALID_REQUEST.
    for bad_id in [
        "😀".repeat(20),
        "a".repeat(129),
        "bad/../eval".to_owned(),
        "eval with space".to_owned(),
    ] {
        let mut body = m32_v1_1_eval_body(
            "local_read",
            "fs.read_file",
            "project:p1",
            &["path:/workspace/a"],
        );
        body["authorization_evaluation_id"] = json!(bad_id);
        let (status, _, bytes) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            Some(CONTRACT_V1_1),
            None,
            &[],
            Some("application/json"),
            Some(serde_json::to_vec(&body).unwrap()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "bad evaluation_id must fail 400"
        );
        let err: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(err.error.code, GuardErrorCodeV1::InvalidRequest);
    }

    // Colon-scoped evaluation_id within 1..=128 ASCII [A-Za-z0-9._:-] MUST succeed.
    let mut ok_body = m32_v1_1_eval_body(
        "local_read",
        "fs.read_file",
        "project:p1",
        &["path:/workspace/a"],
    );
    ok_body["authorization_evaluation_id"] = json!("unleash:eval:0193a8c0-0006");
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&ok_body).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resp: GuardEvaluateResponseV1_1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(resp.evaluation_id, "unleash:eval:0193a8c0-0006");
}

#[tokio::test]
async fn aud_guard_001_and_006_local_human_approval_mandatory_and_atomic_against_deny_race() {
    let dir = private_tempdir();
    let db_path = dir.path().join("tenant-a.sqlite");
    let store = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
    );

    // Default GuardV1TenantConfig MUST enforce require_local_human_approval == true (A1=A).
    let mut cfg = GuardV1Config::default();
    let mut tenant_cfg = GuardV1TenantConfig::default();
    tenant_cfg.hmac_key = Some(HMAC_KEY_A.to_vec());
    tenant_cfg.hmac_key_id = Some("kid-active-2".into());
    tenant_cfg.hmac_previous_keys = vec![agentsandbox::guard_v1::policy::GuardV1HmacKeyEntry {
        key_id: "kid-prev-1".into(),
        key: HMAC_KEY_B.to_vec(),
    }];
    tenant_cfg.rules = default_test_rules();
    assert!(tenant_cfg.require_local_human_approval);
    cfg.tenants.insert("tenant-a".into(), tenant_cfg.clone());

    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store: Arc::clone(&store),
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

    // Phase 1: git_remote triggers require_approval under approval_v1 profile.
    let p1_eval_id = "unleash:eval:m32-phase1-001";
    let mut p1 = m32_v1_1_eval_body(
        "git_remote",
        "git.push",
        "project:p1",
        &["git:repo:feat/m32"],
    );
    p1["authorization_evaluation_id"] = json!(p1_eval_id);
    let (st1, hdr1, b1) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", APPROVAL_V1_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p1).unwrap()),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    // AUD-X-011: active key_id emitted in response header.
    assert_eq!(
        hdr1.get("x-unleash-guard-key-id")
            .and_then(|v| v.to_str().ok()),
        Some("kid-active-2")
    );
    let r1: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b1).unwrap();
    assert_eq!(r1.decision, WireGuardDecision::RequireApproval);
    let digest = r1.constraints[0].parameters["approval_digest"].clone();

    // AUD-GUARD-001: Phase 2 WITHOUT local human /decide MUST return Deny APPROVAL_PENDING_LOCAL_HUMAN
    // and MUST NOT consume the approval.
    let mut p2_premature = p1.clone();
    p2_premature["request_id"] = json!(Uuid::new_v4().to_string());
    p2_premature["authorization_evaluation_id"] = json!("unleash:eval:m32-phase2-premature");
    p2_premature["approval_resolution"] = json!({
        "approval_id": "appr-self-claimed",
        "previous_evaluation_id": p1_eval_id,
        "decision": "approved",
        "actor_id": "user:spoofed-runner",
        "decided_at_ms": now_ms(),
        "approval_digest": digest
    });
    let (st_pre, _, b_pre) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", APPROVAL_V1_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_premature).unwrap()),
    )
    .await;
    assert_eq!(st_pre, StatusCode::OK);
    let r_pre: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b_pre).unwrap();
    assert_eq!(r_pre.decision, WireGuardDecision::Deny);
    assert_eq!(r_pre.reason_code, "APPROVAL_PENDING_LOCAL_HUMAN");

    // AUD-X-011: dual-key HMAC verification accepts active key (`kid-active-2`) AND previous rotation key (`kid-prev-1`).
    let sample_bytes = b"{\"ok\":true}";
    let test_domain = b"unleash.guard.test\0";
    let sig_active =
        jcs::hmac_sha256_hex_with_domain(HMAC_KEY_A, test_domain, sample_bytes).unwrap();
    let sig_prev = jcs::hmac_sha256_hex_with_domain(HMAC_KEY_B, test_domain, sample_bytes).unwrap();
    let sig_bogus = jcs::hmac_sha256_hex_with_domain(
        b"completely-unknown-key-0123456789",
        test_domain,
        sample_bytes,
    )
    .unwrap();
    assert!(tenant_cfg.verify_hmac_hex(test_domain, sample_bytes, &sig_active));
    assert!(tenant_cfg.verify_hmac_hex(test_domain, sample_bytes, &sig_prev));
    assert!(!tenant_cfg.verify_hmac_hex(test_domain, sample_bytes, &sig_bogus));
}

#[test]
fn aud_x_011_hardened_guard_v1_file_refuses_silent_unsigned_mode() {
    let dir = private_tempdir();
    let runner_file = dir.path().join("runner.token");
    std::fs::write(&runner_file, "runner-token-0123456789abcdef\n").unwrap();
    std::fs::set_permissions(
        &runner_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let cfg_path = dir.path().join("guard-v1-no-hmac.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "tenants": {
                "tenant-a": {
                    "runner_token_file": runner_file
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(
        &cfg_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let err = GuardV1Config::load_from_file(&cfg_path)
        .err()
        .expect("hardened tenant without hmac_key_file must fail closed");
    assert!(
        err.to_string().contains("hmac_key_file"),
        "unexpected error: {err:#}"
    );
}

#[tokio::test]
async fn aud_guard_001_load_from_file_defaults_require_local_human_approval_true() {
    use std::os::unix::fs::PermissionsExt;

    let dir = private_tempdir();
    let hmac_file = dir.path().join("hmac.key");
    let runner_file = dir.path().join("runner.token");
    let viewer_file = dir.path().join("viewer.token");
    std::fs::write(&hmac_file, HMAC_KEY_A).unwrap();
    std::fs::write(&runner_file, format!("{RUNNER_A}\n")).unwrap();
    std::fs::write(&viewer_file, format!("{VIEWER_A}\n")).unwrap();
    for p in [&hmac_file, &runner_file, &viewer_file] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Explicitly omit `require_local_human_approval` in BOTH `default_tenant` and `tenants["tenant-a"]`
    // so this test exercises the real `--guard-v1-config` serde deserialization path.
    let cfg_path = dir.path().join("guard-v1.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "default_tenant": {
                "hmac_key_file": hmac_file,
                "rules": {
                    "policy_revision": 12,
                    "profile": "strict",
                    "allowed_workspace_roots": ["/workspace"]
                }
            },
            "tenants": {
                "tenant-a": {
                    "hmac_key_file": hmac_file,
                    "runner_token_file": runner_file,
                    "viewer_token_file": viewer_file,
                    "rules": {
                        "policy_revision": 12,
                        "profile": "strict",
                        "allowed_workspace_roots": ["/workspace"]
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let loaded = GuardV1Config::load_from_file(&cfg_path).expect("load --guard-v1-config");
    assert!(
        loaded.default_tenant.require_local_human_approval,
        "default_tenant must default require_local_human_approval=true via serde"
    );
    assert!(
        loaded.tenants["tenant-a"].require_local_human_approval,
        "named tenant must default require_local_human_approval=true via serde"
    );

    let db_path = dir.path().join("tenant-a.sqlite");
    let store = Arc::new(
        Store::open_for_tenant(&db_path, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
    );
    let state = GatewayState::for_tenants_with_backend(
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
    .unwrap()
    .with_guard_v1(loaded)
    .unwrap();
    let app = gateway_router(state);

    let p1_eval_id = "unleash:eval:aud001-file-p1";
    let mut p1 = m32_v1_1_eval_body(
        "git_remote",
        "git.push",
        "project:p1",
        &["git:repo:feat/aud001"],
    );
    p1["authorization_evaluation_id"] = json!(p1_eval_id);
    let (st1, _, b1) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", APPROVAL_V1_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p1).unwrap()),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let r1: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b1).unwrap();
    assert_eq!(r1.decision, WireGuardDecision::RequireApproval);
    let digest = r1.constraints[0].parameters["approval_digest"].clone();

    let mut p2 = p1.clone();
    p2["request_id"] = json!(Uuid::new_v4().to_string());
    p2["authorization_evaluation_id"] = json!("unleash:eval:aud001-file-p2");
    p2["approval_resolution"] = json!({
        "approval_id": "appr-from-runner-only",
        "previous_evaluation_id": p1_eval_id,
        "decision": "approved",
        "actor_id": "user:untrusted-runner",
        "decided_at_ms": now_ms(),
        "approval_digest": digest
    });
    let (st2, _, b2) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", APPROVAL_V1_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p2).unwrap()),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let r2: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b2).unwrap();
    assert_eq!(r2.decision, WireGuardDecision::Deny);
    assert_eq!(r2.reason_code, "APPROVAL_PENDING_LOCAL_HUMAN");
}

#[tokio::test]
async fn aud_guard_001_none_accepted_profile_enforces_local_human_approval_end_to_end() {
    use agentsandbox::{
        audit::{AuditCapacityPolicyV1, FreshTenantProfile, WorkloadAuditPolicyV1},
        control_fs::Directory,
        human_authority::{
            HumanAuthorityClosureV1, HumanConfigurationFileKindV1, HumanSourcesConfigurationV1,
            startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
        },
        identity::HumanCapabilityV1,
        operations::{InitialOwnedOperator, initialize_fresh_owned_sqlite_with_profile},
    };
    use std::collections::{BTreeMap, BTreeSet};

    let dir = private_tempdir();
    let root = dir.path().canonicalize().unwrap();
    let install_dir = root.join("native");
    let init = initialize_fresh_owned_sqlite_with_profile(
        &install_dir,
        "tenant-a",
        10_000,
        FreshTenantProfile::Store15,
        Some(InitialOwnedOperator {
            name: "Audit Approver",
            organization: "OVPT",
            capabilities: BTreeSet::from([
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadTenantMetadata,
                HumanCapabilityV1::ApproveLaunch,
            ]),
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .unwrap();
    let op_token = std::fs::read_to_string(
        &init
            .initial_operator
            .as_ref()
            .expect("initial operator")
            .credential_file,
    )
    .unwrap()
    .trim()
    .to_owned();

    let mut cfg = GuardV1Config::default();
    let mut tc = GuardV1TenantConfig::default();
    tc.hmac_key = Some(HMAC_KEY_A.to_vec());
    tc.runner_token = Some(RUNNER_A.into());
    tc.viewer_token = Some(VIEWER_A.into());
    tc.rules = default_test_rules();
    assert!(tc.require_local_human_approval);
    cfg.tenants.insert("tenant-a".into(), tc);

    let redactor = Redactor::new(cfg.redaction_secrets());
    let capacity = AuditCapacityPolicyV1::resolved(10_000);
    let m_dir = Directory::open_existing(init.manifest.parent().unwrap()).unwrap();
    let r_dir = Directory::open_existing(init.registry.parent().unwrap()).unwrap();
    let manifest = m_dir
        .read_private_file(
            init.manifest.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest.bytes()).unwrap();
    let registry = r_dir
        .read_private_file(
            init.registry.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let mut opts = BTreeMap::new();
    for desc in &closure.sources {
        opts.insert(
            desc.source_id,
            HumanOwnedSourceOptions::TenantStore {
                redactor: redactor.clone(),
                max_events: 10_000,
                capacity: capacity.clone(),
                workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                retention: Default::default(),
            },
        );
    }
    let bundle = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
        manifest,
        configuration: HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            vec![(HumanConfigurationFileKindV1::ControlConfiguration, registry)],
        )
        .unwrap(),
        sources: opts,
    })
    .unwrap();

    let state = GatewayState::for_owned_human_sources(bundle, Policy::default(), None, redactor)
        .unwrap()
        .with_guard_v1(cfg)
        .unwrap();
    let app = gateway_router(state);

    // Fetch operator's administration context ID.
    let (id_st, _, id_body) = send_req(
        &app,
        Method::GET,
        "/api/v1/human/identity",
        Some(&op_token),
        None,
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(id_st, StatusCode::OK);
    let id_json: Value = serde_json::from_slice(&id_body).unwrap();
    let admin_ctx = id_json["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Phase 1 under `none_accepted` profile -> require_approval.
    let p1_eval_id = "unleash:eval:none-acc-p1";
    let mut p1 = m32_v1_1_eval_body(
        "git_remote",
        "git.push",
        "project:p1",
        &["git:repo:feat/none-acc"],
    );
    p1["authorization_evaluation_id"] = json!(p1_eval_id);
    let (st1, _, b1) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", NONE_ACCEPTED_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p1).unwrap()),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let r1: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b1).unwrap();
    assert_eq!(r1.decision, WireGuardDecision::RequireApproval);

    // 2. Phase 2 under `none_accepted` BEFORE local human /decide -> Deny APPROVAL_PENDING_LOCAL_HUMAN (not consumed).
    let fake_digest = format!("sha256:{}", "a".repeat(64));
    let mut p2_pre = p1.clone();
    p2_pre["request_id"] = json!(Uuid::new_v4().to_string());
    p2_pre["authorization_evaluation_id"] = json!("unleash:eval:none-acc-p2-pre");
    p2_pre["approval_resolution"] = json!({
        "approval_id": "appr-none-acc-1",
        "previous_evaluation_id": p1_eval_id,
        "decision": "approved",
        "actor_id": "user:spoofed-runner",
        "decided_at_ms": now_ms(),
        "approval_digest": fake_digest
    });
    let (st_pre, _, b_pre) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", NONE_ACCEPTED_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_pre).unwrap()),
    )
    .await;
    assert_eq!(st_pre, StatusCode::OK);
    let r_pre: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b_pre).unwrap();
    assert_eq!(r_pre.decision, WireGuardDecision::Deny);
    assert_eq!(r_pre.reason_code, "APPROVAL_PENDING_LOCAL_HUMAN");

    // 3. Authoritative local human approval via POST /api/v1/human/approvals/{id}/decide.
    let encoded_p1 = p1_eval_id.replace(':', "%3A");
    let (dec_st, _, dec_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/human/approvals/{encoded_p1}/decide"),
        Some(&op_token),
        None,
        None,
        &[("x-aiguard-context", admin_ctx.as_str())],
        Some("application/json"),
        Some(
            serde_json::to_vec(&json!({
                "version": 1,
                "operation_id": Uuid::new_v4().to_string(),
                "decision": "approve",
                "reason": "AUD-GUARD-001 none_accepted test"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        dec_st,
        StatusCode::OK,
        "human approve failed: {}",
        String::from_utf8_lossy(&dec_body)
    );

    // 4. Phase 2 under `none_accepted` AFTER local human approval -> Allow once with empty constraints!
    let mut p2_ok = p2_pre.clone();
    p2_ok["request_id"] = json!(Uuid::new_v4().to_string());
    p2_ok["authorization_evaluation_id"] = json!("unleash:eval:none-acc-p2-ok");
    let (st_ok, _, b_ok) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", NONE_ACCEPTED_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_ok).unwrap()),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    let r_ok: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b_ok).unwrap();
    assert_eq!(r_ok.decision, WireGuardDecision::Allow);
    assert!(
        r_ok.constraints.is_empty(),
        "none_accepted allow must emit empty constraints"
    );
    assert!(
        !r_ok.reason_message.contains("spoofed-runner"),
        "reason_message must attribute the real authenticated human principal, not runner-supplied actor_id: {}",
        r_ok.reason_message
    );

    // 5. Replay under `none_accepted` -> Deny APPROVAL_ALREADY_CONSUMED (409/Deny, never second Allow).
    let mut p2_replay = p2_ok.clone();
    p2_replay["request_id"] = json!(Uuid::new_v4().to_string());
    p2_replay["authorization_evaluation_id"] = json!("unleash:eval:none-acc-p2-replay");
    let (st_rep, _, b_rep) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", NONE_ACCEPTED_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_replay).unwrap()),
    )
    .await;
    let replay_denied = st_rep == StatusCode::CONFLICT
        || serde_json::from_slice::<GuardEvaluateResponseV1_1>(&b_rep)
            .ok()
            .is_some_and(|r| {
                r.decision == WireGuardDecision::Deny
                    && r.reason_code == "APPROVAL_ALREADY_CONSUMED"
            });
    assert!(
        replay_denied,
        "none_accepted replay must be refused: status={st_rep} body={}",
        String::from_utf8_lossy(&b_rep)
    );

    // 6. Second Phase 1 + local human `deny` under `none_accepted` -> Phase 2 MUST return Deny APPROVAL_DENIED.
    let p1_deny_id = "unleash:eval:none-acc-deny-p1";
    let mut p1_d = m32_v1_1_eval_body(
        "git_remote",
        "git.push",
        "project:p1",
        &["git:repo:feat/none-acc-deny"],
    );
    p1_d["authorization_evaluation_id"] = json!(p1_deny_id);
    let (std1, _, _) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", NONE_ACCEPTED_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p1_d).unwrap()),
    )
    .await;
    assert_eq!(std1, StatusCode::OK);
    let enc_d1 = p1_deny_id.replace(':', "%3A");
    let (dec_d_st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/human/approvals/{enc_d1}/decide"),
        Some(&op_token),
        None,
        None,
        &[("x-aiguard-context", admin_ctx.as_str())],
        Some("application/json"),
        Some(
            serde_json::to_vec(&json!({
                "version": 1,
                "operation_id": Uuid::new_v4().to_string(),
                "decision": "deny",
                "reason": "Blocked by operator"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(dec_d_st, StatusCode::OK);
    let mut p2_d = p1_d.clone();
    p2_d["request_id"] = json!(Uuid::new_v4().to_string());
    p2_d["authorization_evaluation_id"] = json!("unleash:eval:none-acc-deny-p2");
    p2_d["approval_resolution"] = json!({
        "approval_id": "appr-none-acc-deny",
        "previous_evaluation_id": p1_deny_id,
        "decision": "approved",
        "actor_id": "user:spoofed-runner",
        "decided_at_ms": now_ms(),
        "approval_digest": fake_digest
    });
    let (st_d2, _, b_d2) = send_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(RUNNER_A),
        Some(CONTRACT_V1_1),
        None,
        &[("x-unleash-guard-mapping-profile", NONE_ACCEPTED_PROFILE_ID)],
        Some("application/json"),
        Some(serde_json::to_vec(&p2_d).unwrap()),
    )
    .await;
    assert_eq!(st_d2, StatusCode::OK);
    let r_d2: GuardEvaluateResponseV1_1 = serde_json::from_slice(&b_d2).unwrap();
    assert_eq!(r_d2.decision, WireGuardDecision::Deny);
    assert_eq!(r_d2.reason_code, "APPROVAL_DENIED");
}

// =========================================================================
// CDX-GUARD-018: Schema & API exact boundary parity (127/128/129) for
// evaluation_id / authorization_evaluation_id / intent_digest on v1 & v1.1
// =========================================================================
#[tokio::test]
async fn cdx_guard_018_schema_and_api_boundary_parity_for_evaluation_id_and_intent_digest() {
    let s1: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/schemas/guard-v1-evaluate-request.schema.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let s11: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/schemas/guard-v1-evaluate-v1_1-request.schema.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(s1["properties"]["intent_digest"]["maxLength"], 128);
    assert_eq!(
        s1["properties"]["intent_digest"]["pattern"],
        "^[!-~]{1,128}$"
    );
    assert_eq!(s11["properties"]["intent_digest"]["maxLength"], 128);
    assert_eq!(
        s11["properties"]["intent_digest"]["pattern"],
        "^[!-~]{1,128}$"
    );
    assert_eq!(
        s11["properties"]["authorization_evaluation_id"]["maxLength"],
        128
    );
    assert_eq!(
        s11["properties"]["authorization_evaluation_id"]["pattern"],
        "^[A-Za-z0-9._:-]{1,128}$"
    );
    assert_eq!(
        s11["properties"]["approval_resolution"]["oneOf"][1]["properties"]["previous_evaluation_id"]
            ["maxLength"],
        128
    );

    let (_dir, _db_path, _store, app) = single_tenant_app(default_test_rules(), None);
    let id_127 = format!("unleash:eval:{}", "a".repeat(127 - 13));
    let id_128 = format!("unleash:eval:{}", "b".repeat(128 - 13));
    let id_129 = format!("unleash:eval:{}", "c".repeat(129 - 13));
    assert_eq!(id_127.len(), 127);
    assert_eq!(id_128.len(), 128);
    assert_eq!(id_129.len(), 129);

    for (eval_id, expected) in [
        (id_127.as_str(), StatusCode::OK),
        (id_128.as_str(), StatusCode::OK),
        (id_129.as_str(), StatusCode::BAD_REQUEST),
        ("unleash:eval:bad..dot", StatusCode::BAD_REQUEST),
    ] {
        let mut body = m32_v1_1_eval_body(
            "local_read",
            "fs.read",
            "project:p1",
            &["path:/workspace/README.md"],
        );
        body["authorization_evaluation_id"] = json!(eval_id);
        let (st, _, _) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            Some(CONTRACT_V1_1),
            None,
            &[],
            Some("application/json"),
            Some(serde_json::to_vec(&body).unwrap()),
        )
        .await;
        assert_eq!(
            st,
            expected,
            "unexpected status for authorization_evaluation_id len={}",
            eval_id.len()
        );
    }

    let dig_127 = format!("sha256:{}", "d".repeat(127 - 7));
    let dig_128 = format!("sha256:{}", "e".repeat(128 - 7));
    let dig_129 = format!("sha256:{}", "f".repeat(129 - 7));
    for (digest, expected) in [
        (dig_127.as_str(), StatusCode::OK),
        (dig_128.as_str(), StatusCode::OK),
        (dig_129.as_str(), StatusCode::BAD_REQUEST),
        ("sha256:bad space", StatusCode::BAD_REQUEST),
    ] {
        let mut body = m32_v1_1_eval_body(
            "local_read",
            "fs.read",
            "project:p1",
            &["path:/workspace/README.md"],
        );
        body["intent_digest"] = json!(digest);
        let (st, _, _) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(RUNNER_A),
            Some(CONTRACT_V1_1),
            None,
            &[],
            Some("application/json"),
            Some(serde_json::to_vec(&body).unwrap()),
        )
        .await;
        assert_eq!(
            st,
            expected,
            "unexpected status for intent_digest len={}",
            digest.len()
        );
    }
}

/// HYP-SYS-022 / HYP-SYS-073 (Couture C3 GuardPort):
/// `schemas/guard-v1-revocation.schema.json` and `GuardRevocationResponseV1` MUST:
/// - omit `audit` on nominal committed revocations (valid),
/// - allow optional `"audit": "unavailable"` when durable audit is unavailable AND sign it in HMAC,
/// - reject `"audit": null`, any other `"audit"` value, and any additional property.
#[test]
fn hyp_sys_022_073_revocation_schema_and_hmac_accept_only_optional_audit_unavailable() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_raw =
        std::fs::read_to_string(manifest_dir.join("schemas/guard-v1-revocation.schema.json"))
            .expect("revocation schema missing");
    let schema: Value = serde_json::from_str(&schema_raw).unwrap();
    let rev_resp_schema = &schema["$defs"]["revocation_response"];
    assert_eq!(rev_resp_schema["additionalProperties"], json!(false));
    let required: Vec<&str> = rev_resp_schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !required.contains(&"audit"),
        "`audit` must stay optional (omitted at nominal)"
    );
    let props = rev_resp_schema["properties"].as_object().unwrap();
    assert_eq!(
        props.get("audit"),
        Some(&json!({ "const": "unavailable" })),
        "revocation_response schema must accept ONLY optional `audit: {{ \"const\": \"unavailable\" }}`"
    );

    // Mini Draft 2020-12 closed-object validator against `$defs.revocation_response`.
    let validate_against_schema = |candidate: &Value| -> bool {
        let Some(obj) = candidate.as_object() else {
            return false;
        };
        if !required.iter().all(|req| obj.contains_key(*req)) {
            return false;
        }
        for (k, v) in obj {
            let Some(prop_schema) = props.get(k) else {
                return false;
            };
            if let Some(expected_const) = prop_schema.get("const")
                && v != expected_const
            {
                return false;
            }
        }
        true
    };

    let hmac_key = b"test-revocation-hmac-key-0123456789abcdef";
    let base_nominal = json!({
        "schema_version": "unleash.guard.v1",
        "request_id": "0193a8c0-1000-7000-8000-000000000101",
        "revocation_id": "0193a8c0-1000-7000-8000-000000000102",
        "remote_ref": "aig-rev-0193a8c0-1000-7000-8000-000000000102",
        "status": "revoked",
        "subject_kind": "agent",
        "subject_key": "agent:0193a8c0-0004-7000-8000-000000000004",
        "scope": "global",
        "project_id": null,
        "reason": "Revocation under audit outage verification",
        "revision": 42,
        "revoked_at_ms": 1764860415000_i64,
        "audit_ref": "audit:tenant-a:seq:108"
    });

    // 1. Nominal (audit absent): valid in schema + wire DTO + omits `audit` on serialization.
    assert!(validate_against_schema(&base_nominal));
    let mut nominal_dto: GuardRevocationResponseV1 =
        serde_json::from_value(base_nominal.clone()).unwrap();
    assert!(nominal_dto.audit.is_none());
    nominal_dto.sign_hmac(hmac_key).unwrap();
    let nominal_json = serde_json::to_value(&nominal_dto).unwrap();
    assert!(nominal_json.get("audit").is_none());
    assert!(validate_against_schema(&nominal_json));

    // 2. Audit outage ("audit": "unavailable"): valid in schema + wire DTO + distinct signed HMAC.
    let mut unavailable = base_nominal.clone();
    unavailable["audit"] = json!("unavailable");
    assert!(validate_against_schema(&unavailable));
    let mut unavailable_dto: GuardRevocationResponseV1 =
        serde_json::from_value(unavailable).unwrap();
    assert_eq!(unavailable_dto.audit.as_deref(), Some("unavailable"));
    unavailable_dto.sign_hmac(hmac_key).unwrap();
    assert_ne!(
        unavailable_dto.signature_sha256, nominal_dto.signature_sha256,
        "HMAC signature must cover `audit: unavailable`"
    );
    let unavailable_json = serde_json::to_value(&unavailable_dto).unwrap();
    assert_eq!(unavailable_json["audit"], json!("unavailable"));
    assert!(validate_against_schema(&unavailable_json));
    // Verify canonical JCS bytes + HMAC match direct JCS calculation.
    let mut unsigned_unavailable = unavailable_json.clone();
    unsigned_unavailable
        .as_object_mut()
        .unwrap()
        .remove("signature_sha256");
    let direct_jcs = jcs::to_jcs_vec(&unsigned_unavailable).unwrap();
    let direct_sig = jcs::hmac_sha256_hex_with_domain(
        hmac_key,
        agentsandbox::guard_v1::DOMAIN_REVOCATION_RESPONSE_V1,
        &direct_jcs,
    )
    .unwrap();
    assert_eq!(
        unavailable_dto.signature_sha256.as_deref(),
        Some(direct_sig.as_str())
    );

    // 3. "audit": null -> REJECTED by both schema and wire DTO.
    let mut audit_null = base_nominal.clone();
    audit_null["audit"] = Value::Null;
    assert!(!validate_against_schema(&audit_null));
    assert!(
        serde_json::from_value::<GuardRevocationResponseV1>(audit_null).is_err(),
        "`audit: null` must be rejected"
    );

    // 4. Unknown "audit" value -> REJECTED by both schema and wire DTO.
    let mut audit_unknown = base_nominal.clone();
    audit_unknown["audit"] = json!("degraded");
    assert!(!validate_against_schema(&audit_unknown));
    assert!(
        serde_json::from_value::<GuardRevocationResponseV1>(audit_unknown).is_err(),
        "`audit: degraded` must be rejected"
    );

    // 5. Additional unknown property -> REJECTED by both schema and wire DTO.
    let mut extra_prop = base_nominal;
    extra_prop["unexpected_field"] = json!(true);
    assert!(!validate_against_schema(&extra_prop));
    assert!(
        serde_json::from_value::<GuardRevocationResponseV1>(extra_prop).is_err(),
        "unknown additional property must be rejected"
    );
}

#[path = "guard_v1_integration/http_contract.rs"]
mod http_contract;

#[path = "guard_v1_integration/lifecycle_contract.rs"]
mod lifecycle_contract;
