//! Mandat 45 — OVPT Canonical NDJSON Logging & End-to-End Traceability Qualification Suite.
//!
//! Verifies:
//! 1. 100% valid single-line NDJSON with canonical fields (`timestamp` RFC 3339 Z,
//!    strict lowercase `level`, `service`, `message`, `request_id`, `trace_id`, `span_id`,
//!    `parent_span_id`, `http_method`, `http_path`, `http_status`, `duration_ms`).
//! 2. End-to-end propagation across live `ingress -> dashboard -> gateway` TCP servers
//!    preserving `X-Request-ID` & W3C `traceparent` and linking parent -> child spans.
//! 3. Zero-Secret enforcement: `Authorization: Bearer ...`, JWT, `Cookie`, API keys,
//!    and query strings (`?token=...&code=...`) never appear in emitted logs.

#![cfg(unix)]

use agentsandbox::{
    api::{GatewayState, dashboard_router_with_options, gateway_router},
    audit::Store,
    build_identity::DeploymentMode,
    ingress::ingress_router,
    observability::{
        HEADER_REQUEST_ID, HEADER_TRACEPARENT, LogCaptureGuard, SERVICE_DASHBOARD, SERVICE_GATEWAY,
        SERVICE_INGRESS, log_service_event, parse_valid_request_id, parse_valid_traceparent,
        sanitize_http_path, sanitize_log_text,
    },
    policy::Policy,
    redaction::Redactor,
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
use tempfile::TempDir;
use tokio::net::TcpListener;

static CAPTURE_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const TEST_POLICY_JSON: &str = r#"{
  "allowed_argv": [["/bin/echo"]],
  "denied_executables": ["sh","bash","curl","wget","rm","dd","mkfs","mount","umount","sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"]
}"#;

fn assert_canonical_ovpt_line(raw: &str) -> Value {
    assert!(
        !raw.contains('\n'),
        "NDJSON line must not contain raw newline"
    );
    assert!(
        !raw.contains('\x1b'),
        "NDJSON line must not contain ANSI escapes"
    );
    let obj: Value = serde_json::from_str(raw).expect("line must be valid JSON object");
    let map = obj.as_object().expect("JSON root must be an object");
    let ts = map
        .get("timestamp")
        .and_then(Value::as_str)
        .expect("timestamp must be a string");
    assert!(
        ts.ends_with('Z') && ts.contains('T'),
        "timestamp must be RFC 3339 UTC with Z suffix, got: {ts}"
    );
    let level = map
        .get("level")
        .and_then(Value::as_str)
        .expect("level must be a string");
    assert!(
        matches!(level, "debug" | "info" | "warn" | "error"),
        "level must be strict lowercase, got: {level}"
    );
    let service = map
        .get("service")
        .and_then(Value::as_str)
        .expect("service must be a string");
    assert!(!service.is_empty(), "service must be non-empty");
    let message = map
        .get("message")
        .and_then(Value::as_str)
        .expect("message must be a string");
    assert!(!message.is_empty(), "message must be non-empty");
    obj
}

#[tokio::test]
async fn m45_ndjson_schema_validation_and_injection_defense() {
    let _capture_lock = CAPTURE_SERIAL.lock().await;
    let capture = LogCaptureGuard::install();
    log_service_event(
        SERVICE_GATEWAY,
        "info",
        "service.started",
        &[("listen", json!("0.0.0.0:8787"))],
    );
    let lines = capture.snapshot();
    assert!(!lines.is_empty());
    let parsed = assert_canonical_ovpt_line(lines.last().unwrap());
    assert_eq!(parsed["service"], SERVICE_GATEWAY);
    assert_eq!(parsed["level"], "info");
    assert_eq!(parsed["message"], "service.started");

    // Strict X-Request-ID validation
    assert_eq!(
        parse_valid_request_id("req-test-chain-1234"),
        Some("req-test-chain-1234")
    );
    assert_eq!(parse_valid_request_id("short"), None);
    assert_eq!(parse_valid_request_id("req-bad\r\ninject"), None);
    assert_eq!(parse_valid_request_id("req with spaces"), None);
    assert_eq!(parse_valid_request_id(&"a".repeat(65)), None);

    // Strict W3C traceparent validation
    let tp = parse_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .expect("valid W3C traceparent");
    assert_eq!(tp.0, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(tp.1, "00f067aa0ba902b7");
    assert_eq!(tp.2, "01");
    assert_eq!(
        parse_valid_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
        None
    );
    assert_eq!(parse_valid_traceparent("invalid-traceparent"), None);

    // Query stripping & text redaction
    assert_eq!(
        sanitize_http_path("/auth/oidc/callback?code=secret&state=xyz"),
        "/auth/oidc/callback"
    );
    let scrubbed = sanitize_log_text(
        "auth failed Bearer my_secret_token_99999999999 sk-proj-1234567890abcdef1234 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234567890",
    );
    assert!(!scrubbed.contains("my_secret_token_99999999999"));
    assert!(!scrubbed.contains("sk-proj-1234567890abcdef1234"));
    assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert_eq!(
        sanitize_log_text("-----BEGIN RSA PRIVATE KEY-----\nabc"),
        "[REDACTED_PEM]"
    );
}

#[tokio::test]
async fn m45_end_to_end_chain_ingress_dashboard_gateway_and_zero_secret() {
    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let front_dir = tmp.path().join("front");
    fs::create_dir_all(&front_dir).unwrap();
    fs::write(front_dir.join("index.html"), "<!doctype html><html></html>").unwrap();

    // 1. Boot real Gateway
    let store = Store::open(
        &tmp.path().join("gw.sqlite"),
        Redactor::new(Vec::new()),
        10_000,
    )
    .unwrap();
    let policy: Policy = serde_json::from_str(TEST_POLICY_JSON).unwrap();
    let gw_state = GatewayState::new(
        Arc::new(store),
        "runner-m45".into(),
        "viewer-m45".into(),
        policy,
        None,
        Redactor::new(Vec::new()),
    );
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gateway_router(gw_state)).await;
    });

    // 2. Boot real Dashboard pointing to Gateway
    let dash_router = dashboard_router_with_options(
        &format!("http://{gw_addr}"),
        None,
        front_dir,
        None,
        false,
        DeploymentMode::Kubernetes,
        false,
    )
    .unwrap();
    let dash_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dash_addr = dash_listener.local_addr().unwrap();
    let dash_task = tokio::spawn(async move {
        let _ = axum::serve(dash_listener, dash_router).await;
    });

    // 3. Boot real Ingress pointing to Dashboard
    let ing_router = ingress_router(&format!("http://{dash_addr}")).unwrap();
    let ing_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ing_addr = ing_listener.local_addr().unwrap();
    let ing_task = tokio::spawn(async move {
        let _ = axum::serve(ing_listener, ing_router).await;
    });

    let _capture_lock = CAPTURE_SERIAL.lock().await;
    let capture = LogCaptureGuard::install();
    let client = reqwest::Client::new();

    // Test A: Explicit X-Request-ID + W3C traceparent propagates end-to-end across all 3 services!
    let req_id = "req-test-chain-1234";
    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let root_span = "00f067aa0ba902b7";
    let resp = client
        .get(format!("http://{ing_addr}/api/v1/gateway/status"))
        .header(HEADER_REQUEST_ID, req_id)
        .header(HEADER_TRACEPARENT, format!("00-{trace_id}-{root_span}-01"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(HEADER_REQUEST_ID)
            .and_then(|v| v.to_str().ok()),
        Some(req_id)
    );
    let resp_tp = resp
        .headers()
        .get(HEADER_TRACEPARENT)
        .and_then(|v| v.to_str().ok())
        .expect("traceparent response header must be set");
    assert!(
        resp_tp.starts_with(&format!("00-{trace_id}-")),
        "traceparent must keep trace_id, got: {resp_tp}"
    );

    let parsed_lines: Vec<Value> = capture
        .snapshot()
        .iter()
        .map(|l| assert_canonical_ovpt_line(l))
        .collect();
    let matching: Vec<&Value> = parsed_lines
        .iter()
        .filter(|v| v.get("request_id").and_then(Value::as_str) == Some(req_id))
        .collect();

    let ing_log = matching
        .iter()
        .find(|v| v["service"] == SERVICE_INGRESS)
        .expect("ingress log missing for request_id");
    let dash_log = matching
        .iter()
        .find(|v| v["service"] == SERVICE_DASHBOARD)
        .expect("dashboard log missing for request_id");
    let gw_log = matching
        .iter()
        .find(|v| v["service"] == SERVICE_GATEWAY)
        .expect("gateway log missing for request_id");

    // Verify exact trace_id and linked parent_span_id -> span_id chain across all 3 hops!
    assert_eq!(ing_log["trace_id"], trace_id);
    assert_eq!(dash_log["trace_id"], trace_id);
    assert_eq!(gw_log["trace_id"], trace_id);
    assert_eq!(ing_log["parent_span_id"], root_span);
    assert_eq!(dash_log["parent_span_id"], ing_log["span_id"]);
    assert_eq!(gw_log["parent_span_id"], dash_log["span_id"]);
    assert_eq!(gw_log["http_path"], "/api/v1/status");
    assert_eq!(gw_log["http_status"], 200);

    // Test B: Zero-Secret negative test (Bearer JWT + Cookie + sensitive query string + forged X-Request-ID)
    let jwt_secret = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signature_secret_0123456789";
    let cookie_secret = "super_secret_cookie_value_99999";
    let query_secret = "sk-proj-secret1234567890123456";
    let neg_resp = client
        .get(format!(
            "http://{ing_addr}/api/v1/human/identity?token={query_secret}&code=oauth_code_secret_77"
        ))
        .header("authorization", format!("Bearer {jwt_secret}"))
        .header("cookie", format!("__Host-aiguard_ws_ui={cookie_secret}"))
        .header(HEADER_REQUEST_ID, "bad id with spaces")
        .send()
        .await
        .unwrap();
    // Invalid X-Request-ID MUST be replaced by a freshly generated req_* ID!
    let generated_id = neg_resp
        .headers()
        .get(HEADER_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .expect("generated X-Request-ID header");
    assert!(
        generated_id.starts_with("req_"),
        "invalid X-Request-ID must be replaced, got: {generated_id}"
    );

    let all_lines = capture.snapshot();
    for raw in &all_lines {
        let obj = assert_canonical_ovpt_line(raw);
        for forbidden in [
            jwt_secret,
            cookie_secret,
            query_secret,
            "oauth_code_secret_77",
            "Bearer ",
            "token=",
            "code=",
        ] {
            assert!(
                !raw.contains(forbidden),
                "Zero-Secret violation: found '{forbidden}' in log line: {raw}"
            );
        }
        if let Some(p) = obj.get("http_path").and_then(Value::as_str) {
            assert!(
                !p.contains('?'),
                "http_path must never include query string, got: {p}"
            );
        }
    }

    ing_task.abort();
    dash_task.abort();
    gw_task.abort();
}

/// Mandat 193 §1.E: whenever gateway emits `data_workspace_id` (canonical UUID),
/// it MUST also project canonical `workspace_id` with the exact same UUID so
/// cross-repo VictoriaLogs queries (`workspace_id="..."`) match all 5 services.
#[tokio::test]
async fn m193_gateway_projects_canonical_workspace_id_alongside_data_workspace_id() {
    use agentsandbox::observability::HEADER_DATA_WORKSPACE_ID;

    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(
        &tmp.path().join("gw-m193.sqlite"),
        Redactor::new(Vec::new()),
        10_000,
    )
    .unwrap();
    let policy: Policy = serde_json::from_str(TEST_POLICY_JSON).unwrap();
    let gw_state = GatewayState::new(
        Arc::new(store),
        "runner-m193".into(),
        "viewer-m193".into(),
        policy,
        None,
        Redactor::new(Vec::new()),
    );
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gateway_router(gw_state)).await;
    });

    let _capture_lock = CAPTURE_SERIAL.lock().await;
    let capture = LogCaptureGuard::install();
    let client = reqwest::Client::new();
    let req_id = "req-m193-ws-proj-01";
    let dws_uuid = "11111111-2222-4333-8444-555555555555";
    let resp = client
        .get(format!("http://{gw_addr}/api/v1/status"))
        .header(HEADER_REQUEST_ID, req_id)
        .header(HEADER_DATA_WORKSPACE_ID, dws_uuid)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let gw_log = capture
        .snapshot()
        .into_iter()
        .map(|l| assert_canonical_ovpt_line(&l))
        .find(|v| {
            v.get("request_id").and_then(Value::as_str) == Some(req_id)
                && v["service"] == SERVICE_GATEWAY
        })
        .expect("gateway log line for M193 workspace_id test");
    assert_eq!(
        gw_log["data_workspace_id"], dws_uuid,
        "data_workspace_id must be preserved"
    );
    assert_eq!(
        gw_log["workspace_id"], dws_uuid,
        "M193 §1.E: canonical workspace_id must be projected alongside data_workspace_id"
    );

    gw_task.abort();
}
