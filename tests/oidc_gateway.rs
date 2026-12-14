//! OIDC gateway and dashboard HTTP boundaries. No IdP or runtime.
mod support;
use agentsandbox::{
    api::{
        GatewayState, dashboard_router_with_human_mode, dashboard_router_with_oidc, gateway_router,
    },
    audit::Store,
    policy::Policy,
    redaction::Redactor,
};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, Uri},
    routing::{MethodFilter, MethodRouter, on},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

fn fixture() -> (tempfile::TempDir, axum::Router) {
    let files = support::private_tempdir();
    let store = Arc::new(
        Store::open_for_tenant(
            &files.path().join("tenant.sqlite"),
            "tenant-a",
            Redactor::new(vec![]),
            1000,
        )
        .unwrap(),
    );
    let state = GatewayState::new(
        store,
        "r".repeat(48),
        "v".repeat(48),
        Policy::default(),
        None,
        Redactor::new(vec![]),
    );
    (files, gateway_router(state))
}

fn dashboard_fixture(oidc_web_origin: Option<&str>) -> (tempfile::TempDir, axum::Router) {
    let files = support::private_tempdir();
    std::fs::write(
        files.path().join("index.html"),
        "<!doctype html><title>OIDC redirect completion</title>",
    )
    .unwrap();
    let router = dashboard_router_with_oidc(
        "http://127.0.0.1:8787",
        None,
        files.path().to_path_buf(),
        oidc_web_origin.map(str::to_owned),
    )
    .unwrap();
    (files, router)
}

#[tokio::test]
async fn dashboard_oidc_completion_accepts_cross_site_redirect_navigation() {
    let (_files, router) = dashboard_fixture(Some("http://127.0.0.1:4000"));
    // The IdP redirect chain keeps cross-site metadata on the final public page.
    let response = router
        .oneshot(
            Request::get("/auth/oidc/complete")
                .header("sec-fetch-site", "cross-site")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-dest", "document")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the public completion page must remain reachable after the IdP redirect"
    );
    assert_eq!(response.headers()["content-type"], "text/html");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    assert!(
        response.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    assert!(response.headers().get("set-cookie").is_none());
    assert_eq!(
        to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
        b"<!doctype html><title>OIDC redirect completion</title>"
    );
}

#[tokio::test]
async fn dashboard_oidc_completion_exception_does_not_admit_cross_site_actions() {
    let (_files, router) = dashboard_fixture(Some("http://127.0.0.1:4000"));
    for (method, path, mode, destination) in [
        ("POST", "/auth/oidc/complete", "navigate", "document"),
        ("POST", "/auth/oidc/tokens", "cors", "empty"),
        ("GET", "/api/v1/human/identity", "navigate", "document"),
        ("GET", "/auth/oidc/complete", "cors", "empty"),
        ("GET", "/auth/oidc/complete", "no-cors", "image"),
        (
            "GET",
            "/auth/oidc/complete?unexpected=value",
            "navigate",
            "document",
        ),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("sec-fetch-site", "cross-site")
                    .header("sec-fetch-mode", mode)
                    .header("sec-fetch-dest", destination)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
}

#[tokio::test]
async fn dashboard_oidc_completion_keeps_cross_site_guard_when_sso_is_disabled() {
    let (_files, router) = dashboard_fixture(None);
    let response = router
        .oneshot(
            Request::get("/auth/oidc/complete")
                .header("sec-fetch-site", "cross-site")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-dest", "document")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn oidc_is_explicitly_disabled_without_provider_configuration() {
    let (_files, router) = fixture();
    let response = router
        .oneshot(
            Request::get("/auth/oidc/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the public status must distinguish disabled OIDC from a missing route"
    );
    assert!(response.headers().get("set-cookie").is_none());
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    let value: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(value, json!({"version":1,"enabled":false}));
}

#[tokio::test]
async fn disabled_oidc_never_accepts_login_or_cli_admission() {
    let (_files, router) = fixture();
    for route in ["start", "tokens", "refresh", "admit", "rotate"] {
        let response = router
            .clone()
            .oneshot(
                Request::post(format!("/auth/oidc/{route}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{\"version\":1}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{route} must fail closed while OIDC is disabled"
        );
        let value: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(value["error"]["code"], "oidc_not_configured");
    }
}

#[tokio::test]
async fn cross_site_exception_is_limited_to_get_callback() {
    let (_files, router) = fixture();
    for (method, path) in [
        ("POST", "/auth/oidc/start"),
        ("GET", "/api/v1/human/identity"),
        ("POST", "/auth/oidc/callback"),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("sec-fetch-site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    let callback = router
        .oneshot(
            Request::get("/auth/oidc/callback?state=untrusted&code=untrusted")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        callback.status(),
        StatusCode::FORBIDDEN,
        "disabled OIDC preserves the existing cross-site guard"
    );
}

/// OPUS-196: the Kubernetes homelab publishes only the dashboard origin.
const K8S_WEB_ORIGIN: &str = "https://ai-guard.dev.k8s.home.arpa";

/// Upstream hits: path, forwarded Authorization, whether an Origin was sent.
type Hits = Arc<Mutex<Vec<(String, Option<String>, bool)>>>;

fn recorded(filter: MethodFilter, hits: &Hits, status: StatusCode, reply: Value) -> MethodRouter {
    let hits = hits.clone();
    on(filter, move |headers: HeaderMap, uri: Uri| async move {
        hits.lock().unwrap().push((
            uri.path().to_owned(),
            headers
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_owned()),
            headers.contains_key("origin"),
        ));
        (status, Json(reply))
    })
}

/// A loopback stand-in for the gateway native OIDC routes, on an ephemeral port.
async fn native_gateway_stub() -> (String, Hits, tokio::task::JoinHandle<()>) {
    let hits = Hits::default();
    let profile = json!({"version":1,"enabled":true,"native_admission_available":true});
    let intent = json!({"version":1,"intent_id":"7f1c1d1e-0000-4000-8000-000000000001","expires_at":"2026-12-14T00:05:00Z"});
    let stub = Router::new()
        .route(
            "/auth/oidc/cli-profile",
            recorded(MethodFilter::GET, &hits, StatusCode::OK, profile),
        )
        .route(
            "/auth/oidc/native-intent",
            recorded(MethodFilter::POST, &hits, StatusCode::OK, intent),
        )
        .route(
            "/auth/oidc/admit",
            recorded(
                MethodFilter::POST,
                &hits,
                StatusCode::CREATED,
                json!({"version":1,"generation":1}),
            ),
        )
        .route(
            "/auth/oidc/rotate",
            recorded(
                MethodFilter::POST,
                &hits,
                StatusCode::OK,
                json!({"version":1,"generation":2}),
            ),
        )
        .route(
            "/auth/oidc/logout",
            recorded(
                MethodFilter::POST,
                &hits,
                StatusCode::OK,
                json!({"version":1,"local_session":"closed"}),
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, stub).await.unwrap();
    });
    (upstream, hits, server)
}

fn owned_dashboard(
    upstream: &str,
    oidc_web_origin: Option<&str>,
) -> (tempfile::TempDir, axum::Router) {
    let files = support::private_tempdir();
    std::fs::write(
        files.path().join("index.html"),
        "<!doctype html><title>dashboard</title>",
    )
    .unwrap();
    let router = dashboard_router_with_human_mode(
        upstream,
        None,
        files.path().to_path_buf(),
        oidc_web_origin.map(str::to_owned),
        true,
    )
    .unwrap();
    (files, router)
}

/// A native CLI request: no Origin, no Sec-Fetch-*, an optional bearer.
async fn native_call(
    router: &axum::Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("accept", "application/json");
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let body = if method == "POST" {
        request = request.header("content-type", "application/json");
        Body::from("{\"version\":1}")
    } else {
        Body::empty()
    };
    let response = router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// OPUS-196 C1: the owned dashboard with its OIDC proxy relays the native CLI
/// routes, so the CLI needs no port-forward to the unpublished gateway port.
#[tokio::test]
async fn owned_dashboard_relays_the_native_cli_oidc_routes() {
    let (upstream, hits, server) = native_gateway_stub().await;
    let (_files, router) = owned_dashboard(&upstream, Some(K8S_WEB_ORIGIN));
    for (method, path, bearer) in [
        ("GET", "/auth/oidc/cli-profile", None),
        ("POST", "/auth/oidc/native-intent", None),
        ("POST", "/auth/oidc/rotate", Some("cli-access")),
    ] {
        let (status, body) = native_call(&router, method, path, bearer).await;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
    }
    let hits = hits.lock().unwrap().clone();
    let paths: Vec<&str> = hits.iter().map(|hit| hit.0.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/auth/oidc/cli-profile",
            "/auth/oidc/native-intent",
            "/auth/oidc/rotate"
        ]
    );
    assert!(
        hits.iter().all(|hit| !hit.2),
        "the relay must not invent an Origin"
    );
    assert_eq!(hits[2].1.as_deref(), Some("Bearer cli-access"));
    server.abort();
}

/// OPUS-196 C1: without its OIDC proxy the owned dashboard relays only the
/// public status; the CLI stops at its preflight, before any gateway call.
#[tokio::test]
async fn owned_dashboard_without_oidc_proxy_refuses_the_native_cli_before_the_gateway() {
    let (upstream, hits, server) = native_gateway_stub().await;
    let (_files, router) = owned_dashboard(&upstream, None);
    for (method, path) in [
        ("GET", "/auth/oidc/cli-profile"),
        ("POST", "/auth/oidc/native-intent"),
        ("POST", "/auth/oidc/admit"),
        ("POST", "/auth/oidc/rotate"),
    ] {
        let (status, body) = native_call(&router, method, path, Some("cli-access")).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path}: {body}"
        );
    }
    assert!(hits.lock().unwrap().is_empty());
    server.abort();
}

/// OPUS-196 C2: the relay keeps the native semantics of the gateway. An
/// admission answers 201 and a CLI logout carries no Origin. A browser logout
/// keeps its exact same-origin check, and the gateway still applies `native()`
/// or `web()` to the session kind.
#[tokio::test]
async fn owned_dashboard_keeps_native_admission_and_logout_semantics() {
    let (upstream, hits, server) = native_gateway_stub().await;
    let (_files, router) = owned_dashboard(&upstream, Some(K8S_WEB_ORIGIN));
    let (status, body) = native_call(&router, "POST", "/auth/oidc/admit", Some("cli-access")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["generation"], 1);
    let (status, body) =
        native_call(&router, "POST", "/auth/oidc/logout", Some("cli-access")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (name, value) in [
        ("origin", "https://attacker.example"),
        ("sec-fetch-site", "same-site"),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::post("/auth/oidc/logout")
                    .header(name, value)
                    .header("authorization", "Bearer cli-access")
                    .header("content-type", "application/json")
                    .body(Body::from("{\"version\":1}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}: {value}");
    }
    let paths: Vec<String> = hits
        .lock()
        .unwrap()
        .iter()
        .map(|hit| hit.0.clone())
        .collect();
    assert_eq!(paths, ["/auth/oidc/admit", "/auth/oidc/logout"]);
    server.abort();
}
