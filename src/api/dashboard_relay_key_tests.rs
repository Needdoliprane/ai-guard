//! OPUS-028: the dashboard names the browser to the gateway for anonymous
//! OIDC fairness. Native, in memory; the gateway stub binds 127.0.0.1:0.
use super::*;
use axum::{Json, Router, body::Body, extract::Request, http::HeaderMap, routing::post};
use tower::ServiceExt;

const ORIGIN: &str = "https://ai-guard.dev.k8s.home.arpa";

async fn echo_gateway() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/auth/oidc/start",
        post(|headers: HeaderMap| async move {
            Json(json!({
                "client_key": headers
                    .get(RELAY_CLIENT_KEY_HEADER)
                    .and_then(|value| value.to_str().ok())
            }))
        }),
    );
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, task)
}

async fn start_via(router: Router, peer: [u8; 4], incoming: Option<&str>) -> Value {
    let mut request = Request::post("/auth/oidc/start")
        .header("content-type", "application/json")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors");
    if let Some(key) = incoming {
        request = request.header(RELAY_CLIENT_KEY_HEADER, key);
    }
    let mut request = request.body(Body::from(r#"{"version":1}"#)).unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            peer, 40_000,
        ))));
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn opus_028_dashboard_names_the_browser_to_the_gateway() {
    let (upstream, _gateway) = echo_gateway().await;
    let front = tempfile::tempdir().unwrap();
    let dashboard = || {
        dashboard_router_with_options(
            &upstream,
            None,
            front.path().to_path_buf(),
            Some(ORIGIN.to_owned()),
            true,
            crate::build_identity::DeploymentMode::LocalCompose,
            false,
        )
        .unwrap()
    };
    let browser = client_key_for_ip([192, 168, 1, 64].into());
    let forged = client_key_for_ip([203, 0, 113, 7].into());
    // Edge dashboard (no relay trust): its TCP peer is the browser and a
    // client-sent key is never relayed.
    let reply = start_via(dashboard(), [192, 168, 1, 64], Some(&forged)).await;
    assert_eq!(reply["client_key"], browser.as_str());
    // Behind the ai-guard ingress with explicit trust: the ingress key is relayed.
    let reply = start_via(
        trust_relay_client_key(dashboard()),
        [10, 110, 1, 23],
        Some(&browser),
    )
    .await;
    assert_eq!(reply["client_key"], browser.as_str());
}
