//! Gate refusals of the execution profile on a natively prepared owned
//! gateway (fresh SQLite sources, no adoption). An admitted broker binding is
//! exercised by the native session acceptance harness of the next slice.
use super::*;
use crate::broker_registry::owned_execution::{
    OwnedExecutionRouteScopeV1 as Scope, OwnedExecutionTargetV1 as Target,
};
use axum::http::Method;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
};
use tower::ServiceExt;

const WORKER: &str = "4d5e6f70-8192-4a3b-9c4d-5e6f708192a3";

fn native_state() -> anyhow::Result<(tempfile::TempDir, std::path::PathBuf, GatewayState)> {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let config: Value = serde_json::from_str(include_str!(
        "../../docs/setup/sso/examples/gateway.https.json"
    ))?;
    let manifest = json!({
        "version": 2,
        "gateway": config["gateway"],
        "authentication_policy": config["authentication_audit"]["policy"],
        "capacity_plan": config["authentication_audit"]["capacity_plan"],
        "ca_bundle_pem": include_str!("../../tests/diagnose_support/fixtures/public-test-root.pem"),
        "tenants": [
            {"tenant_id": "tenant-a", "organization_id": "org-a", "identities": []},
            {"tenant_id": "tenant-b", "organization_id": "org-b", "identities": []},
        ],
    });
    crate::setup::prepare_owned_gateway_fixture(&root, manifest)?;
    let state = crate::setup::open_owned_gateway_fixture(&root)?;
    Ok((files, root, state))
}

/// The technical credential the native setup still writes for tenant A. It
/// must never authenticate an execution member.
fn technical_credential(root: &std::path::Path) -> anyhow::Result<String> {
    let material: Value = serde_json::from_slice(&fs::read(root.join("secret-material.json"))?)?;
    material["tenants"][0]["runner"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("fixture technical credential absent"))
}

fn targets() -> Vec<Target> {
    let id = uuid::Uuid::parse_str(WORKER).unwrap();
    Operation::ALL
        .into_iter()
        .map(|operation| match operation.scope() {
            Scope::Broker => Target::broker(operation),
            Scope::Launch => Target::launch(operation, id),
            Scope::Worker => Target::worker(operation, id),
            Scope::WorkerArm => Target::worker_arm(id, id),
        })
        .collect::<Result<_, _>>()
        .unwrap()
}

fn counted_body(polls: Arc<AtomicUsize>) -> Body {
    Body::from_stream(futures_util::stream::poll_fn(move |_| {
        polls.fetch_add(1, Ordering::SeqCst);
        Poll::<Option<Result<axum::body::Bytes, std::io::Error>>>::Pending
    }))
}

async fn send(
    router: &Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    polls: &Arc<AtomicUsize>,
) -> (StatusCode, Value) {
    let mut request = axum::http::Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(bearer) = bearer {
        request = request.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    let body = if method == "GET" {
        Body::empty()
    } else {
        counted_body(Arc::clone(polls))
    };
    let response = tokio::time::timeout(
        Duration::from_secs(30),
        router.clone().oneshot(request.body(body).unwrap()),
    )
    .await
    .expect("refusal must not wait for a request body")
    .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16_384)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn assert_execution_refusal(body: &Value, code: Code, context: &str) {
    assert_eq!(body["error"]["code"], code.code(), "{context}: {body}");
    assert_eq!(
        body["error"]["profile"], "broker_execution_owned_v1",
        "{context}"
    );
    assert_eq!(
        body["error"]["retry_action"],
        code.retry().retry_action(),
        "{context}"
    );
}

#[tokio::test]
async fn members_refuse_missing_unknown_and_technical_credentials_before_the_body()
-> anyhow::Result<()> {
    let (_files, root, state) = native_state()?;
    let technical = technical_credential(&root)?;
    let router = super::super::control_transport::router(state);
    let polls = Arc::new(AtomicUsize::new(0));
    let unknown = "u".repeat(48);
    for target in targets() {
        let method = target.operation().method();
        let path = target.path();
        for (bearer, status, code) in [
            (None, StatusCode::UNAUTHORIZED, Code::AuthenticationRequired),
            (
                Some("short"),
                StatusCode::UNAUTHORIZED,
                Code::AuthenticationRequired,
            ),
            (
                Some(unknown.as_str()),
                StatusCode::UNAUTHORIZED,
                Code::AuthenticationRequired,
            ),
            (
                Some(technical.as_str()),
                StatusCode::FORBIDDEN,
                Code::Forbidden,
            ),
        ] {
            let context = format!("{method} {path} {:?}", bearer.map(str::len));
            let (actual, body) = send(&router, method, &path, bearer, &polls).await;
            assert_eq!(actual, status, "{context}: {body}");
            assert_execution_refusal(&body, code, &context);
        }
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        0,
        "no refused request may poll its body"
    );
    Ok(())
}

#[tokio::test]
async fn non_canonical_targets_and_wrong_methods_never_reach_authentication() -> anyhow::Result<()>
{
    let (_files, _root, state) = native_state()?;
    let router = super::super::control_transport::router(state);
    let polls = Arc::new(AtomicUsize::new(0));
    let upper = WORKER.to_uppercase();
    for (method, path, status, code) in [
        (
            "POST",
            format!("/api/v1/owned/brokers/workers/{upper}/transitions"),
            StatusCode::NOT_FOUND,
            "unknown_control_route",
        ),
        (
            "POST",
            "/api/v1/owned/brokers/workers/00000000-0000-0000-0000-000000000000/transitions"
                .to_owned(),
            StatusCode::NOT_FOUND,
            "unknown_control_route",
        ),
        (
            "POST",
            format!("/api/v1/owned/brokers/workers/{WORKER}/unknown"),
            StatusCode::NOT_FOUND,
            "unknown_control_route",
        ),
        (
            "GET",
            format!("/api/v1/owned/brokers/workers/{WORKER}/transitions"),
            StatusCode::METHOD_NOT_ALLOWED,
            "control_method_not_allowed",
        ),
        (
            "POST",
            format!("/api/v1/owned/brokers/launches/{WORKER}"),
            StatusCode::METHOD_NOT_ALLOWED,
            "control_method_not_allowed",
        ),
    ] {
        let (actual, body) = send(&router, method, &path, None, &polls).await;
        assert_eq!(actual, status, "{method} {path}: {body}");
        assert_eq!(body["error"]["code"], code, "{method} {path}");
        assert_eq!(
            body["error"]["outcome"], "not_dispatched",
            "{method} {path}"
        );
    }
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn the_public_router_never_serves_an_execution_member_without_the_gate() -> anyhow::Result<()>
{
    let (_files, _root, state) = native_state()?;
    let router = gateway_router(state);
    let polls = Arc::new(AtomicUsize::new(0));
    let unknown = "u".repeat(48);
    for target in targets() {
        let method = target.operation().method();
        let path = target.path();
        let (status, body) = send(&router, method, &path, Some(&unknown), &polls).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path}: {body}"
        );
        assert_eq!(body["error"]["code"], "identity_unavailable", "{path}");
    }
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    Ok(())
}

async fn send_complete(
    router: &Router,
    method: &str,
    path: &str,
    bearer: &str,
) -> (StatusCode, Value) {
    let request = axum::http::Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    let body = if method == "GET" {
        Body::empty()
    } else {
        Body::from("{}")
    };
    let response = tokio::time::timeout(
        Duration::from_secs(60),
        router.clone().oneshot(request.body(body).unwrap()),
    )
    .await
    .expect("an admitted execution member must answer")
    .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16_384)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn enrolled_owned_brokers_are_admitted_and_every_unwired_member_refuses_closed()
-> anyhow::Result<()> {
    let fixture = super::fixture::NativeBrokerFixture::new()?;
    for (broker, tenant) in [
        (&fixture.broker_a, super::fixture::TENANT_A),
        (&fixture.broker_b, super::fixture::TENANT_B),
    ] {
        assert_eq!(
            broker.enrollment["subject"]["tenant_id"], tenant,
            "the handoff names the enrolled tenant"
        );
        assert_eq!(broker.enrollment["profile"], "broker_supervision_owned_v2");
    }
    assert_ne!(fixture.broker_a.bearer, fixture.broker_b.bearer);
    let router = super::super::control_transport::router(fixture.state.clone());
    for broker in [&fixture.broker_a, &fixture.broker_b] {
        for target in targets() {
            let method = target.operation().method();
            let path = target.path();
            let (status, body) = send_complete(&router, method, &path, &broker.bearer).await;
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{method} {path}: {body}"
            );
            assert_execution_refusal(
                &body,
                Code::OperationNotAvailable,
                &format!("{method} {path}"),
            );
        }
    }
    // The presence profile still admits the same binding for its own scope.
    let presence = axum::http::Request::get("/api/v1/owned/brokers/identity")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", fixture.broker_a.bearer),
        )
        .body(Body::empty())?;
    let response = router.clone().oneshot(presence).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16_384).await?;
    let identity: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(identity["subject"]["tenant_id"], super::fixture::TENANT_A);
    assert_eq!(
        identity["subject"]["broker_id"],
        fixture.broker_a.enrollment["subject"]["broker_id"]
    );
    Ok(())
}
