//! Execution profile members on a natively prepared owned gateway (fresh
//! SQLite sources, no adoption): gate refusals, admitted owned bindings, the
//! two wired reads and their closed refusals. A read appends nothing to any
//! tenant's audit chain.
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
                StatusCode::UNAUTHORIZED,
                Code::AuthenticationRequired,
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
    let heads = fixture.audit_heads()?;
    for broker in [&fixture.broker_a, &fixture.broker_b] {
        for target in targets() {
            if matches!(
                target.operation(),
                Operation::LaunchInbox
                    | Operation::LaunchMaterial
                    | Operation::StopInbox
                    | Operation::ProviderActivity
            ) {
                // Wired members: their own tests below.
                continue;
            }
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
    assert_eq!(
        fixture.audit_heads()?,
        heads,
        "an unwired member appends nothing to either tenant's audit chain"
    );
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

async fn exchange(
    router: &Router,
    method: &str,
    path: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = axum::http::Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&body).unwrap())
        }
        None => Body::empty(),
    };
    let response = tokio::time::timeout(
        Duration::from_secs(60),
        router.clone().oneshot(request.body(body).unwrap()),
    )
    .await
    .expect("an admitted execution member must answer")
    .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn material_path(launch: uuid::Uuid) -> String {
    Target::launch(Operation::LaunchMaterial, launch)
        .unwrap()
        .path()
}

fn inbox_path() -> String {
    Target::broker(Operation::LaunchInbox).unwrap().path()
}

#[tokio::test]
async fn launch_material_reaches_only_the_designated_broker_of_the_engaged_revision()
-> anyhow::Result<()> {
    use crate::control::session_execution::OwnedLaunchMaterialV1;
    let fixture = super::fixture::NativeBrokerFixture::new()?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let launches = &fixture.launches;
    let a = &fixture.broker_a.bearer;
    let b = &fixture.broker_b.bearer;

    let (status, body) = exchange(
        &router,
        "GET",
        &material_path(launches.a_open.operation_id),
        a,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let material: OwnedLaunchMaterialV1 = serde_json::from_value(body.clone())?;
    material.validate()?;
    assert_eq!(material.launch_operation_id, launches.a_open.operation_id);
    assert_eq!(material.session_id.to_string(), launches.a_open.session_id);
    assert_eq!(material.launch_id, launches.a_open.launch_id);
    assert_eq!(material.launch_target_id, launches.a_open.launch_target_id);
    assert_eq!(material.target_revision, 1);
    assert_eq!(material.launch_audit_seq, launches.a_open.audit_seq);
    assert_eq!(material.launch_audit_hash, launches.a_open.audit_hash);
    assert_eq!(material.execution.broker_id, fixture.broker_a.broker_id);
    assert_eq!(
        material.execution.template,
        super::fixture::fixture_template()
    );
    let request = material.decision_request()?;
    assert_eq!(
        request.session_id.as_deref(),
        Some(launches.a_open.session_id.as_str())
    );
    // A read changes nothing: the same material is served again, and no
    // tenant's audit chain advanced.
    let heads = fixture.audit_heads()?;
    let (status, again) = exchange(
        &router,
        "GET",
        &material_path(launches.a_open.operation_id),
        a,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, body);
    assert_eq!(fixture.audit_heads()?, heads);

    for (launch, bearer, status, code, context) in [
        (
            launches.a_reprovisioned.operation_id,
            a,
            StatusCode::CONFLICT,
            Code::LaunchClosed,
            "target re-provisioned after the launch",
        ),
        (
            launches.a_catalogue_only.operation_id,
            a,
            StatusCode::NOT_FOUND,
            Code::NotFound,
            "catalogue target without execution content",
        ),
        (
            launches.a_other_broker.operation_id,
            a,
            StatusCode::NOT_FOUND,
            Code::NotFound,
            "target designating another broker",
        ),
        (
            uuid::Uuid::new_v4(),
            a,
            StatusCode::NOT_FOUND,
            Code::NotFound,
            "absent launch",
        ),
        (
            launches.a_open.operation_id,
            b,
            StatusCode::NOT_FOUND,
            Code::NotFound,
            "launch of another tenant",
        ),
    ] {
        let (actual, body) = exchange(&router, "GET", &material_path(launch), bearer, None).await;
        assert_eq!(actual, status, "{context}: {body}");
        assert_execution_refusal(&body, code, context);
        assert_eq!(
            fixture.audit_heads()?,
            heads,
            "{context}: a refusal appends nothing"
        );
    }

    let (status, body) = exchange(
        &router,
        "GET",
        &material_path(launches.b_open.operation_id),
        b,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["execution"]["broker_id"],
        fixture.broker_b.broker_id.to_string()
    );
    Ok(())
}

#[tokio::test]
async fn the_launch_inbox_lists_only_open_launches_of_the_authenticated_broker()
-> anyhow::Result<()> {
    use crate::control::session_execution::OwnedLaunchInboxPageV1;
    let fixture = super::fixture::NativeBrokerFixture::new()?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let launches = &fixture.launches;
    let request = json!({"version": 1, "after_seq": null, "limit": 32});
    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        &fixture.broker_a.bearer,
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: OwnedLaunchInboxPageV1 = serde_json::from_value(body)?;
    let listed: Vec<_> = page
        .entries
        .iter()
        .map(|entry| entry.launch_operation_id)
        .collect();
    assert_eq!(listed, vec![launches.a_open.operation_id]);
    assert_eq!(
        page.entries[0].session_id.to_string(),
        launches.a_open.session_id
    );
    assert_eq!(page.next_after_seq, None, "a short page reached the head");

    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        &fixture.broker_b.bearer,
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: OwnedLaunchInboxPageV1 = serde_json::from_value(body)?;
    let listed: Vec<_> = page
        .entries
        .iter()
        .map(|entry| entry.launch_operation_id)
        .collect();
    assert_eq!(listed, vec![launches.b_open.operation_id]);

    // A one-row page carries a cursor; the next page continues after it.
    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        &fixture.broker_a.bearer,
        Some(json!({"version": 1, "after_seq": null, "limit": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let first: OwnedLaunchInboxPageV1 = serde_json::from_value(body)?;
    let cursor = first
        .next_after_seq
        .expect("a full page has a successor cursor");
    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        &fixture.broker_a.bearer,
        Some(json!({"version": 1, "after_seq": cursor, "limit": 32})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rest: OwnedLaunchInboxPageV1 = serde_json::from_value(body)?;
    let mut all: Vec<_> = first
        .entries
        .iter()
        .chain(rest.entries.iter())
        .map(|entry| entry.launch_operation_id)
        .collect();
    all.dedup();
    assert_eq!(all, vec![launches.a_open.operation_id]);

    for invalid in [
        json!({"version": 1, "after_seq": null, "limit": 0}),
        json!({"version": 1, "after_seq": 0, "limit": 1}),
        json!({"version": 2, "after_seq": null, "limit": 1}),
        json!({"version": 1, "after_seq": null, "limit": 1, "tenant_id": "tenant-b"}),
    ] {
        let (status, body) = exchange(
            &router,
            "POST",
            &inbox_path(),
            &fixture.broker_a.bearer,
            Some(invalid.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}: {body}");
        assert_execution_refusal(&body, Code::InvalidRequest, "invalid inbox request");
    }
    Ok(())
}

#[tokio::test]
async fn a_launch_closes_when_its_target_grant_deadline_or_initiator_no_longer_admits_it()
-> anyhow::Result<()> {
    use super::fixture::{FollowUp, NativeBrokerFixture};
    use crate::control::session_execution::OwnedLaunchInboxPageV1;
    let fixture = NativeBrokerFixture::with(FollowUp::ExpiringLaunch)?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let launches = &fixture.launches;
    let a = &fixture.broker_a.bearer;
    let heads = fixture.audit_heads()?;
    for (launch, status, code, context) in [
        (
            &launches.a_initiator_revoked,
            StatusCode::CONFLICT,
            Code::LaunchClosed,
            "the initiator lost launch_session after the launch",
        ),
        (
            &launches.a_deactivated,
            StatusCode::CONFLICT,
            Code::LaunchClosed,
            "the target was deactivated after the launch",
        ),
        (
            launches
                .a_expiring
                .as_ref()
                .expect("the follow-up commits the expiring launch"),
            StatusCode::CONFLICT,
            Code::LaunchClosed,
            "the launch deadline passed",
        ),
        (
            &launches.a_wrong_runtime,
            StatusCode::FORBIDDEN,
            Code::Forbidden,
            "the broker grant declares no authority of the template runtime",
        ),
    ] {
        let (actual, body) =
            exchange(&router, "GET", &material_path(launch.operation_id), a, None).await;
        assert_eq!(actual, status, "{context}: {body}");
        assert_execution_refusal(&body, code, context);
        assert_eq!(
            fixture.audit_heads()?,
            heads,
            "{context}: a refusal appends nothing"
        );
    }
    // None of them is listed; the open launch still is.
    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        a,
        Some(json!({"version": 1, "after_seq": null, "limit": 32})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: OwnedLaunchInboxPageV1 = serde_json::from_value(body)?;
    let listed: Vec<_> = page
        .entries
        .iter()
        .map(|entry| entry.launch_operation_id)
        .collect();
    assert_eq!(listed, vec![launches.a_open.operation_id]);
    // A body without its JSON media type is refused before any read.
    let request = axum::http::Request::post(inbox_path())
        .header(header::AUTHORIZATION, format!("Bearer {a}"))
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(
            json!({"version": 1, "after_seq": null, "limit": 32}).to_string(),
        ))?;
    let response = router.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(response.into_body(), 16_384).await?;
    assert_execution_refusal(
        &serde_json::from_slice(&bytes)?,
        Code::InvalidRequest,
        "inbox body without its JSON media type",
    );
    assert_eq!(fixture.audit_heads()?, heads);
    Ok(())
}

/// A refusal of the owned proof itself, before any launch data is read: the
/// binding still authenticates, but its grant (revoked, or replaced by a new
/// incarnation's) no longer authorizes it.
fn assert_proof_refused(status: StatusCode, body: &Value, context: &str) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{context}: {body}");
    assert_execution_refusal(body, Code::Forbidden, context);
    assert!(body.get("execution").is_none(), "{context}: {body}");
}

#[tokio::test]
async fn a_revoked_grant_reads_no_launch_while_the_other_tenant_still_does() -> anyhow::Result<()> {
    use super::fixture::{FollowUp, NativeBrokerFixture};
    let fixture = NativeBrokerFixture::with(FollowUp::RevokeGrantB)?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let launches = &fixture.launches;
    let b = &fixture.broker_b.bearer;
    let heads = fixture.audit_heads()?;
    let (status, body) = exchange(
        &router,
        "GET",
        &material_path(launches.b_open.operation_id),
        b,
        None,
    )
    .await;
    assert_proof_refused(status, &body, "material read with a revoked grant");
    assert_eq!(fixture.audit_heads()?, heads, "a revoked material read");
    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        b,
        Some(json!({"version": 1, "after_seq": null, "limit": 32})),
    )
    .await;
    assert_proof_refused(status, &body, "inbox read with a revoked grant");
    assert_eq!(fixture.audit_heads()?, heads, "a revoked inbox read");
    let (status, body) = exchange(
        &router,
        "GET",
        &material_path(launches.a_open.operation_id),
        &fixture.broker_a.bearer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

#[tokio::test]
async fn a_replaced_incarnation_serves_launches_only_to_its_new_binding() -> anyhow::Result<()> {
    use super::fixture::{FollowUp, NativeBrokerFixture};
    let fixture = NativeBrokerFixture::with(FollowUp::ReplaceIncarnationA)?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let launch = fixture.launches.a_open.operation_id;
    let replaced = fixture
        .broker_a_replaced
        .as_ref()
        .expect("the follow-up enrolls a replacing incarnation");
    assert_ne!(replaced.bearer, fixture.broker_a.bearer);
    assert_ne!(
        replaced.enrollment["subject"]["incarnation_id"],
        fixture.broker_a.enrollment["subject"]["incarnation_id"]
    );
    let heads = fixture.audit_heads()?;
    let (status, body) = exchange(
        &router,
        "GET",
        &material_path(launch),
        &fixture.broker_a.bearer,
        None,
    )
    .await;
    assert_proof_refused(status, &body, "material read by the replaced incarnation");
    assert_eq!(
        fixture.audit_heads()?,
        heads,
        "a replaced incarnation's read"
    );
    let (status, body) = exchange(
        &router,
        "GET",
        &material_path(launch),
        &replaced.bearer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["execution"]["broker_id"],
        fixture.broker_a.broker_id.to_string()
    );
    Ok(())
}

/// Review L1 (29 November 2026): only the broker designated by the revision a
/// launch engaged learns anything about it. A second broker of the same
/// tenant, designated by a later revision, gets the answer of an unknown
/// launch and lists nothing of the first broker; no read appends anything.
#[tokio::test]
async fn a_broker_designated_after_a_launch_learns_nothing_of_it() -> anyhow::Result<()> {
    use super::fixture::{FollowUp, NativeBrokerFixture};
    use crate::control::session_execution::OwnedLaunchInboxPageV1;
    let fixture = NativeBrokerFixture::with(FollowUp::SecondBrokerA)?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let launches = &fixture.launches;
    let a = &fixture.broker_a.bearer;
    let a2 = &fixture
        .broker_a2
        .as_ref()
        .expect("the follow-up enrolls a second tenant-A broker")
        .bearer;
    let heads = fixture.audit_heads()?;
    for (launch, bearer, status, code, context) in [
        (
            launches.a_redesignated.operation_id,
            a2,
            StatusCode::NOT_FOUND,
            Code::NotFound,
            "a broker designated by a later revision",
        ),
        (
            launches.a_open.operation_id,
            a2,
            StatusCode::NOT_FOUND,
            Code::NotFound,
            "a launch of another broker of the same tenant",
        ),
        (
            launches.a_redesignated.operation_id,
            a,
            StatusCode::CONFLICT,
            Code::LaunchClosed,
            "the engaged broker of a re-designated target",
        ),
    ] {
        let (actual, body) = exchange(&router, "GET", &material_path(launch), bearer, None).await;
        assert_eq!(actual, status, "{context}: {body}");
        assert_execution_refusal(&body, code, context);
        assert_eq!(
            fixture.audit_heads()?,
            heads,
            "{context}: a refusal appends nothing"
        );
    }
    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        a2,
        Some(json!({"version": 1, "after_seq": null, "limit": 32})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: OwnedLaunchInboxPageV1 = serde_json::from_value(body)?;
    assert!(
        page.entries.is_empty(),
        "the second broker lists no launch of the first"
    );
    assert_eq!(fixture.audit_heads()?, heads);
    Ok(())
}

/// Review L4: each way the initiator loses the right after the launch closes
/// it, as a refusal that appends nothing; none of them is listed.
#[tokio::test]
async fn a_launch_closes_for_every_way_its_initiator_loses_the_right() -> anyhow::Result<()> {
    use super::fixture::{FollowUp, NativeBrokerFixture};
    use crate::control::session_execution::OwnedLaunchInboxPageV1;
    let fixture = NativeBrokerFixture::with(FollowUp::InitiatorVariants)?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let variants = fixture
        .initiators
        .as_ref()
        .expect("the catalogue commits the initiator variants");
    let a = &fixture.broker_a.bearer;
    let heads = fixture.audit_heads()?;
    for (launch, context) in [
        (
            &variants.account_inactive,
            "the initiator's account was deactivated",
        ),
        (
            &variants.membership_inactive,
            "the initiator's membership was deactivated",
        ),
        (
            &variants.organization_changed,
            "the initiator's membership moved to another organization",
        ),
        (
            &variants.launcher_removed,
            "the target no longer lists the initiator among its launchers",
        ),
    ] {
        let (status, body) =
            exchange(&router, "GET", &material_path(launch.operation_id), a, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{context}: {body}");
        assert_execution_refusal(&body, Code::LaunchClosed, context);
        assert_eq!(
            fixture.audit_heads()?,
            heads,
            "{context}: a refusal appends nothing"
        );
    }
    let (status, body) = exchange(
        &router,
        "POST",
        &inbox_path(),
        a,
        Some(json!({"version": 1, "after_seq": null, "limit": 32})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: OwnedLaunchInboxPageV1 = serde_json::from_value(body)?;
    let listed: Vec<_> = page
        .entries
        .iter()
        .map(|entry| entry.launch_operation_id)
        .collect();
    assert_eq!(listed, vec![fixture.launches.a_open.operation_id]);
    Ok(())
}

/// A provider-activity batch of `count` declared adapter records stamped for
/// `worker`, as the broker's spool forwards them, with `text` as content.
fn activity_batch(
    worker: uuid::Uuid,
    text: &str,
    count: u64,
) -> crate::provider_activity::wire::OwnedProviderActivityRequestV1 {
    use crate::provider_activity::wire::{
        OwnedProviderActivityEventV1, OwnedProviderActivityRequestV1,
    };
    let attempt = uuid::Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0009).to_string();
    let session = uuid::Uuid::new_v4().to_string();
    OwnedProviderActivityRequestV1 {
        version: 1,
        attempt_id: attempt.clone(),
        events: (1..=count)
            .map(|seq| {
                let mut event = crate::model::Event::new("message.declared");
                event.source = "claude-adapter".into();
                event.provenance = "declared".into();
                event.coverage = "native".into();
                event.session_id = Some(session.clone());
                event.data = json!({"text": text, "activity": {
                    "version": 1, "channel": "stdout", "record_seq": seq,
                    "client": "claude-code", "interactive": false,
                    "client_version_label": null, "worker_id": worker.to_string(),
                    "attempt_id": attempt, "received_at": "2026-11-29T12:00:00.000Z"
                }});
                OwnedProviderActivityEventV1 { seq, event }
            })
            .collect(),
    }
}

fn activity_path(worker: uuid::Uuid) -> String {
    Target::worker(Operation::ProviderActivity, worker)
        .unwrap()
        .path()
}

/// The provider-activity member refuses, under the execution envelope and
/// without appending anything, a body without its JSON media type, an invalid
/// batch, a batch stamped for another worker, a batch carrying the broker's
/// own bearer, and a worker that is not in the broker's grant.
#[tokio::test]
async fn the_provider_activity_member_refuses_before_any_effect() -> anyhow::Result<()> {
    let fixture = super::fixture::NativeBrokerFixture::new()?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let bearer = &fixture.broker_a.bearer;
    let worker = uuid::Uuid::new_v4();
    let path = activity_path(worker);
    let heads = fixture.audit_heads()?;
    let request = axum::http::Request::post(&path)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(serde_json::to_vec(&activity_batch(
            worker, "declared", 1,
        ))?))?;
    let response = router.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(response.into_body(), 16_384).await?;
    assert_execution_refusal(
        &serde_json::from_slice(&bytes)?,
        Code::InvalidRequest,
        "a batch without its JSON media type",
    );
    for (body, status, code, context) in [
        (
            json!({"version": 1}),
            StatusCode::BAD_REQUEST,
            Code::InvalidRequest,
            "an incomplete batch",
        ),
        (
            serde_json::to_value(activity_batch(uuid::Uuid::new_v4(), "declared", 1))?,
            StatusCode::BAD_REQUEST,
            Code::InvalidRequest,
            "a batch stamped for another worker",
        ),
        (
            serde_json::to_value(activity_batch(worker, bearer, 1))?,
            StatusCode::BAD_REQUEST,
            Code::InvalidRequest,
            "a batch carrying the broker bearer",
        ),
        (
            serde_json::to_value(activity_batch(worker, "declared", 1))?,
            StatusCode::FORBIDDEN,
            Code::Forbidden,
            "a worker outside the broker grant",
        ),
    ] {
        let (actual, answer) = exchange(&router, "POST", &path, bearer, Some(body)).await;
        assert_eq!(actual, status, "{context}: {answer}");
        assert_execution_refusal(&answer, code, context);
        assert_eq!(
            fixture.audit_heads()?,
            heads,
            "{context}: a refusal appends nothing"
        );
    }
    Ok(())
}

/// Each submitted event takes one slot of the tenant's ingestion budget (200
/// per second, shared with every other ingestion) after pure validation and
/// before the Store. The window is held open in this test, without relying on
/// machine throughput: 137 used slots admit 63 more events, not 64.
#[tokio::test]
async fn provider_activity_takes_the_tenant_ingestion_budget_before_the_store() -> anyhow::Result<()>
{
    let fixture = super::fixture::NativeBrokerFixture::new()?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let bearer = &fixture.broker_a.bearer;
    let tenant = fixture
        .state
        .tenants
        .iter()
        .find(|tenant| tenant.tenant_id == super::fixture::TENANT_A)
        .expect("tenant A serves its broker");
    let hold = |used: u32| {
        *tenant.ingestion_rate.lock().unwrap() =
            (std::time::Instant::now() + Duration::from_secs(60), used);
    };
    let worker = uuid::Uuid::new_v4();
    let path = activity_path(worker);
    let heads = fixture.audit_heads()?;
    hold(137);
    // 137 + 63 = 200 slots: charged, then refused by the Store for this worker.
    let fits = serde_json::to_value(activity_batch(worker, "declared", 63))?;
    let (status, answer) = exchange(&router, "POST", &path, bearer, Some(fits)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_execution_refusal(&answer, Code::Forbidden, "a charged batch");
    hold(137);
    // 137 + 64 = 201 slots: refused before the Store, as a temporary refusal.
    let exceeds = serde_json::to_value(activity_batch(worker, "declared", 64))?;
    let (status, answer) = exchange(&router, "POST", &path, bearer, Some(exceeds)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_execution_refusal(&answer, Code::ExecutionUnavailable, "an exhausted budget");
    assert_eq!(fixture.audit_heads()?, heads);
    Ok(())
}
