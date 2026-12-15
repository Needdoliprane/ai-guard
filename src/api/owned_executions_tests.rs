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

#[path = "owned_executions_tests/conversation.rs"]
mod conversation;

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

/// A synthetic non-broker credential shaped like a legacy technical token or
/// local bearer; it must never authenticate an execution member.
fn non_broker_credential() -> String {
    format!("aig_non_broker_{}", "7".repeat(48))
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
    let (_files, _root, state) = native_state()?;
    let non_broker = non_broker_credential();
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
                Some(non_broker.as_str()),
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
async fn enrolled_owned_brokers_are_admitted_and_every_member_validates_strictly()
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
                // Dedicated tests below cover these with populated requests.
                continue;
            }
            let method = target.operation().method();
            let path = target.path();
            let (status, body) = send_complete(&router, method, &path, &broker.bearer).await;
            if target.operation() == Operation::RelayRetention {
                assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
                assert_eq!(body["tenant"]["retained"]["messages"], 0);
                continue;
            }
            let (expected_status, expected_code) = if target.operation() == Operation::ArmRead {
                // ArmRead is a bodyless GET for a synthetic non-existent worker.
                (StatusCode::BAD_REQUEST, Code::InvalidRequest)
            } else {
                // Every POST member rejects empty `{}` strictly before any write.
                (StatusCode::BAD_REQUEST, Code::InvalidRequest)
            };
            assert_eq!(status, expected_status, "{method} {path}: {body}");
            assert_execution_refusal(&body, expected_code, &format!("{method} {path}"));
        }
    }
    assert_eq!(
        fixture.audit_heads()?,
        heads,
        "strict request validation appends nothing to either tenant's audit chain"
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

pub(in crate::api) async fn exchange(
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

async fn broker_subject(
    router: &Router,
    bearer: &str,
) -> anyhow::Result<crate::broker_registry::owned_reservation::OwnedReservationSubjectV1> {
    let (status, body) = exchange(
        router,
        "GET",
        "/api/v1/owned/brokers/identity",
        bearer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "broker identity: {body}");
    let view: crate::broker_registry::owned_supervision::OwnedBrokerIdentityViewV2 =
        serde_json::from_value(body)?;
    Ok(
        crate::broker_registry::owned_reservation::OwnedReservationSubjectV1::from_engaged(
            &view.subject,
        ),
    )
}

async fn broker_authority(router: &Router, bearer: &str) -> anyhow::Result<String> {
    let (status, body) = exchange(router, "GET", "/api/v1/owned/brokers/self", bearer, None).await;
    assert_eq!(status, StatusCode::OK, "broker self: {body}");
    let self_view: crate::broker_registry::owned_supervision::OwnedBrokerSelfViewV2 =
        serde_json::from_value(body)?;
    Ok(self_view
        .view
        .broker
        .authorities
        .first()
        .ok_or_else(|| anyhow::anyhow!("broker authority_id missing"))?
        .authority_id
        .clone())
}

async fn prepare_reservation_via_http(
    router: &Router,
    bearer: &str,
    launch_op: uuid::Uuid,
) -> anyhow::Result<crate::broker_registry::owned_reservation::OwnedSupervisedReservationRequestV1>
{
    use crate::broker_registry::owned_reservation::{
        OWNED_RESERVATION_PROFILE_V1, OWNED_RESERVATION_VERSION_V1,
        OwnedSupervisedReservationRequestV1,
    };
    use crate::control::{
        AdmissionV1, SupervisedAdmissionV1, SupervisionProtocolV1,
        session_execution::{
            OwnedInitialDecisionRequestV1, OwnedInitialDecisionResultV1, OwnedLaunchMaterialV1,
        },
    };
    let (status, body) = exchange(router, "GET", &material_path(launch_op), bearer, None).await;
    assert_eq!(status, StatusCode::OK, "launch material: {body}");
    let material: OwnedLaunchMaterialV1 = serde_json::from_value(body)?;
    let material_hash = material.material_hash()?;

    let dec_path = Target::launch(Operation::InitialDecision, launch_op)
        .unwrap()
        .path();
    let (status, body) = exchange(
        router,
        "POST",
        &dec_path,
        bearer,
        Some(serde_json::to_value(OwnedInitialDecisionRequestV1 {
            version: 1,
            material_hash: material_hash.clone(),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "initial decision: {body}");
    let decision: OwnedInitialDecisionResultV1 = serde_json::from_value(body)?;

    let subject = broker_subject(router, bearer).await?;
    let authority_id = broker_authority(router, bearer).await?;
    let launch_spec = material.execution.template.launch_spec(
        material.session_id,
        uuid::Uuid::parse_str(&authority_id)?,
        &"b".repeat(64),
    )?;
    let compact = uuid::Uuid::new_v4().simple().to_string();
    let intent_hash = format!("{compact}{compact}");
    Ok(OwnedSupervisedReservationRequestV1 {
        version: OWNED_RESERVATION_VERSION_V1,
        profile: OWNED_RESERVATION_PROFILE_V1.into(),
        subject,
        admission: SupervisedAdmissionV1 {
            version: 1,
            protocol: SupervisionProtocolV1::BrokerSupervisionV1,
            intent_hash,
            admission: AdmissionV1 {
                version: 1,
                operation_id: uuid::Uuid::new_v4().to_string(),
                decision_request: material.decision_request()?,
                receipt: decision.receipt,
                launch: launch_spec,
            },
        },
        launch_operation_id: Some(launch_op),
        launch_material_hash: Some(material_hash),
    })
}

async fn submit_reservation_via_http(
    router: &Router,
    bearer: &str,
    req: &crate::broker_registry::owned_reservation::OwnedSupervisedReservationRequestV1,
) -> anyhow::Result<crate::broker_registry::owned_reservation::OwnedSupervisedReservationResultV1> {
    let path = Target::broker(Operation::SupervisedReservation)
        .unwrap()
        .path();
    let (status, body) = exchange(
        router,
        "POST",
        &path,
        bearer,
        Some(serde_json::to_value(req)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "supervised reservation: {}",
        body["error"]["code"]
    );
    let reserved: crate::broker_registry::owned_reservation::OwnedSupervisedReservationResultV1 =
        serde_json::from_value(body)?;
    reserved.verify_for(req).unwrap();
    Ok(reserved)
}

pub(in crate::api) async fn reserve_launch_via_http(
    router: &Router,
    bearer: &str,
    launch_op: uuid::Uuid,
) -> anyhow::Result<(
    crate::broker_registry::owned_reservation::OwnedSupervisedReservationResultV1,
    String,
)> {
    let req = prepare_reservation_via_http(router, bearer, launch_op).await?;
    let reserved = submit_reservation_via_http(router, bearer, &req).await?;
    Ok((reserved, req.admission.intent_hash))
}

pub(in crate::api) async fn advance_to_running_via_http(
    router: &Router,
    bearer: &str,
    reserved: &crate::broker_registry::owned_reservation::OwnedSupervisedReservationResultV1,
    intent_hash: &str,
) -> anyhow::Result<crate::control::WorkerV1> {
    use crate::control::{
        ArmResultV1, ArmSubjectV1, ArmV1, ArmedStartClaimV1, ClaimDispositionV1,
        HelperClaimResultV1, HelperObservationV1, HelperPermissionV1, HelperPurposeV1,
        HelperStartClaimV1, HostClockMethodV1, HostClockSampleV1, ImportVerificationReportV1,
        MutationReceiptV1, MutationResultV1, RuntimeInspectionV1, RuntimeObservationV1,
        RuntimeStatusV1, WorkerMutationV1, WorkerStateV1, WorkerTransitionV1, WorkerV1,
        helper_execution_policy_v1,
    };
    let clock_at = |ns: u128| HostClockSampleV1 {
        version: 1,
        method: HostClockMethodV1::DarwinMachContinuousV1,
        boot_id: "11111111-1111-4111-8111-111111111111".into(),
        continuous_ns_decimal: ns.to_string(),
        observed_utc: Some((chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339()),
    };
    let mut worker: WorkerV1 = reserved
        .admission
        .worker
        .clone()
        .ok_or_else(|| anyhow::anyhow!("reserved worker absent"))?;
    let worker_uuid = uuid::Uuid::parse_str(&worker.worker_id)?;
    let trans_path = Target::worker(Operation::WorkerTransition, worker_uuid)
        .unwrap()
        .path();
    let arm_path = Target::worker(Operation::Arm, worker_uuid).unwrap().path();
    let hclaim_path = Target::worker(Operation::HelperClaim, worker_uuid)
        .unwrap()
        .path();
    let hobs_path = Target::worker(Operation::HelperObservation, worker_uuid)
        .unwrap()
        .path();
    let wclaim_path = Target::worker(Operation::WorkerClaim, worker_uuid)
        .unwrap()
        .path();

    // 1. Prepare
    let (status, body) = exchange(
        router,
        "POST",
        &trans_path,
        bearer,
        Some(serde_json::to_value(WorkerMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            transition: WorkerTransitionV1::Prepare,
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "prepare: {body}");
    worker = serde_json::from_value::<MutationResultV1>(body)?.worker;

    // 2. Import helper: Arm -> ArmRead -> HelperClaim -> HelperObservation
    let import_id = uuid::Uuid::new_v4();
    let import_policy = helper_execution_policy_v1(&worker, HelperPurposeV1::Import, import_id)?;
    let import_arm = ArmV1 {
        version: 1,
        operation_id: uuid::Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.into(),
        subject: ArmSubjectV1::Helper {
            helper_id: import_id.to_string(),
            purpose: HelperPurposeV1::Import,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::Admission {
                receipt: reserved.admission.receipt.clone(),
            }),
        },
        inspection: RuntimeInspectionV1 {
            authority_id: import_policy.authority_id.clone(),
            runtime_kind: import_policy.runtime_kind,
            container_id: format!("{:064x}", import_id.as_u128()),
            stable_name: import_policy.stable_name.clone(),
            volume_name: import_policy.volume_name.clone(),
            image_id: import_policy.image_id.clone(),
            spec_hash: import_policy.spec_hash()?,
            cpu_millis: import_policy.cpu_millis,
            memory_bytes: import_policy.memory_bytes,
            pids_limit: import_policy.pids_limit,
            network: import_policy.network,
            security_preset: import_policy.security_preset,
            restart_policy: import_policy.restart_policy,
        },
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_000),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_000_u128 + 120 * 1_000_000_000).to_string(),
    };
    let (status, body) = exchange(
        router,
        "POST",
        &arm_path,
        bearer,
        Some(serde_json::to_value(&import_arm)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "import arm: {body}");
    let import_armed: ArmResultV1 = serde_json::from_value(body)?;
    let arm_read_path = Target::worker_arm(
        worker_uuid,
        uuid::Uuid::parse_str(&import_armed.receipt.arm_id)?,
    )
    .unwrap()
    .path();
    let (status, body) = exchange(router, "GET", &arm_read_path, bearer, None).await;
    assert_eq!(status, StatusCode::OK, "arm read: {body}");
    let reread: ArmResultV1 = serde_json::from_value(body)?;
    assert_eq!(reread.receipt.arm_id, import_armed.receipt.arm_id);

    let (status, body) = exchange(
        router,
        "POST",
        &hclaim_path,
        bearer,
        Some(serde_json::to_value(HelperStartClaimV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            helper_id: import_id.to_string(),
            emitter_id: uuid::Uuid::new_v4().to_string(),
            arm_receipt: import_armed.receipt.clone(),
            clock_check: clock_at(100_000_000_001),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "import claim: {body}");
    assert_eq!(
        serde_json::from_value::<HelperClaimResultV1>(body)?.disposition,
        ClaimDispositionV1::EmitOnce
    );

    let (status, body) = exchange(
        router,
        "POST",
        &hobs_path,
        bearer,
        Some(serde_json::to_value(HelperObservationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            helper_id: import_id.to_string(),
            arm_receipt: import_armed.receipt.clone(),
            observation: RuntimeObservationV1 {
                inspection: import_arm.inspection.clone(),
                observed_at: "2026-10-30T12:00:02Z".into(),
                status: RuntimeStatusV1::Exited,
                running: Some(false),
                started_at: Some("2026-10-30T12:00:00Z".into()),
                finished_at: Some("2026-10-30T12:00:01Z".into()),
                exit_code: Some(0),
                oom_killed: Some(false),
                restart_count: Some(0),
            },
            verification: None,
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "import observe: {body}");
    let import_terminal: MutationReceiptV1 = serde_json::from_value(body)?;

    // 3. ImportVerification helper
    let verify_id = uuid::Uuid::new_v4();
    let verify_policy =
        helper_execution_policy_v1(&worker, HelperPurposeV1::ImportVerification, verify_id)?;
    let verify_arm = ArmV1 {
        version: 1,
        operation_id: uuid::Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.into(),
        subject: ArmSubjectV1::Helper {
            helper_id: verify_id.to_string(),
            purpose: HelperPurposeV1::ImportVerification,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::ImportVerification {
                import_helper_id: import_id.to_string(),
                import_arm: import_armed.receipt,
                import_terminal,
                manifest_digest: worker.launch.workspace_manifest_digest.clone(),
            }),
        },
        inspection: RuntimeInspectionV1 {
            authority_id: verify_policy.authority_id.clone(),
            runtime_kind: verify_policy.runtime_kind,
            container_id: format!("{:064x}", verify_id.as_u128()),
            stable_name: verify_policy.stable_name.clone(),
            volume_name: verify_policy.volume_name.clone(),
            image_id: verify_policy.image_id.clone(),
            spec_hash: verify_policy.spec_hash()?,
            cpu_millis: verify_policy.cpu_millis,
            memory_bytes: verify_policy.memory_bytes,
            pids_limit: verify_policy.pids_limit,
            network: verify_policy.network,
            security_preset: verify_policy.security_preset,
            restart_policy: verify_policy.restart_policy,
        },
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_002),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_002_u128 + 120 * 1_000_000_000).to_string(),
    };
    let (status, body) = exchange(
        router,
        "POST",
        &arm_path,
        bearer,
        Some(serde_json::to_value(&verify_arm)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify arm: {body}");
    let verify_armed: ArmResultV1 = serde_json::from_value(body)?;
    let (status, body) = exchange(
        router,
        "POST",
        &hclaim_path,
        bearer,
        Some(serde_json::to_value(HelperStartClaimV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            helper_id: verify_id.to_string(),
            emitter_id: uuid::Uuid::new_v4().to_string(),
            arm_receipt: verify_armed.receipt.clone(),
            clock_check: clock_at(100_000_000_003),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify claim: {body}");
    let (status, body) = exchange(
        router,
        "POST",
        &hobs_path,
        bearer,
        Some(serde_json::to_value(HelperObservationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            helper_id: verify_id.to_string(),
            arm_receipt: verify_armed.receipt,
            observation: RuntimeObservationV1 {
                inspection: verify_arm.inspection.clone(),
                observed_at: "2026-10-30T12:00:02Z".into(),
                status: RuntimeStatusV1::Exited,
                running: Some(false),
                started_at: Some("2026-10-30T12:00:00Z".into()),
                finished_at: Some("2026-10-30T12:00:01Z".into()),
                exit_code: Some(0),
                oom_killed: Some(false),
                restart_count: Some(0),
            },
            verification: Some(ImportVerificationReportV1 {
                import_helper_id: import_id.to_string(),
                expected_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                observed_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
            }),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify observe: {body}");

    // 4. CreateIssued -> Created -> Worker Arm -> WorkerClaim -> Observe(Running)
    let (status, body) = exchange(
        router,
        "POST",
        &trans_path,
        bearer,
        Some(serde_json::to_value(WorkerMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            transition: WorkerTransitionV1::CreateIssued,
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "create issued: {body}");
    worker = serde_json::from_value::<MutationResultV1>(body)?.worker;

    let worker_inspection = RuntimeInspectionV1 {
        authority_id: worker.launch.authority_id.clone(),
        runtime_kind: worker.launch.runtime_kind,
        container_id: format!("{:064x}", uuid::Uuid::new_v4().as_u128()),
        stable_name: worker.attempt.stable_name.clone(),
        volume_name: worker.attempt.volume_name.clone(),
        image_id: worker.launch.image_id.clone(),
        spec_hash: worker.spec_hash.clone(),
        cpu_millis: worker.launch.cpu_millis,
        memory_bytes: worker.launch.memory_bytes,
        pids_limit: worker.launch.pids_limit,
        network: worker.launch.network,
        security_preset: worker.launch.security_preset,
        restart_policy: worker.launch.restart_policy,
    };
    let (status, body) = exchange(
        router,
        "POST",
        &trans_path,
        bearer,
        Some(serde_json::to_value(WorkerMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            transition: WorkerTransitionV1::Created {
                inspection: worker_inspection.clone(),
            },
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "created: {body}");
    worker = serde_json::from_value::<MutationResultV1>(body)?.worker;

    let worker_arm = ArmV1 {
        version: 1,
        operation_id: uuid::Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.into(),
        subject: ArmSubjectV1::Worker,
        inspection: worker_inspection.clone(),
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "bb".repeat(32),
        clock: clock_at(100_000_000_010),
        timeout_seconds: worker.launch.timeout_seconds,
        deadline_ns_decimal: (100_000_000_010_u128
            + u128::from(worker.launch.timeout_seconds) * 1_000_000_000)
            .to_string(),
    };
    let (status, body) = exchange(
        router,
        "POST",
        &arm_path,
        bearer,
        Some(serde_json::to_value(&worker_arm)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "worker arm: {body}");
    let worker_armed: ArmResultV1 = serde_json::from_value(body)?;

    let (status, body) = exchange(
        router,
        "POST",
        &wclaim_path,
        bearer,
        Some(serde_json::to_value(ArmedStartClaimV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            emitter_id: uuid::Uuid::new_v4().to_string(),
            arm_receipt: worker_armed.receipt,
            clock_check: clock_at(100_000_000_011),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "worker claim: {body}");
    let claimed: MutationResultV1 = serde_json::from_value(body)?;
    assert_eq!(claimed.disposition, Some(ClaimDispositionV1::EmitOnce));
    worker = claimed.worker;

    let (status, body) = exchange(
        router,
        "POST",
        &trans_path,
        bearer,
        Some(serde_json::to_value(WorkerMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            transition: WorkerTransitionV1::Observe {
                observation: RuntimeObservationV1 {
                    inspection: worker_inspection,
                    observed_at: "2026-10-30T12:00:03Z".into(),
                    status: RuntimeStatusV1::Running,
                    running: Some(true),
                    started_at: Some("2026-10-30T12:00:02Z".into()),
                    finished_at: None,
                    exit_code: None,
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
            },
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "observe running: {body}");
    worker = serde_json::from_value::<MutationResultV1>(body)?.worker;
    assert_eq!(worker.state, WorkerStateV1::Running);
    Ok(worker)
}

async fn human_context_for(
    human_router: &Router,
    bearer: &str,
    mode: &str,
) -> anyhow::Result<String> {
    let request = axum::http::Request::get("/api/v1/human/identity")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())?;
    let response = human_router.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 131_072).await?;
    let body: Value = serde_json::from_slice(&bytes)?;
    body["contexts"]
        .as_array()
        .and_then(|contexts| {
            contexts
                .iter()
                .find(|c| c["mode"] == mode)
                .and_then(|c| c["id"].as_str())
                .map(str::to_owned)
        })
        .ok_or_else(|| anyhow::anyhow!("missing human context mode {mode}: {body}"))
}

/// Deliverable 1: Complete `OwnedBrokerExecutionOperationV1` V1 HTTP lifecycle
/// (`LaunchInbox` -> `LaunchMaterial` -> `InitialDecision` fresh/replay/mismatch
/// -> `SupervisedReservation` fresh/replay/missing-binding refusal -> `Prepare`
/// -> `Arm` / `ArmRead` / `HelperClaim` / `HelperObservation` -> `CreateIssued`
/// -> `Created` -> `WorkerClaim` -> `Observe(Running)` -> `ExecutionEvents`
/// closed kind admission & arbitrary/control kind refusal -> `Observe(Exited)`).
#[tokio::test]
async fn owned_execution_full_v1_lifecycle_initial_decision_reserve_arm_claim_observe_and_events()
-> anyhow::Result<()> {
    use crate::control::{
        MutationResultV1, RuntimeObservationV1, RuntimeStatusV1, WorkerMutationV1, WorkerStateV1,
        WorkerTransitionV1,
        session_execution::{
            OwnedExecutionEventRequestV1, OwnedExecutionEventResultV1,
            OwnedInitialDecisionRequestV1, OwnedInitialDecisionResultV1, OwnedLaunchMaterialV1,
        },
    };
    let fixture =
        super::fixture::NativeBrokerFixture::with_activated(super::fixture::FollowUp::None)?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let bearer = &fixture.broker_a.bearer;
    let launch_op = fixture.launches.a_open.operation_id;

    // 1. InitialDecision refuses mismatched material_hash, succeeds fresh, and replays idempotently.
    let (status, body) = exchange(&router, "GET", &material_path(launch_op), bearer, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let material: OwnedLaunchMaterialV1 = serde_json::from_value(body)?;
    let material_hash = material.material_hash()?;
    let dec_path = Target::launch(Operation::InitialDecision, launch_op)
        .unwrap()
        .path();
    let (status, body) = exchange(
        &router,
        "POST",
        &dec_path,
        bearer,
        Some(serde_json::to_value(OwnedInitialDecisionRequestV1 {
            version: 1,
            material_hash: "0".repeat(64),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_execution_refusal(&body, Code::InvalidRequest, "mismatched decision hash");

    let (status, body) = exchange(
        &router,
        "POST",
        &dec_path,
        bearer,
        Some(serde_json::to_value(OwnedInitialDecisionRequestV1 {
            version: 1,
            material_hash: material_hash.clone(),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let dec_fresh: OwnedInitialDecisionResultV1 = serde_json::from_value(body)?;
    assert!(!dec_fresh.replayed);

    let (status, body) = exchange(
        &router,
        "POST",
        &dec_path,
        bearer,
        Some(serde_json::to_value(OwnedInitialDecisionRequestV1 {
            version: 1,
            material_hash,
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let dec_replayed: OwnedInitialDecisionResultV1 = serde_json::from_value(body)?;
    assert!(dec_replayed.replayed);
    assert_eq!(dec_replayed.receipt.audit_seq, dec_fresh.receipt.audit_seq);
    assert_eq!(
        dec_replayed.receipt.audit_hash,
        dec_fresh.receipt.audit_hash
    );

    // 2. Reserve + advance through the complete V1 lifecycle to Running.
    let (reserved, intent_hash) = reserve_launch_via_http(&router, bearer, launch_op).await?;
    let worker = advance_to_running_via_http(&router, bearer, &reserved, &intent_hash).await?;
    let worker_uuid = uuid::Uuid::parse_str(&worker.worker_id)?;

    // 3. ExecutionEvents admits closed kind `broker.batch.result` (fresh + replay)
    //    and refuses arbitrary or reserved control kinds.
    let ev_path = Target::worker(Operation::ExecutionEvents, worker_uuid)
        .unwrap()
        .path();
    let op_id = uuid::Uuid::new_v4();
    let mut allowed = crate::model::Event::new("broker.batch.result");
    allowed.id = op_id.to_string();
    allowed.session_id = Some(worker.launch.session_id.clone());
    allowed.sandbox_id = Some(worker.worker_id.clone());
    allowed.data = json!({"status": "ok"});
    let ev_req = OwnedExecutionEventRequestV1 {
        version: 1,
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        event: allowed,
    };
    let (status, body) = exchange(
        &router,
        "POST",
        &ev_path,
        bearer,
        Some(serde_json::to_value(&ev_req)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "execution event fresh: {body}");
    let ev_fresh: OwnedExecutionEventResultV1 = serde_json::from_value(body)?;
    assert!(!ev_fresh.replayed);

    let (status, body) = exchange(
        &router,
        "POST",
        &ev_path,
        bearer,
        Some(serde_json::to_value(&ev_req)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "execution event replay: {body}");
    let ev_replay: OwnedExecutionEventResultV1 = serde_json::from_value(body)?;
    assert!(ev_replay.replayed);
    assert_eq!(ev_replay.audit_seq, ev_fresh.audit_seq);

    for bad_kind in ["control.identity.mutation", "agent.arbitrary.custom"] {
        let mut bad = crate::model::Event::new(bad_kind);
        bad.id = uuid::Uuid::new_v4().to_string();
        bad.session_id = Some(worker.launch.session_id.clone());
        bad.sandbox_id = Some(worker.worker_id.clone());
        let (status, body) = exchange(
            &router,
            "POST",
            &ev_path,
            bearer,
            Some(serde_json::to_value(OwnedExecutionEventRequestV1 {
                version: 1,
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                event: bad,
            })?),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_kind}: {body}");
        assert_execution_refusal(&body, Code::InvalidRequest, bad_kind);
    }

    // 4. Observe terminal exit releases quota.
    let trans_path = Target::worker(Operation::WorkerTransition, worker_uuid)
        .unwrap()
        .path();
    let (status, body) = exchange(
        &router,
        "POST",
        &trans_path,
        bearer,
        Some(serde_json::to_value(WorkerMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            transition: WorkerTransitionV1::Observe {
                observation: RuntimeObservationV1 {
                    inspection: worker.attempt.created_inspection.clone().unwrap(),
                    observed_at: "2026-10-30T12:00:05Z".into(),
                    status: RuntimeStatusV1::Exited,
                    running: Some(false),
                    started_at: Some("2026-10-30T12:00:02Z".into()),
                    finished_at: Some("2026-10-30T12:00:04Z".into()),
                    exit_code: Some(0),
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
            },
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "observe exit: {body}");
    let terminal: MutationResultV1 = serde_json::from_value(body)?;
    assert_eq!(terminal.worker.state, WorkerStateV1::Terminal);
    assert!(!terminal.worker.quota_held);
    Ok(())
}

/// Deliverable 1 / `run-2 D2`: Broker `AbandonBeforeStart` settles unclaimed
/// workers and refuses foreign brokers and claimed workers; nominative operator
/// settle (`POST /api/v1/human/owned/admin/workers/{id}/settle`) enforces live
/// `Administration` mode + `SettleExecution`, refuses active brokers and claimed
/// workers, and settles orphaned unclaimed workers after broker revocation.
#[tokio::test]
async fn run2_d2_broker_abandon_before_start_and_operator_settle_close_unclaimed_and_block_claimed()
-> anyhow::Result<()> {
    use crate::broker_registry::owned_reservation::{
        OWNED_SETTLEMENT_VERSION_V1, OwnedSettlementEvidenceV1, OwnedSettlementProvenanceV1,
        OwnedSettlementRequestV1,
    };
    use crate::control::{MutationResultV1, WorkerMutationV1, WorkerStateV1, WorkerTransitionV1};

    let fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    let local = fixture.local.as_ref().expect("ExecutionLifecycle local");
    let settler_bearer = local.a_settler.as_ref().unwrap().bearer.clone();
    let admin_bearer = local.a_administrator.bearer.clone();
    let l1 = local.a_launch.operation_id;
    let l2 = local.extra_a_launches[0].operation_id;
    let l3 = local.extra_a_launches[1].operation_id;
    let broker_a_id = fixture.broker_a.broker_id;
    let broker_a_bearer = fixture.broker_a.bearer.clone();
    let broker_a2_bearer = fixture
        .broker_a2
        .as_ref()
        .expect("ExecutionLifecycle broker_a2")
        .bearer
        .clone();
    let broker_b_bearer = fixture.broker_b.bearer.clone();

    let control = super::super::control_transport::router(fixture.state.clone());
    let human = super::super::gateway_router(fixture.state.clone());

    // Reserve W1 (for broker abandon), W2 (claimed/running), W3 (preparing for operator settle).
    let (res1, _) = reserve_launch_via_http(&control, &broker_a_bearer, l1).await?;
    let w1 = res1.admission.worker.clone().unwrap();
    let (res2, intent2) = reserve_launch_via_http(&control, &broker_a_bearer, l2).await?;
    let w2 = advance_to_running_via_http(&control, &broker_a_bearer, &res2, &intent2).await?;
    let (res3, _) = reserve_launch_via_http(&control, &broker_a_bearer, l3).await?;
    let w3_initial = res3.admission.worker.clone().unwrap();
    let w3_uuid = uuid::Uuid::parse_str(&w3_initial.worker_id)?;
    let (status, body) = exchange(
        &control,
        "POST",
        &Target::worker(Operation::WorkerTransition, w3_uuid)
            .unwrap()
            .path(),
        &broker_a_bearer,
        Some(serde_json::to_value(WorkerMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: w3_initial.worker_id.clone(),
            attempt_id: w3_initial.attempt.attempt_id.clone(),
            expected_revision: w3_initial.revision,
            transition: WorkerTransitionV1::Prepare,
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "w3 prepare: {body}");
    let w3 = serde_json::from_value::<MutationResultV1>(body)?.worker;

    let settle_req = |w: &crate::control::WorkerV1, provenance: OwnedSettlementProvenanceV1| {
        OwnedSettlementRequestV1 {
            version: OWNED_SETTLEMENT_VERSION_V1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            worker_id: w.worker_id.clone(),
            attempt_id: w.attempt.attempt_id.clone(),
            expected_revision: w.revision,
            evidence: OwnedSettlementEvidenceV1::Absent,
            provenance,
            observed_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        }
    };

    // 1. Broker AbandonBeforeStart: cross-tenant broker refused without existence
    // oracle (400); intra-tenant foreign broker refused (403); owner succeeds &
    // replays; claimed worker refused (409).
    let w1_settle_path = Target::worker(
        Operation::AbandonBeforeStart,
        uuid::Uuid::parse_str(&w1.worker_id)?,
    )
    .unwrap()
    .path();
    let w1_req = settle_req(&w1, OwnedSettlementProvenanceV1::Observed);
    let (status, body) = exchange(
        &control,
        "POST",
        &w1_settle_path,
        &broker_b_bearer,
        Some(serde_json::to_value(&w1_req)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "cross-tenant broker abandon: {body}"
    );
    assert_execution_refusal(&body, Code::InvalidRequest, "cross-tenant broker abandon");

    let (status, body) = exchange(
        &control,
        "POST",
        &w1_settle_path,
        &broker_a2_bearer,
        Some(serde_json::to_value(&w1_req)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "intra-tenant foreign broker abandon: {body}"
    );
    assert_execution_refusal(
        &body,
        Code::Forbidden,
        "intra-tenant foreign broker abandon",
    );

    let (status, body) = exchange(
        &control,
        "POST",
        &w1_settle_path,
        &broker_a_bearer,
        Some(serde_json::to_value(&w1_req)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "owner broker abandon: {body}");
    let w1_settled: MutationResultV1 = serde_json::from_value(body)?;
    assert_eq!(w1_settled.receipt.operation_id, w1_req.operation_id);
    assert!(matches!(
        w1_settled.worker.state,
        WorkerStateV1::Cancelled | WorkerStateV1::Terminal
    ));
    assert!(!w1_settled.worker.quota_held);

    let (status, body) = exchange(
        &control,
        "POST",
        &w1_settle_path,
        &broker_a_bearer,
        Some(serde_json::to_value(&w1_req)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "owner broker abandon replay: {body}"
    );
    let w1_replayed: MutationResultV1 = serde_json::from_value(body)?;
    assert_eq!(w1_replayed.receipt, w1_settled.receipt);
    assert_eq!(w1_replayed.worker.revision, w1_settled.worker.revision);

    let w2_settle_path = Target::worker(
        Operation::AbandonBeforeStart,
        uuid::Uuid::parse_str(&w2.worker_id)?,
    )
    .unwrap()
    .path();
    let (status, body) = exchange(
        &control,
        "POST",
        &w2_settle_path,
        &broker_a_bearer,
        Some(serde_json::to_value(settle_req(
            &w2,
            OwnedSettlementProvenanceV1::Observed,
        ))?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "claimed abandon refused: {body}"
    );
    assert_execution_refusal(&body, Code::StateConflict, "claimed abandon refused");

    // 2. Nominative operator settle while broker A is still active -> 409 conflict.
    let operator_post = |router: Router, bearer: String, ctx: String, wid: String, body: Value| async move {
        let req =
            axum::http::Request::post(format!("/api/v1/human/owned/admin/workers/{wid}/settle"))
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .header("x-aiguard-context", ctx)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 131_072)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
        )
    };
    let settler_admin_ctx = human_context_for(&human, &settler_bearer, "administration").await?;
    let w3_req = settle_req(&w3, OwnedSettlementProvenanceV1::Declared);
    let (status, body) = operator_post(
        human.clone(),
        settler_bearer.clone(),
        settler_admin_ctx,
        w3.worker_id.clone(),
        serde_json::to_value(&w3_req)?,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "active broker blocks operator settle: {body}"
    );

    // 3. Revoke broker A offline and reopen the gateway.
    drop(control);
    drop(human);
    let fixture = fixture
        .reopen_after_maintenance(|bundle| {
            let source_id = bundle
                .owner
                .closure()
                .sources
                .iter()
                .find(|s| s.tenant_id.as_deref() == Some(super::fixture::TENANT_A))
                .unwrap()
                .source_id;
            let token = bundle.owner.source_token(source_id)?;
            let store = &bundle.stores[&source_id];
            let epoch = bundle.owner.try_write_epoch()?;
            store.owned_broker_revoke(
                &epoch,
                &token,
                &crate::broker_registry::BrokerRevocationV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    broker_id: broker_a_id.to_string(),
                    expected_revision: 1,
                },
            )?;
            Ok(())
        })
        .await?;
    let human = super::super::gateway_router(fixture.state.clone());

    // Admin without SettleExecution -> 403.
    let admin_ctx = human_context_for(&human, &admin_bearer, "administration").await?;
    let (status, body) = operator_post(
        human.clone(),
        admin_bearer,
        admin_ctx,
        w3.worker_id.clone(),
        serde_json::to_value(&w3_req)?,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "missing SettleExecution: {body}"
    );

    // Settler in Personal mode -> 403.
    let settler_personal_ctx = human_context_for(&human, &settler_bearer, "personal").await?;
    let (status, body) = operator_post(
        human.clone(),
        settler_bearer.clone(),
        settler_personal_ctx,
        w3.worker_id.clone(),
        serde_json::to_value(&w3_req)?,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "personal mode refused: {body}"
    );

    // Settler in Administration mode after broker revocation -> 200 OK + durable quota release + replay!
    let settler_admin_ctx = human_context_for(&human, &settler_bearer, "administration").await?;
    let (status, body) = operator_post(
        human.clone(),
        settler_bearer.clone(),
        settler_admin_ctx.clone(),
        w3.worker_id.clone(),
        serde_json::to_value(&w3_req)?,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "operator settle succeeds: {body}");
    let w3_settled: MutationResultV1 = serde_json::from_value(body)?;
    assert_eq!(w3_settled.receipt.operation_id, w3_req.operation_id);
    assert!(matches!(
        w3_settled.worker.state,
        WorkerStateV1::Cancelled | WorkerStateV1::Terminal
    ));
    assert!(!w3_settled.worker.quota_held);

    let (status, body) = operator_post(
        human.clone(),
        settler_bearer.clone(),
        settler_admin_ctx.clone(),
        w3.worker_id.clone(),
        serde_json::to_value(&w3_req)?,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "operator settle replay: {body}");
    let w3_replayed: MutationResultV1 = serde_json::from_value(body)?;
    assert_eq!(w3_replayed.receipt, w3_settled.receipt);
    assert_eq!(w3_replayed.worker.revision, w3_settled.worker.revision);

    // Even after broker revocation, a claimed worker (W2) can NEVER be settled as unclaimed.
    let (status, body) = operator_post(
        human,
        settler_bearer,
        settler_admin_ctx,
        w2.worker_id.clone(),
        serde_json::to_value(settle_req(&w2, OwnedSettlementProvenanceV1::Declared))?,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "claimed worker never operator-settled: {body}"
    );
    Ok(())
}

/// Bind one running worker's bearer credential on the live activated owned
/// gateway under its exclusive write epoch so the `SupervisionLease` stays
/// active (avoiding a non-quiescent gateway restart under G11 F).
fn bind_live_worker_for_test(
    state: &GatewayState,
    tenant_id: &str,
    worker: &crate::control::WorkerV1,
    secret: &str,
) -> anyhow::Result<()> {
    use crate::workload::{WorkloadBindingIssueV1, WorkloadSubjectV1};
    use sha2::{Digest, Sha256};

    let index = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == tenant_id)
        .ok_or_else(|| anyhow::anyhow!("missing tenant {tenant_id}"))?;
    let store = state.tenants[index]
        .store
        .sqlite_api()
        .map_err(|(status, body)| anyhow::anyhow!("sqlite store unavailable: {status} {body:?}"))?;
    let owned = state
        .owned_human
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing owned gateway"))?;
    owned
        .issue_worker_binding_for_test(
            index,
            store,
            &WorkloadBindingIssueV1 {
                version: 1,
                operation_id: uuid::Uuid::new_v4().to_string(),
                credential_id: uuid::Uuid::new_v4().to_string(),
                expected_revision: 0,
                subject: WorkloadSubjectV1::Worker {
                    worker_id: worker.worker_id.clone(),
                    attempt_id: worker.attempt.attempt_id.clone(),
                    generation: 1,
                },
                sha256_digest: hex::encode(Sha256::digest(secret.as_bytes())),
                expires_at: "2100-01-01T00:00:00.000Z".into(),
            },
        )
        .map_err(|(status, body)| anyhow::anyhow!("bind worker failed: {status} {body:?}"))?;
    Ok(())
}

/// Deliverable 6 (Native R5 Relay): End-to-end owned broker relay grant/revoke/retention
/// (`POST /api/v1/owned/brokers/relay-grants`, `relay-revokes`, `GET relay-retention`)
/// paired with worker-side `control_transport` relay (`POST/GET /api/v1/relay/messages`,
/// `POST /api/v1/relay/messages/{id}/ack`), enforcing broker attribution, worker-only
/// relay authentication, and public-router closure.
#[tokio::test]
async fn owned_native_r5_relay_grant_worker_exchange_retention_revoke_and_isolation()
-> anyhow::Result<()> {
    use crate::relay::{
        RelayAckV1, RelayEndpointV1, RelayGrantV1, RelayInboxV1, RelayReceiptV1,
        RelayRetentionStatusV1, RelayRevokeV1, RelaySendV1,
    };

    let fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    let local = fixture.local.as_ref().expect("ExecutionLifecycle local");
    let l1 = local.a_launch.operation_id;
    let l2 = local.extra_a_launches[0].operation_id;
    let broker_a_bearer = fixture.broker_a.bearer.clone();
    let broker_b_bearer = fixture.broker_b.bearer.clone();

    let control = super::super::control_transport::router(fixture.state.clone());
    let (res1, intent1) = reserve_launch_via_http(&control, &broker_a_bearer, l1).await?;
    let w1 = advance_to_running_via_http(&control, &broker_a_bearer, &res1, &intent1).await?;
    let (res2, intent2) = reserve_launch_via_http(&control, &broker_a_bearer, l2).await?;
    let w2 = advance_to_running_via_http(&control, &broker_a_bearer, &res2, &intent2).await?;

    // Issue worker workload bindings live on the active owned gateway so its
    // SupervisionLease remains active while CandidateIndex & discovery_generation
    // advance atomically under the exclusive write epoch.
    let w1_bearer = format!("aigw1_{}", "1".repeat(64));
    let w2_bearer = format!("aigw1_{}", "2".repeat(64));
    bind_live_worker_for_test(&fixture.state, super::fixture::TENANT_A, &w1, &w1_bearer)?;
    bind_live_worker_for_test(&fixture.state, super::fixture::TENANT_A, &w2, &w2_bearer)?;

    // Public router MUST still close /api/v1/relay/messages with 503.
    let public = super::super::gateway_router(fixture.state.clone());
    let (status, _) = exchange(&public, "GET", "/api/v1/relay/messages", &w2_bearer, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // OPUS-192 C1: on the owned control route too, an empty page writes nothing.
    let store_a = fixture
        .state
        .tenants
        .iter()
        .find(|tenant| tenant.tenant_id == super::fixture::TENANT_A)
        .expect("tenant A")
        .store
        .sqlite_api()
        .map_err(|(status, body)| anyhow::anyhow!("sqlite store unavailable: {status} {body:?}"))?;
    let before = store_a.head_for_test()?;
    let (status, body) =
        exchange(&control, "GET", "/api/v1/relay/messages", &w2_bearer, None).await;
    assert_eq!(status, StatusCode::OK, "empty owned inbox: {body}");
    assert!(
        serde_json::from_value::<RelayInboxV1>(body)?
            .items
            .is_empty()
    );
    assert_eq!(
        store_a.head_for_test()?,
        before,
        "OPUS-192: an empty owned page wrote an audit fact"
    );

    let grant_id = uuid::Uuid::new_v4().to_string();
    let grant = RelayGrantV1 {
        version: 1,
        operation_id: uuid::Uuid::new_v4().to_string(),
        grant_id: grant_id.clone(),
        source: RelayEndpointV1 {
            worker_id: w1.worker_id.clone(),
            attempt_id: w1.attempt.attempt_id.clone(),
            generation: 1,
        },
        destination: RelayEndpointV1 {
            worker_id: w2.worker_id.clone(),
            attempt_id: w2.attempt.attempt_id.clone(),
            generation: 1,
        },
        channel: "handoff".into(),
        expires_at: (chrono::Utc::now() + chrono::Duration::minutes(10))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let grant_path = Target::broker(Operation::RelayGrant).unwrap().path();
    let revoke_path = Target::broker(Operation::RelayRevoke).unwrap().path();
    let retention_path = Target::broker(Operation::RelayRetention).unwrap().path();

    // Foreign broker B cannot grant relay on tenant A's workers.
    let (status, body) = exchange(
        &control,
        "POST",
        &grant_path,
        &broker_b_bearer,
        Some(serde_json::to_value(&grant)?),
    )
    .await;
    assert!(
        matches!(status, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN),
        "foreign broker relay grant refused: {status} {body}"
    );

    // Owner broker A grants relay W1 -> W2 (fresh + idempotent replay).
    let (status, body) = exchange(
        &control,
        "POST",
        &grant_path,
        &broker_a_bearer,
        Some(serde_json::to_value(&grant)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "relay grant: {body}");
    let grant_receipt: RelayReceiptV1 = serde_json::from_value(body)?;
    assert!(!grant_receipt.replayed);

    let (status, body) = exchange(
        &control,
        "POST",
        &grant_path,
        &broker_a_bearer,
        Some(serde_json::to_value(&grant)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "relay grant replay: {body}");
    assert!(serde_json::from_value::<RelayReceiptV1>(body)?.replayed);

    // A broker bearer MUST NOT authenticate on worker relay routes.
    let msg_id = uuid::Uuid::new_v4().to_string();
    let send_body = RelaySendV1 {
        version: 1,
        operation_id: msg_id.clone(),
        grant_id: grant_id.clone(),
        ttl_seconds: 300,
        body: "hello-from-w1".into(),
    };
    let (status, _) = exchange(
        &control,
        "POST",
        "/api/v1/relay/messages",
        &broker_a_bearer,
        Some(serde_json::to_value(&send_body)?),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Worker W1 sends -> Worker W2 reads inbox -> Worker W2 acks.
    let (status, body) = exchange(
        &control,
        "POST",
        "/api/v1/relay/messages",
        &w1_bearer,
        Some(serde_json::to_value(&send_body)?),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "worker send: {body}");
    let send_receipt: RelayReceiptV1 = serde_json::from_value(body)?;
    assert_eq!(send_receipt.resource_id, msg_id);

    let (status, body) =
        exchange(&control, "GET", "/api/v1/relay/messages", &w2_bearer, None).await;
    assert_eq!(status, StatusCode::OK, "worker inbox: {body}");
    let inbox: RelayInboxV1 = serde_json::from_value(body)?;
    assert_eq!(inbox.items.len(), 1);
    assert_eq!(inbox.items[0].body, "hello-from-w1");

    let (status, body) = exchange(
        &control,
        "POST",
        &format!("/api/v1/relay/messages/{msg_id}/ack"),
        &w2_bearer,
        Some(serde_json::to_value(RelayAckV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            message_id: msg_id.clone(),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "worker ack: {body}");

    // Broker A observes retention diagnostics (1 retained, 1 acknowledged).
    let (status, body) = exchange(&control, "GET", &retention_path, &broker_a_bearer, None).await;
    assert_eq!(status, StatusCode::OK, "relay retention: {body}");
    let retention: RelayRetentionStatusV1 = serde_json::from_value(body)?;
    assert_eq!(retention.tenant.retained.messages, 1);
    assert_eq!(retention.tenant.acknowledged.messages, 1);

    // Broker A revokes grant -> subsequent W1 send is refused with 403.
    let (status, body) = exchange(
        &control,
        "POST",
        &revoke_path,
        &broker_a_bearer,
        Some(serde_json::to_value(RelayRevokeV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            grant_id: grant_id.clone(),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "relay revoke: {body}");

    let (status, _) = exchange(
        &control,
        "POST",
        "/api/v1/relay/messages",
        &w1_bearer,
        Some(serde_json::to_value(RelaySendV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            grant_id,
            ttl_seconds: 300,
            body: "after-revoke".into(),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

/// Spec B1: `Operation::SupervisedReservation` enforces the authenticated
/// tenant's configured `worker_quota` rather than a hardcoded default — proving
/// BOTH a stricter quota (`max_active_workers = 1`) and a higher G10 quota
/// (`max_active_workers = 5 > 3`) over HTTP.
#[tokio::test]
async fn owned_supervised_reservation_enforces_configured_stricter_and_higher_g10_tenant_quotas()
-> anyhow::Result<()> {
    use crate::control::{AdmissionRefusalV1, QuotaPolicyV1};

    // Part A: stricter quota (max_active_workers = 1) blocks the 2nd worker.
    let fixture_strict = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    let strict_local = fixture_strict
        .local
        .as_ref()
        .expect("ExecutionLifecycle local");
    let strict_l1 = strict_local.a_launch.operation_id;
    let strict_l2 = strict_local.extra_a_launches[0].operation_id;
    let strict_bearer = fixture_strict.broker_a.bearer.clone();
    let strict_state = fixture_strict.state.clone().with_worker_quotas(vec![(
        super::fixture::TENANT_A.into(),
        QuotaPolicyV1 {
            version: 1,
            max_active_workers: 1,
            max_cpu_millis: 4000,
            max_memory_bytes: 2 * 1024 * 1024 * 1024,
            max_timeout_seconds: 3600,
        },
    )])?;
    let strict_router = super::super::control_transport::router(strict_state);
    let (res1, _) = reserve_launch_via_http(&strict_router, &strict_bearer, strict_l1).await?;
    assert!(res1.admission.accepted);
    assert!(res1.admission.worker.is_some());
    let (res2, _) = reserve_launch_via_http(&strict_router, &strict_bearer, strict_l2).await?;
    assert!(!res2.admission.accepted);
    assert!(res2.admission.worker.is_none());
    assert_eq!(res2.admission.refusal, Some(AdmissionRefusalV1::Quota));
    drop(strict_router);
    drop(fixture_strict);

    // Part B: higher G10 quota (max_active_workers = 5 > default 3) admits 4 concurrent workers.
    let fixture_g10 = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    let g10_local = fixture_g10
        .local
        .as_ref()
        .expect("ExecutionLifecycle local");
    let launches = [
        g10_local.a_launch.operation_id,
        g10_local.extra_a_launches[0].operation_id,
        g10_local.extra_a_launches[1].operation_id,
        g10_local.extra_a_launches[2].operation_id,
    ];
    let g10_bearer = fixture_g10.broker_a.bearer.clone();
    let g10_state = fixture_g10.state.clone().with_worker_quotas(vec![(
        super::fixture::TENANT_A.into(),
        QuotaPolicyV1 {
            version: 1,
            max_active_workers: 5,
            max_cpu_millis: 10_000,
            max_memory_bytes: 5 * 1024 * 1024 * 1024,
            max_timeout_seconds: 3600,
        },
    )])?;
    let g10_router = super::super::control_transport::router(g10_state);
    let mut worker_ids = std::collections::BTreeSet::new();
    for launch_op in launches {
        let (reserved, _) = reserve_launch_via_http(&g10_router, &g10_bearer, launch_op).await?;
        assert!(reserved.admission.accepted);
        let worker = reserved
            .admission
            .worker
            .expect("G10 quota must admit 4 workers");
        assert!(worker_ids.insert(worker.worker_id));
    }
    assert_eq!(worker_ids.len(), 4);
    Ok(())
}

/// Spec B3: `POST /api/v1/human/owned/admin/workers/{id}/settle` rejects query
/// strings in `route_gate`, authenticates and authorizes `Administration` +
/// `SettleExecution` and checks canonical UUID and discovery generation BEFORE
/// polling the request body, and fails closed when `discovery_generation` is stale.
#[tokio::test]
async fn owned_operator_settle_rejects_query_pre_body_authz_and_stale_generation_toctou()
-> anyhow::Result<()> {
    let fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    let local = fixture.local.as_ref().expect("ExecutionLifecycle local");
    let admin_bearer = local.a_administrator.bearer.clone();
    let settler_bearer = local
        .a_settler
        .as_ref()
        .expect("ExecutionLifecycle settler")
        .bearer
        .clone();
    let human = super::super::gateway_router(fixture.state.clone());
    let admin_ctx = human_context_for(&human, &admin_bearer, "administration").await?;
    let settler_personal_ctx = human_context_for(&human, &settler_bearer, "personal").await?;
    let settler_admin_ctx = human_context_for(&human, &settler_bearer, "administration").await?;

    let polls = Arc::new(AtomicUsize::new(0));
    let send_pending = |uri: &str, bearer: Option<&str>, ctx: Option<&str>| {
        let router = human.clone();
        let polls = Arc::clone(&polls);
        let uri = uri.to_owned();
        let bearer = bearer.map(str::to_owned);
        let ctx = ctx.map(str::to_owned);
        async move {
            let mut builder =
                axum::http::Request::post(uri).header(header::CONTENT_TYPE, "application/json");
            if let Some(bearer) = bearer {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
            }
            if let Some(ctx) = ctx {
                builder = builder.header("x-aiguard-context", ctx);
            }
            let resp = tokio::time::timeout(
                Duration::from_secs(10),
                router.oneshot(builder.body(counted_body(polls)).unwrap()),
            )
            .await
            .expect("pre-body refusal must never wait on body")
            .unwrap();
            resp.status()
        }
    };

    // 1. Query string rejected in `route_gate` before auth and before body poll.
    assert_eq!(
        send_pending(
            &format!("/api/v1/human/owned/admin/workers/{WORKER}/settle?extra=1"),
            Some(&settler_bearer),
            Some(&settler_admin_ctx),
        )
        .await,
        StatusCode::BAD_REQUEST
    );

    // 2. Anonymous caller with non-UUID path -> 401 before UUID check and before body poll.
    assert_eq!(
        send_pending(
            "/api/v1/human/owned/admin/workers/synthetic/settle",
            None,
            None
        )
        .await,
        StatusCode::UNAUTHORIZED
    );

    // 3. Authenticated admin lacking SettleExecution with non-UUID path -> 403 before UUID/body.
    assert_eq!(
        send_pending(
            "/api/v1/human/owned/admin/workers/synthetic/settle",
            Some(&admin_bearer),
            Some(&admin_ctx),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // 4. Settler in Personal mode with non-UUID path -> 403 before UUID/body.
    assert_eq!(
        send_pending(
            "/api/v1/human/owned/admin/workers/synthetic/settle",
            Some(&settler_bearer),
            Some(&settler_personal_ctx),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // 5. Authorized settler in Administration mode with non-UUID path -> 400 before body.
    assert_eq!(
        send_pending(
            "/api/v1/human/owned/admin/workers/synthetic/settle",
            Some(&settler_bearer),
            Some(&settler_admin_ctx),
        )
        .await,
        StatusCode::BAD_REQUEST
    );

    // 6. Stale discovery generation triggers 503 fail-closed BEFORE body poll.
    let tenant_a_index = fixture
        .state
        .tenants
        .iter()
        .position(|t| t.tenant_id == super::fixture::TENANT_A)
        .expect("tenant A index");
    fixture
        .state
        .owned_human
        .as_ref()
        .expect("owned gateway")
        .force_stale_generation_for_test(tenant_a_index);
    assert_eq!(
        send_pending(
            &format!("/api/v1/human/owned/admin/workers/{WORKER}/settle"),
            Some(&settler_bearer),
            Some(&settler_admin_ctx),
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    assert_eq!(
        polls.load(Ordering::SeqCst),
        0,
        "every pre-body refusal must leave the request body unpolled"
    );
    Ok(())
}

/// Spec HIGH 1: Intra-tenant broker isolation on `GET /api/v1/owned/brokers/relay-retention`.
/// Broker A1 and Broker A2 share tenant A; each runs two workers and sends a
/// relay message over its own grant/channel. Each broker's retention response
/// MUST include only its own workers/grants/prunable messages and NEVER leak
/// the sibling broker's worker IDs, grant IDs, channel names, or message IDs.
#[tokio::test]
async fn owned_relay_retention_isolates_intra_tenant_brokers_senders_grants_and_prunable()
-> anyhow::Result<()> {
    use crate::control::QuotaPolicyV1;
    use crate::relay::{RelayEndpointV1, RelayGrantV1, RelayRetentionStatusV1, RelaySendV1};

    let mut fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    // Raise tenant A quota to 5 so both Broker A1 (2 workers) and Broker A2 (2 workers) run simultaneously.
    fixture.state = fixture.state.with_worker_quotas(vec![(
        super::fixture::TENANT_A.into(),
        QuotaPolicyV1 {
            version: 1,
            max_active_workers: 5,
            max_cpu_millis: 10_000,
            max_memory_bytes: 5 * 1024 * 1024 * 1024,
            max_timeout_seconds: 3600,
        },
    )])?;
    let local = fixture.local.as_ref().expect("ExecutionLifecycle local");
    let a1_l1 = local.a_launch.operation_id;
    let a1_l2 = local.extra_a_launches[0].operation_id;
    let a2_l1 = local.extra_a2_launches[0].operation_id;
    let a2_l2 = local.extra_a2_launches[1].operation_id;
    let broker_a1_bearer = fixture.broker_a.bearer.clone();
    let broker_a2_bearer = fixture
        .broker_a2
        .as_ref()
        .expect("ExecutionLifecycle broker_a2")
        .bearer
        .clone();

    let control = super::super::control_transport::router(fixture.state.clone());
    let (r1, i1) = reserve_launch_via_http(&control, &broker_a1_bearer, a1_l1).await?;
    let a1_w1 = advance_to_running_via_http(&control, &broker_a1_bearer, &r1, &i1).await?;
    let (r2, i2) = reserve_launch_via_http(&control, &broker_a1_bearer, a1_l2).await?;
    let a1_w2 = advance_to_running_via_http(&control, &broker_a1_bearer, &r2, &i2).await?;
    let (r3, i3) = reserve_launch_via_http(&control, &broker_a2_bearer, a2_l1).await?;
    let a2_w1 = advance_to_running_via_http(&control, &broker_a2_bearer, &r3, &i3).await?;
    let (r4, i4) = reserve_launch_via_http(&control, &broker_a2_bearer, a2_l2).await?;
    let a2_w2 = advance_to_running_via_http(&control, &broker_a2_bearer, &r4, &i4).await?;

    let a1_w1_bearer = format!("aigw1_{}", "a".repeat(64));
    let a1_w2_bearer = format!("aigw1_{}", "b".repeat(64));
    let a2_w1_bearer = format!("aigw1_{}", "c".repeat(64));
    let a2_w2_bearer = format!("aigw1_{}", "d".repeat(64));
    for (worker, secret) in [
        (&a1_w1, a1_w1_bearer.as_str()),
        (&a1_w2, a1_w2_bearer.as_str()),
        (&a2_w1, a2_w1_bearer.as_str()),
        (&a2_w2, a2_w2_bearer.as_str()),
    ] {
        bind_live_worker_for_test(&fixture.state, super::fixture::TENANT_A, worker, secret)?;
    }

    let grant_path = Target::broker(Operation::RelayGrant).unwrap().path();
    let retention_path = Target::broker(Operation::RelayRetention).unwrap().path();
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let grant_a1 = uuid::Uuid::new_v4().to_string();
    let grant_a2 = uuid::Uuid::new_v4().to_string();
    for (bearer, grant_id, src, dst, channel) in [
        (&broker_a1_bearer, &grant_a1, &a1_w1, &a1_w2, "alpha-only"),
        (&broker_a2_bearer, &grant_a2, &a2_w1, &a2_w2, "beta-secret"),
    ] {
        let (status, body) = exchange(
            &control,
            "POST",
            &grant_path,
            bearer,
            Some(serde_json::to_value(RelayGrantV1 {
                version: 1,
                operation_id: uuid::Uuid::new_v4().to_string(),
                grant_id: grant_id.clone(),
                source: RelayEndpointV1 {
                    worker_id: src.worker_id.clone(),
                    attempt_id: src.attempt.attempt_id.clone(),
                    generation: 1,
                },
                destination: RelayEndpointV1 {
                    worker_id: dst.worker_id.clone(),
                    attempt_id: dst.attempt.attempt_id.clone(),
                    generation: 1,
                },
                channel: channel.into(),
                expires_at: expires_at.clone(),
            })?),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "grant {channel}: {body}");
    }

    let msg_a1 = uuid::Uuid::new_v4().to_string();
    let msg_a2 = uuid::Uuid::new_v4().to_string();
    for (w_bearer, msg_id, grant_id, text) in [
        (&a1_w1_bearer, &msg_a1, &grant_a1, "payload-a1"),
        (&a2_w1_bearer, &msg_a2, &grant_a2, "payload-a2"),
    ] {
        let (status, body) = exchange(
            &control,
            "POST",
            "/api/v1/relay/messages",
            w_bearer,
            Some(serde_json::to_value(RelaySendV1 {
                version: 1,
                operation_id: msg_id.clone(),
                grant_id: grant_id.clone(),
                ttl_seconds: 300,
                body: text.into(),
            })?),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "send {text}: {body}");
    }

    // Broker A1 sees ONLY its own sender/grant/channel; NEVER Broker A2's.
    let (status, body_a1) =
        exchange(&control, "GET", &retention_path, &broker_a1_bearer, None).await;
    assert_eq!(status, StatusCode::OK, "a1 retention: {body_a1}");
    let raw_a1 = body_a1.to_string();
    assert!(
        !raw_a1.contains(&a2_w1.worker_id),
        "a1 leaked a2_w1: {raw_a1}"
    );
    assert!(
        !raw_a1.contains(&a2_w2.worker_id),
        "a1 leaked a2_w2: {raw_a1}"
    );
    assert!(!raw_a1.contains(&grant_a2), "a1 leaked grant_a2: {raw_a1}");
    assert!(
        !raw_a1.contains("beta-secret"),
        "a1 leaked channel: {raw_a1}"
    );
    assert!(!raw_a1.contains(&msg_a2), "a1 leaked msg_a2: {raw_a1}");
    let ret_a1: RelayRetentionStatusV1 = serde_json::from_value(body_a1)?;
    assert_eq!(ret_a1.senders_total, 1);
    assert_eq!(ret_a1.senders[0].worker_id, a1_w1.worker_id);
    assert_eq!(ret_a1.grants_total, 1);
    assert_eq!(ret_a1.grants[0].grant_id, grant_a1);
    assert_eq!(ret_a1.grants[0].channel, "alpha-only");
    assert_eq!(ret_a1.tenant.retained.messages, 1);

    // Broker A2 sees ONLY its own sender/grant/channel; NEVER Broker A1's.
    let (status, body_a2) =
        exchange(&control, "GET", &retention_path, &broker_a2_bearer, None).await;
    assert_eq!(status, StatusCode::OK, "a2 retention: {body_a2}");
    let raw_a2 = body_a2.to_string();
    assert!(
        !raw_a2.contains(&a1_w1.worker_id),
        "a2 leaked a1_w1: {raw_a2}"
    );
    assert!(
        !raw_a2.contains(&a1_w2.worker_id),
        "a2 leaked a1_w2: {raw_a2}"
    );
    assert!(!raw_a2.contains(&grant_a1), "a2 leaked grant_a1: {raw_a2}");
    assert!(
        !raw_a2.contains("alpha-only"),
        "a2 leaked channel: {raw_a2}"
    );
    assert!(!raw_a2.contains(&msg_a1), "a2 leaked msg_a1: {raw_a2}");
    let ret_a2: RelayRetentionStatusV1 = serde_json::from_value(body_a2)?;
    assert_eq!(ret_a2.senders_total, 1);
    assert_eq!(ret_a2.senders[0].worker_id, a2_w1.worker_id);
    assert_eq!(ret_a2.grants_total, 1);
    assert_eq!(ret_a2.grants[0].grant_id, grant_a2);
    assert_eq!(ret_a2.grants[0].channel, "beta-secret");
    assert_eq!(ret_a2.tenant.retained.messages, 1);
    Ok(())
}

/// End-to-end client-to-gateway test of `ExecutionControlV1::Owned` speaking
/// directly to the real `control_router` over `broker_execution_owned_v1`:
/// `LaunchMaterial` -> `Operation::Decision` (fresh + replay) ->
/// `Operation::Admission` (`SupervisedReservation`, fresh + replay) ->
/// `Operation::WorkerMutation(Prepare)` -> `post_worker_event(broker.batch.scan)`.
#[tokio::test]
async fn owned_execution_client_completes_decision_reservation_mutation_and_event_on_real_gateway()
-> anyhow::Result<()> {
    use crate::{
        broker::{checkpoint::SupervisionOperationV1 as BrokerOp, intent::OwnedLaunchCommitmentV1},
        control::{
            AdmissionV1, SupervisedAdmissionV1, SupervisionProtocolV1, WorkerMutationV1,
            WorkerTransitionV1, session_execution::OwnedLaunchMaterialV1,
        },
        runner::broker::{ExecutionControlV1, OwnedExecutionClient, OwnedExecutionTransport},
    };

    struct RouterTransport {
        router: Router,
        bearer: String,
    }
    impl OwnedExecutionTransport for RouterTransport {
        fn send<'a>(
            &'a self,
            method: reqwest::Method,
            path: &'a str,
            body: Option<Vec<u8>>,
            limits: (u64, u64, u64),
        ) -> futures_util::future::BoxFuture<'a, anyhow::Result<(u16, Vec<u8>)>> {
            Box::pin(async move {
                let mut builder = axum::http::Request::builder()
                    .method(Method::from_bytes(method.as_str().as_bytes())?)
                    .uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.bearer));
                let body = match body {
                    Some(bytes) => {
                        builder = builder.header(header::CONTENT_TYPE, "application/json");
                        Body::from(bytes)
                    }
                    None => Body::empty(),
                };
                let response = self.router.clone().oneshot(builder.body(body)?).await?;
                let status = response.status().as_u16();
                let limit = if status == 200 { limits.1 } else { limits.2 } as usize;
                let bytes = axum::body::to_bytes(response.into_body(), limit).await?;
                Ok((status, bytes.to_vec()))
            })
        }
    }

    let fixture =
        super::fixture::NativeBrokerFixture::with_activated(super::fixture::FollowUp::None)?;
    let router = super::super::control_transport::router(fixture.state.clone());
    let bearer = fixture.broker_a.bearer.clone();
    let launch_op = fixture.launches.a_open.operation_id;
    let subject = broker_subject(&router, &bearer).await?;
    let authority_id = uuid::Uuid::parse_str(&broker_authority(&router, &bearer).await?)?;

    let transport: Arc<dyn OwnedExecutionTransport> = Arc::new(RouterTransport {
        router: router.clone(),
        bearer: bearer.clone(),
    });
    let base_client = Arc::new(
        OwnedExecutionClient::new(
            transport,
            crate::redaction::Redactor::new(vec![bearer.clone()]),
            authority_id,
        )
        .with_reservation_subject(subject),
    );
    let material_target = Target::launch(Operation::LaunchMaterial, launch_op).unwrap();
    let material: OwnedLaunchMaterialV1 = base_client.exchange(material_target, None).await?;
    let material_hash = material.material_hash()?;

    let control =
        ExecutionControlV1::Owned(base_client).with_native_launch(Some(OwnedLaunchCommitmentV1 {
            conversation: None,
            launch_operation_id: launch_op,
            material_hash,
        }));

    // 1. Initial decision (fresh + exact replay) through ExecutionControlV1::Owned.
    let decision_request = material.decision_request()?;
    let BrokerOp::Decision {
        response: Some(decision_fresh),
        ..
    } = control
        .exchange(BrokerOp::Decision {
            request: decision_request.clone(),
            response: None,
        })
        .await?
    else {
        panic!("fresh owned decision missing");
    };
    let BrokerOp::Decision {
        response: Some(decision_replay),
        ..
    } = control
        .exchange(BrokerOp::Decision {
            request: decision_request.clone(),
            response: None,
        })
        .await?
    else {
        panic!("replayed owned decision missing");
    };
    assert_eq!(
        serde_json::to_value(decision_fresh.receipt())?,
        serde_json::to_value(decision_replay.receipt())?,
    );

    // 2. Supervised reservation (fresh + exact replay) through ExecutionControlV1::Owned.
    let launch_spec = material.execution.template.launch_spec(
        material.session_id,
        authority_id,
        &"b".repeat(64),
    )?;
    let compact = uuid::Uuid::new_v4().simple().to_string();
    let intent_hash = format!("{compact}{compact}");
    let admission_request = SupervisedAdmissionV1 {
        version: 1,
        protocol: SupervisionProtocolV1::BrokerSupervisionV1,
        intent_hash,
        admission: AdmissionV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            decision_request,
            receipt: decision_fresh.receipt().clone(),
            launch: launch_spec,
        },
    };
    let BrokerOp::Admission {
        response: Some(admitted),
        ..
    } = control
        .exchange(BrokerOp::Admission {
            request: admission_request.clone(),
            owned_subject: None,
            response: None,
        })
        .await?
    else {
        panic!("owned supervised reservation missing");
    };
    assert!(admitted.accepted);
    let worker = admitted.worker.as_ref().expect("admitted worker");
    let BrokerOp::Admission {
        response: Some(admitted_replay),
        ..
    } = control
        .exchange(BrokerOp::Admission {
            request: admission_request,
            owned_subject: None,
            response: None,
        })
        .await?
    else {
        panic!("replayed owned supervised reservation missing");
    };
    assert_eq!(
        serde_json::to_value(&admitted.receipt)?,
        serde_json::to_value(&admitted_replay.receipt)?,
    );

    // 3. Worker transition (Prepare) through ExecutionControlV1::Owned.
    let BrokerOp::WorkerMutation {
        response: Some(prepared),
        ..
    } = control
        .exchange(BrokerOp::WorkerMutation {
            request: WorkerMutationV1 {
                version: 1,
                operation_id: uuid::Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                transition: WorkerTransitionV1::Prepare,
            },
            response: None,
        })
        .await?
    else {
        panic!("owned Prepare mutation missing");
    };
    assert_eq!(prepared.worker.revision, worker.revision + 1);

    // 4. Worker-scoped ExecutionEvents through post_worker_event (fresh + replay).
    let mut scan_event = crate::model::Event::new("broker.batch.scan");
    scan_event.source = "broker".into();
    scan_event.provenance = "declared".into();
    scan_event.session_id = Some(material.session_id.to_string());
    scan_event.data = json!({
        "version": 1,
        "worker_id": worker.worker_id,
        "changed_files": 0,
    });
    let seq1 = control
        .post_worker_event(
            Some((
                worker.worker_id.as_str(),
                worker.attempt.attempt_id.as_str(),
            )),
            &scan_event,
            false,
        )
        .await?;
    let seq2 = control
        .post_worker_event(
            Some((
                worker.worker_id.as_str(),
                worker.attempt.attempt_id.as_str(),
            )),
            &scan_event,
            false,
        )
        .await?;
    assert!(seq1 > 0);
    assert_eq!(seq1, seq2, "exact replay returns the same audit sequence");
    Ok(())
}

#[tokio::test]
async fn owned_egress_control_drives_e2_e3_pipeline_over_http_and_revokes_on_stop()
-> anyhow::Result<()> {
    use crate::{
        audit::{
            HumanSourceAccess,
            egress::{EgressPolicySelectorV1, EgressReplacePolicyV1, EgressTenantCeilingV1},
        },
        broker::{
            checkpoint::SupervisionOperationV1 as BrokerOp,
            egress_owner::channel::{ControlError, EgressControl},
            intent::OwnedLaunchCommitmentV1,
        },
        control::{
            AdmissionV1, ArmResultV1, ArmSubjectV1, ArmV1, ArmedStartClaimV1, EgressLaunchV1,
            HelperClaimResultV1, HelperObservationV1, HelperPermissionV1, HelperPurposeV1,
            HelperStartClaimV1, HostClockMethodV1, HostClockSampleV1, ImportVerificationReportV1,
            MutationReceiptV1, MutationResultV1, RuntimeInspectionV1, RuntimeObservationV1,
            RuntimeStatusV1, SupervisedAdmissionV1, SupervisionProtocolV1, WorkerMutationV1,
            WorkerStateV1, WorkerTransitionV1,
            egress_decision::{
                EgressBindingV1, EgressChannelOpeningDispositionV1, EgressChannelOpeningRequestV1,
                EgressCloseReasonV1, EgressConnectPermitDispositionV1,
                EgressConnectPermitRequestV1, EgressDecideRequestV1, EgressDecisionReasonV1,
                EgressObservationV1, EgressObserveRequestV1, EgressOutcomeV1, EgressPolicySourceV1,
                EgressRenewRequestV1, egress_resolution_digest_v1,
            },
            egress_policy::EgressPolicyExpectedScopeV1,
            helper_execution_policy_v1,
            session_execution::{OwnedLaunchMaterialV1, SessionExecutionTargetV1},
            session_stop::SessionStopRequestV1,
        },
        egress::{
            Authority, EgressPolicyV1, PolicyLimits,
            ids::{DigestV1, IdV1},
        },
        identity::{ContextModeV1, HumanCapabilityV1, IdentityChangeV1, PrincipalRefV1},
        runner::{
            broker::{ExecutionControlV1, OwnedExecutionClient, OwnedExecutionTransport},
            egress_control::OwnedEgressControl,
        },
    };
    use uuid::Uuid;

    struct RouterTransport {
        router: Router,
        bearer: String,
    }
    impl OwnedExecutionTransport for RouterTransport {
        fn send<'a>(
            &'a self,
            method: reqwest::Method,
            path: &'a str,
            body: Option<Vec<u8>>,
            limits: (u64, u64, u64),
        ) -> futures_util::future::BoxFuture<'a, anyhow::Result<(u16, Vec<u8>)>> {
            Box::pin(async move {
                let mut builder = axum::http::Request::builder()
                    .method(axum::http::Method::from_bytes(method.as_str().as_bytes())?)
                    .uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.bearer));
                let payload = if let Some(bytes) = body {
                    builder = builder.header(header::CONTENT_TYPE, "application/json");
                    Body::from(bytes)
                } else {
                    Body::empty()
                };
                let response = self.router.clone().oneshot(builder.body(payload)?).await?;
                let status = response.status().as_u16();
                let limit = if status == 200 { limits.1 } else { limits.2 } as usize;
                let bytes = axum::body::to_bytes(response.into_body(), limit).await?;
                Ok((status, bytes.to_vec()))
            })
        }
    }

    let fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::LocalSessions,
    )?;
    let broker_a_id = fixture.broker_a.broker_id;
    let local_principal = fixture
        .local
        .as_ref()
        .expect("local sessions")
        .a_launcher
        .principal
        .clone();
    let stopper_bearer = fixture
        .local
        .as_ref()
        .expect("local sessions")
        .a_launcher
        .bearer
        .clone();

    let mut launch_op = None;
    let mut launch_session_id = None;
    let fixture = fixture
        .reopen_after_maintenance(|bundle| {
            let descriptor = bundle
                .owner
                .closure()
                .sources
                .iter()
                .find(|s| s.tenant_id.as_deref() == Some(super::fixture::TENANT_A))
                .expect("tenant A source")
                .clone();
            let token = bundle.owner.source_token(descriptor.source_id)?;
            let store = bundle
                .stores
                .get(&descriptor.source_id)
                .expect("tenant A store");
            let installer = PrincipalRefV1::trusted_control(
                descriptor.installation_id,
                crate::identity::TrustedControlComponentV1::Installer,
            );
            // Grant ApproveEgress + StopSession + LaunchSession + ReadMetadata to a_launcher.
            let membership = {
                let epoch = bundle.owner.try_read_epoch()?;
                let access = HumanSourceAccess::read(&epoch, &token)?;
                store
                    .identity_memberships_scoped(&access, &local_principal)?
                    .into_iter()
                    .next()
                    .expect("a_launcher membership")
            };
            let mut updated = membership.clone();
            updated.revision += 1;
            updated.capabilities = [
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ApproveEgress,
                HumanCapabilityV1::StopSession,
            ]
            .into_iter()
            .collect();
            let mutation = crate::identity::IdentityMutationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                actor: installer,
                change: IdentityChangeV1::Membership {
                    expected_revision: membership.revision,
                    membership: updated,
                },
            };
            {
                let epoch = bundle.owner.try_write_epoch()?;
                store
                    .mutate_identity_scoped(&epoch, &token, &mutation)
                    .map_err(|e| anyhow::anyhow!("mutate_identity_scoped: {e}"))?;
            }

            let catalogue = super::fixture::Catalogue {
                bundle,
                tenant: super::fixture::TENANT_A,
                principal: local_principal.clone(),
            };
            let mut template = super::fixture::fixture_template();
            template.profile = "observe".into();
            template.egress = Some(EgressLaunchV1::broker_proxy(8443)?);
            let target_id = Uuid::new_v4();
            catalogue
                .provision(
                    target_id,
                    1,
                    Some(SessionExecutionTargetV1 {
                        version: 1,
                        broker_id: broker_a_id,
                        broker_profile_id: "egress-a".into(),
                        source_identity_hash: "b".repeat(64),
                        template,
                    }),
                )
                .map_err(|e| anyhow::anyhow!("catalogue.provision: {e}"))?;
            let receipt = catalogue
                .launch(target_id, 1)
                .map_err(|e| anyhow::anyhow!("catalogue.launch: {e}"))?;
            let session_id = receipt.session_id.to_string();

            // Install active E1 tenant + session policies allowing api.example.test:443.
            let scope_and_gen = || -> anyhow::Result<_> {
                let epoch = bundle.owner.try_read_epoch()?;
                let access = HumanSourceAccess::read(&epoch, &token)?;
                let m = store
                    .identity_memberships_scoped(&access, &local_principal)?
                    .into_iter()
                    .next()
                    .expect("membership");
                let scope = store
                    .authorize_human_context_scoped(
                        &access,
                        &local_principal,
                        &m.membership_id,
                        m.revision,
                        ContextModeV1::Administration,
                    )
                    .map_err(|e| anyhow::anyhow!("authorize_human_context_scoped: {e}"))?;
                let generation = store.modern_discovery_generation(&access)?;
                Ok((scope, generation))
            };
            let expected = EgressPolicyExpectedScopeV1::new(
                super::fixture::TENANT_A,
                &descriptor.durable_namespace_id.to_string(),
            )?;
            let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis())?;
            let allowed_auth = Authority::parse_connect("api.example.test:443")?;
            let tenant_policy = EgressPolicyV1::new(
                1,
                0,
                now_ms + 3_600_000,
                std::slice::from_ref(&allowed_auth),
                PolicyLimits::default(),
            )?;
            let tenant_digest = tenant_policy.digest();
            let (scope, generation) = scope_and_gen()?;
            let tenant_receipt = {
                let epoch = bundle.owner.try_write_epoch()?;
                store.egress_replace_policy_scoped(
                    &epoch,
                    &token,
                    &scope,
                    &expected,
                    generation,
                    &EgressReplacePolicyV1::new(
                        Uuid::new_v4(),
                        EgressPolicySelectorV1::Tenant,
                        0,
                        0,
                        tenant_policy,
                        None,
                    )?,
                )?
            };
            let session_policy = EgressPolicyV1::new(
                1,
                0,
                now_ms + 3_600_000,
                std::slice::from_ref(&allowed_auth),
                PolicyLimits::default(),
            )?;
            let (scope, generation) = scope_and_gen()?;
            {
                let epoch = bundle.owner.try_write_epoch()?;
                store.egress_replace_policy_scoped(
                    &epoch,
                    &token,
                    &scope,
                    &expected,
                    generation,
                    &EgressReplacePolicyV1::new(
                        Uuid::new_v4(),
                        EgressPolicySelectorV1::Session(session_id.clone()),
                        0,
                        0,
                        session_policy,
                        Some(EgressTenantCeilingV1::new(
                            tenant_receipt.revision(),
                            tenant_receipt.after_epoch(),
                            tenant_digest,
                        )?),
                    )?,
                )?;
            }
            launch_op = Some(receipt.operation_id);
            launch_session_id = Some(session_id);
            Ok(())
        })
        .await?;

    let launch_op = launch_op.expect("egress launch op");
    let session_id = launch_session_id.expect("egress session id");
    let control_router = super::super::control_transport::router(fixture.state.clone());
    let public_router = gateway_router(fixture.state.clone());
    let bearer_a = fixture.broker_a.bearer.clone();
    let bearer_b = fixture.broker_b.bearer.clone();
    let subject_a = broker_subject(&control_router, &bearer_a).await?;
    let authority_a = Uuid::parse_str(&broker_authority(&control_router, &bearer_a).await?)?;
    let authority_b = Uuid::parse_str(&broker_authority(&control_router, &bearer_b).await?)?;

    let client_a = Arc::new(
        OwnedExecutionClient::new(
            Arc::new(RouterTransport {
                router: control_router.clone(),
                bearer: bearer_a.clone(),
            }),
            crate::redaction::Redactor::new(vec![bearer_a.clone()]),
            authority_a,
        )
        .with_reservation_subject(subject_a),
    );
    let client_b = Arc::new(OwnedExecutionClient::new(
        Arc::new(RouterTransport {
            router: control_router.clone(),
            bearer: bearer_b.clone(),
        }),
        crate::redaction::Redactor::new(vec![bearer_b.clone()]),
        authority_b,
    ));

    let material_target = Target::launch(Operation::LaunchMaterial, launch_op).unwrap();
    let material: OwnedLaunchMaterialV1 = client_a.exchange(material_target, None).await?;
    let material_hash = material.material_hash()?;
    let control = ExecutionControlV1::Owned(Arc::clone(&client_a)).with_native_launch(Some(
        OwnedLaunchCommitmentV1 {
            conversation: None,
            launch_operation_id: launch_op,
            material_hash,
        },
    ));

    // Advance worker through Decision -> Admission -> Prepare -> Import -> Verify -> Create -> Arm -> Claim -> Running.
    let decision_request = material.decision_request()?;
    let BrokerOp::Decision {
        response: Some(decision_fresh),
        ..
    } = control
        .exchange(BrokerOp::Decision {
            request: decision_request.clone(),
            response: None,
        })
        .await?
    else {
        panic!("owned decision missing");
    };
    let launch_spec = material.execution.template.launch_spec(
        material.session_id,
        authority_a,
        &"b".repeat(64),
    )?;
    let compact = Uuid::new_v4().simple().to_string();
    let intent_hash = format!("{compact}{compact}");
    let BrokerOp::Admission {
        response: Some(admitted),
        ..
    } = control
        .exchange(BrokerOp::Admission {
            request: SupervisedAdmissionV1 {
                version: 1,
                protocol: SupervisionProtocolV1::BrokerSupervisionV1,
                intent_hash: intent_hash.clone(),
                admission: AdmissionV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    decision_request,
                    receipt: decision_fresh.receipt().clone(),
                    launch: launch_spec,
                },
            },
            owned_subject: None,
            response: None,
        })
        .await?
    else {
        panic!("owned admission missing");
    };
    let admission_receipt = admitted.receipt.clone();
    let mut worker = admitted.worker.expect("worker");
    let mutate = |w: &crate::control::WorkerV1, transition: WorkerTransitionV1| {
        let client = Arc::clone(&client_a);
        let worker_id = w.worker_id.clone();
        let attempt_id = w.attempt.attempt_id.clone();
        let expected_revision = w.revision;
        async move {
            let res: MutationResultV1 = client
                .post_worker(
                    Operation::WorkerTransition,
                    &worker_id,
                    &WorkerMutationV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        worker_id: worker_id.clone(),
                        attempt_id,
                        expected_revision,
                        transition,
                    },
                )
                .await?;
            Ok::<_, anyhow::Error>(res.worker)
        }
    };
    let clock_at = |ns: u128| HostClockSampleV1 {
        version: 1,
        method: HostClockMethodV1::DarwinMachContinuousV1,
        boot_id: "11111111-1111-4111-8111-111111111111".into(),
        continuous_ns_decimal: ns.to_string(),
        observed_utc: Some((chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339()),
    };
    worker = mutate(&worker, WorkerTransitionV1::Prepare).await?;

    // Helper 1: Import
    let import_id = Uuid::new_v4();
    let import_policy = helper_execution_policy_v1(&worker, HelperPurposeV1::Import, import_id)?;
    let import_arm = ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.clone(),
        subject: ArmSubjectV1::Helper {
            helper_id: import_id.to_string(),
            purpose: HelperPurposeV1::Import,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::Admission {
                receipt: admission_receipt,
            }),
        },
        inspection: RuntimeInspectionV1 {
            authority_id: import_policy.authority_id.clone(),
            runtime_kind: import_policy.runtime_kind,
            container_id: format!("{:064x}", import_id.as_u128()),
            stable_name: import_policy.stable_name.clone(),
            volume_name: import_policy.volume_name.clone(),
            image_id: import_policy.image_id.clone(),
            spec_hash: import_policy.spec_hash()?,
            cpu_millis: import_policy.cpu_millis,
            memory_bytes: import_policy.memory_bytes,
            pids_limit: import_policy.pids_limit,
            network: import_policy.network,
            security_preset: import_policy.security_preset,
            restart_policy: import_policy.restart_policy,
        },
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_000),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_000_u128 + 120 * 1_000_000_000).to_string(),
    };
    let import_armed: ArmResultV1 = client_a
        .post_worker(Operation::Arm, &worker.worker_id, &import_arm)
        .await?;
    let _: HelperClaimResultV1 = client_a
        .post_worker(
            Operation::HelperClaim,
            &worker.worker_id,
            &HelperStartClaimV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: import_id.to_string(),
                emitter_id: Uuid::new_v4().to_string(),
                arm_receipt: import_armed.receipt.clone(),
                clock_check: clock_at(100_000_000_001),
            },
        )
        .await?;
    let import_terminal: MutationReceiptV1 = client_a
        .post_worker(
            Operation::HelperObservation,
            &worker.worker_id,
            &HelperObservationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: import_id.to_string(),
                arm_receipt: import_armed.receipt.clone(),
                observation: RuntimeObservationV1 {
                    inspection: import_arm.inspection.clone(),
                    observed_at: "2026-10-30T12:00:02Z".into(),
                    status: RuntimeStatusV1::Exited,
                    running: Some(false),
                    started_at: Some("2026-10-30T12:00:00Z".into()),
                    finished_at: Some("2026-10-30T12:00:01Z".into()),
                    exit_code: Some(0),
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
                verification: None,
            },
        )
        .await?;

    // Helper 2: ImportVerification
    let verify_id = Uuid::new_v4();
    let verify_policy =
        helper_execution_policy_v1(&worker, HelperPurposeV1::ImportVerification, verify_id)?;
    let verify_arm = ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.clone(),
        subject: ArmSubjectV1::Helper {
            helper_id: verify_id.to_string(),
            purpose: HelperPurposeV1::ImportVerification,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::ImportVerification {
                import_helper_id: import_id.to_string(),
                import_arm: import_armed.receipt,
                import_terminal,
                manifest_digest: worker.launch.workspace_manifest_digest.clone(),
            }),
        },
        inspection: RuntimeInspectionV1 {
            authority_id: verify_policy.authority_id.clone(),
            runtime_kind: verify_policy.runtime_kind,
            container_id: format!("{:064x}", verify_id.as_u128()),
            stable_name: verify_policy.stable_name.clone(),
            volume_name: verify_policy.volume_name.clone(),
            image_id: verify_policy.image_id.clone(),
            spec_hash: verify_policy.spec_hash()?,
            cpu_millis: verify_policy.cpu_millis,
            memory_bytes: verify_policy.memory_bytes,
            pids_limit: verify_policy.pids_limit,
            network: verify_policy.network,
            security_preset: verify_policy.security_preset,
            restart_policy: verify_policy.restart_policy,
        },
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_002),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_002_u128 + 120 * 1_000_000_000).to_string(),
    };
    let verify_armed: ArmResultV1 = client_a
        .post_worker(Operation::Arm, &worker.worker_id, &verify_arm)
        .await?;
    let _: HelperClaimResultV1 = client_a
        .post_worker(
            Operation::HelperClaim,
            &worker.worker_id,
            &HelperStartClaimV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: verify_id.to_string(),
                emitter_id: Uuid::new_v4().to_string(),
                arm_receipt: verify_armed.receipt.clone(),
                clock_check: clock_at(100_000_000_003),
            },
        )
        .await?;
    let _: MutationReceiptV1 = client_a
        .post_worker(
            Operation::HelperObservation,
            &worker.worker_id,
            &HelperObservationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: verify_id.to_string(),
                arm_receipt: verify_armed.receipt,
                observation: RuntimeObservationV1 {
                    inspection: verify_arm.inspection.clone(),
                    observed_at: "2026-10-30T12:00:02Z".into(),
                    status: RuntimeStatusV1::Exited,
                    running: Some(false),
                    started_at: Some("2026-10-30T12:00:00Z".into()),
                    finished_at: Some("2026-10-30T12:00:01Z".into()),
                    exit_code: Some(0),
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
                verification: Some(ImportVerificationReportV1 {
                    import_helper_id: import_id.to_string(),
                    expected_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                    observed_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                }),
            },
        )
        .await?;

    // CreateIssued -> Created -> Worker Arm -> WorkerClaim -> Observe(Running).
    worker = mutate(&worker, WorkerTransitionV1::CreateIssued).await?;
    let worker_inspection = RuntimeInspectionV1 {
        authority_id: worker.launch.authority_id.clone(),
        runtime_kind: worker.launch.runtime_kind,
        container_id: format!("{:064x}", Uuid::new_v4().as_u128()),
        stable_name: worker.attempt.stable_name.clone(),
        volume_name: worker.attempt.volume_name.clone(),
        image_id: worker.launch.image_id.clone(),
        spec_hash: worker.spec_hash.clone(),
        cpu_millis: worker.launch.cpu_millis,
        memory_bytes: worker.launch.memory_bytes,
        pids_limit: worker.launch.pids_limit,
        network: worker.launch.network,
        security_preset: worker.launch.security_preset,
        restart_policy: worker.launch.restart_policy,
    };
    worker = mutate(
        &worker,
        WorkerTransitionV1::Created {
            inspection: worker_inspection.clone(),
        },
    )
    .await?;
    let worker_arm = ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash,
        subject: ArmSubjectV1::Worker,
        inspection: worker_inspection.clone(),
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "bb".repeat(32),
        clock: clock_at(100_000_000_010),
        timeout_seconds: worker.launch.timeout_seconds,
        deadline_ns_decimal: (100_000_000_010_u128
            + u128::from(worker.launch.timeout_seconds) * 1_000_000_000)
            .to_string(),
    };
    let worker_armed: ArmResultV1 = client_a
        .post_worker(Operation::Arm, &worker.worker_id, &worker_arm)
        .await?;
    let claimed: MutationResultV1 = client_a
        .post_worker(
            Operation::WorkerClaim,
            &worker.worker_id,
            &ArmedStartClaimV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                emitter_id: Uuid::new_v4().to_string(),
                arm_receipt: worker_armed.receipt,
                clock_check: clock_at(100_000_000_011),
            },
        )
        .await?;
    worker = mutate(
        &claimed.worker,
        WorkerTransitionV1::Observe {
            observation: RuntimeObservationV1 {
                inspection: worker_inspection,
                observed_at: "2026-10-30T12:00:03Z".into(),
                status: RuntimeStatusV1::Running,
                running: Some(true),
                started_at: Some("2026-10-30T12:00:02Z".into()),
                finished_at: None,
                exit_code: None,
                oom_killed: Some(false),
                restart_count: Some(0),
            },
        },
    )
    .await?;
    assert_eq!(worker.state, WorkerStateV1::Running);

    // Now drive the full OwnedEgressControl client over real HTTP!
    let egress_a = OwnedEgressControl::new(Arc::clone(&client_a));
    let egress_b = OwnedEgressControl::new(Arc::clone(&client_b));
    let binding = EgressBindingV1 {
        session_id: session_id.clone(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        channel_id: IdV1::parse(&Uuid::new_v4().to_string())?,
        epoch: 1,
        context_digest: DigestV1::parse(&"22".repeat(32))?,
    };
    let opening_id = IdV1::parse(&Uuid::new_v4().to_string())?;
    let opening_req = EgressChannelOpeningRequestV1 {
        version: 1,
        observation_id: opening_id.clone(),
        binding: binding.clone(),
    };

    // Foreign tenant broker B is refused fail-closed on every owned egress endpoint.
    let head_b_before = fixture.audit_heads()?[1].clone();
    assert_eq!(
        egress_b
            .open_channel(opening_req.clone())
            .await
            .unwrap_err(),
        ControlError::Refused
    );
    assert_eq!(fixture.audit_heads()?[1], head_b_before);

    let opened = egress_a.open_channel(opening_req).await.unwrap();
    assert_eq!(opened.disposition, EgressChannelOpeningDispositionV1::Fresh);

    let decision_id = IdV1::parse(&Uuid::new_v4().to_string())?;
    let decide_req = EgressDecideRequestV1 {
        version: 1,
        decision_id: decision_id.clone(),
        binding: binding.clone(),
        flow_id: 1,
        authority: "api.example.test:443".into(),
    };
    let decided = egress_a.decide(decide_req.clone()).await.unwrap();
    assert_eq!(decided.outcome, EgressOutcomeV1::Allow);
    assert_eq!(decided.reason, EgressDecisionReasonV1::AllowedByPolicy);
    assert_eq!(
        decided.policy.as_ref().map(|p| p.source),
        Some(EgressPolicySourceV1::Store15)
    );
    assert_eq!(egress_a.decide(decide_req).await.unwrap(), decided);

    let denied = egress_a
        .decide(EgressDecideRequestV1 {
            version: 1,
            decision_id: IdV1::parse(&Uuid::new_v4().to_string())?,
            binding: binding.clone(),
            flow_id: 2,
            authority: "denied.example.test:443".into(),
        })
        .await
        .unwrap();
    assert_eq!(denied.outcome, EgressOutcomeV1::Deny);
    assert_eq!(denied.reason, EgressDecisionReasonV1::NotInPolicy);

    let public_ip: std::net::IpAddr = "93.184.216.34".parse()?;
    let permit_req = EgressConnectPermitRequestV1 {
        version: 1,
        opening_id,
        decision_id: decision_id.clone(),
        binding: binding.clone(),
        flow_id: 1,
        ip: public_ip,
        resolution_digest: egress_resolution_digest_v1(&[public_ip])?,
    };
    let permit = egress_a
        .issue_connect_permit(permit_req.clone())
        .await
        .unwrap();
    assert!(permit.is_fresh_for(&permit_req, 443));
    let permit_replay = egress_a.issue_connect_permit(permit_req).await.unwrap();
    assert_eq!(
        permit_replay.disposition,
        EgressConnectPermitDispositionV1::Replayed
    );

    egress_a
        .observe(EgressObserveRequestV1 {
            version: 1,
            observation_id: IdV1::parse(&Uuid::new_v4().to_string())?,
            observation: EgressObservationV1::Connection {
                binding: binding.clone(),
                decision_id: decision_id.clone(),
                flow_id: 1,
                connected: true,
                failure: None,
                peer: Some("93.184.216.34:443".into()),
                resolver: "host".into(),
            },
        })
        .await
        .unwrap();

    let renew_active = egress_a
        .renew(EgressRenewRequestV1 {
            version: 1,
            binding: binding.clone(),
            decisions: vec![decision_id.clone()],
        })
        .await
        .unwrap();
    assert!(renew_active.revoked.is_empty());
    assert!(renew_active.expired.is_empty());

    // Human STOP via public HTTP immediately revokes live flows on renew and refuses new decides.
    let identity_response = public_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/api/v1/human/identity")
                .header(header::AUTHORIZATION, format!("Bearer {stopper_bearer}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(identity_response.status(), StatusCode::OK);
    let identity_bytes = axum::body::to_bytes(identity_response.into_body(), 1024 * 1024).await?;
    let identity_json: Value = serde_json::from_slice(&identity_bytes)?;
    let personal_context = identity_json["contexts"]
        .as_array()
        .expect("contexts")
        .iter()
        .find(|ctx| ctx["tenant_id"] == super::fixture::TENANT_A && ctx["mode"] == "personal")
        .and_then(|ctx| ctx["id"].as_str())
        .expect("personal context")
        .to_owned();
    let stop_response = public_router
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/human/owned/sessions/{session_id}/stop"))
                .header(header::AUTHORIZATION, format!("Bearer {stopper_bearer}"))
                .header("x-aiguard-context", &personal_context)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&SessionStopRequestV1 {
                    version: 1,
                    operation_id: Uuid::new_v4(),
                })?))?,
        )
        .await?;
    assert_eq!(stop_response.status(), StatusCode::OK);

    let renew_after_stop = egress_a
        .renew(EgressRenewRequestV1 {
            version: 1,
            binding: binding.clone(),
            decisions: vec![decision_id.clone()],
        })
        .await
        .unwrap();
    assert_eq!(renew_after_stop.revoked, vec![decision_id.clone()]);

    assert_eq!(
        egress_a
            .decide(EgressDecideRequestV1 {
                version: 1,
                decision_id: IdV1::parse(&Uuid::new_v4().to_string())?,
                binding: binding.clone(),
                flow_id: 3,
                authority: "api.example.test:443".into(),
            })
            .await
            .unwrap_err(),
        ControlError::Refused
    );

    // Terminal observations still commit durably after STOP.
    egress_a
        .observe(EgressObserveRequestV1 {
            version: 1,
            observation_id: IdV1::parse(&Uuid::new_v4().to_string())?,
            observation: EgressObservationV1::Closed {
                binding: binding.clone(),
                decision_id,
                flow_id: 1,
                reason: EgressCloseReasonV1::Revoked,
                bytes_up: 64,
                bytes_down: 256,
                duration_ms: 15,
            },
        })
        .await
        .unwrap();
    egress_a
        .observe(EgressObserveRequestV1 {
            version: 1,
            observation_id: IdV1::parse(&Uuid::new_v4().to_string())?,
            observation: EgressObservationV1::ChannelClosed {
                binding,
                reason: "owner_exit".into(),
                observations_lost: 0,
            },
        })
        .await
        .unwrap();
    Ok(())
}

/// G10 V1 native owned profile: 100 durable supervised reservations on tenant A
/// fill the configured 100-worker tenant ceiling, the 101st reservation is
/// refused with `AdmissionRefusalV1::Quota`, tenant B stays isolated at 0, and
/// all 100 durable workers + quota counts survive a cold owned gateway restart.
#[tokio::test]
async fn g10_hundred_durable_owned_reservations_survive_cold_restart_with_tenant_isolation()
-> anyhow::Result<()> {
    use crate::{
        audit::HumanSourceAccess,
        broker_registry::owned_reservation::{
            OWNED_RESERVATION_PROFILE_V1, OWNED_RESERVATION_VERSION_V1,
            OwnedSupervisedReservationRequestV1, OwnedSupervisedReservationResultV1,
        },
        control::{
            AdmissionRefusalV1, AdmissionV1, QuotaPolicyV1, SupervisedAdmissionV1,
            SupervisionProtocolV1,
            session_control::{SessionLaunchPrepareRequestV1, SessionLaunchRequestV1},
            session_execution::{
                OwnedInitialDecisionRequestV1, OwnedInitialDecisionResultV1, OwnedLaunchMaterialV1,
                SessionExecutionTargetV1,
            },
        },
        identity::{
            HumanCapabilityV1, HumanQuotaV1, HumanWorkerRegistryPageV1, IdentityChangeV1,
            PrincipalRefV1,
        },
    };
    use std::collections::BTreeSet;
    use uuid::Uuid;

    let full_quota = QuotaPolicyV1 {
        version: 1,
        max_active_workers: 100,
        max_cpu_millis: 200_000,
        max_memory_bytes: 100 * 1024 * 1024 * 1024,
        max_timeout_seconds: 3600,
    };

    let fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::LocalSessions,
    )?;
    let broker_a_id = fixture.broker_a.broker_id;
    let broker_a_bearer = fixture.broker_a.bearer.clone();
    let local = fixture.local.as_ref().expect("local sessions");
    let a_principal = local.a_launcher.principal.clone();
    let a_bearer = local.a_launcher.bearer.clone();
    let b_principal = local.b_launcher.principal.clone();
    let b_bearer = local.b_launcher.bearer.clone();

    let mut launch_ops = Vec::with_capacity(101);
    let mut fixture = fixture
        .reopen_after_maintenance(|bundle| {
            // Upgrade both tenant-A and tenant-B local operators so they can
            // inspect admin quota + worker registry in their own tenant only.
            for (tenant_id, principal, caps) in [
                (
                    super::fixture::TENANT_A,
                    &a_principal,
                    &[
                        HumanCapabilityV1::LaunchSession,
                        HumanCapabilityV1::ReadMetadata,
                        HumanCapabilityV1::ReadTenantMetadata,
                        HumanCapabilityV1::ReadBrokerRegistry,
                        HumanCapabilityV1::ReadWorkerRegistry,
                    ][..],
                ),
                (
                    super::fixture::TENANT_B,
                    &b_principal,
                    &[
                        HumanCapabilityV1::ReadMetadata,
                        HumanCapabilityV1::ReadTenantMetadata,
                        HumanCapabilityV1::ReadBrokerRegistry,
                        HumanCapabilityV1::ReadWorkerRegistry,
                    ][..],
                ),
            ] {
                let descriptor = bundle
                    .owner
                    .closure()
                    .sources
                    .iter()
                    .find(|s| s.tenant_id.as_deref() == Some(tenant_id))
                    .expect("tenant source")
                    .clone();
                let token = bundle.owner.source_token(descriptor.source_id)?;
                let store = bundle
                    .stores
                    .get(&descriptor.source_id)
                    .expect("tenant store");
                let installer = PrincipalRefV1::trusted_control(
                    descriptor.installation_id,
                    crate::identity::TrustedControlComponentV1::Installer,
                );
                let membership = {
                    let epoch = bundle.owner.try_read_epoch()?;
                    let access = HumanSourceAccess::read(&epoch, &token)?;
                    store
                        .identity_memberships_scoped(&access, principal)?
                        .into_iter()
                        .next()
                        .expect("operator membership")
                };
                let mut updated = membership.clone();
                updated.revision += 1;
                updated.capabilities = caps.iter().copied().collect();
                let mutation = crate::identity::IdentityMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    actor: installer,
                    change: IdentityChangeV1::Membership {
                        expected_revision: membership.revision,
                        membership: updated,
                    },
                };
                let epoch = bundle.owner.try_write_epoch()?;
                store
                    .mutate_identity_scoped(&epoch, &token, &mutation)
                    .map_err(|e| anyhow::anyhow!("mutate_identity_scoped({tenant_id}): {e}"))?;
            }

            let catalogue = super::fixture::Catalogue {
                bundle,
                tenant: super::fixture::TENANT_A,
                principal: a_principal.clone(),
            };
            let target_id = Uuid::new_v4();
            catalogue
                .provision(
                    target_id,
                    1,
                    Some(SessionExecutionTargetV1 {
                        version: 1,
                        broker_id: broker_a_id,
                        broker_profile_id: "g10-scale".into(),
                        source_identity_hash: "d".repeat(64),
                        template: super::fixture::fixture_template(),
                    }),
                )
                .map_err(|e| anyhow::anyhow!("catalogue.provision: {e}"))?;
            let (scope, generation) = catalogue.scope()?;
            let (token, store) = catalogue.source()?;
            let expires_at = (chrono::Utc::now() + chrono::Duration::hours(4))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            for _ in 0..101 {
                let prepare_op = Uuid::new_v4();
                let (preparation, _) = {
                    let epoch = bundle.owner.try_write_epoch()?;
                    store.modern_session_launch_prepare(
                        &epoch,
                        &token,
                        &scope,
                        &SessionLaunchPrepareRequestV1 {
                            conversation: None,
                            version: 1,
                            operation_id: prepare_op,
                            launch_target_id: target_id,
                            expected_target_revision: 1,
                            expires_at: expires_at.clone(),
                        },
                        generation,
                    )?
                };
                let (receipt, _) = {
                    let epoch = bundle.owner.try_write_epoch()?;
                    store.modern_session_launch(
                        &epoch,
                        &token,
                        &scope,
                        &SessionLaunchRequestV1 {
                            version: 1,
                            operation_id: Uuid::new_v4(),
                            launch_target_id: target_id,
                            expected_target_revision: 1,
                            preparation_operation_id: prepare_op,
                            preparation_input_hash: preparation.input_hash,
                        },
                        generation,
                    )?
                };
                launch_ops.push(receipt.operation_id);
            }
            Ok(())
        })
        .await?;

    let apply_quotas = |state: GatewayState| -> anyhow::Result<GatewayState> {
        state.with_worker_quotas(vec![
            (super::fixture::TENANT_A.into(), full_quota.clone()),
            (super::fixture::TENANT_B.into(), full_quota.clone()),
        ])
    };
    fixture.state = apply_quotas(fixture.state)?;

    let control = super::super::control_transport::router(fixture.state.clone());
    let subject = broker_subject(&control, &broker_a_bearer).await?;
    let authority_id = Uuid::parse_str(&broker_authority(&control, &broker_a_bearer).await?)?;
    let res_path = Target::broker(Operation::SupervisedReservation)
        .unwrap()
        .path();
    let workspace_digest = "b".repeat(64);
    let reserve_one = |launch_op: Uuid| {
        let control = control.clone();
        let bearer = broker_a_bearer.clone();
        let subject = subject.clone();
        let res_path = res_path.clone();
        let workspace_digest = workspace_digest.clone();
        async move {
            let (status, body) =
                exchange(&control, "GET", &material_path(launch_op), &bearer, None).await;
            assert_eq!(status, StatusCode::OK, "launch material: {body}");
            let material: OwnedLaunchMaterialV1 = serde_json::from_value(body)?;
            let material_hash = material.material_hash()?;

            let dec_path = Target::launch(Operation::InitialDecision, launch_op)
                .unwrap()
                .path();
            let (status, body) = exchange(
                &control,
                "POST",
                &dec_path,
                &bearer,
                Some(serde_json::to_value(OwnedInitialDecisionRequestV1 {
                    version: 1,
                    material_hash: material_hash.clone(),
                })?),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "initial decision: {body}");
            let decision: OwnedInitialDecisionResultV1 = serde_json::from_value(body)?;

            let launch_spec = material.execution.template.launch_spec(
                material.session_id,
                authority_id,
                &workspace_digest,
            )?;
            let compact = Uuid::new_v4().simple().to_string();
            let intent_hash = format!("{compact}{compact}");
            let req = OwnedSupervisedReservationRequestV1 {
                version: OWNED_RESERVATION_VERSION_V1,
                profile: OWNED_RESERVATION_PROFILE_V1.into(),
                subject,
                admission: SupervisedAdmissionV1 {
                    version: 1,
                    protocol: SupervisionProtocolV1::BrokerSupervisionV1,
                    intent_hash,
                    admission: AdmissionV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        decision_request: material.decision_request()?,
                        receipt: decision.receipt,
                        launch: launch_spec,
                    },
                },
                launch_operation_id: Some(launch_op),
                launch_material_hash: Some(material_hash),
            };
            let (status, body) = exchange(
                &control,
                "POST",
                &res_path,
                &bearer,
                Some(serde_json::to_value(&req)?),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "supervised reservation: {body}");
            let reserved: OwnedSupervisedReservationResultV1 = serde_json::from_value(body)?;
            reserved.verify_for(&req).unwrap();
            Ok::<_, anyhow::Error>(reserved)
        }
    };

    let mut reserved_ids = BTreeSet::new();
    for (idx, launch_op) in launch_ops[..100].iter().copied().enumerate() {
        let reserved = reserve_one(launch_op).await?;
        assert!(
            reserved.admission.accepted,
            "reservation #{idx} must be accepted within 100-worker quota: {:?}",
            reserved.admission.refusal
        );
        let worker_id = reserved
            .admission
            .worker
            .as_ref()
            .expect("accepted reservation must carry worker")
            .worker_id
            .clone();
        assert!(
            reserved_ids.insert(worker_id),
            "duplicate worker_id at reservation #{idx}"
        );
    }
    assert_eq!(reserved_ids.len(), 100);

    // The 101st reservation must be refused cleanly with AdmissionRefusalV1::Quota.
    let overflow = reserve_one(launch_ops[100]).await?;
    assert!(!overflow.admission.accepted);
    assert_eq!(overflow.admission.refusal, Some(AdmissionRefusalV1::Quota));
    assert!(overflow.admission.worker.is_none());

    // Helper: inspect admin quota + full paginated worker registry for a tenant.
    async fn inspect_tenant(
        router: &Router,
        bearer: &str,
        expected_tenant: &str,
    ) -> anyhow::Result<(HumanQuotaV1, BTreeSet<String>)> {
        let id_res = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/human/identity")
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(id_res.status(), StatusCode::OK);
        let id_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(id_res.into_body(), 1024 * 1024).await?)?;
        let admin_ctx = id_json["contexts"]
            .as_array()
            .expect("contexts")
            .iter()
            .find(|c| c["tenant_id"] == expected_tenant && c["mode"] == "administration")
            .and_then(|c| c["id"].as_str())
            .expect("administration context")
            .to_owned();

        let quota_res = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/human/admin/quota")
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .header("x-aiguard-context", &admin_ctx)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(quota_res.status(), StatusCode::OK);
        let quota: HumanQuotaV1 = serde_json::from_slice(
            &axum::body::to_bytes(quota_res.into_body(), 1024 * 1024).await?,
        )?;

        let mut seen = BTreeSet::new();
        let mut cursor: Option<String> = None;
        for page_idx in 0..5 {
            let uri = match &cursor {
                Some(c) => format!("/api/v1/human/workers?limit=50&cursor={c}"),
                None => "/api/v1/human/workers?limit=50".to_owned(),
            };
            let res = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(Method::GET)
                        .uri(&uri)
                        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                        .header("x-aiguard-context", &admin_ctx)
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(res.status(), StatusCode::OK, "page {page_idx}");
            let page: HumanWorkerRegistryPageV1 = serde_json::from_slice(
                &axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await?,
            )?;
            for item in page.items {
                assert!(seen.insert(item.worker_id), "duplicate paginated worker_id");
            }
            if !page.has_more {
                assert!(page.next_cursor.is_none());
                break;
            }
            cursor = page.next_cursor;
            assert!(cursor.is_some());
        }
        Ok((quota, seen))
    }

    let public_before = super::super::gateway_router(fixture.state.clone());
    let (quota_a_before, workers_a_before) =
        inspect_tenant(&public_before, &a_bearer, super::fixture::TENANT_A).await?;
    assert_eq!(quota_a_before.quota.held_workers, "100");
    assert_eq!(quota_a_before.quota.max_active_workers, "100");
    assert_eq!(workers_a_before, reserved_ids);

    let (quota_b_before, workers_b_before) =
        inspect_tenant(&public_before, &b_bearer, super::fixture::TENANT_B).await?;
    assert_eq!(quota_b_before.quota.held_workers, "0");
    assert!(workers_b_before.is_empty());

    // Drop live routers and cold-reopen both tenant Store15 databases from disk.
    drop(control);
    drop(public_before);
    let mut fixture = fixture.reopen_after_maintenance(|_| Ok(())).await?;
    fixture.state = apply_quotas(fixture.state)?;

    let public_after = super::super::gateway_router(fixture.state.clone());
    let (quota_a_after, workers_a_after) =
        inspect_tenant(&public_after, &a_bearer, super::fixture::TENANT_A).await?;
    assert_eq!(quota_a_after.quota.held_workers, "100");
    assert_eq!(quota_a_after.quota.max_active_workers, "100");
    assert_eq!(workers_a_after, reserved_ids);

    let (quota_b_after, workers_b_after) =
        inspect_tenant(&public_after, &b_bearer, super::fixture::TENANT_B).await?;
    assert_eq!(quota_b_after.quota.held_workers, "0");
    assert!(workers_b_after.is_empty());
    Ok(())
}

#[tokio::test]
async fn conversation_members_require_the_owned_broker_and_keep_stop_capacity() -> anyhow::Result<()>
{
    use crate::broker_registry::owned_execution::conversation::{
        ConversationMember as Member, ExecutionTarget,
    };
    use crate::control::owned_conversation::PROFILE;
    let fixture =
        super::fixture::NativeBrokerFixture::with(super::fixture::FollowUp::LocalSessions)?;
    let private = super::super::control_transport::router(fixture.state.clone());
    let public = gateway_router(fixture.state.clone());
    let local = fixture.local.as_ref().unwrap();
    let context = human_context_for(&public, &local.a_launcher.bearer, "personal").await?;
    let polls = Arc::new(AtomicUsize::new(0));
    let before = fixture.audit_heads()?;
    let worker = uuid::Uuid::new_v4();
    for member in Member::ALL {
        let target = ExecutionTarget::Conversation { member, worker };
        let path = target.path();
        for bearer in [None, Some(non_broker_credential().as_str())] {
            let (status, body) = send(&private, "POST", &path, bearer, &polls).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(body["error"]["profile"], PROFILE);
        }
        let (status, _) = send(
            &public,
            "POST",
            &path,
            Some(&fixture.broker_a.bearer),
            &polls,
        )
        .await;
        assert_ne!(status, StatusCode::OK);
        let (status, body) = exchange(
            &private,
            "POST",
            &path,
            &fixture.broker_a.bearer,
            Some(json!({"tenant_id":"caller_cannot_select"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], Code::InvalidRequest.code());
        assert_eq!(body["error"]["profile"], PROFILE);
    }
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.audit_heads()?, before);

    // Slow authenticated bodies retain both conversation slots. The ordinary
    // broker STOP inbox must still complete before their upload deadline.
    let path = ExecutionTarget::Conversation {
        member: Member::Reserve,
        worker,
    }
    .path();
    let mut held = Vec::new();
    for _ in 0..2 {
        let polls = Arc::new(AtomicUsize::new(0));
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri(&path)
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", fixture.broker_a.bearer),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(counted_body(Arc::clone(&polls)))?;
        held.push(tokio::spawn(private.clone().oneshot(request)));
        tokio::time::timeout(Duration::from_secs(2), async {
            while polls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
    }
    let (status, _) = exchange(
        &private,
        "POST",
        &path,
        &fixture.broker_a.bearer,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // Exhaust broker conversation authentication and the ordinary human
    // discovery/read stages used for enqueuing a message, at both scopes.
    let mut auth_permits = Vec::new();
    for gate in [&fixture.state.io, &fixture.state.tenants[0].io] {
        for lane in [
            store_io::Lane::ConversationAuth,
            store_io::Lane::Discovery,
            store_io::Lane::Read,
        ] {
            while let Ok(permit) = gate.admit(lane, false) {
                auth_permits.push(permit);
            }
        }
    }
    let (status, _) = super::stop_tests::call(
        &public,
        "POST",
        "/api/v1/human/owned/sessions/messages",
        &local.a_launcher.bearer,
        Some(&context),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let stop_id = uuid::Uuid::new_v4();
    let (status, stop) = super::stop_tests::call(
        &public,
        "POST",
        &format!(
            "/api/v1/human/owned/sessions/{}/stop",
            local.a_launch.session_id
        ),
        &local.a_launcher.bearer,
        Some(&context),
        Some(json!({"version":1,"operation_id":stop_id})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, inbox) = exchange(
        &private,
        "POST",
        &Target::broker(Operation::StopInbox)?.path(),
        &fixture.broker_a.bearer,
        Some(json!({"version":1,"after_seq":null,"limit":1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        inbox["entries"][0]["stop_operation_id"],
        serde_json::to_value(stop_id)?
    );
    assert_eq!(inbox["entries"][0]["stop_audit_seq"], stop["audit_seq"]);
    for task in held {
        task.abort();
        let _ = task.await;
    }
    Ok(())
}

/// OPUS-193 (a/b/c): owned `RelayGrant` revalidates common session owner,
/// current initiator `LaunchSession`, and matching egress policy; durable human
/// STOP on an owned session immediately cuts `send`, `inbox` delivery, and `ack`.
#[tokio::test]
async fn opus_193_owned_relay_grant_and_stop_enforce_initiator_owner_and_cutoff()
-> anyhow::Result<()> {
    use crate::control::QuotaPolicyV1;
    use crate::relay::{RelayAckV1, RelayEndpointV1, RelayGrantV1, RelayInboxV1, RelaySendV1};

    let mut fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    fixture.state = fixture.state.with_worker_quotas(vec![(
        super::fixture::TENANT_A.into(),
        QuotaPolicyV1 {
            version: 1,
            max_active_workers: 5,
            max_cpu_millis: 10_000,
            max_memory_bytes: 5 * 1024 * 1024 * 1024,
            max_timeout_seconds: 3600,
        },
    )])?;
    let local = fixture.local.as_ref().expect("ExecutionLifecycle local");
    let l1 = local.a_launch.operation_id;
    let s1 = local.a_launch.session_id.clone();
    let l2 = local.extra_a_launches[0].operation_id;
    let s2 = local.extra_a_launches[0].session_id.clone();
    let l_other_owner = fixture.launches.a_open.operation_id;
    let broker_a_bearer = fixture.broker_a.bearer.clone();

    let control = super::super::control_transport::router(fixture.state.clone());
    let public = super::super::gateway_router(fixture.state.clone());
    let (r1, i1) = reserve_launch_via_http(&control, &broker_a_bearer, l1).await?;
    let w1 = advance_to_running_via_http(&control, &broker_a_bearer, &r1, &i1).await?;
    let (r2, i2) = reserve_launch_via_http(&control, &broker_a_bearer, l2).await?;
    let w2 = advance_to_running_via_http(&control, &broker_a_bearer, &r2, &i2).await?;
    let (r3, i3) = reserve_launch_via_http(&control, &broker_a_bearer, l_other_owner).await?;
    let w_other = advance_to_running_via_http(&control, &broker_a_bearer, &r3, &i3).await?;

    let w1_bearer = format!("aigw1_{}", "5".repeat(64));
    let w2_bearer = format!("aigw1_{}", "6".repeat(64));
    let w_other_bearer = format!("aigw1_{}", "7".repeat(64));
    bind_live_worker_for_test(&fixture.state, super::fixture::TENANT_A, &w1, &w1_bearer)?;
    bind_live_worker_for_test(&fixture.state, super::fixture::TENANT_A, &w2, &w2_bearer)?;
    bind_live_worker_for_test(
        &fixture.state,
        super::fixture::TENANT_A,
        &w_other,
        &w_other_bearer,
    )?;

    let grant_path = Target::broker(Operation::RelayGrant)?.path();
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let endpoint = |w: &crate::control::WorkerV1| RelayEndpointV1 {
        worker_id: w.worker_id.clone(),
        attempt_id: w.attempt.attempt_id.clone(),
        generation: 1,
    };

    // (1) Cross-owner grant W1 (a_launcher) -> W_other (a_local) MUST be refused (403).
    let cross_owner = RelayGrantV1 {
        version: 1,
        operation_id: uuid::Uuid::new_v4().to_string(),
        grant_id: uuid::Uuid::new_v4().to_string(),
        source: endpoint(&w1),
        destination: endpoint(&w_other),
        channel: "cross-owner".into(),
        expires_at: expires_at.clone(),
    };
    let (status, body) = exchange(
        &control,
        "POST",
        &grant_path,
        &broker_a_bearer,
        Some(serde_json::to_value(&cross_owner)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "OPUS-193: cross-owner relay grant must be refused: {body}"
    );

    // (2) Valid same-owner grant W1 -> W2, W1 sends m1 before STOP.
    let grant_id = uuid::Uuid::new_v4().to_string();
    let grant = RelayGrantV1 {
        version: 1,
        operation_id: uuid::Uuid::new_v4().to_string(),
        grant_id: grant_id.clone(),
        source: endpoint(&w1),
        destination: endpoint(&w2),
        channel: "same-owner".into(),
        expires_at: expires_at.clone(),
    };
    let (status, body) = exchange(
        &control,
        "POST",
        &grant_path,
        &broker_a_bearer,
        Some(serde_json::to_value(&grant)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "same-owner grant: {body}");

    let msg_id = uuid::Uuid::new_v4().to_string();
    let (status, body) = exchange(
        &control,
        "POST",
        "/api/v1/relay/messages",
        &w1_bearer,
        Some(serde_json::to_value(RelaySendV1 {
            version: 1,
            operation_id: msg_id.clone(),
            grant_id: grant_id.clone(),
            ttl_seconds: 300,
            body: "before-stop".into(),
        })?),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "send before stop: {body}");

    // Durable human STOP on W1's session.
    let (status, identity) = super::stop_tests::call(
        &public,
        "GET",
        "/api/v1/human/identity",
        &local.a_launcher.bearer,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "identity: {identity}");
    let context = identity["contexts"][0]["id"]
        .as_str()
        .expect("a_launcher context")
        .to_owned();
    let (status, stop_resp) = super::stop_tests::call(
        &public,
        "POST",
        &format!("/api/v1/human/owned/sessions/{s1}/stop"),
        &local.a_launcher.bearer,
        Some(&context),
        Some(json!({"version": 1, "operation_id": uuid::Uuid::new_v4()})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "stop s1: {stop_resp}");

    // After STOP on W1's session:
    // - W1 send MUST be refused with 403.
    let (status, body) = exchange(
        &control,
        "POST",
        "/api/v1/relay/messages",
        &w1_bearer,
        Some(serde_json::to_value(RelaySendV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            grant_id: grant_id.clone(),
            ttl_seconds: 300,
            body: "after-stop".into(),
        })?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "OPUS-193: stopped owned source must not send relay messages: {body}"
    );
    // - W2 inbox MUST NOT deliver queued messages from stopped source W1.
    let (status, body) =
        exchange(&control, "GET", "/api/v1/relay/messages", &w2_bearer, None).await;
    assert_eq!(status, StatusCode::OK, "inbox after source stop: {body}");
    assert!(
        serde_json::from_value::<RelayInboxV1>(body)?
            .items
            .is_empty(),
        "OPUS-193: queued message from stopped source must not be delivered"
    );
    // - W2 ack on message from stopped source W1 MUST be refused with 403.
    let (status, body) = exchange(
        &control,
        "POST",
        &format!("/api/v1/relay/messages/{msg_id}/ack"),
        &w2_bearer,
        Some(serde_json::to_value(RelayAckV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            message_id: msg_id.clone(),
        })?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "OPUS-193: ack against stopped owned source must be refused: {body}"
    );

    // Durable human STOP on W2's session -> W2 inbox MUST be refused with 403.
    let (status, stop_resp) = super::stop_tests::call(
        &public,
        "POST",
        &format!("/api/v1/human/owned/sessions/{s2}/stop"),
        &local.a_launcher.bearer,
        Some(&context),
        Some(json!({"version": 1, "operation_id": uuid::Uuid::new_v4()})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "stop s2: {stop_resp}");
    let (status, body) =
        exchange(&control, "GET", "/api/v1/relay/messages", &w2_bearer, None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "OPUS-193: stopped owned destination must not read inbox: {body}"
    );
    Ok(())
}

/// OPUS-193: losing `LaunchSession` after worker reservation closes subsequent
/// owned `RelayGrant` requests with `403 Forbidden`.
#[tokio::test]
async fn opus_193_owned_relay_grant_refuses_revoked_initiator_launch_session() -> anyhow::Result<()>
{
    use crate::identity::HumanCapabilityV1;
    use crate::relay::{RelayEndpointV1, RelayGrantV1};

    let fixture = super::fixture::NativeBrokerFixture::with_activated(
        super::fixture::FollowUp::ExecutionLifecycle,
    )?;
    let local = fixture.local.as_ref().expect("ExecutionLifecycle local");
    let l1 = local.a_launch.operation_id;
    let l2 = local.extra_a_launches[0].operation_id;
    let broker_a_bearer = fixture.broker_a.bearer.clone();

    let control = super::super::control_transport::router(fixture.state.clone());
    let (r1, i1) = reserve_launch_via_http(&control, &broker_a_bearer, l1).await?;
    let w1 = advance_to_running_via_http(&control, &broker_a_bearer, &r1, &i1).await?;
    let (r2, i2) = reserve_launch_via_http(&control, &broker_a_bearer, l2).await?;
    let w2 = advance_to_running_via_http(&control, &broker_a_bearer, &r2, &i2).await?;

    let w1_bearer = format!("aigw1_{}", "8".repeat(64));
    let w2_bearer = format!("aigw1_{}", "9".repeat(64));
    bind_live_worker_for_test(&fixture.state, super::fixture::TENANT_A, &w1, &w1_bearer)?;
    bind_live_worker_for_test(&fixture.state, super::fixture::TENANT_A, &w2, &w2_bearer)?;

    // Withdraw LaunchSession from `a_launcher` live under the exclusive write epoch.
    let index = fixture
        .state
        .tenants
        .iter()
        .position(|t| t.tenant_id == super::fixture::TENANT_A)
        .expect("tenant A");
    let store = fixture.state.tenants[index]
        .store
        .sqlite_api()
        .map_err(|(s, b)| anyhow::anyhow!("sqlite unavailable: {s} {b:?}"))?;
    fixture
        .state
        .owned_human
        .as_ref()
        .expect("owned human")
        .mutate_identity_for_test(index, store, &local.a_launcher.principal, |membership| {
            membership.capabilities = [HumanCapabilityV1::ReadMetadata].into_iter().collect();
        })
        .map_err(|(s, b)| anyhow::anyhow!("mutate_identity_for_test: {s} {b:?}"))?;

    let grant = RelayGrantV1 {
        version: 1,
        operation_id: uuid::Uuid::new_v4().to_string(),
        grant_id: uuid::Uuid::new_v4().to_string(),
        source: RelayEndpointV1 {
            worker_id: w1.worker_id,
            attempt_id: w1.attempt.attempt_id,
            generation: 1,
        },
        destination: RelayEndpointV1 {
            worker_id: w2.worker_id,
            attempt_id: w2.attempt.attempt_id,
            generation: 1,
        },
        channel: "revoked-initiator".into(),
        expires_at: (chrono::Utc::now() + chrono::Duration::minutes(10))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let grant_path = Target::broker(Operation::RelayGrant)?.path();
    let (status, body) = exchange(
        &control,
        "POST",
        &grant_path,
        &broker_a_bearer,
        Some(serde_json::to_value(&grant)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "OPUS-193: relay grant after LaunchSession withdrawal must be refused: {body}"
    );
    Ok(())
}
