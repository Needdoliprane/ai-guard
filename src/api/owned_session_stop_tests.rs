//! Human STOP of a native session and the broker StopInbox, on the natively
//! prepared two-tenant gateway with local humans (H1/T7). The STOP is one
//! audited event per session; an unauthorized caller learns nothing; without
//! its audit event nothing is requested; a broker reads only the STOPs of
//! launches designated to it.
use super::fixture::{FollowUp, LocalHuman, NativeBrokerFixture, TENANT_A, TENANT_B};
use super::*;
use crate::{
    broker_registry::owned_execution::OwnedExecutionTargetV1,
    control::session_stop::{
        OwnedStopInboxPageV1, STOP_EVENT_KIND, SessionStopBasisV1, SessionStopReceiptV1,
    },
};
use axum::http::Method;
use tower::ServiceExt;

async fn call(
    router: &Router,
    method: &str,
    path: &str,
    bearer: &str,
    context: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = axum::http::Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context);
    }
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
    .expect("the gateway answers")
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

/// The personal context the gateway offers this human in its tenant.
async fn personal_context(router: &Router, human: &LocalHuman, tenant: &str) -> String {
    let (status, identity) = call(
        router,
        "GET",
        "/api/v1/human/identity",
        &human.bearer,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == tenant && context["mode"] == "personal")
        .and_then(|context| context["id"].as_str())
        .expect("the gateway offers the personal context")
        .to_owned()
}

fn stop_path(session: &str) -> String {
    format!("/api/v1/human/owned/sessions/{session}/stop")
}

async fn stop(
    router: &Router,
    human: &LocalHuman,
    tenant: &str,
    session: &str,
) -> (StatusCode, Value) {
    let context = personal_context(router, human, tenant).await;
    call(
        router,
        "POST",
        &stop_path(session),
        &human.bearer,
        Some(&context),
        Some(json!({"version": 1, "operation_id": uuid::Uuid::new_v4()})),
    )
    .await
}

fn material_path(launch: uuid::Uuid) -> String {
    OwnedExecutionTargetV1::launch(Operation::LaunchMaterial, launch)
        .unwrap()
        .path()
}

fn stop_inbox_path() -> String {
    OwnedExecutionTargetV1::broker(Operation::StopInbox)
        .unwrap()
        .path()
}

fn assert_not_found(status: StatusCode, body: &Value, context: &str) {
    assert_eq!(status, StatusCode::NOT_FOUND, "{context}: {body}");
    assert_eq!(body["error"]["code"], "not_found", "{context}: {body}");
    assert!(body.get("session_id").is_none(), "{context}: {body}");
}

#[tokio::test]
async fn the_initiator_or_a_shared_stop_holder_stops_a_session_once() -> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with(FollowUp::LocalSessions)?;
    let local = fixture.local.as_ref().expect("local sessions");
    let human = crate::api::gateway_router(fixture.state.clone());
    let control = super::super::control_transport::router(fixture.state.clone());
    let session = local.a_launch.session_id.clone();
    let launch = local.a_launch.operation_id;
    // The open launch is served before its STOP.
    let (status, body) = call(
        &control,
        "GET",
        &material_path(launch),
        &fixture.broker_a.bearer,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = stop(&human, &local.a_launcher, TENANT_A, &session).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let first: SessionStopReceiptV1 = serde_json::from_value(body)?;
    first.validate()?;
    assert_eq!(first.session_id.to_string(), session);
    assert_eq!(first.launch_operation_id, launch);
    assert_eq!(first.basis, SessionStopBasisV1::Owner);
    assert!(!first.replayed);
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 1);

    // Another request, under another operation, by the initiator or by the
    // shared holder, returns the committed STOP; no second event exists.
    for (human_caller, context) in [
        (&local.a_launcher, "initiator again"),
        (
            &local.a_stopper,
            "stop_session holder with a metadata share",
        ),
    ] {
        let (status, body) = stop(&human, human_caller, TENANT_A, &session).await;
        assert_eq!(status, StatusCode::OK, "{context}: {body}");
        let again: SessionStopReceiptV1 = serde_json::from_value(body)?;
        assert!(again.replayed, "{context}");
        assert_eq!(
            SessionStopReceiptV1 {
                replayed: false,
                ..again
            },
            first,
            "{context}: the first STOP and its initiator stay recorded"
        );
    }
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 1);

    // The STOP closes the launch: neither its material nor its inbox entry
    // is served any longer, so a STOP before start reserves nothing.
    let (status, body) = call(
        &control,
        "GET",
        &material_path(launch),
        &fixture.broker_a.bearer,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], Code::LaunchClosed.code());
    let (status, body) = call(
        &control,
        "POST",
        &OwnedExecutionTargetV1::broker(Operation::LaunchInbox)
            .unwrap()
            .path(),
        &fixture.broker_a.bearer,
        None,
        Some(json!({"version": 1, "after_seq": null, "limit": 32})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["launch_operation_id"] != launch.to_string()),
        "{body}"
    );
    Ok(())
}

#[tokio::test]
async fn an_unauthorized_caller_learns_nothing_about_a_session() -> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with(FollowUp::LocalSessions)?;
    let local = fixture.local.as_ref().expect("local sessions");
    let human = crate::api::gateway_router(fixture.state.clone());
    let session = local.a_launch.session_id.clone();
    let absent = uuid::Uuid::new_v4().to_string();
    for (caller, tenant, target, context) in [
        (
            &local.a_unshared_stopper,
            TENANT_A,
            &session,
            "stop_session without a share",
        ),
        (
            &local.a_reader,
            TENANT_A,
            &session,
            "a metadata share without stop_session",
        ),
        (
            &local.b_stopper,
            TENANT_B,
            &session,
            "a stop_session holder of another tenant",
        ),
        (
            &local.a_stopper,
            TENANT_A,
            &absent,
            "a session that does not exist",
        ),
    ] {
        let (status, body) = stop(&human, caller, tenant, target).await;
        assert_not_found(status, &body, context);
    }
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 0);
    assert_eq!(fixture.events_of_kind(TENANT_B, STOP_EVENT_KIND)?, 0);
    // A malformed request is refused before any authorization or read.
    let context = personal_context(&human, &local.a_launcher, TENANT_A).await;
    for (path, body) in [
        (
            stop_path("not-a-uuid"),
            json!({"version": 1, "operation_id": uuid::Uuid::new_v4()}),
        ),
        (
            stop_path(&session.to_uppercase()),
            json!({"version": 1, "operation_id": uuid::Uuid::new_v4()}),
        ),
        (
            stop_path(&session),
            json!({"version": 2, "operation_id": uuid::Uuid::new_v4()}),
        ),
        (
            stop_path(&session),
            json!({"version": 1, "operation_id": uuid::Uuid::nil()}),
        ),
        (
            stop_path(&session),
            json!({"version": 1, "operation_id": uuid::Uuid::new_v4(), "session_id": session}),
        ),
    ] {
        let (status, refused) = call(
            &human,
            "POST",
            &path,
            &local.a_launcher.bearer,
            Some(&context),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {body}: {refused}");
        assert_eq!(refused["error"]["code"], "invalid_request");
    }
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 0);
    Ok(())
}

#[tokio::test]
async fn a_stop_without_its_audit_event_requests_nothing() -> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with(FollowUp::LocalSessions)?;
    let local = fixture.local.as_ref().expect("local sessions");
    let human = crate::api::gateway_router(fixture.state.clone());
    let control = super::super::control_transport::router(fixture.state.clone());
    let session = local.a_launch.session_id.clone();
    let context = personal_context(&human, &local.a_launcher, TENANT_A).await;
    fixture.refuse_appends_of(TENANT_A, STOP_EVENT_KIND)?;
    let (status, body) = call(
        &human,
        "POST",
        &stop_path(&session),
        &local.a_launcher.bearer,
        Some(&context),
        Some(json!({"version": 1, "operation_id": uuid::Uuid::new_v4()})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "audit_unavailable", "{body}");
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 0);
    // Nothing was requested: the broker sees no STOP.
    let (status, page) = call(
        &control,
        "POST",
        &stop_inbox_path(),
        &fixture.broker_a.bearer,
        None,
        Some(json!({"version": 1, "after_seq": null, "limit": 32})),
    )
    .await;
    if status == StatusCode::OK {
        assert_eq!(page["entries"], json!([]), "{page}");
    }
    Ok(())
}

#[tokio::test]
async fn a_stop_inbox_lists_only_the_stops_of_launches_designated_to_the_broker()
-> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with(FollowUp::LocalSessions)?;
    let local = fixture.local.as_ref().expect("local sessions");
    let human = crate::api::gateway_router(fixture.state.clone());
    let control = super::super::control_transport::router(fixture.state.clone());
    let request = json!({"version": 1, "after_seq": null, "limit": 32});
    // No STOP yet: an empty page that reached the head.
    let (status, body) = call(
        &control,
        "POST",
        &stop_inbox_path(),
        &fixture.broker_a.bearer,
        None,
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_value::<OwnedStopInboxPageV1>(body)?,
        OwnedStopInboxPageV1 {
            version: 1,
            entries: Vec::new(),
            next_after_seq: None,
        }
    );
    let (status, body) = stop(
        &human,
        &local.a_launcher,
        TENANT_A,
        &local.a_launch.session_id,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stop_a: SessionStopReceiptV1 = serde_json::from_value(body)?;
    let (status, body) = stop(
        &human,
        &local.b_launcher,
        TENANT_B,
        &local.b_launch.session_id,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stop_b: SessionStopReceiptV1 = serde_json::from_value(body)?;
    let heads = fixture.audit_heads()?;
    for (broker, expected) in [(&fixture.broker_a, &stop_a), (&fixture.broker_b, &stop_b)] {
        let (status, body) = call(
            &control,
            "POST",
            &stop_inbox_path(),
            &broker.bearer,
            None,
            Some(request.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let page: OwnedStopInboxPageV1 = serde_json::from_value(body)?;
        assert_eq!(page.entries.len(), 1, "{page:?}");
        let entry = &page.entries[0];
        assert_eq!(entry.stop_operation_id, expected.operation_id);
        assert_eq!(entry.stop_id, expected.stop_id);
        assert_eq!(entry.launch_operation_id, expected.launch_operation_id);
        assert_eq!(entry.session_id, expected.session_id);
        assert_eq!(entry.stop_audit_seq, expected.audit_seq);
        assert_eq!(page.next_after_seq, None);
        // A one-row page carries its cursor, and the next page is empty.
        let (status, body) = call(
            &control,
            "POST",
            &stop_inbox_path(),
            &broker.bearer,
            None,
            Some(json!({"version": 1, "after_seq": null, "limit": 1})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let first: OwnedStopInboxPageV1 = serde_json::from_value(body)?;
        let cursor = first.next_after_seq.expect("a full page has a cursor");
        let (status, body) = call(
            &control,
            "POST",
            &stop_inbox_path(),
            &broker.bearer,
            None,
            Some(json!({"version": 1, "after_seq": cursor, "limit": 32})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rest: OwnedStopInboxPageV1 = serde_json::from_value(body)?;
        assert!(rest.entries.is_empty(), "{rest:?}");
    }
    assert_eq!(
        fixture.audit_heads()?,
        heads,
        "an inbox read appends nothing"
    );
    for invalid in [
        json!({"version": 1, "after_seq": null, "limit": 0}),
        json!({"version": 1, "after_seq": null, "limit": 33}),
        json!({"version": 1, "after_seq": 0, "limit": 1}),
        json!({"version": 2, "after_seq": null, "limit": 1}),
        json!({"version": 1, "after_seq": null, "limit": 1, "tenant_id": TENANT_B}),
    ] {
        let (status, body) = call(
            &control,
            "POST",
            &stop_inbox_path(),
            &fixture.broker_a.bearer,
            None,
            Some(invalid.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}: {body}");
        assert_eq!(body["error"]["code"], Code::InvalidRequest.code());
    }
    Ok(())
}
