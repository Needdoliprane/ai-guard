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

pub(super) async fn call(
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
    offered_context(router, human, tenant, "personal").await
}

/// The context of `mode` the gateway offers this human in its tenant.
async fn offered_context(router: &Router, human: &LocalHuman, tenant: &str, mode: &str) -> String {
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
        .find(|context| context["tenant_id"] == tenant && context["mode"] == mode)
        .and_then(|context| context["id"].as_str())
        .expect("the gateway offers that context")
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

/// Supply a broker test with the actual worker and personal STOP of a native
/// Store. Read the original reservation and accounting independently after refusal.
pub(crate) async fn with_stopped_owned_worker_for_test(
    check: impl FnOnce(&crate::control::WorkerV1) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with_activated(FollowUp::ExecutionLifecycle)?;
    let local = fixture.local.as_ref().unwrap();
    let control = super::super::control_transport::router(fixture.state.clone());
    let public = crate::api::gateway_router(fixture.state.clone());
    let broker = &fixture.broker_a.bearer;
    let (reserved, intent) =
        super::tests::reserve_launch_via_http(&control, broker, local.a_launch.operation_id)
            .await?;
    let worker =
        super::tests::advance_to_running_via_http(&control, broker, &reserved, &intent).await?;
    let (status, _) = stop(
        &public,
        &local.a_launcher,
        TENANT_A,
        &local.a_launch.session_id,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let transitions = fixture.events_of_kind(TENANT_A, "control.worker.transition")?;
    check(&worker)?;
    let db = rusqlite::Connection::open_with_flags(
        fixture.tenant_database(TENANT_A),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let accounting = db.query_row(
        "SELECT w.state,w.quota_held,(SELECT COUNT(*) FROM worker_allocations WHERE attempt_id=a.attempt_id)
         FROM workers w JOIN worker_attempts a ON w.worker_id=a.worker_id
         WHERE w.worker_id=?1 AND a.attempt_id=?2", [&worker.worker_id,&worker.attempt.attempt_id],
        |r| Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?,r.get::<_,u32>(2)?)))?;
    assert_eq!(accounting, ("running".into(), true, 0));
    assert!(transitions > 0);
    assert_eq!(
        fixture.events_of_kind(TENANT_A, "control.worker.transition")?,
        transitions
    );
    Ok(())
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
    // Nothing was requested. The refused append latches the tenant Store's
    // audit, so the broker's StopInbox read is itself refused as
    // audit_unavailable (wait for the operator), and no STOP exists for it
    // to read later.
    let (status, page) = call(
        &control,
        "POST",
        &stop_inbox_path(),
        &fixture.broker_a.bearer,
        None,
        Some(json!({"version": 1, "after_seq": null, "limit": 32})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{page}");
    assert_eq!(
        page["error"]["code"], "owned_execution_audit_unavailable",
        "{page}"
    );
    assert_eq!(page["error"]["retry_action"], "wait_for_operator", "{page}");
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 0);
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

/// Number of events of one kind in tenant A's Store file.
fn kind_count(root: &std::path::Path, kind: &str) -> anyhow::Result<i64> {
    let db = rusqlite::Connection::open_with_flags(
        root.join("tenants").join(TENANT_A).join("audit.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    Ok(
        db.query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |row| {
            row.get(0)
        })?,
    )
}

/// After a STOP, SendSessionMessage refuses with `session_closed` and a
/// message queued before it is never emitted, on a natively created source
/// whose conversation channel was bound by the trusted control.
#[test]
fn a_stop_closes_new_input_and_every_pending_emission() -> anyhow::Result<()> {
    use super::fixture::Catalogue;
    use crate::audit::session_message::{
        EMISSION_ISSUED_KIND, ENQUEUED_KIND, SessionMessageFailureV1,
    };
    use crate::control::{
        session_control::{
            BindSessionConversationV1, IssueSessionMessageEmissionV1, SessionConversationChannelV1,
            SessionMessageRequestV1,
        },
        session_stop::SessionStopRequestV1,
    };
    use crate::identity::HumanCapabilityV1::{LaunchSession, ReadMetadata, SendSessionMessage};
    let files = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let (root, _) = super::fixture::prepare_root(files.path())?;
    let (bundle, _technical) = crate::setup::open_owned_maintenance_fixture(&root)?;
    let tenant = Catalogue {
        bundle: &bundle,
        tenant: TENANT_A,
        principal: serde_json::from_value(json!({
            "kind": "human_local",
            "installation_id": uuid::Uuid::new_v4().to_string(),
            "account_id": uuid::Uuid::new_v4().to_string(),
        }))?,
    };
    let launcher = tenant.provision_local(
        "message sender",
        &[LaunchSession, SendSessionMessage, ReadMetadata],
    )?;
    let owner = Catalogue {
        bundle: &bundle,
        tenant: TENANT_A,
        principal: launcher.principal.clone(),
    };
    let target = uuid::Uuid::new_v4();
    owner.provision(target, 1, None)?;
    let launch = owner.launch(target, 1)?;
    let session = uuid::Uuid::parse_str(&launch.session_id)?;
    let (token, store) = owner.source()?;
    let binding = {
        let epoch = bundle.owner.try_write_epoch()?;
        store.bind_session_conversation_scoped(
            &epoch,
            &token,
            &BindSessionConversationV1 {
                version: 1,
                operation_id: uuid::Uuid::new_v4(),
                session_id: launch.session_id.clone(),
                expected_input_epoch: 0,
                channel: SessionConversationChannelV1 {
                    broker_id: "fixture-broker".into(),
                    broker_incarnation: "fixture-incarnation".into(),
                    worker_id: "fixture-worker".into(),
                    attempt_id: "fixture-attempt".into(),
                    runtime_instance: "fixture-runtime".into(),
                    provider: "codex".into(),
                    protocol: "codex-app-server-v2".into(),
                },
            },
        )?
    };
    let send = |operation_id| -> anyhow::Result<()> {
        let (scope, generation) = owner.scope()?;
        let epoch = bundle.owner.try_write_epoch()?;
        store
            .modern_session_message_send(
                &epoch,
                &token,
                &scope,
                &SessionMessageRequestV1 {
                    version: 1,
                    operation_id,
                    session_id: session,
                    expected_input_epoch: binding.input_epoch,
                    content: "synthetic fixture instruction".into(),
                },
                generation,
            )
            .map(|_| ())
    };
    let pending = uuid::Uuid::new_v4();
    send(pending)?;
    assert_eq!(kind_count(&root, ENQUEUED_KIND)?, 1);
    {
        let (scope, generation) = owner.scope()?;
        let epoch = bundle.owner.try_write_epoch()?;
        let (receipt, _) = store.owned_session_stop(
            &epoch,
            &token,
            &scope,
            session,
            &SessionStopRequestV1 {
                version: 1,
                operation_id: uuid::Uuid::new_v4(),
            },
            generation,
            |_| Ok(()),
        )?;
        assert!(!receipt.replayed);
    }
    // New input is refused with the documented reason, without an event.
    let refused = send(uuid::Uuid::new_v4()).unwrap_err();
    assert_eq!(
        refused.downcast_ref::<SessionMessageFailureV1>(),
        Some(&SessionMessageFailureV1::SessionClosed),
        "{refused:#}"
    );
    assert_eq!(kind_count(&root, ENQUEUED_KIND)?, 1);
    // The message queued before the STOP is never emitted.
    let refused = {
        let epoch = bundle.owner.try_write_epoch()?;
        store
            .issue_session_message_emission_scoped(
                &epoch,
                &token,
                &IssueSessionMessageEmissionV1 {
                    version: 1,
                    operation_id: pending,
                    expected_binding_fingerprint: binding.fingerprint()?,
                },
            )
            .unwrap_err()
    };
    assert_eq!(
        refused.downcast_ref::<SessionMessageFailureV1>(),
        Some(&SessionMessageFailureV1::SessionClosed),
        "{refused:#}"
    );
    assert_eq!(kind_count(&root, EMISSION_ISSUED_KIND)?, 0);
    Ok(())
}

/// Review m3' (29 November 2026): the STOP route serves a personal context
/// only. The same holder, through an administration context, is refused
/// `403 permission_denied` and nothing is requested; through its personal
/// context the STOP is committed. (An OIDC proof is answered
/// `503 identity_unavailable` before any context, on the owned gateway; no
/// native fixture carries an OIDC proof, so that case is NOT_RUN here.)
#[tokio::test]
async fn an_administration_context_cannot_stop_a_session() -> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with(FollowUp::LocalSessions)?;
    let local = fixture.local.as_ref().expect("local sessions");
    let human = crate::api::gateway_router(fixture.state.clone());
    let session = local.a_launch.session_id.clone();
    let administration =
        offered_context(&human, &local.a_administrator, TENANT_A, "administration").await;
    let (status, body) = call(
        &human,
        "POST",
        &stop_path(&session),
        &local.a_administrator.bearer,
        Some(&administration),
        Some(json!({"version": 1, "operation_id": uuid::Uuid::new_v4()})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "permission_denied", "{body}");
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 0);
    let (status, body) = stop(&human, &local.a_administrator, TENANT_A, &session).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 1);
    Ok(())
}

#[tokio::test]
async fn c16_session_stop_aborts_before_commit_when_context_closes_mid_flight() -> anyhow::Result<()>
{
    let fixture = NativeBrokerFixture::with(FollowUp::LocalSessions)?;
    let local = fixture.local.as_ref().expect("local sessions");
    let human = crate::api::gateway_router(fixture.state.clone());
    let session = local.a_launch.session_id.clone();
    let context = personal_context(&human, &local.a_launcher, TENANT_A).await;
    let human_state = Arc::clone(&fixture.state.human);
    *fixture.state.human.before_session_commit.lock().unwrap() = Some(Box::new(move || {
        human_state.close_contexts();
    }));
    let (status, body) = call(
        &human,
        "POST",
        &stop_path(&session),
        &local.a_launcher.bearer,
        Some(&context),
        Some(json!({"version": 1, "operation_id": uuid::Uuid::new_v4()})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "context_revoked", "{body}");
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 0);
    Ok(())
}

#[tokio::test]
async fn c16_session_message_send_aborts_before_commit_when_context_closes_mid_flight()
-> anyhow::Result<()> {
    use super::fixture::Catalogue;
    use crate::control::session_control::{
        BindSessionConversationV1, SessionConversationChannelV1,
    };
    use crate::identity::HumanCapabilityV1::{LaunchSession, ReadMetadata, SendSessionMessage};
    let files = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let (root, _) = super::fixture::prepare_root(files.path())?;
    let (launcher, session, input_epoch) = {
        let (bundle, _technical) = crate::setup::open_owned_maintenance_fixture(&root)?;
        let tenant = Catalogue {
            bundle: &bundle,
            tenant: TENANT_A,
            principal: serde_json::from_value(json!({
                "kind": "human_local",
                "installation_id": uuid::Uuid::new_v4().to_string(),
                "account_id": uuid::Uuid::new_v4().to_string(),
            }))?,
        };
        let launcher = tenant.provision_local(
            "c16 message sender",
            &[LaunchSession, SendSessionMessage, ReadMetadata],
        )?;
        let owner = Catalogue {
            bundle: &bundle,
            tenant: TENANT_A,
            principal: launcher.principal.clone(),
        };
        let target = uuid::Uuid::new_v4();
        owner.provision(target, 1, None)?;
        let launch = owner.launch(target, 1)?;
        let (token, store) = owner.source()?;
        let binding = {
            let epoch = bundle.owner.try_write_epoch()?;
            store.bind_session_conversation_scoped(
                &epoch,
                &token,
                &BindSessionConversationV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4(),
                    session_id: launch.session_id.clone(),
                    expected_input_epoch: 0,
                    channel: SessionConversationChannelV1 {
                        broker_id: "fixture-broker".into(),
                        broker_incarnation: "fixture-incarnation".into(),
                        worker_id: "fixture-worker".into(),
                        attempt_id: "fixture-attempt".into(),
                        runtime_instance: "fixture-runtime".into(),
                        provider: "codex".into(),
                        protocol: "codex-app-server-v2".into(),
                    },
                },
            )?
        };
        (launcher, launch.session_id, binding.input_epoch)
    };
    let state = crate::setup::open_owned_gateway_fixture(&root)?;
    let human = crate::api::gateway_router(state.clone());
    let context = personal_context(&human, &launcher, TENANT_A).await;
    let human_state = Arc::clone(&state.human);
    *state.human.before_session_commit.lock().unwrap() = Some(Box::new(move || {
        human_state.close_contexts();
    }));
    let (status, body) = call(
        &human,
        "POST",
        "/api/v1/human/owned/sessions/messages",
        &launcher.bearer,
        Some(&context),
        Some(json!({
            "version": 1,
            "operation_id": uuid::Uuid::new_v4(),
            "session_id": session,
            "expected_input_epoch": input_epoch,
            "content": "synthetic fixture instruction",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "context_revoked", "{body}");
    let db = rusqlite::Connection::open_with_flags(
        root.join("tenants").join(TENANT_A).join("audit.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let persisted: i64 = db.query_row("SELECT count(*) FROM session_messages", [], |r| r.get(0))?;
    assert_eq!(
        persisted, 0,
        "aborted message commit must persist zero rows"
    );
    Ok(())
}

#[tokio::test]
async fn c17_session_stop_survives_concurrent_write_epoch_contention() -> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with(FollowUp::LocalSessions)?;
    let local = fixture.local.as_ref().expect("local sessions");
    let human = crate::api::gateway_router(fixture.state.clone());
    let session = local.a_launch.session_id.clone();
    let context = personal_context(&human, &local.a_launcher, TENANT_A).await;
    let owner = fixture
        .state
        .owned_human
        .as_ref()
        .expect("owned gateway")
        .owner
        .clone();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _epoch = owner.try_write_epoch().expect("exclusive write epoch");
        held_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(80));
    });
    held_rx.recv().unwrap();
    let (status, body) = call(
        &human,
        "POST",
        &stop_path(&session),
        &local.a_launcher.bearer,
        Some(&context),
        Some(json!({"version": 1, "operation_id": uuid::Uuid::new_v4()})),
    )
    .await;
    holder.join().unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fixture.events_of_kind(TENANT_A, STOP_EVENT_KIND)?, 1);
    Ok(())
}

/// OPUS-030: a Mode 2 mission carries no human owner, so stopping an
/// ephemeral sandbox takes an administration context holding `stop_session`;
/// pausing or killing a persistent workspace takes `stop_session` in every
/// mode. Another administration capability alone, or a personal
/// `stop_session` on a mission, is refused `403 permission_denied`. This
/// gateway has no AIFM service: an admitted stop reaches `404 not_found`.
#[tokio::test]
async fn opus_030_ownerless_stops_require_stop_session_at_tenant_scope() -> anyhow::Result<()> {
    let fixture = NativeBrokerFixture::with_activated(FollowUp::ExecutionLifecycle)?;
    let local = fixture.local.as_ref().expect("ExecutionLifecycle local");
    // Administration without `stop_session`.
    let settler = local.a_settler.as_ref().expect("settler");
    let operator = &local.a_administrator;
    let stopper = &local.a_unshared_stopper;
    let (admin, personal) = ("administration", "personal");
    let human = crate::api::gateway_router(fixture.state.clone());
    let id = uuid::Uuid::new_v4();
    let sandbox_kill = format!("/api/v1/human/ephemeral-sandboxes/{id}/kill");
    let workspace_pause = format!("/api/v1/human/persistent-workspaces/{id}/pause");
    let workspace_kill = format!("/api/v1/human/persistent-workspaces/{id}/kill");
    let data_workspace_kill = format!("/api/v1/human/data-workspaces/{id}/kill-switch");
    let denied = (StatusCode::FORBIDDEN, "permission_denied");
    let admitted = (StatusCode::NOT_FOUND, "not_found");
    for (name, caller, mode, path, (status, code)) in [
        ("settler", settler, admin, &sandbox_kill, denied),
        ("settler", settler, admin, &workspace_pause, denied),
        ("settler", settler, admin, &workspace_kill, denied),
        ("settler", settler, admin, &data_workspace_kill, denied),
        ("stopper", stopper, personal, &sandbox_kill, denied),
        ("stopper", stopper, personal, &data_workspace_kill, denied),
        ("operator", operator, admin, &sandbox_kill, admitted),
        ("operator", operator, admin, &workspace_kill, admitted),
        ("operator", operator, admin, &data_workspace_kill, admitted),
        ("stopper", stopper, personal, &workspace_kill, admitted),
    ] {
        let context = offered_context(&human, caller, TENANT_A, mode).await;
        let (actual, body) = call(
            &human,
            "POST",
            path,
            &caller.bearer,
            Some(&context),
            Some(json!({})),
        )
        .await;
        assert_eq!(actual, status, "{name} {mode} {path}: {body}");
        assert_eq!(body["error"]["code"], code, "{name} {mode} {path}: {body}");
    }
    // OPUS-030: listing tenant-wide ephemeral sandboxes requires Administration + ReadTenantMetadata.
    let personal_ctx = offered_context(&human, stopper, TENANT_A, personal).await;
    let (personal_status, personal_body) = call(
        &human,
        "GET",
        "/api/v1/human/ephemeral-sandboxes",
        &stopper.bearer,
        Some(&personal_ctx),
        None,
    )
    .await;
    assert_eq!(
        personal_status,
        StatusCode::FORBIDDEN,
        "personal context must not list tenant ephemeral sandboxes: {personal_body}"
    );
    assert_eq!(personal_body["error"]["code"], "permission_denied");

    let admin_ctx = offered_context(&human, operator, TENANT_A, admin).await;
    let (admin_status, admin_body) = call(
        &human,
        "GET",
        "/api/v1/human/ephemeral-sandboxes",
        &operator.bearer,
        Some(&admin_ctx),
        None,
    )
    .await;
    assert_eq!(
        admin_status,
        StatusCode::OK,
        "Administration context with ReadTenantMetadata must list ephemeral sandboxes: {admin_body}"
    );
    Ok(())
}
