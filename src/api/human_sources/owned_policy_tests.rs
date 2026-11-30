//! Nominative operator egress policy administration tests over owned Store15 and Store16.
//! Zero technical runner/viewer credentials or legacy control paths.
use crate::{
    api::{GatewayState, gateway_router},
    audit::{
        AuditCapacityPolicyV1, FreshTenantProfile, Store, WorkloadAuditPolicyV1,
        egress::EgressPolicyReceiptV1,
    },
    control::{
        egress_flow::Source16EgressLimitsV1, egress_policy::EgressPolicyInspectionRequestV1,
    },
    control_fs::Directory,
    egress::{Authority, EgressPolicyV1, EgressTransport, PolicyLimits},
    human_authority::{
        HumanAuthorityClosureV1, HumanConfigurationFileKindV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    identity::{
        ContextModeV1, HumanCapabilityV1, IdentityChangeV1, IdentityMutationV1,
        LegacyControlRoleV1, MembershipV1, PrincipalRefV1,
    },
    operations::{InitialOwnedOperator, initialize_fresh_owned_sqlite_with_profile},
    policy::Policy,
    redaction::Redactor,
    runner::AuditClient,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinHandle};
use tower::ServiceExt;

const REPLACE: &str = "/api/v1/egress/policies/replace";
const REVOKE: &str = "/api/v1/egress/policies/revoke";
const INSPECT: &str = "/api/v1/egress/policies/inspect";
const INTEGRITY: &str = "/api/v1/human/admin/integrity";

struct Server {
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<std::io::Result<()>>>,
}
impl Server {
    async fn close(&mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        let task = self.task.as_mut().unwrap();
        match tokio::time::timeout(Duration::from_secs(30), &mut *task).await {
            Ok(result) => {
                result.unwrap().unwrap();
                self.task.take();
            }
            Err(_) => {
                task.abort();
                let aborted = tokio::time::timeout(Duration::from_secs(30), &mut *task).await;
                if aborted.is_ok() {
                    self.task.take();
                }
                panic!(
                    "policy fixture HTTP cleanup timed out; abort observed={}",
                    aborted.is_ok()
                );
            }
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn resolve_contexts(state: &GatewayState, token: &str, tenant_id: &str) -> (String, String) {
    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/api/v1/human/identity")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = gateway_router(state.clone())
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let body = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .unwrap();
    let identity: crate::identity::HumanIdentityV1 = serde_json::from_slice(&body).unwrap();
    let admin = identity
        .contexts
        .iter()
        .find(|ctx| ctx.tenant_id == tenant_id && ctx.mode == ContextModeV1::Administration)
        .expect("administration context")
        .id
        .clone();
    let personal = identity
        .contexts
        .iter()
        .find(|ctx| ctx.tenant_id == tenant_id && ctx.mode == ContextModeV1::Personal)
        .expect("personal context")
        .id
        .clone();
    (admin, personal)
}

async fn policy_state(
    format: u32,
) -> (
    impl Send,
    GatewayState,
    String,
    String,
    String,
    MembershipV1,
) {
    let mut fixture = Store::owned_control_fixture_for_test(format);
    let operator = fixture.operator_token().to_owned();
    let membership = fixture.operator_a_membership().clone();
    let bundle = fixture.take_startup();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let (admin_context, personal_context) = resolve_contexts(&state, &operator, "A").await;
    (
        fixture,
        state,
        operator,
        admin_context,
        personal_context,
        membership,
    )
}

fn policy_body(state: &GatewayState) -> Value {
    let owned = state.owned_human.as_ref().unwrap();
    let index = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == "A")
        .unwrap();
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    json!({
        "version": 1,
        "expected_scope": {
            "tenant_id": "A",
            "control_namespace_uuid": owned.sources[index].descriptor().durable_namespace_id
        },
        "operation_id": uuid::Uuid::new_v4(),
        "selector": {"kind": "tenant"},
        "expected_revision": 0,
        "expected_epoch": 0,
        "policy": {
            "not_before_ms": now.saturating_sub(60_000),
            "expires_at_ms": now + 600_000,
            "destinations": [{"name": "example.com", "port": 443, "transport": "connect_tcp_opaque"}],
            "max_destinations": 1,
            "max_resolution_ips": 1
        },
        "tenant_ceiling": null
    })
}

async fn policy_call(
    state: &GatewayState,
    method: &str,
    path: &str,
    token: &str,
    context: Option<&str>,
    value: Value,
) -> (u16, Vec<u8>) {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(ctx) = context {
        builder = builder.header("x-aiguard-context", ctx);
    }
    let request = builder
        .body(axum::body::Body::from(serde_json::to_vec(&value).unwrap()))
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(120),
        gateway_router(state.clone()).oneshot(request),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 16_384)
        .await
        .unwrap();
    (status, body.to_vec())
}

async fn policy_drain(state: &GatewayState) {
    let retirement = state.human_retirement().unwrap();
    retirement.retire();
    tokio::time::timeout(Duration::from_secs(30), retirement.drain())
        .await
        .unwrap()
        .unwrap();
}

fn policy_snapshot(state: &GatewayState) -> Vec<Vec<rusqlite::types::Value>> {
    let owned = state.owned_human.as_ref().unwrap();
    let index = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == "A")
        .unwrap();
    let path = owned.sources[index].descriptor().storage_binding.path();
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut all = Vec::new();
    for (table, columns) in [
        ("egress_policy_meta", 5),
        ("egress_policy_revisions", 6),
        ("egress_policy_heads", 6),
        ("egress_policy_operations", 5),
        ("egress_policy_reservations", 4),
        ("audit_time_floors", 2),
    ] {
        all.extend(
            db.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))
                .unwrap()
                .query_map([], |row| {
                    (0..columns)
                        .map(|i| row.get(i))
                        .collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
        );
    }
    all.push(
        db.query_row(
            "SELECT count(*),coalesce(max(seq),0) FROM events",
            [],
            |r| Ok(vec![r.get(0)?, r.get(1)?]),
        )
        .unwrap(),
    );
    all.push(
        db.query_row("SELECT bytes FROM quota WHERE id=1", [], |r| {
            Ok(vec![r.get(0)?])
        })
        .unwrap(),
    );
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_policy_replace_reaches_real_e1_after_nominative_identity() {
    let mut fixture = Store::owned_control_fixture_for_test(15);
    let operator = fixture.operator_token().to_owned();
    let bundle = fixture.take_startup();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let owned = state.owned_human.as_ref().unwrap();
    let index = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == "A")
        .unwrap();
    let source = &owned.sources[index];
    let (namespace, _) = {
        let epoch = owned.owner.try_read_epoch().unwrap();
        state.tenants[index]
            .store
            .sqlite()
            .unwrap()
            .assert_owned_egress_format_for_test(&epoch, source, 15)
    };
    let database = source.descriptor().storage_binding.path();

    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let policy = EgressPolicyV1::new(
        1,
        at.saturating_sub(60_000),
        at.checked_add(600_000).unwrap(),
        &[Authority::new("example.com", 443, EgressTransport::ConnectTcpOpaque).unwrap()],
        PolicyLimits::new(1, 1).unwrap(),
    )
    .unwrap();
    let operation_id = uuid::Uuid::new_v4();
    let body = serde_json::to_vec(&json!({
        "version": 1,
        "expected_scope": {"tenant_id": "A", "control_namespace_uuid": namespace.as_str()},
        "operation_id": operation_id,
        "selector": {"kind": "tenant"},
        "expected_revision": 0,
        "expected_epoch": 0,
        "policy": {
            "not_before_ms": policy.not_before_ms(),
            "expires_at_ms": policy.expires_at_ms(),
            "destinations": [{"name": "example.com", "port": 443, "transport": "connect_tcp_opaque"}],
            "max_destinations": 1,
            "max_resolution_ips": 1
        },
        "tenant_ceiling": null
    }))
    .unwrap();
    assert!(body.len() <= 65_536);

    let retirement = state.human_retirement().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        axum::serve(listener, gateway_router(state))
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
    });
    let mut server = Server {
        stop: Some(stop),
        task: Some(task),
    };
    let sdk = AuditClient::new(&origin, &operator).unwrap();
    let identity = sdk.human_identity().await.unwrap();
    let context_id = AuditClient::select_admin_context(
        &identity,
        Some("A"),
        None,
        &[HumanCapabilityV1::ApproveEgress],
    )
    .unwrap()
    .id
    .clone();
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let mut response = http
        .post(format!("{origin}{REPLACE}"))
        .bearer_auth(&operator)
        .header("x-aiguard-context", &context_id)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.unwrap() {
        assert!(chunk.len() <= 4096 - bytes.len());
        bytes.extend_from_slice(&chunk);
    }
    drop(sdk);
    server.close().await;
    retirement.retire();
    tokio::time::timeout(Duration::from_secs(30), retirement.drain())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(status, 200);
    let receipt: EgressPolicyReceiptV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(receipt.canonical_bytes().unwrap(), bytes);
    let value = serde_json::to_value(&receipt).unwrap();
    assert_eq!(value["operation_id"], operation_id.to_string());
    assert_eq!(value["event_id"], operation_id.to_string());
    assert_eq!(value["action"], "replace");
    assert_eq!(value["selector"], json!({"kind": "tenant"}));
    assert_eq!(value["revision"], 1);
    assert_eq!(value["before_epoch"], 0);
    assert_eq!(value["after_epoch"], 1);
    assert_eq!(value["state"], "active");
    assert_eq!(value["policy_digest"], hex::encode(policy.digest()));

    let db =
        rusqlite::Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let (canonical, sequence, hash, kind, actor_kind): (String, i64, String, String, String) = db
        .query_row(
            "SELECT o.receipt_json,e.seq,e.hash,e.kind,json_extract(e.payload,'$.data.actor.kind') \
             FROM egress_policy_operations o JOIN events e ON e.seq=o.event_seq WHERE o.operation_id=?1",
            [operation_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .unwrap();
    assert_eq!(canonical.as_bytes(), bytes);
    assert_eq!(value["event_seq"], sequence);
    assert_eq!(value["event_hash"], hash);
    assert_eq!(kind, "control.egress_policy.replaced");
    assert_eq!(actor_kind, "nominative_operator");
    let held: (i64, i64) = db
        .query_row(
            "SELECT events,bytes FROM egress_policy_reservations WHERE scope_kind='tenant' AND scope_id=''",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(held, (1, 98_304));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_scope_conflicts_before_fresh_and_replayed_policy_with_no_neighbor_sql() {
    let (_fixture, state, operator, admin_ctx, _, _) = policy_state(15).await;
    let b = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == "B")
        .unwrap();
    let neighbor =
        crate::audit::read_test_observer::observe(state.tenants[b].store.sqlite().unwrap());
    let request = policy_body(&state);
    for replay in [false, true] {
        if replay {
            assert_eq!(
                policy_call(
                    &state,
                    "POST",
                    REPLACE,
                    &operator,
                    Some(&admin_ctx),
                    request.clone()
                )
                .await
                .0,
                200
            );
        }
        let before = policy_snapshot(&state);
        for (field, value) in [
            ("tenant_id", json!("B")),
            ("control_namespace_uuid", json!(uuid::Uuid::new_v4())),
        ] {
            let mut wrong = request.clone();
            wrong["expected_scope"][field] = value;
            let (status, body) =
                policy_call(&state, "POST", REPLACE, &operator, Some(&admin_ctx), wrong).await;
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
                "egress_policy_scope_conflict"
            );
            assert_eq!(policy_snapshot(&state), before);
            assert!(neighbor.try_recv().is_err());
        }
    }
    policy_drain(&state).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_scope_survives_real_gateway_namespace_replacement() {
    let (_old, old, _, _, _, _) = policy_state(15).await;
    let request = policy_body(&old);
    let (_new, new, new_operator, new_admin_ctx, _, _) = policy_state(15).await;
    assert_ne!(
        policy_body(&new)["expected_scope"],
        request["expected_scope"]
    );
    let before = policy_snapshot(&new);
    assert_eq!(
        policy_call(
            &new,
            "POST",
            REPLACE,
            &new_operator,
            Some(&new_admin_ctx),
            request
        )
        .await
        .0,
        409
    );
    assert_eq!(policy_snapshot(&new), before);
    policy_drain(&old).await;
    policy_drain(&new).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_scope_body_and_method_failures_keep_existing_boundaries() {
    let (_fixture, state, operator, admin_ctx, personal_ctx, _) = policy_state(15).await;
    let original = policy_body(&state);
    let before = policy_snapshot(&state);
    for (token, ctx, status) in [
        ("synthetic-A-runner", Some(admin_ctx.as_str()), 401),
        ("synthetic-A-viewer", Some(admin_ctx.as_str()), 401),
        ("synthetic-unknown-control", Some(admin_ctx.as_str()), 401),
        (operator.as_str(), Some(personal_ctx.as_str()), 403),
        (operator.as_str(), None, 403),
    ] {
        assert_eq!(
            policy_call(&state, "POST", REPLACE, token, ctx, original.clone())
                .await
                .0,
            status
        );
        assert_eq!(policy_snapshot(&state), before);
    }
    for scope in [None, Some(json!(null)), Some(json!({"tenant_id": "A"}))] {
        let mut request = original.clone();
        match scope {
            Some(scope) => request["expected_scope"] = scope,
            None => {
                request.as_object_mut().unwrap().remove("expected_scope");
            }
        }
        assert_eq!(
            policy_call(
                &state,
                "POST",
                REPLACE,
                &operator,
                Some(&admin_ctx),
                request
            )
            .await
            .0,
            400
        );
        assert_eq!(policy_snapshot(&state), before);
    }
    for (method, path) in [
        ("POST", "/control/api/v1/egress/policies/replace"),
        ("GET", "/control/api/v1/control/protocol"),
        ("HEAD", REPLACE),
        ("GET", REPLACE),
        ("POST", "/api/v1/egress/policies/unknown"),
    ] {
        assert!(matches!(
            policy_call(
                &state,
                method,
                path,
                &operator,
                Some(&admin_ctx),
                original.clone()
            )
            .await
            .0,
            404 | 405 | 503
        ));
        assert_eq!(policy_snapshot(&state), before);
    }
    policy_drain(&state).await;

    let (_fixture, state, operator, admin_ctx, _, _) = policy_state(14).await;
    let (status, body) = policy_call(
        &state,
        "POST",
        REPLACE,
        &operator,
        Some(&admin_ctx),
        policy_body(&state),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
        "egress_policy_migration_required"
    );
    policy_drain(&state).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_role_format_and_declared_size_refuse_before_body_polling() {
    for (format, use_operator, use_personal, length, expected_status) in [
        (15, true, true, None, 403),
        (15, false, false, None, 401),
        (14, true, false, None, 409),
        (15, true, false, Some("65537"), 413),
    ] {
        let (_fixture, state, operator, admin_ctx, personal_ctx, _) = policy_state(format).await;
        let b = state
            .tenants
            .iter()
            .position(|t| t.tenant_id == "B")
            .unwrap();
        let neighbor =
            crate::audit::read_test_observer::observe(state.tenants[b].store.sqlite().unwrap());
        let polls = Arc::new(AtomicUsize::new(0));
        let observed = polls.clone();
        let body = axum::body::Body::from_stream(futures_util::stream::poll_fn(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Some(Err::<axum::body::Bytes, _>(std::io::Error::other(
                "synthetic body must remain unpolled",
            ))))
        }));
        let token = if use_operator {
            operator.as_str()
        } else {
            "synthetic-unknown-control"
        };
        let context = if use_personal {
            personal_ctx.as_str()
        } else {
            admin_ctx.as_str()
        };
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(REPLACE)
            .header("authorization", format!("Bearer {token}"))
            .header("x-aiguard-context", context)
            .header("content-type", "application/json");
        if let Some(length) = length {
            request = request.header("content-length", length);
        }
        let response = tokio::time::timeout(
            Duration::from_secs(120),
            gateway_router(state.clone()).oneshot(request.body(body).unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status().as_u16(), expected_status);
        assert_eq!(
            polls.load(Ordering::SeqCst),
            0,
            "rejected admission polled the request body"
        );
        assert!(neighbor.try_recv().is_err());
        policy_drain(&state).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_read_gate_refuses_policy_write_until_the_same_guard_is_released() {
    let (_fixture, state, operator, admin_ctx, _, _) = policy_state(15).await;
    let owned = state.owned_human.as_ref().unwrap();
    let a = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == "A")
        .unwrap();
    let b = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == "B")
        .unwrap();
    let neighbor =
        crate::audit::read_test_observer::observe(state.tenants[b].store.sqlite().unwrap());
    let request = policy_body(&state);
    let before = policy_snapshot(&state);
    let retained = owned.owner.try_read_epoch().unwrap();
    retained.validate_source(&owned.sources[a]).unwrap();
    assert!(matches!(
        owned.owner.try_write_epoch(),
        Err(crate::human_authority::HumanAuthorityFailure::GateBusy)
    ));
    let (status, body) = policy_call(
        &state,
        "POST",
        REPLACE,
        &operator,
        Some(&admin_ctx),
        request.clone(),
    )
    .await;
    assert_eq!(status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
        "egress_policy_busy"
    );
    assert_eq!(policy_snapshot(&state), before);
    assert!(neighbor.try_recv().is_err());
    assert!(matches!(
        owned.owner.try_write_epoch(),
        Err(crate::human_authority::HumanAuthorityFailure::GateBusy)
    ));
    drop(retained);
    assert_eq!(
        policy_call(
            &state,
            "POST",
            REPLACE,
            &operator,
            Some(&admin_ctx),
            request
        )
        .await
        .0,
        200
    );
    policy_drain(&state).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_operator_membership_cannot_mutate_egress_policy() {
    let (_fixture, state, operator, admin_ctx, _, mut membership) = policy_state(15).await;
    let owned = state.owned_human.as_ref().unwrap();
    let a = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == "A")
        .unwrap();
    membership
        .capabilities
        .remove(&HumanCapabilityV1::ApproveEgress);
    let expected_revision = membership.revision;
    membership.revision += 1;
    {
        let epoch = owned.owner.try_write_epoch().unwrap();
        let store = state.tenants[a].store.sqlite().unwrap();
        store
            .mutate_identity_scoped(
                &epoch,
                &owned.sources[a],
                &IdentityMutationV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    actor: PrincipalRefV1::LegacyControl {
                        credential_id: "synthetic-revoke-approve-egress".into(),
                        role: LegacyControlRoleV1::Runner,
                    },
                    change: IdentityChangeV1::Membership {
                        expected_revision,
                        membership,
                    },
                },
            )
            .unwrap();
        let access = crate::audit::HumanSourceAccess::write(&epoch, &owned.sources[a]).unwrap();
        let next = store.modern_discovery_generation(&access).unwrap();
        owned.discovery_generations[a].store(Arc::new(next));
    }
    let before = policy_snapshot(&state);
    // Old context is now revoked (403) because authorization_revision advanced.
    assert_eq!(
        policy_call(
            &state,
            "POST",
            REPLACE,
            &operator,
            Some(&admin_ctx),
            policy_body(&state)
        )
        .await
        .0,
        403
    );
    assert_eq!(policy_snapshot(&state), before);
    // Fresh admin context still lacks ApproveEgress -> 403 for replace (even with
    // bad Content-Type or oversized Content-Length, strictly before body polling!),
    // 200 for inspect (ReadTenantMetadata).
    let (fresh_admin, _) = resolve_contexts(&state, &operator, "A").await;
    let before = policy_snapshot(&state);
    let (status, body) = policy_call(
        &state,
        "POST",
        REPLACE,
        &operator,
        Some(&fresh_admin),
        policy_body(&state),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
        "egress_policy_forbidden"
    );
    // Unauthenticated with bad Content-Type & oversized Content-Length gets 401
    // (never 400/413), and admin without ApproveEgress with bad Content-Type &
    // oversized Content-Length gets 403 (never 400/413), both with zero body polls.
    for (token, ctx, expected_status, expected_code) in [
        (None, None, 401_u16, "egress_policy_unauthenticated"),
        (
            Some(operator.as_str()),
            Some(fresh_admin.as_str()),
            403_u16,
            "egress_policy_forbidden",
        ),
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let observed = polls.clone();
        let stream = axum::body::Body::from_stream(futures_util::stream::poll_fn(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Some(Err::<axum::body::Bytes, _>(std::io::Error::other(
                "rejected request must not poll body",
            ))))
        }));
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri(REPLACE)
            .header("content-type", "text/plain")
            .header("content-length", "65537");
        if let Some(tok) = token {
            req = req.header("authorization", format!("Bearer {tok}"));
        }
        if let Some(ctx_id) = ctx {
            req = req.header("x-aiguard-context", ctx_id);
        }
        let resp = gateway_router(state.clone())
            .oneshot(req.body(stream).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), expected_status);
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        let err_body: Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(err_body["error"]["code"], expected_code);
    }
    assert_eq!(policy_snapshot(&state), before);
    let (status, _) = policy_call(
        &state,
        "POST",
        INSPECT,
        &operator,
        Some(&fresh_admin),
        json!({"version": 1, "selector": {"kind": "tenant"}}),
    )
    .await;
    assert_eq!(status, 200);
    policy_drain(&state).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_store16_owned_gateway_serves_nominative_integrity_and_egress_policy() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let root = temp.path().join("store16-tenant");
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 4,
        max_retained_flows: 16,
    };
    let mut capabilities: std::collections::BTreeSet<_> =
        HumanCapabilityV1::DEFAULT_INITIAL_OPERATOR.into();
    capabilities.insert(HumanCapabilityV1::ApproveEgress);
    let installation = initialize_fresh_owned_sqlite_with_profile(
        &root,
        "A",
        10_000,
        FreshTenantProfile::Store16(limits),
        Some(InitialOwnedOperator {
            name: "Store16 Operator",
            organization: "store16-org",
            capabilities,
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .unwrap();

    // Zero legacy technical credential files created.
    for absent in ["runner.token", "viewer.token", "technical-credentials.json"] {
        assert!(!root.join(absent).exists(), "{absent} must not exist");
    }
    let operator_files = installation.initial_operator.as_ref().unwrap();
    let operator = std::fs::read_to_string(&operator_files.credential_file)
        .unwrap()
        .trim()
        .to_owned();

    let open_store16_gateway = || -> GatewayState {
        let manifest_dir =
            Directory::open_existing(installation.manifest.parent().unwrap()).unwrap();
        let registry_dir =
            Directory::open_existing(installation.registry.parent().unwrap()).unwrap();
        let manifest_name = installation.manifest.file_name().unwrap().to_str().unwrap();
        let registry_name = installation.registry.file_name().unwrap().to_str().unwrap();
        let manifest = manifest_dir
            .read_private_file(manifest_name, 65_536)
            .unwrap();
        let registry = registry_dir
            .read_private_file(registry_name, 65_536)
            .unwrap();
        let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest.bytes()).unwrap();
        assert_eq!(closure.sources.len(), 1);
        assert_eq!(closure.sources[0].required_format, 16);
        let source_id = closure.sources[0].source_id;
        let configuration = HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            vec![(HumanConfigurationFileKindV1::ControlConfiguration, registry)],
        )
        .unwrap();
        let capacity = AuditCapacityPolicyV1::resolved(10_000);
        let request = HumanOwnedStartupRequest {
            manifest,
            configuration,
            sources: BTreeMap::from([(
                source_id,
                HumanOwnedSourceOptions::TenantStore {
                    redactor: Redactor::new(vec![]),
                    max_events: 10_000,
                    workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                    capacity,
                    retention: Default::default(),
                },
            )]),
        };
        let bundle = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
            request,
            &BTreeMap::from([(source_id, limits)]),
        )
        .unwrap();
        GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap()
    };

    // First incarnation: integrity + inspect + replace + inspect + revoke + integrity.
    let state = open_store16_gateway();
    let (admin_ctx, personal_ctx) = resolve_contexts(&state, &operator, "A").await;

    // Personal context refused on admin integrity.
    let resp = gateway_router(state.clone())
        .oneshot(
            axum::http::Request::get(INTEGRITY)
                .header("authorization", format!("Bearer {operator}"))
                .header("x-aiguard-context", &personal_ctx)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);

    // Admin context reads Store16 integrity and records a durable read audit.
    let resp = gateway_router(state.clone())
        .oneshot(
            axum::http::Request::get(INTEGRITY)
                .header("authorization", format!("Bearer {operator}"))
                .header("x-aiguard-context", &admin_ctx)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let integrity: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 16_384)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(integrity["tenant_id"], "A");
    assert_eq!(integrity["valid"], true);
    let receipt = &integrity["read_receipt"];
    let audit_event_id = receipt["audit_event_id"].as_str().unwrap();
    let request_id = receipt["request_id"].as_str().unwrap();
    let received_at = receipt["received_at"].as_str().unwrap();
    let store16_db = rusqlite::Connection::open_with_flags(
        root.join("events.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let (seq, db_received_at, payload): (i64, String, String) = store16_db
        .query_row(
            "SELECT seq,received_at,payload FROM events WHERE kind='control.identity.access' AND id=?1",
            [audit_event_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let audit: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(integrity["event_count"], seq);
    assert_eq!(db_received_at, received_at);
    assert_eq!(audit["data"]["action"], "integrity");
    assert_eq!(audit["data"]["mode"], "administration");
    assert_eq!(audit["data"]["request_id"], request_id);
    assert_eq!(audit["data"]["result_count"], 1);
    drop(store16_db);

    // Legacy viewer integrity routes are closed.
    for closed in ["/api/integrity", "/api/v1/integrity"] {
        let resp = gateway_router(state.clone())
            .oneshot(
                axum::http::Request::get(closed)
                    .header("authorization", format!("Bearer {operator}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(resp.status().as_u16(), 404 | 503));
    }

    // Egress policy inspect on Store16 reports schema_version == 16 and absent head.
    let (status, body) = policy_call(
        &state,
        "POST",
        INSPECT,
        &operator,
        Some(&admin_ctx),
        json!({"version": 1, "selector": {"kind": "tenant"}}),
    )
    .await;
    assert_eq!(status, 200);
    let observed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(observed["schema_version"], 16);
    assert_eq!(observed["head"]["presence"], "absent");

    // Egress policy replace on Store16 succeeds with nominative operator.
    let replace_body = policy_body(&state);
    let (status, body) = policy_call(
        &state,
        "POST",
        REPLACE,
        &operator,
        Some(&admin_ctx),
        replace_body.clone(),
    )
    .await;
    assert_eq!(status, 200);
    let receipt: EgressPolicyReceiptV1 = serde_json::from_slice(&body).unwrap();
    assert_eq!(receipt.revision(), 1);
    assert_eq!(receipt.after_epoch(), 1);

    // Inspect reflects active head, then revoke transitions to revoke_requested.
    let (status, body) = policy_call(
        &state,
        "POST",
        INSPECT,
        &operator,
        Some(&admin_ctx),
        json!({"version": 1, "selector": {"kind": "tenant"}}),
    )
    .await;
    assert_eq!(status, 200);
    let observed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(observed["head"]["revision"], 1);
    assert_eq!(observed["head"]["state"], "active");

    let revoke_body = json!({
        "version": 1,
        "expected_scope": replace_body["expected_scope"],
        "operation_id": uuid::Uuid::new_v4(),
        "selector": {"kind": "tenant"},
        "expected_revision": 1,
        "expected_epoch": 1
    });
    let (status, body) = policy_call(
        &state,
        "POST",
        REVOKE,
        &operator,
        Some(&admin_ctx),
        revoke_body,
    )
    .await;
    assert_eq!(status, 200);
    let revoked: EgressPolicyReceiptV1 = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoked.after_epoch(), 2);

    let inspect_req = EgressPolicyInspectionRequestV1::new(
        crate::control::egress_policy::EgressPolicySelectorV1::Tenant,
    )
    .unwrap();
    policy_drain(&state).await;
    drop(state);

    // Second incarnation: reopen the exact same Store16 cold and verify continuity!
    let reopened = open_store16_gateway();
    let (reopened_admin_ctx, _) = resolve_contexts(&reopened, &operator, "A").await;
    let (status, body) = policy_call(
        &reopened,
        "POST",
        INSPECT,
        &operator,
        Some(&reopened_admin_ctx),
        serde_json::to_value(&inspect_req).unwrap(),
    )
    .await;
    assert_eq!(status, 200);
    let after_restart: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(after_restart["schema_version"], 16);
    assert_eq!(after_restart["head"]["revision"], 1);
    assert_eq!(after_restart["head"]["epoch"], 2);
    assert_eq!(after_restart["head"]["state"], "revoke_requested");

    let resp = gateway_router(reopened.clone())
        .oneshot(
            axum::http::Request::get(INTEGRITY)
                .header("authorization", format!("Bearer {operator}"))
                .header("x-aiguard-context", &reopened_admin_ctx)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let integrity: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 16_384)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(integrity["valid"], true);
    policy_drain(&reopened).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_store16_tampered_e2_table_or_event_refuses_checked_transaction() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    for inject_event in [false, true] {
        let temp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = temp.path().join("store16-tamper");
        let limits = Source16EgressLimitsV1 {
            max_open_flows: 4,
            max_retained_flows: 16,
        };
        let mut capabilities: std::collections::BTreeSet<_> =
            HumanCapabilityV1::DEFAULT_INITIAL_OPERATOR.into();
        capabilities.insert(HumanCapabilityV1::ApproveEgress);
        let installation = initialize_fresh_owned_sqlite_with_profile(
            &root,
            "A",
            10_000,
            FreshTenantProfile::Store16(limits),
            Some(InitialOwnedOperator {
                name: "Store16 Operator",
                organization: "store16-org",
                capabilities,
            }),
            |registry, _rev| Ok(registry.digest().to_owned()),
        )
        .unwrap();
        let operator = std::fs::read_to_string(
            &installation
                .initial_operator
                .as_ref()
                .unwrap()
                .credential_file,
        )
        .unwrap()
        .trim()
        .to_owned();
        let manifest_dir =
            Directory::open_existing(installation.manifest.parent().unwrap()).unwrap();
        let registry_dir =
            Directory::open_existing(installation.registry.parent().unwrap()).unwrap();
        let manifest = manifest_dir
            .read_private_file(
                installation.manifest.file_name().unwrap().to_str().unwrap(),
                65_536,
            )
            .unwrap();
        let registry = registry_dir
            .read_private_file(
                installation.registry.file_name().unwrap().to_str().unwrap(),
                65_536,
            )
            .unwrap();
        let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest.bytes()).unwrap();
        let source_id = closure.sources[0].source_id;
        let configuration = HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            vec![(HumanConfigurationFileKindV1::ControlConfiguration, registry)],
        )
        .unwrap();
        let capacity = AuditCapacityPolicyV1::resolved(10_000);
        let request = HumanOwnedStartupRequest {
            manifest,
            configuration,
            sources: BTreeMap::from([(
                source_id,
                HumanOwnedSourceOptions::TenantStore {
                    redactor: Redactor::new(vec![]),
                    max_events: 10_000,
                    workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                    capacity,
                    retention: Default::default(),
                },
            )]),
        };
        let bundle = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
            request,
            &BTreeMap::from([(source_id, limits)]),
        )
        .unwrap();
        let state = GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap();
        let (admin_ctx, _) = resolve_contexts(&state, &operator, "A").await;

        // Positive control before external tamper.
        let resp = gateway_router(state.clone())
            .oneshot(
                axum::http::Request::get(INTEGRITY)
                    .header("authorization", format!("Bearer {operator}"))
                    .header("x-aiguard-context", &admin_ctx)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);

        // External SQLite connection tampers with the live Store16 so data_version advances.
        let mut ext = rusqlite::Connection::open_with_flags(
            root.join("events.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        let tx = ext.transaction().unwrap();
        if !inject_event {
            // Case A: inject an unbacked row into one of the 9 non-meta E2 projection tables.
            tx.execute(
                "INSERT INTO egress_native_clock_floors(
                    source_id,broker_id,incarnation_id,worker_id,attempt_id,arm_id,
                    boot_id,method,continuous_ns,event_seq
                 ) SELECT 's','b','i','w','a','r','boot','monotonic','1',MAX(seq) FROM events",
                [],
            )
            .unwrap();
        } else {
            // Case B: append a hash-chained post-genesis E2 event with valid floor and quota.
            let (prev_seq, prev_hash, prev_floor): (i64, String, String) = tx
                .query_row(
                    "SELECT e.seq,e.hash,f.max_received_at
                     FROM events e JOIN audit_time_floors f ON f.event_seq=e.seq
                     ORDER BY e.seq DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            let next_seq = prev_seq + 1;
            let mut event = crate::model::Event::new("control.egress_context.refused");
            event.timestamp = prev_floor.clone();
            let payload = serde_json::to_string(&event).unwrap();
            let mut hasher = Sha256::new();
            hasher.update(b"agentsandbox:audit:v1\0");
            hasher.update(next_seq.to_be_bytes());
            for part in [prev_floor.as_str(), prev_hash.as_str(), payload.as_str()] {
                hasher.update(part.as_bytes());
                hasher.update([0]);
            }
            let hash = hex::encode(hasher.finalize());
            tx.execute(
                "INSERT INTO events(seq,received_at,prev_hash,hash,payload,id,kind,agent_id,sandbox_id,project_id,decision)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,NULL,NULL,NULL)",
                rusqlite::params![
                    next_seq,
                    prev_floor,
                    prev_hash,
                    hash,
                    payload,
                    event.id,
                    event.kind
                ],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO audit_time_floors(event_seq,max_received_at) VALUES(?1,?2)",
                rusqlite::params![next_seq, prev_floor],
            )
            .unwrap();
            tx.execute(
                "UPDATE quota SET bytes=bytes+?1 WHERE id=1",
                [payload.len() as i64],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        drop(ext);

        // Next checked Store16 transaction must fail closed (503) and latch the store unhealthy.
        let resp = gateway_router(state.clone())
            .oneshot(
                axum::http::Request::get(INTEGRITY)
                    .header("authorization", format!("Bearer {operator}"))
                    .header("x-aiguard-context", &admin_ctx)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            503,
            "tampered Store16 (inject_event={inject_event}) must refuse checked reads"
        );
        assert!(
            !state.tenants[0].store.sqlite().unwrap().healthy(),
            "tampered Store16 (inject_event={inject_event}) must latch unhealthy"
        );
        let (status, _) = policy_call(
            &state,
            "POST",
            INSPECT,
            &operator,
            Some(&admin_ctx),
            json!({"version": 1, "selector": {"kind": "tenant"}}),
        )
        .await;
        assert_eq!(status, 503);
        policy_drain(&state).await;
    }
}
