use super::*;
use crate::human_authority::native_fixture::NativeFixture;
use tower::ServiceExt;

pub(crate) fn fixture() -> (NativeFixture, GatewayState) {
    let fixture = NativeFixture::new_owned();
    let state = state_from_fixture(&fixture);
    (fixture, state)
}

#[tokio::test]
async fn identity_announces_actual_owned_read_profiles_and_omits_them_on_legacy() {
    let (_owned_files, owned) = fixture();
    let (status, body) = get(&gateway_router(owned), "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["read_profiles"],
        json!({
            "broker_registry":"human_broker_registry_owned_v1",
            "worker_registry":"human_worker_registry_owned_v1"
        })
    );
    let (_legacy_files, legacy, token) = crate::api::read_execution_tests::local_identity_state();
    let response = gateway_router(legacy)
        .oneshot(
            axum::http::Request::get("/api/v1/human/identity")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 262_144)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(body.get("read_profiles").is_none());
}

#[tokio::test]
async fn delegated_grant_private_post_requires_an_owned_gateway() {
    let (_files, legacy, _token) = crate::api::read_execution_tests::local_identity_state();
    let response = gateway_router(legacy)
        .oneshot(
            axum::http::Request::post(HUMAN_OWNED_GRANT_CHANGE_PATH)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "operation_id": "915e4e07-26a2-4d71-a45f-3b602a8dcf93",
                        "resource": {"kind": "session", "resource_id": "existing-session"},
                        "expected_revision": "7",
                        "shares": [],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let error: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(error["error"]["code"], "identity_unavailable");
}

fn state_from_fixture(fixture: &NativeFixture) -> GatewayState {
    let bundle = fixture.owned_startup();
    GatewayState::for_owned_human_sources(bundle, Policy::default(), None, Redactor::new(vec![]))
        .unwrap()
}

#[tokio::test]
async fn same_incarnation_identity_or_workload_change_requires_rebuild_without_neighbor_sql() {
    for workload_change in [false, true] {
        let (_fixture, state) = fixture();
        let owned = state.owned_human.as_ref().unwrap();
        let observed_a =
            crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
        let incarnation = owned.owner.incarnation();
        let source = &owned.sources[1];
        let epoch = owned.owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, source).unwrap();
        let store = &state.tenants[1].store;
        if workload_change {
            store
                .sqlite()
                .unwrap()
                .issue_workload_binding_scoped(
                    &access,
                    &crate::workload::WorkloadBindingIssueV1 {
                        version: 1,
                        operation_id: uuid::Uuid::new_v4().to_string(),
                        credential_id: uuid::Uuid::new_v4().to_string(),
                        expected_revision: 0,
                        subject: crate::workload::WorkloadSubjectV1::Broker {
                            broker_id: uuid::Uuid::new_v4().to_string(),
                            incarnation_id: uuid::Uuid::new_v4().to_string(),
                        },
                        sha256_digest: "73".repeat(32),
                        expires_at: (chrono::Utc::now() + chrono::Duration::minutes(5))
                            .to_rfc3339(),
                    },
                )
                .unwrap();
        } else {
            let digest = NativeFixture::bearer_digest("B");
            let mut binding = store
                .sqlite()
                .unwrap()
                .local_credential_binding_scoped(&access, &digest)
                .unwrap()
                .unwrap();
            binding.revision += 1;
            store
                .sqlite()
                .unwrap()
                .mutate_identity_scoped(
                    &epoch,
                    source,
                    &IdentityMutationV1 {
                        version: 1,
                        operation_id: uuid::Uuid::new_v4().to_string(),
                        actor: PrincipalRefV1::trusted_control(
                            owned.owner.closure().installation_id,
                            crate::identity::TrustedControlComponentV1::Installer,
                        ),
                        change: IdentityChangeV1::Credential {
                            expected_revision: 1,
                            binding,
                        },
                    },
                )
                .unwrap();
        }
        drop(epoch);
        assert_eq!(owned.owner.incarnation(), incarnation);
        let (status, body) = get(
            &gateway_router(state.clone()),
            "/api/v1/human/identity",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "identity_unavailable");
        assert_eq!(owned.coverage.load(Ordering::Acquire), REBUILD_REQUIRED);
        assert!(
            owned.owner.admission_available(),
            "projection-generation mismatch must not invent global source invalidation"
        );
        assert!(observed_a.try_recv().is_err());
    }
}

#[tokio::test]
async fn real_exhausted_owned_profile_budget_preserves_429_without_publishing_contexts() {
    let fixture = NativeFixture::new_owned();
    let mut request = fixture.owned_request();
    for options in request.sources.values_mut() {
        if let crate::human_authority::startup::HumanOwnedSourceOptions::TenantStore {
            capacity,
            ..
        } = options
        {
            capacity.human_tenant.events = 4;
            capacity.human_principal.events = 2;
        }
    }
    let bundle =
        crate::human_authority::startup::HumanOwnedStartupBundle::open_native_sqlite(request)
            .unwrap();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let owned = state.owned_human.as_ref().unwrap();
    let observed_a =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let source = &owned.sources[1];
    let epoch = owned.owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, source).unwrap();
    for _ in 0..2 {
        state.tenants[1]
            .store
            .sqlite()
            .unwrap()
            .modern_human_profile(&access, fixture.principal(), &Redactor::new(vec![]))
            .unwrap();
    }
    let error = state.tenants[1]
        .store
        .sqlite()
        .unwrap()
        .modern_human_profile(&access, fixture.principal(), &Redactor::new(vec![]))
        .err()
        .unwrap();
    assert_eq!(
        error.downcast_ref::<crate::audit::AuditCapacityFailureV1>(),
        Some(&crate::audit::AuditCapacityFailureV1::HumanReadBudgetExhausted)
    );
    drop(epoch);
    let (status, body) = get(
        &gateway_router(state.clone()),
        "/api/v1/human/identity",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"]["code"], "audit_read_budget_exhausted");
    assert_eq!(body["error"]["retry_action"], "contact_operator");
    assert!(body.get("contexts").is_none());
    assert!(observed_a.try_recv().is_err());
}

#[tokio::test]
async fn retained_read_gate_a_does_not_require_global_write_for_b() {
    let (_fixture, state) = fixture();
    let owned = state.owned_human.as_ref().unwrap();
    let epoch = owned.owner.try_read_epoch().unwrap();
    epoch.validate_source(&owned.sources[0]).unwrap();
    assert!(matches!(
        owned.owner.try_write_epoch(),
        Err(crate::human_authority::HumanAuthorityFailure::GateBusy)
    ));
    // This is a concurrency oracle, not a latency test. Keep the real read
    // guard across B requests; the production two-second authority deadline
    // remains unchanged and need not stay valid across several requests.
    require_b_identity_resources(&state).await;
    assert!(matches!(
        owned.owner.try_write_epoch(),
        Err(crate::human_authority::HumanAuthorityFailure::GateBusy)
    ));
    drop(epoch);
    drop(owned.owner.try_write_epoch().unwrap());
}

#[tokio::test]
async fn real_shared_write_gate_refusal_is_separate_from_neighbor_sqlite_availability() {
    let (_fixture, state) = fixture();
    let owned = state.owned_human.as_ref().unwrap();
    let epoch = owned.owner.try_write_epoch().unwrap();
    assert_eq!(
        get(
            &gateway_router(state.clone()),
            "/api/v1/human/identity",
            None
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(epoch);
    require_b_identity_resources(&state).await;
}

#[tokio::test]
async fn modern_on_bound_error_is_preserved_after_real_cleanup() {
    let (_fixture, state) = fixture();
    let server = crate::gateway_server::GatewayServer::new_owned(
        state.control_recovery_retirement(),
        state.human_retirement().unwrap(),
    )
    .unwrap();
    let result = server
        .serve(
            (
                "127.0.0.1:0".parse().unwrap(),
                gateway_router(state.clone()),
            ),
            None,
            futures_util::future::pending(),
            |_, _| anyhow::bail!("synthetic on_bound failure"),
        )
        .await;
    assert!(format!("{:#}", result.unwrap_err()).contains("synthetic on_bound failure"));
    assert!(state.owned_human.as_ref().unwrap().admit().is_err());
}

#[tokio::test]
async fn historical_revoked_neighbor_collision_refuses_even_while_a_sqlite_is_busy() {
    let fixture = NativeFixture::new_owned();
    fixture.mutate_identity(
        "A",
        IdentityChangeV1::Credential {
            expected_revision: 0,
            binding: LocalCredentialV1 {
                version: 1,
                credential_id: uuid::Uuid::new_v4().to_string(),
                principal: fixture.principal().clone(),
                sha256_digest: hex::encode(NativeFixture::bearer_digest("B")),
                revision: 1,
                active: false,
                expires_at: None,
            },
        },
    );
    let state = state_from_fixture(&fixture);
    let observed_a =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let observed_b =
        crate::audit::read_test_observer::observe(state.tenants[1].store.sqlite().unwrap());
    let a = rusqlite::Connection::open(
        state.owned_human.as_ref().unwrap().sources[0]
            .descriptor()
            .storage_binding
            .path(),
    )
    .unwrap();
    a.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        get(&gateway_router(state), "/api/v1/human/identity", None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(!a.is_autocommit());
    assert!(observed_a.try_recv().is_err());
    assert!(observed_b.try_recv().is_err());
    a.execute_batch("ROLLBACK").unwrap();
}

#[tokio::test]
async fn real_revoked_and_expired_own_credentials_remain_authentication_refusals() {
    for expired in [false, true] {
        let fixture = NativeFixture::new_owned();
        let mut binding = fixture.local_credential("B");
        binding.revision += 1;
        binding.active = expired;
        binding.expires_at =
            expired.then(|| (chrono::Utc::now() - chrono::Duration::minutes(1)).to_rfc3339());
        fixture.mutate_identity(
            "B",
            IdentityChangeV1::Credential {
                expected_revision: 1,
                binding,
            },
        );
        let state = state_from_fixture(&fixture);
        let (status, body) = get(&gateway_router(state), "/api/v1/human/identity", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(
            body["error"]["code"],
            if expired {
                "credential_expired"
            } else {
                "identity_revoked"
            }
        );
    }
}

async fn get(router: &Router, path: &str, context: Option<&str>) -> (StatusCode, Value) {
    let mut builder = axum::http::Request::get(path).header(
        "authorization",
        format!("Bearer {}", NativeFixture::bearer("B")),
    );
    if let Some(context) = context {
        builder = builder.header("x-aiguard-context", context);
    }
    let response = tokio::time::timeout(
        Duration::from_secs(30),
        router.clone().oneshot(builder.body(Body::empty()).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 262_144)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn require_b_identity_resources(state: &GatewayState) {
    let router = gateway_router(state.clone());
    let (status, identity) = get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    assert_eq!(identity["contexts_complete"], false);
    assert_eq!(identity["authentication"]["method"], "local_credential");
    let contexts = identity["contexts"].as_array().unwrap();
    assert!(!contexts.is_empty());
    assert!(contexts.iter().all(|context| context["tenant_id"] == "B"));
    let context = contexts[0]["id"].as_str().unwrap();
    let (status, resources) = get(&router, "/api/v1/human/resources", Some(context)).await;
    assert_eq!(status, StatusCode::OK, "{resources}");
    assert!(resources.get("read_receipt").is_some(), "{resources}");
    // A separate real connection observes the committed B receipt while the
    // caller still retains A's mutex/SQLite writer. A JSON UUID is not proof.
    let path = state.owned_human.as_ref().unwrap().sources[1]
        .descriptor()
        .storage_binding
        .path();
    let connection = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let receipt = &resources["read_receipt"];
    let (payload, received): (String, String) = connection
        .query_row(
            "SELECT payload,received_at FROM events WHERE id=?1",
            [receipt["audit_event_id"].as_str().unwrap()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let event: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(event["data"]["request_id"], receipt["request_id"]);
    assert_eq!(event["data"]["principal"], identity["principal"]);
    assert_eq!(event["data"]["action"], "resources");
    assert_eq!(received, receipt["received_at"].as_str().unwrap());
    let floor:bool=connection.query_row("SELECT EXISTS(SELECT 1 FROM audit_time_floors f JOIN events e ON f.event_seq>=e.seq WHERE e.id=?1)",[receipt["audit_event_id"].as_str().unwrap()],|row|row.get(0)).unwrap();
    assert!(
        floor,
        "committed receipt must retain a real durable wall floor"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_b_proof_and_receipt_while_mutex_a_stays_held_without_neighbor_sql() {
    let (_fixture, state) = fixture();
    let observed =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let (ready, ready_rx) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let a = state.tenants[0].store.clone();
    let held = std::thread::spawn(move || {
        a.sqlite()
            .unwrap()
            .modern_test_hold_mutex(ready, release_rx)
    });
    ready_rx.recv().unwrap();
    require_b_identity_resources(&state).await;
    assert!(observed.try_recv().is_err());
    release.send(()).unwrap();
    held.join().unwrap();
}

#[tokio::test]
async fn real_b_proof_and_receipt_while_sqlite_a_immediate_stays_held_without_neighbor_sql() {
    let (_fixture, state) = fixture();
    let observed =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let path = state.owned_human.as_ref().unwrap().sources[0]
        .descriptor()
        .storage_binding
        .path();
    let a = rusqlite::Connection::open(path).unwrap();
    a.execute_batch("BEGIN IMMEDIATE").unwrap();
    require_b_identity_resources(&state).await;
    assert!(!a.is_autocommit());
    assert!(observed.try_recv().is_err());
    a.execute_batch("ROLLBACK").unwrap();
}

#[tokio::test]
async fn own_sqlite_busy_is_503_without_legacy_or_neighbor_lookup() {
    let (_fixture, state) = fixture();
    let observed =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let path = state.owned_human.as_ref().unwrap().sources[1]
        .descriptor()
        .storage_binding
        .path();
    let b = rusqlite::Connection::open(path).unwrap();
    b.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        get(
            &gateway_router(state.clone()),
            "/api/v1/human/identity",
            None
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(observed.try_recv().is_err());
    b.execute_batch("ROLLBACK").unwrap();
    require_b_identity_resources(&state).await;
}

#[tokio::test]
async fn modern_route_matrix_closes_before_body_extractors_and_store() {
    // The mounted egress routes must stay covered even if the inventory changes.
    let egress_routes: &[(&str, &[&str])] = &[
        ("/api/v1/egress/channel-openings", &["POST"]),
        ("/api/v1/egress/connect-permits", &["POST"]),
        ("/api/v1/egress/decisions", &["POST"]),
        ("/api/v1/egress/events", &["GET", "HEAD"]),
        ("/api/v1/egress/observations", &["POST"]),
        ("/api/v1/egress/renewals", &["POST"]),
    ];
    for route in egress_routes {
        assert!(
            REGISTERED_ROUTES.contains(route),
            "missing guard for {route:?}"
        );
    }
    let (_fixture, state) = fixture();
    let observed =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let observed_b =
        crate::audit::read_test_observer::observe(state.tenants[1].store.sqlite().unwrap());
    let router = gateway_router(state.clone());
    for (path, methods) in REGISTERED_ROUTES {
        for method in *methods {
            if *method == "GET"
                && (OWNED_HUMAN_GET_PATHS.contains(path)
                    || matches!(
                        *path,
                        HUMAN_EVENT_DETAIL_PATH | HUMAN_SESSION_CONVERSATION_PATH
                    ))
                || *path == "/healthz"
                || *path == "/api/v1/status" && ["GET", "HEAD"].contains(method)
            {
                continue;
            }
            let expected = if *path == HUMAN_OWNED_GRANT_CHANGE_PATH
                || *method == "POST" && *path == HUMAN_GRANT_CHANGE_PATH
                || *path == HUMAN_OWNED_WORKER_SETTLE_PATH
                || *method == "POST"
                    && matches!(
                        *path,
                        HUMAN_SESSION_PREPARE_PATH
                            | HUMAN_SESSION_LAUNCH_PATH
                            | HUMAN_SESSION_STOP_PATH
                            | HUMAN_SESSION_MESSAGE_SEND_PATH
                            | HUMAN_APPROVAL_DECIDE_PATH
                            | HUMAN_POLICY_SIMULATE_PATH
                            | HUMAN_POLICY_EXPLAIN_PATH
                            | HUMAN_EGRESS_SIMULATE_PATH
                    )
                || *method == "GET"
                    && matches!(
                        *path,
                        HUMAN_SESSION_PREPARATION_PATH | HUMAN_SESSION_MESSAGE_RECEIPT_PATH
                    )
                // Nominative egress policy administration (R19/R20) authenticates
                // before any Store/body access; legacy /api/integrity remains closed (503).
                || *method == "POST"
                    && matches!(
                        *path,
                        "/api/v1/egress/policies/replace"
                            | "/api/v1/egress/policies/revoke"
                            | "/api/v1/egress/policies/inspect"
                    ) {
                StatusCode::UNAUTHORIZED
            } else if *method == "HEAD"
                && (OWNED_HUMAN_GET_PATHS.contains(path)
                    || matches!(
                        *path,
                        HUMAN_EVENT_DETAIL_PATH
                            | HUMAN_SESSION_CONVERSATION_PATH
                            | HUMAN_SESSION_PREPARATION_PATH
                            | HUMAN_SESSION_MESSAGE_RECEIPT_PATH
                    ))
            {
                StatusCode::METHOD_NOT_ALLOWED
            } else if [
                HUMAN_MEMBERSHIP_CHANGE_PATH,
                "/api/v1/human/owned/admin/memberships/{membership_id}",
            ]
            .contains(path)
            {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            // OIDC selected in the real fixture: even OIDC status is closed.
            let path = path
                .replace("{id}", "synthetic")
                .replace("{create_id}", "synthetic")
                .replace("{operation_id}", "synthetic")
                .replace("{arm_id}", "synthetic")
                .replace("{membership_id}", "synthetic")
                .replace("{session_id}", "915e4e07-26a2-4d71-a45f-3b602a8dcf93")
                .replace("{installation_id}", "915e4e07-26a2-4d71-a45f-3b602a8dcf93")
                .replace("{revision}", "1")
                .replace("{mission_id}", "915e4e07-26a2-4d71-a45f-3b602a8dcf93")
                .replace("{approval_id}", "eval-synthetic");
            let request = axum::http::Request::builder()
                .method(*method)
                .uri(&path)
                .body(Body::from_stream(futures_util::stream::pending::<
                    Result<axum::body::Bytes, std::io::Error>,
                >()))
                .unwrap();
            let response =
                tokio::time::timeout(Duration::from_secs(5), router.clone().oneshot(request))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(response.status(), expected, "{method} {path}");
            assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
            if matches!(
                path.as_str(),
                "/api/v1/events/batch" | "/api/v1/egress/connect-permits"
            ) {
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
                    "identity_unavailable"
                );
            }
        }
    }
    assert!(observed.try_recv().is_err());
    assert!(observed_b.try_recv().is_err());
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::get("/not-an-existing-route")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = router
        .oneshot(
            axum::http::Request::post("/api/v1/human/identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn owned_admin_reads_refuse_head_before_authentication() {
    let (_fixture, state) = fixture();
    let observers = state
        .tenants
        .iter()
        .map(|tenant| crate::audit::read_test_observer::observe(tenant.store.sqlite().unwrap()))
        .collect::<Vec<_>>();
    let router = gateway_router(state);
    for (path, get_status) in [
        ("/api/v1/human/summary", StatusCode::UNAUTHORIZED),
        (
            "/api/v1/human/admin/configuration",
            StatusCode::UNAUTHORIZED,
        ),
        ("/api/v1/human/admin/grants", StatusCode::UNAUTHORIZED),
        ("/api/v1/human/admin/memberships", StatusCode::UNAUTHORIZED),
        ("/api/v1/human/admin/quota", StatusCode::UNAUTHORIZED),
        ("/api/v1/human/admin/usage", StatusCode::UNAUTHORIZED),
    ] {
        // No bearer: adopted GETs reach the extractor, while HEAD is
        // refused with 405 Method Not Allowed before touching any Store.
        for (method, status) in [
            ("GET", get_status),
            ("HEAD", StatusCode::METHOD_NOT_ALLOWED),
            ("PATCH", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status, "{method} {path}");
            if method == "HEAD" {
                assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
            }
        }
    }
    assert!(
        observers
            .iter()
            .all(|observer| observer.try_recv().is_err())
    );
}

#[tokio::test]
async fn server_drop_before_serve_keeps_real_accepted_usage_until_completion() {
    let (_fixture, state) = fixture();
    let stores = ["A", "B"].map(|id| {
        let tenant = state
            .tenants
            .iter()
            .find(|tenant| tenant.tenant_id == id)
            .unwrap();
        Arc::downgrade(tenant.store.sqlite().unwrap())
    });
    assert!(stores.iter().all(|store| store.strong_count() == 1));
    let inner = state.owned_human.as_ref().unwrap().clone();
    let weak = Arc::downgrade(&inner);
    let usage = inner.admit().unwrap();
    let server = crate::gateway_server::GatewayServer::new_owned(
        state.control_recovery_retirement(),
        state.human_retirement().unwrap(),
    )
    .unwrap();
    drop(state);
    drop(inner);
    drop(server);
    tokio::task::yield_now().await;
    assert!(weak.upgrade().is_some());
    assert!(usage.bundle.admit().is_err());
    assert!(stores.iter().all(|store| store.strong_count() == 1));
    drop(usage);
    tokio::time::timeout(Duration::from_secs(5), async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(stores.iter().all(|store| store.upgrade().is_none()));
}

#[tokio::test]
async fn owned_gateway_callback_panic_drains_usage_before_propagating() {
    let (_fixture, state) = fixture();
    let stores: Vec<_> = state
        .tenants
        .iter()
        .map(|tenant| Arc::downgrade(tenant.store.sqlite().unwrap()))
        .collect();
    assert_eq!(stores.len(), 2);
    let usage = state.owned_human.as_ref().unwrap().admit().unwrap();
    let server = crate::gateway_server::GatewayServer::new_owned(
        state.control_recovery_retirement(),
        state.human_retirement().unwrap(),
    )
    .unwrap();
    drop(state);

    let expected = Arc::new(());
    let marker = Arc::clone(&expected);
    let serving = tokio::spawn(server.serve(
        ("127.0.0.1:0".parse().unwrap(), Router::new()),
        None,
        futures_util::future::pending(),
        move |_, _| std::panic::panic_any(marker),
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while usage.bundle.usages.load(Ordering::Acquire) & CLOSED == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!serving.is_finished());
    assert!(stores.iter().all(|store| store.strong_count() == 1));
    drop(usage);

    let error = tokio::time::timeout(Duration::from_secs(5), serving)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    let join = error.downcast::<tokio::task::JoinError>().unwrap();
    assert!(join.is_panic());
    let payload = join.into_panic();
    assert!(
        payload
            .downcast_ref::<Arc<()>>()
            .is_some_and(|original| Arc::ptr_eq(original, &expected))
    );
    assert!(stores.iter().all(|store| store.upgrade().is_none()));
}

#[test]
fn modern_server_constructor_without_runtime_refuses_without_panicking() {
    let (_fixture, state) = fixture();
    let result = crate::gateway_server::GatewayServer::new_owned(
        state.control_recovery_retirement(),
        state.human_retirement().unwrap(),
    );
    assert!(result.is_err());
}

#[tokio::test]
async fn modern_second_bind_failure_closes_and_drains_real_bundle() {
    let (_fixture, state) = fixture();
    let server = crate::gateway_server::GatewayServer::new_owned(
        state.control_recovery_retirement(),
        state.human_retirement().unwrap(),
    )
    .unwrap();
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = occupied.local_addr().unwrap();
    let result = server
        .serve(
            (
                "127.0.0.1:0".parse().unwrap(),
                gateway_router(state.clone()),
            ),
            Some((address, gateway_control_router(state.clone()))),
            futures_util::future::pending(),
            |_, _| Ok(()),
        )
        .await;
    assert!(result.is_err());
    assert!(state.owned_human.as_ref().unwrap().admit().is_err());
}

#[tokio::test]
async fn real_configuration_mismatch_and_bind_failure_preserve_both_errors() {
    use std::io::Write;
    let (_fixture, state) = fixture();
    let inner = state.owned_human.as_ref().unwrap();
    let server = crate::gateway_server::GatewayServer::new_owned(
        state.control_recovery_retirement(),
        state.human_retirement().unwrap(),
    )
    .unwrap();
    let path = inner.owner.closure().configuration.files[0]
        .storage_binding
        .path();
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(b"synthetic mismatch")
        .unwrap();
    assert!(
        inner
            .owner
            .source_token(inner.sources[0].source_id())
            .is_err()
    );
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let error = server
        .serve(
            (
                occupied.local_addr().unwrap(),
                gateway_router(state.clone()),
            ),
            None,
            futures_util::future::pending(),
            |_, _| Ok(()),
        )
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("gateway listener bind failed"),
        "{message}"
    );
    assert!(
        message.contains("human source drain not established"),
        "{message}"
    );
}

#[test]
fn queued_blocking_usage_survives_waiter_abort_and_server_drop_before_epoch() {
    use std::sync::atomic::AtomicBool;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (_fixture, state) = fixture();
        let inner = state.owned_human.as_ref().unwrap().clone();
        let weak = Arc::downgrade(&inner);
        let server = crate::gateway_server::GatewayServer::new_owned(
            state.control_recovery_retirement(),
            state.human_retirement().unwrap(),
        )
        .unwrap();
        let (ready, ready_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            ready.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        ready_rx.recv().unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let observed = ran.clone();
        let queued_state = state.clone();
        let waiter = tokio::spawn(async move {
            queued_state
                .blocking_identity(move |_| {
                    observed.store(true, Ordering::Release);
                    Ok(())
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while inner.usages.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        waiter.abort();
        assert!(waiter.await.is_err());
        drop(server);
        drop(state);
        drop(inner);
        assert!(weak.upgrade().is_some());
        assert!(!ran.load(Ordering::Acquire));
        release.send(()).unwrap();
        blocker.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(ran.load(Ordering::Acquire));
    });
}

#[tokio::test]
async fn no_oidc_selection_adopts_only_existing_disabled_status_and_profile() {
    let fixture = NativeFixture::new_owned_local();
    let bundle = fixture.owned_startup();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let router = gateway_router(state);
    for path in ["/auth/oidc/status", "/auth/oidc/cli-profile"] {
        let (status, body) = get(&router, path, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], false);
    }
}

#[tokio::test]
async fn dashboard_head_and_unadopted_get_refuse_before_any_upstream_or_store_work() {
    use std::os::unix::fs::PermissionsExt;
    let (_fixture, state) = fixture();
    let observed =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let front = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    std::fs::write(
        front.path().join("index.html"),
        "synthetic dashboard static page",
    )
    .unwrap();
    // A deliberately unavailable upstream makes a hidden verification/proxy
    // request discriminate from the required in-process coverage refusal.
    let dashboard = dashboard_router_with_human_mode(
        "http://127.0.0.1:9",
        None,
        front.path().to_owned(),
        None,
        true,
    )
    .unwrap();
    for (method, path) in [
        ("HEAD", "/api/v1/human/identity"),
        ("HEAD", "/api/v1/human/resources"),
        ("GET", "/api/v1/overview"),
        ("HEAD", "/auth/oidc/status"),
    ] {
        let response = dashboard
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    }
    assert!(observed.try_recv().is_err());
    assert!(
        dashboard_router_with_human_mode(
            "http://127.0.0.1:9",
            Some("synthetic-viewer".into()),
            front.path().to_owned(),
            None,
            true
        )
        .is_err()
    );
}

#[test]
fn candidates_keep_collisions_across_classes_and_sources() {
    let mut index = CandidateIndex::default();
    index.insert([7; 32], Candidate::Local(1)).unwrap();
    assert_eq!(index.local_source(&[7; 32]).unwrap(), Some(1));
    index.insert([7; 32], Candidate::Local(2)).unwrap();
    assert!(index.local_source(&[7; 32]).is_err());
    let mut index = CandidateIndex::default();
    index.insert([9; 32], Candidate::Local(0)).unwrap();
    index.insert([9; 32], Candidate::Workload(0)).unwrap();
    assert!(index.local_source(&[9; 32]).is_err());
}

#[test]
fn candidate_limit_refuses_before_insertion_and_never_truncates() {
    let mut index = CandidateIndex::default();
    for value in 0..MAX_CANDIDATES {
        let mut digest = [0; 32];
        digest[..8].copy_from_slice(&(value as u64).to_be_bytes());
        index.insert(digest, Candidate::Local(0)).unwrap();
    }
    assert!(index.insert([255; 32], Candidate::Workload(0)).is_err());
    assert_eq!(index.count, MAX_CANDIDATES);
    assert_eq!(index.entries.len(), MAX_CANDIDATES);
}

#[tokio::test]
async fn every_existing_control_alias_and_head_closes_before_body_and_store() {
    let (_fixture, state) = fixture();
    let observed_a =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let observed_b =
        crate::audit::read_test_observer::observe(state.tenants[1].store.sqlite().unwrap());
    let dedicated = gateway_control_router(state.clone());
    let nested = gateway_router(state);
    let routes = &[
        ("GET", "/api/v1/identity"),
        ("GET", "/api/identity"),
        (
            "GET",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001",
        ),
        ("GET", "/api/workers/00000000-0000-4000-8000-000000000001"),
        (
            "GET",
            "/api/v1/workers/operations/00000000-0000-4000-8000-000000000001",
        ),
        (
            "GET",
            "/api/workers/operations/00000000-0000-4000-8000-000000000001",
        ),
        ("POST", "/api/v1/decide"),
        ("POST", "/api/decide"),
        ("POST", "/api/v1/workers/reservations"),
        ("POST", "/api/workers/reservations"),
        (
            "POST",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/transitions",
        ),
        (
            "POST",
            "/api/workers/00000000-0000-4000-8000-000000000001/transitions",
        ),
        ("GET", "/api/v1/control/protocol"),
        (
            "GET",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/arms/00000000-0000-4000-8000-000000000001",
        ),
        ("POST", "/api/v1/control/events"),
        ("POST", "/api/v1/workers/supervised-reservations"),
        (
            "POST",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/arms",
        ),
        (
            "POST",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/armed-start-claims",
        ),
        (
            "POST",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/helper-start-claims",
        ),
        (
            "POST",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/helper-observations",
        ),
        (
            "POST",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/helper-cleanup",
        ),
        (
            "POST",
            "/api/v1/workers/00000000-0000-4000-8000-000000000001/export-requests",
        ),
        ("POST", "/api/v1/workload-bindings"),
        (
            "POST",
            "/api/v1/workload-bindings/00000000-0000-4000-8000-000000000001/revoke",
        ),
        ("POST", "/api/v1/brokers/grants"),
        (
            "POST",
            "/api/v1/brokers/00000000-0000-4000-8000-000000000001/revoke",
        ),
        ("POST", "/api/v1/relay/grants"),
        (
            "POST",
            "/api/v1/relay/grants/00000000-0000-4000-8000-000000000001/revoke",
        ),
        (
            "POST",
            "/api/v1/relay/messages/00000000-0000-4000-8000-000000000001/prune",
        ),
        ("POST", "/api/v1/relay/channels/admissions"),
        (
            "POST",
            "/api/v1/relay/channels/00000000-0000-4000-8000-000000000001/claims",
        ),
        (
            "POST",
            "/api/v1/relay/channels/00000000-0000-4000-8000-000000000001/transitions",
        ),
        (
            "POST",
            "/api/v1/kubernetes/session-reservations/00000000-0000-4000-8000-000000000001/control-recovery",
        ),
        (
            "POST",
            "/api/v1/relay/channels/00000000-0000-4000-8000-000000000001/reconcile",
        ),
        ("GET", "/api/v1/brokers/identity"),
        ("GET", "/api/v1/brokers/self"),
        ("POST", "/api/v1/brokers/heartbeat"),
        ("POST", "/api/v1/brokers/checkpoints"),
        ("GET", "/api/v1/brokers/checkpoints/self"),
    ];
    for (method, path) in routes {
        for (router, prefix) in [(&dedicated, ""), (&nested, "/control")] {
            let methods = if *method == "GET" {
                vec!["GET", "HEAD"]
            } else {
                vec![*method]
            };
            for method in methods {
                let request = axum::http::Request::builder()
                    .method(method)
                    .uri(format!("{prefix}{path}"))
                    .body(Body::from_stream(futures_util::stream::pending::<
                        Result<axum::body::Bytes, std::io::Error>,
                    >()))
                    .unwrap();
                let response = router.clone().oneshot(request).await.unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{method} {prefix}{path}"
                );
            }
        }
    }
    // Native R5 worker relay routes are wired on the owned control transport:
    // anonymous requests fail with 401 before polling the body or touching any
    // Store; HEAD stays closed with 503.
    let owned_worker_relay = [
        ("POST", "/api/v1/relay/messages", StatusCode::UNAUTHORIZED),
        ("GET", "/api/v1/relay/messages", StatusCode::UNAUTHORIZED),
        (
            "HEAD",
            "/api/v1/relay/messages",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "POST",
            "/api/v1/relay/messages/00000000-0000-4000-8000-000000000001/ack",
            StatusCode::UNAUTHORIZED,
        ),
    ];
    for (method, path, expected) in owned_worker_relay {
        for (router, prefix) in [(&dedicated, ""), (&nested, "/control")] {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(format!("{prefix}{path}"))
                .body(Body::from_stream(futures_util::stream::pending::<
                    Result<axum::body::Bytes, std::io::Error>,
                >()))
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected, "{method} {prefix}{path}");
        }
    }
    assert!(observed_a.try_recv().is_err());
    assert!(observed_b.try_recv().is_err());
}

#[test]
fn workload_discovery_retains_its_nonzero_source_index_without_neighbor_sql() {
    let fixture = NativeFixture::new_owned();
    let bundle = fixture.owned_startup();
    let source_id = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("B"))
        .unwrap()
        .source_id;
    let digest = [0x73; 32];
    let unregistered_digest = [0x74; 32];
    {
        let source = bundle.owner.source_token(source_id).unwrap();
        let epoch = bundle.owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        let broker_id = uuid::Uuid::new_v4().to_string();
        let incarnation_id = uuid::Uuid::new_v4().to_string();
        let credential_id = uuid::Uuid::new_v4().to_string();
        let not_after = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let store = bundle.stores.get(&source_id).unwrap();
        store
            .issue_workload_binding_scoped(
                &access,
                &crate::workload::WorkloadBindingIssueV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    credential_id: credential_id.clone(),
                    expected_revision: 0,
                    subject: crate::workload::WorkloadSubjectV1::Broker {
                        broker_id: broker_id.clone(),
                        incarnation_id: incarnation_id.clone(),
                    },
                    sha256_digest: hex::encode(digest),
                    expires_at: not_after.clone(),
                },
            )
            .unwrap();
        store
            .mutate_broker_grant_scoped(
                &access,
                &crate::broker_registry::BrokerGrantMutationV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    broker_id,
                    expected_revision: None,
                    credential_id,
                    incarnation_id,
                    authorities: vec![crate::broker_registry::BrokerAuthorityV1 {
                        authority_id: "docker:local".into(),
                        runtime_kind: crate::broker_registry::BrokerRuntimeKindV1::Docker,
                    }],
                    lease_seconds: 60,
                    not_after: not_after.clone(),
                },
            )
            .unwrap();
        store
            .issue_workload_binding_scoped(
                &access,
                &crate::workload::WorkloadBindingIssueV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    credential_id: uuid::Uuid::new_v4().to_string(),
                    expected_revision: 0,
                    subject: crate::workload::WorkloadSubjectV1::Broker {
                        broker_id: uuid::Uuid::new_v4().to_string(),
                        incarnation_id: uuid::Uuid::new_v4().to_string(),
                    },
                    sha256_digest: hex::encode(unregistered_digest),
                    expires_at: not_after,
                },
            )
            .unwrap();
        epoch.check().unwrap();
    }
    // Discovery is built after the genuine workload mutation; it is not a
    // stale-generation fixture or a hand-filled candidate index.
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let expected = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == "B")
        .unwrap();
    assert!(expected > 0, "fixture must exercise a nonzero source index");
    let observers = state
        .tenants
        .iter()
        .map(|tenant| crate::audit::read_test_observer::observe(tenant.store.sqlite().unwrap()))
        .collect::<Vec<_>>();
    let owned = state.owned_human.as_ref().unwrap();
    assert!(matches!(
        owned
            .candidates
            .read()
            .unwrap()
            .entries
            .get(&digest)
            .map(Vec::as_slice),
        Some([Candidate::Workload(index)]) if *index == expected
    ));
    assert_eq!(owned.broker_source(&digest).unwrap(), expected);
    assert_eq!(
        owned.broker_source(&unregistered_digest),
        Err(crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2::Forbidden)
    );
    assert_eq!(owned.source(&digest).unwrap(), None);
    assert!(
        observers
            .iter()
            .all(|observer| observer.try_recv().is_err())
    );
}

#[tokio::test]
async fn owned_broker_page_requires_human_auth_while_legacy_and_head_stay_closed() {
    let (_fixture, owned) = fixture();
    let (_legacy_files, legacy, _legacy_token) =
        crate::api::read_execution_tests::local_identity_state();
    assert!(owned.owned_human.is_some());
    assert!(legacy.owned_human.is_none());
    let observers = owned
        .tenants
        .iter()
        .chain(legacy.tenants.iter())
        .map(|tenant| crate::audit::read_test_observer::observe(tenant.store.sqlite().unwrap()))
        .collect::<Vec<_>>();
    let owned_router = gateway_router(owned);
    let legacy_router = gateway_router(legacy);
    for (router, method, path, status, code) in [
        (
            &owned_router,
            "GET",
            "/api/v1/human/owned/brokers",
            StatusCode::UNAUTHORIZED,
            Some("authentication_required"),
        ),
        (
            &owned_router,
            "HEAD",
            "/api/v1/human/owned/brokers",
            StatusCode::METHOD_NOT_ALLOWED,
            None,
        ),
        (
            &owned_router,
            "GET",
            "/api/v1/human/brokers",
            StatusCode::SERVICE_UNAVAILABLE,
            Some("identity_unavailable"),
        ),
        (
            &legacy_router,
            "GET",
            "/api/v1/human/owned/brokers",
            StatusCode::SERVICE_UNAVAILABLE,
            Some("identity_unavailable"),
        ),
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&polls);
        let stream = futures_util::stream::poll_fn(move |_| {
            observed.fetch_add(1, Ordering::AcqRel);
            std::task::Poll::Pending::<Option<Result<axum::body::Bytes, std::io::Error>>>
        });
        // No bearer: the owned GET must reach the existing human extractor,
        // while the legacy path/profile and HEAD refuse before that extractor.
        let request = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(Body::from_stream(stream))
            .unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(5), router.clone().oneshot(request))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(response.status(), status, "{method} {path}");
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(polls.load(Ordering::Acquire), 0, "{method} {path}");
        if let Some(code) = code {
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error"]["code"], code, "{method} {path}");
            assert!(body.get("items").is_none() && body.get("read_receipt").is_none());
        }
    }
    assert!(
        observers
            .iter()
            .all(|observer| observer.try_recv().is_err())
    );
}

#[tokio::test]
async fn c01_route_gate_fails_closed_and_covers_all_session_and_legacy_routes() {
    let mut seen_paths = std::collections::BTreeSet::new();
    for (path, methods) in REGISTERED_ROUTES {
        assert!(
            seen_paths.insert(*path),
            "duplicate REGISTERED_ROUTES entry for {path}"
        );
        let mut seen_methods = std::collections::BTreeSet::new();
        for method in *methods {
            assert!(
                seen_methods.insert(*method),
                "duplicate method {method} in REGISTERED_ROUTES for {path}"
            );
        }
    }
    let required_entries: &[(&str, &[&str])] = &[
        (HUMAN_GRANT_CHANGE_PATH, &["GET", "POST", "HEAD"]),
        (HUMAN_SESSION_PREPARE_PATH, &["POST"]),
        (HUMAN_SESSION_LAUNCH_PATH, &["POST"]),
        (HUMAN_SESSION_PREPARATION_PATH, &["GET", "HEAD"]),
        (HUMAN_SESSION_STOP_PATH, &["POST"]),
        (HUMAN_SESSION_MESSAGE_SEND_PATH, &["POST"]),
        (HUMAN_SESSION_MESSAGE_RECEIPT_PATH, &["GET", "HEAD"]),
        ("/api/v1/control/capabilities", &["GET", "HEAD"]),
        (
            "/api/v1/brokers/kubernetes/session-reservation-protocol",
            &["GET", "HEAD"],
        ),
        ("/api/v1/brokers/kubernetes/session-reservations", &["POST"]),
        (
            "/api/v1/brokers/kubernetes/session-reservations/{id}",
            &["GET", "HEAD"],
        ),
        (
            "/api/v1/brokers/kubernetes/session-reservations/{id}/abandonments",
            &["POST"],
        ),
        (
            "/api/v1/brokers/kubernetes/session-reservations/{id}/confirmations",
            &["POST"],
        ),
        (
            "/api/v1/brokers/kubernetes/session-reservations/{id}/effect-results",
            &["POST"],
        ),
        (
            "/api/v1/brokers/kubernetes/session-reservations/{id}/effects",
            &["GET", "POST", "HEAD"],
        ),
        (
            "/api/v1/brokers/kubernetes/session-reservations/{id}/settlements",
            &["POST"],
        ),
        (
            "/api/v1/brokers/kubernetes/session-reservations/{id}/terminals",
            &["POST"],
        ),
        ("/healthz", &["GET", "HEAD"]),
    ];
    for expected in required_entries {
        assert!(
            REGISTERED_ROUTES.contains(expected),
            "missing exact REGISTERED_ROUTES entry {expected:?}"
        );
    }

    let (_fixture, state) = fixture();
    let observed_a =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let observed_b =
        crate::audit::read_test_observer::observe(state.tenants[1].store.sqlite().unwrap());
    let router = gateway_router(state.clone());

    for (method, uri, expected) in [
        // HEAD on owned session GET routes returns 405 Method Not Allowed without touching Store.
        (
            "HEAD",
            "/api/v1/human/owned/sessions/preparations/915e4e07-26a2-4d71-a45f-3b602a8dcf93",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "HEAD",
            "/api/v1/human/owned/sessions/messages/915e4e07-26a2-4d71-a45f-3b602a8dcf93",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        // Query strings on owned session routes must fail closed (503) before extractors.
        (
            "POST",
            "/api/v1/human/owned/sessions/not-a-uuid/stop?extra=1",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "POST",
            "/api/v1/human/owned/sessions/prepare?extra=1",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "GET",
            "/api/v1/human/owned/sessions/preparations/915e4e07-26a2-4d71-a45f-3b602a8dcf93?extra=1",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        // Unauthenticated malformed-UUID stop must fail with 401 before UUID parsing.
        (
            "POST",
            "/api/v1/human/owned/sessions/not-a-uuid/stop",
            StatusCode::UNAUTHORIZED,
        ),
        // Legacy K8s session-reservation and control/capabilities routes must fail closed (503).
        (
            "GET",
            "/api/v1/brokers/kubernetes/session-reservation-protocol",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "POST",
            "/api/v1/brokers/kubernetes/session-reservations",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "GET",
            "/api/v1/control/capabilities",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        // POST /api/v1/human/admin/grants with a query string must reject with 400 before reading body.
        (
            "POST",
            "/api/v1/human/admin/grants?extra=1",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&polls);
        let stream = futures_util::stream::poll_fn(move |_| {
            observed.fetch_add(1, Ordering::AcqRel);
            std::task::Poll::Pending::<Option<Result<axum::body::Bytes, std::io::Error>>>
        });
        let request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::from_stream(stream))
            .unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(5), router.clone().oneshot(request))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(response.status(), expected, "{method} {uri}");
        assert_eq!(polls.load(Ordering::Acquire), 0, "{method} {uri}");
    }
    assert!(observed_a.try_recv().is_err());
    assert!(observed_b.try_recv().is_err());
}

#[tokio::test]
async fn c04_owned_preflight_fast_rejects_missing_and_nonlocal_bearers_without_discovery_lane() {
    let (_fixture, state) = fixture();
    let observed_a =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let observed_b =
        crate::audit::read_test_observer::observe(state.tenants[1].store.sqlite().unwrap());
    // Saturate every shared Lane::Discovery permit so any preflight bypass
    // would hit state.blocking_identity and fail with 429 capacity_exhausted.
    let mut discovery_permits = Vec::new();
    while let Ok(permit) = state.io.admit(store_io::Lane::Discovery, false) {
        discovery_permits.push(permit);
    }
    assert_eq!(discovery_permits.len(), 16);

    let router = gateway_router(state.clone());
    // Fixture selects OIDC in the closure without a live OidcGateway, so
    // non-local bearers on owned routes resolve to 503 identity_unavailable.
    for (uri, auth_header, expected) in [
        ("/api/v1/human/identity", None, StatusCode::UNAUTHORIZED),
        (
            "/api/v1/human/identity",
            Some("Basic not-a-bearer"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/api/v1/human/events",
            Some("Bearer arbitrary-non-local-token"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "/api/v1/human/identity",
            Some("Bearer arbitrary-non-local-token"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "/api/v1/human/identity",
            Some("Bearer aigh1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let mut builder = axum::http::Request::builder().method("GET").uri(uri);
        if let Some(value) = auth_header {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            router.clone().oneshot(builder.body(Body::empty()).unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            response.status(),
            expected,
            "{uri} auth={auth_header:?} must not consume Lane::Discovery"
        );
    }
    drop(discovery_permits);
    assert!(observed_a.try_recv().is_err());
    assert!(observed_b.try_recv().is_err());
}

#[test]
fn c07_active_broker_candidates_fast_reject_revoked_and_control_auth_isolates_human_reads() {
    let (_fixture, state) = fixture();
    let owned = state.owned_human.as_ref().unwrap();
    let active_digest = [0x11u8; 32];
    let revoked_digest = [0x22u8; 32];
    {
        let mut guard = owned.candidates.write().unwrap();
        guard.insert(active_digest, Candidate::Workload(0)).unwrap();
        guard
            .insert(revoked_digest, Candidate::Workload(0))
            .unwrap();
    }
    let mut active = HashMap::new();
    active.insert(active_digest, vec![0usize]);
    owned.set_active_broker_candidates_for_test(active);

    assert_eq!(owned.broker_source(&active_digest), Ok(0));
    assert_eq!(
        owned.broker_source(&revoked_digest),
        Err(crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2::Forbidden)
    );

    // Exhausting Lane::ControlAuth on both shared and tenant gates leaves
    // human Lane::Read completely available.
    let mut shared_auth = Vec::new();
    while let Ok(permit) = state.io.admit(store_io::Lane::ControlAuth, false) {
        shared_auth.push(permit);
    }
    let mut tenant_auth = Vec::new();
    while let Ok(permit) = state.tenants[0]
        .io
        .admit(store_io::Lane::ControlAuth, false)
    {
        tenant_auth.push(permit);
    }
    assert!(!shared_auth.is_empty() && !tenant_auth.is_empty());
    drop(state.io.admit(store_io::Lane::Read, true).unwrap());
    drop(
        state.tenants[0]
            .io
            .admit(store_io::Lane::Read, true)
            .unwrap(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_owned_reads_on_same_sqlite_tenant_wait_in_process_contention_not_external_lock()
{
    let (_fixture, state) = fixture();
    let router = gateway_router(state.clone());
    let (status, identity) = get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let context = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["tenant_id"] == "B" && entry["mode"] == "personal")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Concurrent reads on the same SQLite Store must not fail with spurious
    // 503 when colliding on the in-process Store.db mutex (e.g., SSE stream
    // polling overlapping tab navigation or another operator's login).
    for _ in 0..2 {
        let r1 = router.clone();
        let c1 = context.clone();
        let r2 = router.clone();
        let (res, id) = tokio::join!(
            tokio::spawn(
                async move { get(&r1, "/api/v1/human/resources?limit=25", Some(&c1)).await }
            ),
            tokio::spawn(async move { get(&r2, "/api/v1/human/identity", None).await }),
        );
        let (s1, b1) = res.unwrap();
        let (s2, b2) = id.unwrap();
        assert_eq!(s1, StatusCode::OK, "resources failed: {b1}");
        assert_eq!(s2, StatusCode::OK, "identity failed: {b2}");
    }

    // External SQLite file lock (`BEGIN IMMEDIATE`) must still fail closed
    // immediately without waiting for `READ_CONTENTION_WAIT`.
    let path = state.owned_human.as_ref().unwrap().sources[1]
        .descriptor()
        .storage_binding
        .path();
    let lock = rusqlite::Connection::open(path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = std::time::Instant::now();
    let (status, body) = get(&router, "/api/v1/human/resources?limit=25", Some(&context)).await;
    let elapsed = started.elapsed();
    lock.execute_batch("ROLLBACK").unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        elapsed < READ_CONTENTION_WAIT,
        "external SQLite lock must fail immediately without waiting: {elapsed:?}"
    );
}

#[tokio::test]
async fn head_on_owned_human_identity_and_owned_oidc_post_query_strings_return_405_and_400() {
    use crate::api::oidc::{
        ControlledOidcIssuer, OidcClaimsMappingV1, OidcGateway, OidcGatewayConfigV1,
    };
    use crate::audit::authentication::{
        ApprovedAuthenticationClientV1, AuthenticationAudit, AuthenticationAuditPolicyV1,
        AuthenticationCapacityPlanV1, AuthenticationCapacityV1, AuthenticationTenantCapacityV1,
    };
    use std::{collections::BTreeSet, os::unix::fs::PermissionsExt};

    let (_fixture, mut state) = fixture();
    let observed_a =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let observed_b =
        crate::audit::read_test_observer::observe(state.tenants[1].store.sqlite().unwrap());
    let router = gateway_router(state.clone());

    // 02-015: HEAD on /api/v1/human/identity returns 405 Method Not Allowed
    // (Allow: GET, Cache-Control: no-store) for unauthenticated and local
    // credential callers without touching any Store, while non-local OIDC-shaped
    // bearers preserve the fail-closed OIDC allowlist refusal (503).
    for (auth, expected_status) in [
        (None, StatusCode::METHOD_NOT_ALLOWED),
        (
            Some(format!("Bearer {}", NativeFixture::bearer("B"))),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            Some("Bearer synthetic-oidc-jwt".to_owned()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let mut builder = axum::http::Request::builder()
            .method("HEAD")
            .uri("/api/v1/human/identity");
        if let Some(value) = auth {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        let response = router
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        if expected_status == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(response.headers().get(header::ALLOW).unwrap(), "GET");
        }
    }
    assert!(observed_a.try_recv().is_err());
    assert!(observed_b.try_recv().is_err());

    // 02-016: on an owned gateway with OIDC active, unexpected query strings on
    // POST /auth/oidc/start and POST /auth/oidc/tokens return 400 invalid_request
    // before source-coverage refusal or body polling.
    let issuer = ControlledOidcIssuer::new().await;
    let auth_dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let audit = Arc::new(
        AuthenticationAudit::init_new_v4(
            &auth_dir.path().join("authentication.sqlite"),
            uuid::Uuid::new_v4(),
            AuthenticationAuditPolicyV1 {
                max_records: 1000,
                max_serialized_bytes: 4 * 1024 * 1024,
                approved_clients: ["web-public", "cli-public"]
                    .map(|client_id| ApprovedAuthenticationClientV1 {
                        issuer: issuer.issuer().to_owned(),
                        client_id: client_id.into(),
                    })
                    .to_vec(),
            },
            AuthenticationCapacityPlanV1 {
                version: 1,
                unscoped: AuthenticationCapacityV1 {
                    max_records: 32,
                    max_serialized_bytes: 256 * 1024,
                },
                tenants: vec![AuthenticationTenantCapacityV1 {
                    tenant_id: "A".into(),
                    capacity: AuthenticationCapacityV1 {
                        max_records: 483,
                        max_serialized_bytes: 1536 * 1024,
                    },
                }],
            },
            Redactor::new(vec![]),
        )
        .unwrap(),
    );
    let oidc_gateway = OidcGateway::new(
        OidcGatewayConfigV1 {
            version: 1,
            provider: issuer.config(),
            provider_label: "Controlled software fixture".into(),
            web_origin: "http://127.0.0.1:18100".into(),
            mapping: OidcClaimsMappingV1 {
                revision: "test-1".into(),
                default_capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
                rules: vec![],
                ..Default::default()
            },
        },
        audit,
        None,
    )
    .unwrap();
    state.oidc = Some(Arc::new(oidc_gateway));
    let oidc_router = gateway_router(state);
    for uri in ["/auth/oidc/start?x=1", "/auth/oidc/tokens?x=1"] {
        let response = oidc_router
            .clone()
            .oneshot(
                axum::http::Request::post(uri)
                    .header("content-type", "application/json")
                    .header("origin", "http://127.0.0.1:18100")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from(json!({"version":1}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "invalid_request", "{uri}: {body}");
    }
}

#[tokio::test]
async fn approval_decide_preflight_never_blocks_concurrent_capabilities_reads_and_fails_closed_on_stale_generation()
 {
    let fixture = NativeFixture::new_owned();
    let membership = MembershipV1 {
        version: 1,
        tenant_id: "B".into(),
        membership_id: uuid::Uuid::new_v4().to_string(),
        principal: fixture.principal().clone(),
        organization_scope: "synthetic-admin-org".into(),
        revision: 1,
        active: true,
        capabilities: std::collections::BTreeSet::from([
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ReadContent,
            HumanCapabilityV1::ReadTenantMetadata,
            HumanCapabilityV1::ApproveLaunch,
        ]),
    };
    fixture.mutate_identity(
        "B",
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership,
        },
    );
    let state = state_from_fixture(&fixture);
    let router = gateway_router(state.clone());
    let (status, identity) = get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let admin_ctx = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ctx| ctx["tenant_id"] == "B" && ctx["mode"] == "administration")
        .expect("administration context for tenant B")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Hold a live read epoch (simulating any concurrent read/SSE poll on the gateway).
    // Because `POST /api/v1/human/approvals/{id}/decide` only writes under
    // `StoreOperationClass::Business` (`try_read_epoch`), its preflight must NEVER
    // acquire an exclusive write epoch (which sets `writers_waiting > 0` and causes
    // concurrent `GET /api/v1/human/capabilities` reads to fail with HTTP 503 GateBusy).
    let owned = state.owned_human.as_ref().unwrap();
    let held_read_epoch = owned.owner.try_read_epoch().unwrap();

    let decide_router = router.clone();
    let decide_ctx = admin_ctx.clone();
    let decide_task = tokio::spawn(async move {
        decide_router
            .oneshot(
                axum::http::Request::post(
                    "/api/v1/human/approvals/unleash%3Aeval%3Aconcurrent/decide",
                )
                .header(
                    "authorization",
                    format!("Bearer {}", NativeFixture::bearer("B")),
                )
                .header("x-aiguard-context", decide_ctx)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "version": 1,
                        "operation_id": uuid::Uuid::new_v4().to_string(),
                        "decision": "approve",
                        "reason": "concurrency regression"
                    })
                    .to_string(),
                ))
                .unwrap(),
            )
            .await
            .unwrap()
            .status()
    });

    // Give the decide task a brief moment to enter its preflight, then issue a
    // concurrent `GET /api/v1/human/capabilities` while `held_read_epoch` is live.
    tokio::time::sleep(Duration::from_millis(25)).await;
    let (cap_status, cap_body) = get(&router, "/api/v1/human/capabilities", Some(&admin_ctx)).await;
    assert_eq!(
        cap_status,
        StatusCode::OK,
        "GET /api/v1/human/capabilities must never return 503 GateBusy during approval_decide: {cap_body}"
    );

    let decide_status = tokio::time::timeout(Duration::from_secs(2), decide_task)
        .await
        .expect("approval_decide must not block on an active read epoch")
        .unwrap();
    // Preflight passed and the route reached the approval lookup (404 because no
    // pending GuardPort evaluation exists with this synthetic ID).
    assert_eq!(decide_status, StatusCode::NOT_FOUND);
    drop(held_read_epoch);

    // Pre-body stale discovery generation check must remain strictly fail-closed (503).
    let tenant_b_index = state
        .tenants
        .iter()
        .position(|t| t.tenant_id == "B")
        .expect("tenant B index");
    owned.force_stale_generation_for_test(tenant_b_index);
    let stale_response = router
        .clone()
        .oneshot(
            axum::http::Request::post("/api/v1/human/approvals/not-even-valid/decide")
                .header(
                    "authorization",
                    format!("Bearer {}", NativeFixture::bearer("B")),
                )
                .header("x-aiguard-context", &admin_ctx)
                .header("content-type", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        stale_response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "stale discovery generation must fail closed with 503 before path/body parsing"
    );
}

#[path = "recent_tests.rs"]
mod recent_contract_tests;

#[path = "browser_fixture.rs"]
#[cfg(test)]
mod owned_browser_fixture;
