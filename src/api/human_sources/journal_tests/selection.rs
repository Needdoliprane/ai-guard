use super::races::{connection, context, snapshot, state};
use super::*;

#[tokio::test]
async fn owned_events_metadata_cursor_is_query_bound() {
    // Removing context/query binding or ACL-before-pagination would expose a
    // different selection or skip/repeat an authorized event.
    let fixture = NativeFixture::new_owned();
    let first = seed_event(&fixture, "B", "owned-page-first-b", fixture.principal());
    let second = seed_event(&fixture, "B", "owned-page-second-b", fixture.principal());
    let state = state(&fixture);
    let router = gateway_router(state);
    let context = context(&router).await;
    let (status, page) = get(&router, "/api/v1/human/events?limit=1", Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["metadata"]["id"], first);
    assert_eq!(page["has_more"], true);
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = format!("/api/v1/human/events?limit=1&cursor={cursor}");
    let (status, page) = get(&router, &next, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["metadata"]["id"], second);
    assert_eq!(page["has_more"], false);
    assert!(page["next_cursor"].is_null());
    for path in [
        format!("/api/v1/human/events?limit=2&cursor={cursor}"),
        format!(
            "/api/v1/human/events?limit=1&resource_kind=session&resource_id=owned-page-first-b&cursor={cursor}"
        ),
    ] {
        let (status, body) = get(&router, &path, Some(&context)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_cursor");
        assert!(body.get("items").is_none());
    }
    let a = router
        .clone()
        .oneshot(
            axum::http::Request::get("/api/v1/human/identity")
                .header(
                    "authorization",
                    format!("Bearer {}", NativeFixture::bearer("A")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(a.status(), StatusCode::OK);
    let a: Value =
        serde_json::from_slice(&axum::body::to_bytes(a.into_body(), 262_144).await.unwrap())
            .unwrap();
    let a_context = a["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "A")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let (status, wrong_context) = get(&router, &next, Some(a_context)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{wrong_context}");
    assert_eq!(wrong_context["error"]["code"], "context_invalid");
    assert!(wrong_context.get("items").is_none());
    let (status, filtered) = get(
        &router,
        "/api/v1/human/events?resource_kind=session&resource_id=owned-page-second-b",
        Some(&context),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["items"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["items"][0]["metadata"]["id"], second);
}

#[tokio::test]
async fn owned_events_serve_content_with_permission_and_refuse_export_without_it() {
    let fixture = NativeFixture::new_owned();
    let event_id = seed_event(&fixture, "B", "owned-visible-content", fixture.principal());
    let state = state(&fixture);
    let router = gateway_router(state.clone());
    let context = context(&router).await;
    let database = connection(&state);
    for path in [
        "/api/v1/human/events?view=content&resource_kind=session&resource_id=owned-visible-content"
            .to_owned(),
        format!("/api/v1/human/events/{event_id}?view=content"),
    ] {
        let (status, page) = get(&router, &path, Some(&context)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(
            page["items"][0]["content"]["data"]["private_note"],
            "synthetic-private-journal-content"
        );
    }
    let before = snapshot(&database);
    let (status, denied) = get(
        &router,
        "/api/v1/human/export?view=content&resource_kind=session&resource_id=owned-visible-content",
        Some(&context),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["error"]["code"], "permission_denied");
    assert_eq!(snapshot(&database), before);
    let observed =
        crate::audit::read_test_observer::observe(state.tenants[1].store.sqlite().unwrap());
    for (method, path, expected_status) in [
        (
            "HEAD",
            "/api/v1/human/events".to_owned(),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "HEAD",
            format!("/api/v1/human/events/{event_id}"),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        // The owned stream serves metadata only; content closes before the Store.
        (
            "GET",
            "/api/v1/human/stream?view=content".to_owned(),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "HEAD",
            "/api/v1/human/stream".to_owned(),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let request = axum::http::Request::builder()
            .method(method)
            .uri(&path)
            .header(
                "authorization",
                format!("Bearer {}", NativeFixture::bearer("B")),
            )
            .header("x-aiguard-context", &context)
            .body(Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, std::io::Error>,
            >()))
            .unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(5), router.clone().oneshot(request))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(response.status(), expected_status, "{method} {path}");
    }
    assert!(observed.try_recv().is_err());
    assert_eq!(snapshot(&database), before);
    assert_eq!(
        get(&router, "/api/v1/human/events", None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(
            &router,
            "/api/v1/human/events?resource_kind=session",
            Some(&context)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::post("/api/v1/human/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    let response = router
        .oneshot(
            axum::http::Request::get("/api/v1/human/not-an-existing-route")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn owned_events_metadata_does_not_query_neighbor_while_neighbor_locked() {
    let fixture = NativeFixture::new_owned();
    seed_event(&fixture, "B", "owned-contention-b", fixture.principal());
    let state = state(&fixture);
    let router = gateway_router(state.clone());
    let context = context(&router).await;
    let observed =
        crate::audit::read_test_observer::observe(state.tenants[0].store.sqlite().unwrap());
    let neighbor = rusqlite::Connection::open(
        state.owned_human.as_ref().unwrap().sources[0]
            .descriptor()
            .storage_binding
            .path(),
    )
    .unwrap();
    neighbor.execute_batch("BEGIN IMMEDIATE").unwrap();
    // Connection Drop rolls back even if an assertion fails below.
    let (status, page) = get(&router, "/api/v1/human/events", Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let database = connection(&state);
    let receipt: bool = database.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE id=?1 AND json_extract(payload,'$.data.action')='events')",
        [page["read_receipt"]["audit_event_id"].as_str().unwrap()],
        |row| row.get(0),
    ).unwrap();
    assert!(receipt);
    assert!(!neighbor.is_autocommit());
    assert!(observed.try_recv().is_err());
    neighbor.execute_batch("ROLLBACK").unwrap();

    let own = rusqlite::Connection::open(
        state.owned_human.as_ref().unwrap().sources[1]
            .descriptor()
            .storage_binding
            .path(),
    )
    .unwrap();
    own.execute_batch("BEGIN IMMEDIATE").unwrap();
    let before = snapshot(&database);
    let (status, refused) = get(&router, "/api/v1/human/events", Some(&context)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert!(refused.get("items").is_none());
    assert!(refused.get("read_receipt").is_none());
    assert_eq!(snapshot(&database), before);
    assert!(state.owned_human.as_ref().unwrap().healthy());
    assert!(observed.try_recv().is_err());
    own.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        get(&router, "/api/v1/human/events", Some(&context)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn owned_events_metadata_budget_exhaustion_is_429_without_publication() {
    let fixture = NativeFixture::new_owned();
    seed_event(&fixture, "B", "owned-budget-b", fixture.principal());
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
    let router = gateway_router(state.clone());
    let context = context(&router).await; // First actual human read debit.
    let (status, page) = get(&router, "/api/v1/human/events", Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}"); // Second and last principal debit.
    let database = connection(&state);
    let before = snapshot(&database);
    let usage = state.tenants[1]
        .store
        .sqlite()
        .unwrap()
        .modern_test_human_usage();
    let (status, refused) = get(&router, "/api/v1/human/events", Some(&context)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{refused}");
    assert_eq!(refused["error"]["code"], "audit_read_budget_exhausted");
    assert!(refused.get("items").is_none());
    assert!(refused.get("read_receipt").is_none());
    assert_eq!(snapshot(&database), before);
    assert_eq!(
        state.tenants[1]
            .store
            .sqlite()
            .unwrap()
            .modern_test_human_usage(),
        usage
    );
}

#[tokio::test]
async fn registry_search_resources_after_acl_binds_query_to_cursor_and_commits_result_count() {
    let fixture = NativeFixture::new_owned();
    let other = other_resource_owner(&fixture);
    {
        let opened = fixture.open();
        for (resource, owner) in [
            ("alpha", fixture.principal()),
            ("omega-first", fixture.principal()),
            ("omega-second", fixture.principal()),
            ("omega-unshared", &other),
        ] {
            opened.seed_events("B", vec![journal_event(resource)]);
            opened.mutate_identity("B", resource_grant("B", resource, owner));
        }
        opened.seed_events("A", vec![journal_event("omega-other-tenant")]);
        opened.mutate_identity(
            "A",
            resource_grant("A", "omega-other-tenant", fixture.principal()),
        );
    }
    let state = state(&fixture);
    let database = connection(&state);
    let router = gateway_router(state);
    let context = context(&router).await;
    let query = "/api/v1/human/resources?limit=1&q=OMEGA";
    let (status, page) = get(&router, query, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let first = page["items"][0]["resource"]["resource_id"]
        .as_str()
        .unwrap();
    assert_eq!(page["count_scope"], "page");
    assert!(page["evaluated_at"].is_string());
    let receipt_id = page["read_receipt"]["audit_event_id"].as_str().unwrap();
    let payload: String = database
        .query_row(
            "SELECT payload FROM events WHERE id=?1",
            [receipt_id],
            |r| r.get(0),
        )
        .unwrap();
    let audit: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(audit["data"]["result_count"], 1);
    assert!(!payload.contains("OMEGA"));
    let cursor = page["next_cursor"].as_str().unwrap();
    let (status, next) = get(&router, &format!("{query}&cursor={cursor}"), Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    let second = next["items"][0]["resource"]["resource_id"]
        .as_str()
        .unwrap();
    let mut ids = [first, second];
    ids.sort_unstable();
    assert_eq!(ids, ["omega-first", "omega-second"]);
    assert_eq!(next["has_more"], false);
    for different in ["limit=1&q=alpha", "limit=1", "limit=2&q=OMEGA"] {
        let (status, body) = get(
            &router,
            &format!("/api/v1/human/resources?{different}&cursor={cursor}"),
            Some(&context),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_cursor");
    }
    for path in [
        "/api/v1/human/resources",
        "/api/v1/human/owned/brokers",
        "/api/v1/human/workers",
        "/api/v1/human/admin/memberships",
    ] {
        for invalid in ["q=", "q=a%2Fb", "q=abc&q=xyz"] {
            assert_eq!(
                get(&router, &format!("{path}?{invalid}"), Some(&context))
                    .await
                    .0,
                StatusCode::BAD_REQUEST,
                "{path}?{invalid}"
            );
        }
    }
}

#[tokio::test]
async fn registry_search_continues_after_a_bounded_page_without_matches() {
    let fixture = NativeFixture::new_owned_local();
    let mut keys: Vec<_> = (0..257)
        .map(|index| {
            let resource = ResourceRefV1 {
                kind: ResourceKindV1::Session,
                resource_id: format!("item-{index:03}"),
            };
            (resource.key().unwrap(), resource.resource_id)
        })
        .collect();
    {
        let opened = fixture.open();
        for batch in keys.chunks(crate::audit::MAX_EVENT_BATCH) {
            let events = batch.iter().map(|(_, id)| journal_event(id)).collect();
            opened.seed_events("B", events);
        }
        for (_, id) in &keys {
            opened.mutate_identity("B", resource_grant("B", id, fixture.principal()));
        }
    }
    keys.sort_unstable();
    let last = &keys.last().unwrap().1;
    let router = gateway_router(state(&fixture));
    let context = context(&router).await;
    let query = format!("/api/v1/human/resources?q={last}&limit=1");
    let (status, page) = get(&router, &query, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"], json!([]));
    assert_eq!(page["has_more"], true);
    let cursor = page["next_cursor"].as_str().unwrap();
    let (status, final_page) =
        get(&router, &format!("{query}&cursor={cursor}"), Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{final_page}");
    assert_eq!(
        final_page["items"][0]["resource"]["resource_id"],
        last.as_str()
    );
    assert_eq!(final_page["has_more"], false);
}
