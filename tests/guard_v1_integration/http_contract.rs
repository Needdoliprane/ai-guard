use super::*;

fn revocation(id: &str, version: &str) -> Value {
    json!({
        "schema_version": version, "request_id": "http-contract-revoke",
        "revocation_id": id, "subject_kind": "principal",
        "subject_key": "principal:fixture", "scope": "global",
        "reason": "contract test", "revision": 1, "actor_id": "operator"
    })
}

#[tokio::test]
async fn both_writes_reject_a_different_negotiated_version() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    for (header, body_version) in [(None, CONTRACT_V1_1), (Some(CONTRACT_V1_1), CONTRACT_V1)] {
        let body = revocation("version-check", body_version);
        for uri in ["/v1/evaluate", "/v1/revocations"] {
            let (status, _, bytes) = send_req(
                &app,
                Method::POST,
                uri,
                Some(RUNNER_A),
                header,
                None,
                &[],
                Some("application/json"),
                Some(serde_json::to_vec(&body).unwrap()),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            let error: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                error.error.code,
                GuardErrorCodeV1::UnsupportedContractVersion,
                "{uri}"
            );
        }
    }
}

#[tokio::test]
async fn query_parameters_are_refused_on_each_guard_route() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    for (method, uri) in [
        (Method::GET, "/v1/health"),
        (Method::GET, "/v1/capabilities"),
        (Method::POST, "/v1/evaluate"),
        (Method::POST, "/v1/revocations"),
        (Method::GET, "/v1/revocations/missing"),
        (Method::GET, "/v1/policy/summary"),
        (Method::GET, "/v1/audit/req:missing"),
    ] {
        let (status, _, bytes) = send_req(
            &app,
            method,
            &format!("{uri}?page=1"),
            Some(RUNNER_A),
            None,
            None,
            &[],
            Some("application/json"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        let error: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(error.error.code, GuardErrorCodeV1::InvalidRequest);
    }
}

#[tokio::test]
async fn credential_role_and_media_errors_precede_body_polling() {
    use axum::body::Bytes;
    use futures_util::StreamExt;
    use std::{io, sync::atomic::AtomicBool};

    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    for (token, expected_status, expected_code) in [
        (
            None,
            StatusCode::UNAUTHORIZED,
            GuardErrorCodeV1::Unauthorized,
        ),
        (
            Some(VIEWER_A),
            StatusCode::FORBIDDEN,
            GuardErrorCodeV1::ForbiddenRole,
        ),
        (
            Some(RUNNER_A),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            GuardErrorCodeV1::UnsupportedMediaType,
        ),
    ] {
        let polled = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&polled);
        let chunks = futures_util::stream::iter([Ok::<_, io::Error>(Bytes::from_static(b"{}"))])
            .inspect(move |_| observed.store(true, Ordering::SeqCst));
        let mut builder = Request::post("/v1/evaluate").header(header::CONTENT_TYPE, "text/plain");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::from_stream(chunks)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<GuardErrorResponseV1>(&bytes)
                .unwrap()
                .error
                .code,
            expected_code
        );
        assert!(!polled.load(Ordering::SeqCst));
    }
}

#[tokio::test]
async fn interrupted_body_returns_invalid_request() {
    use axum::body::Bytes;
    use std::io;

    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let chunks =
        futures_util::stream::iter([Err::<Bytes, _>(io::Error::other("fixture stream closed"))]);
    let request = Request::post("/v1/evaluate")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_A}"))
        .body(Body::from_stream(chunks))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<GuardErrorResponseV1>(&bytes)
            .unwrap()
            .error
            .code,
        GuardErrorCodeV1::InvalidRequest
    );
}

#[tokio::test]
async fn revision_above_the_interoperable_integer_range_is_rejected() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let mut body = revocation("numeric-bound", CONTRACT_V1);
    body["revision"] = json!(9_007_199_254_740_992_u64);
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        None,
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&body).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<GuardErrorResponseV1>(&bytes)
            .unwrap()
            .error
            .code,
        GuardErrorCodeV1::InvalidRequest
    );
}

#[tokio::test]
async fn correlation_and_version_errors_fit_the_closed_error_schema() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let long_value = "x".repeat(513);
    let (status, _, bytes) = send_req(
        &app,
        Method::GET,
        "/v1/health",
        Some(VIEWER_A),
        Some(&long_value),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        error.error.code,
        GuardErrorCodeV1::UnsupportedContractVersion
    );
    assert!(error.error.message.chars().count() <= 512);

    let mut body = revocation("schema-limit", CONTRACT_V1);
    body["request_id"] = json!(long_value);
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        None,
        Some("trusted-correlation"),
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&body).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        error.error.request_id.as_deref(),
        Some("trusted-correlation")
    );
}

#[tokio::test]
async fn a_full_length_revocation_id_has_a_bounded_stable_receipt() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let id = "r".repeat(512);
    let input = revocation(&id, CONTRACT_V1);
    let (status, _, bytes) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        None,
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&input).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let created: GuardRevocationResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert!(created.remote_ref.len() <= 512);
    assert_eq!(created.revocation_id, id);
    let (status, _, bytes) = send_req(
        &app,
        Method::GET,
        &format!("/v1/revocations/{id}"),
        Some(VIEWER_A),
        None,
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        created,
        serde_json::from_slice::<GuardRevocationResponseV1>(&bytes).unwrap()
    );
    let (status, _, _) = send_req(
        &app,
        Method::GET,
        &format!("/v1/audit/rev:{id}"),
        Some(VIEWER_A),
        None,
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[test]
fn extended_schemas_reference_registered_canonical_ids() {
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    for (source, pointer, destination) in [
        (
            "health",
            "/oneOf/1/properties/capabilities/$ref",
            "capabilities",
        ),
        (
            "evaluate-v1_1-response",
            "/properties/constraints/items/$ref",
            "evaluate-response",
        ),
    ] {
        let load = |name| -> Value {
            serde_json::from_slice(
                &std::fs::read(schemas.join(format!("guard-v1-{name}.schema.json"))).unwrap(),
            )
            .unwrap()
        };
        let source = load(source);
        let reference = source.pointer(pointer).unwrap().as_str().unwrap();
        let (uri, fragment) = reference.split_once('#').unwrap();
        let destination = load(destination);
        assert_eq!(destination["$id"], uri);
        assert!(destination.pointer(fragment).is_some());
    }
}

#[tokio::test]
async fn browser_and_uri_refusals_use_the_negotiated_error_schema() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    for (header, expected) in [
        (
            Some(("origin", "https://outside.example")),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(("sec-fetch-site", "cross-site")),
            StatusCode::FORBIDDEN,
        ),
        (None, StatusCode::URI_TOO_LONG),
    ] {
        let uri = if header.is_none() {
            format!("/v1/health?label={}", "x".repeat(4096))
        } else {
            "/v1/health".to_owned()
        };
        let extra: Vec<_> = header.into_iter().collect();
        let (status, headers, bytes) = send_req(
            &app,
            Method::GET,
            &uri,
            Some(VIEWER_A),
            Some(CONTRACT_V1_1),
            None,
            &extra,
            None,
            None,
        )
        .await;
        assert_eq!(status, expected);
        assert_eq!(headers["x-unleash-guard-contract"], CONTRACT_V1_1);
        let error: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(error.schema_version, CONTRACT_V1_1);
        assert_eq!(error.error.code, GuardErrorCodeV1::InvalidRequest);
    }
}

#[tokio::test]
async fn opaque_identifiers_round_trip_through_percent_encoded_lookup() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let body = revocation("révision @1", CONTRACT_V1);
    let (status, _, _) = send_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(RUNNER_A),
        None,
        None,
        &[],
        Some("application/json"),
        Some(serde_json::to_vec(&body).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for uri in [
        "/v1/revocations/r%C3%A9vision%20%401",
        "/v1/audit/rev:r%C3%A9vision%20%401",
    ] {
        let (status, _, _) = send_req(
            &app,
            Method::GET,
            uri,
            Some(VIEWER_A),
            None,
            None,
            &[],
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }
}

#[tokio::test]
async fn unsupported_method_preserves_allow_and_returns_guard_error() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let (status, headers, bytes) = send_req(
        &app,
        Method::GET,
        "/v1/evaluate",
        Some(VIEWER_A),
        None,
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers[header::ALLOW], "POST");
    let error: GuardErrorResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(error.error.code, GuardErrorCodeV1::InvalidRequest);
}

#[test]
fn attributes_accept_ordinary_metadata_and_reserve_tenant_selection() {
    use agentsandbox::guard_v1::wire::{WireValidationError, validate_attributes};
    use std::collections::BTreeMap;

    let redactor = Redactor::new(vec![]);
    let mut attributes = BTreeMap::from([("label".to_owned(), "nightly".to_owned())]);
    validate_attributes(&attributes, &redactor).unwrap();
    attributes.insert("tenant_id".to_owned(), "sample".to_owned());
    assert!(matches!(
        validate_attributes(&attributes, &redactor),
        Err(WireValidationError::InvalidRequest(_))
    ));
}
