use super::*;

fn write_request() -> Value {
    eval_v1_body(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        "local_write",
        "fs.write_file",
        "project:proj-alpha|scope_rev:1|policy_rev:12",
        "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        "strict",
        &["path:/projects/alpha/notes"],
        &[],
    )
}

async fn post_value(
    app: &Router,
    path: &str,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let (status, _, bytes) = send_req(
        app,
        Method::POST,
        path,
        Some(RUNNER_A),
        body["schema_version"].as_str(),
        body["request_id"].as_str(),
        extra_headers,
        Some("application/json"),
        Some(serde_json::to_vec(body).unwrap()),
    )
    .await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn exhausted_client_budget_leaves_no_committed_allow() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let body = write_request();
    let (status, envelope) = post_value(
        &app,
        "/v1/evaluate",
        &body,
        &[("x-unleash-timeout-ms", "100")],
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(envelope["error"]["code"], "BUDGET_EXHAUSTED");
    for reference in [
        format!(
            "eval:{}",
            body["attributes"]["evaluation_id"].as_str().unwrap()
        ),
        format!("req:{}", body["request_id"].as_str().unwrap()),
    ] {
        let (status, _, _) = send_req(
            &app,
            Method::GET,
            &format!("/v1/audit/{reference}"),
            Some(VIEWER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn concurrent_retries_commit_one_event_and_divergent_request_conflicts() {
    let (_dir, _db, store, app) = single_tenant_app(default_test_rules(), None);
    let original = write_request();
    let mut retry = original.clone();
    retry["request_id"] = json!(Uuid::new_v4().to_string());
    let (first, second) = tokio::join!(
        post_value(&app, "/v1/evaluate", &original, &[]),
        post_value(&app, "/v1/evaluate", &retry, &[]),
    );
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(second.0, StatusCode::OK);
    assert_eq!(first.1["evaluation_id"], second.1["evaluation_id"]);
    assert_eq!(first.1["expires_at_ms"], second.1["expires_at_ms"]);
    assert_eq!(first.1["request_id"], original["request_id"]);
    assert_eq!(second.1["request_id"], retry["request_id"]);

    let next = write_request();
    let mut changed = next.clone();
    changed["attributes"]["evaluation_id"] = json!(Uuid::new_v4().to_string());
    let (a, b) = tokio::join!(
        post_value(&app, "/v1/evaluate", &next, &[]),
        post_value(&app, "/v1/evaluate", &changed, &[]),
    );
    let (winner, conflict) = if a.0 == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(conflict.0, StatusCode::CONFLICT);
    assert_eq!(conflict.1["error"]["code"], "IDEMPOTENCY_CONFLICT");
    let events = store.events(&EventQuery::default()).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.event.kind == "control.guard_v1.evaluate")
            .count(),
        2
    );
}

fn extended_request(v1: &Value) -> Value {
    let attrs = &v1["attributes"];
    json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": Uuid::new_v4().to_string(),
        "authorization_evaluation_id": attrs["evaluation_id"],
        "action_id": v1["action_id"],
        "action_kind": v1["action_kind"],
        "verb": attrs["verb"],
        "subject": {
            "kind": attrs["subject_kind"],
            "canonical_key": format!("agent:{}", attrs["agent_id"].as_str().unwrap()),
            "principal_id": attrs["principal_id"],
            "cause_ref": attrs["cause_ref"],
            "agent_id": attrs["agent_id"],
            "role_id": attrs["role_id"],
            "role_version": 2
        },
        "target_scope": v1["target_scope"],
        "resources": [attrs["resource_ref_0"]],
        "resource_count": 1,
        "policy_digest": v1["policy_digest"],
        "intent_digest": v1["intent_digest"],
        "action_deadline_ms": attrs["action_deadline_ms"].as_str().unwrap().parse::<i64>().unwrap(),
        "isolation_requirements": {"mode": "strict", "require_process_confinement": true, "required_capabilities": []},
        "attributes": {}
    })
}

fn revocation(kind: &str, key: &str, revision: u64) -> Value {
    json!({
        "schema_version": CONTRACT_V1,
        "request_id": Uuid::new_v4().to_string(),
        "revocation_id": Uuid::new_v4().to_string(),
        "subject_kind": kind,
        "subject_key": key,
        "scope": "global",
        "reason": "Maintenance",
        "revision": revision,
        "actor_id": "operator"
    })
}

#[tokio::test]
async fn evaluation_replay_stays_with_its_negotiated_contract() {
    let (_dir, _db, store, app) = single_tenant_app(default_test_rules(), None);
    let ordinary = write_request();
    let extended = extended_request(&ordinary);
    assert_eq!(
        post_value(&app, "/v1/evaluate", &ordinary, &[]).await.0,
        StatusCode::OK
    );
    let (status, error) = post_value(&app, "/v1/evaluate", &extended, &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["schema_version"], CONTRACT_V1_1);
    assert_eq!(error["error"]["code"], "IDEMPOTENCY_CONFLICT");
    let events = store.events(&EventQuery::default()).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.event.kind == "control.guard_v1.evaluate")
            .count(),
        1
    );
}

#[tokio::test]
async fn a_request_id_has_one_canonical_receipt_across_operations() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    let eval = write_request();
    let mut rev = revocation("principal", "principal:maintenance", 1);
    rev["request_id"] = eval["request_id"].clone();
    assert_eq!(
        post_value(&app, "/v1/evaluate", &eval, &[]).await.0,
        StatusCode::OK
    );
    let (status, error) = post_value(&app, "/v1/revocations", &rev, &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"]["code"], "IDEMPOTENCY_CONFLICT");

    rev["request_id"] = json!(Uuid::new_v4().to_string());
    let (status, committed) = post_value(&app, "/v1/revocations", &rev, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let another_request = Uuid::new_v4().to_string();
    rev["request_id"] = json!(another_request);
    let (status, acknowledged) = post_value(&app, "/v1/revocations", &rev, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(acknowledged["request_id"], another_request);
    assert_eq!(acknowledged["audit_ref"], committed["audit_ref"]);
    assert_eq!(acknowledged["remote_ref"], committed["remote_ref"]);
    assert_ne!(
        acknowledged["signature_sha256"],
        committed["signature_sha256"]
    );
    rev["request_id"] = eval["request_id"].clone();
    assert_eq!(
        post_value(&app, "/v1/revocations", &rev, &[]).await.0,
        StatusCode::CONFLICT
    );
    let mut distinct_eval = write_request();
    distinct_eval["request_id"] = committed["request_id"].clone();
    assert_eq!(
        post_value(&app, "/v1/evaluate", &distinct_eval, &[])
            .await
            .0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn phase_two_respects_the_original_approval_window() {
    let rules = GuardV1PolicyRules {
        default_approval_ttl_ms: 10_000,
        default_allow_ttl_ms: 60_000,
        ..default_test_rules()
    };
    let (_dir, _db, _store, app) = single_tenant_app(rules, None);
    let mut request = write_request();
    request["action_kind"] = json!("git_remote");
    request["attributes"]["verb"] = json!("git.push");
    request["attributes"]["resource_ref_0"] = json!("git:repo:feat/documentation");
    let (status, first) = post_value(&app, "/v1/evaluate", &request, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["decision"], "require_approval");
    request["request_id"] = json!(Uuid::new_v4().to_string());
    let canonical_digest =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let attrs = request["attributes"].as_object_mut().unwrap();
    attrs.insert("evaluation_id".into(), json!(Uuid::new_v4().to_string()));
    attrs.insert(
        "previous_evaluation_id".into(),
        first["evaluation_id"].clone(),
    );
    attrs.insert("approval_id".into(), json!("approval-1"));
    attrs.insert("approval_decision".into(), json!("approved"));
    attrs.insert("approval_actor_id".into(), json!("operator"));
    // Non-canonical forged digest must fail closed with APPROVAL_DIGEST_MISMATCH.
    attrs.insert("approval_digest".into(), json!("not-a-canonical-digest"));
    let (status, bad_digest) = post_value(&app, "/v1/evaluate", &request, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bad_digest["decision"], "deny");
    assert_eq!(bad_digest["reason_code"], "APPROVAL_DIGEST_MISMATCH");

    // Valid canonical sha256 digest succeeds once and consumes the approval at-most-once.
    request["request_id"] = json!(Uuid::new_v4().to_string());
    let attrs = request["attributes"].as_object_mut().unwrap();
    attrs.insert("evaluation_id".into(), json!(Uuid::new_v4().to_string()));
    attrs.insert("approval_digest".into(), json!(canonical_digest));
    let (status, resolved) = post_value(&app, "/v1/evaluate", &request, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resolved["decision"], "allow");
    assert_eq!(resolved["expires_at_ms"], first["expires_at_ms"]);

    // Unmodified replay with a fresh evaluation_id against the already-consumed
    // Phase 1 approval MUST fail closed with APPROVAL_ALREADY_CONSUMED (even under none_accepted).
    let mut replay_extended = extended_request(&request);
    replay_extended["authorization_evaluation_id"] = json!(Uuid::new_v4().to_string());
    replay_extended["approval_resolution"] = json!({
        "approval_id": "approval-2", "previous_evaluation_id": first["evaluation_id"],
        "decision":"approved", "actor_id":"operator", "decided_at_ms":now_ms(),
        "approval_digest": canonical_digest
    });
    let (status, replay_denied) = post_value(&app, "/v1/evaluate", &replay_extended, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay_denied["decision"], "deny");
    assert_eq!(replay_denied["reason_code"], "APPROVAL_ALREADY_CONSUMED");

    // A fresh Phase 1 evaluation resolved via the structured v1.1 envelope succeeds once
    // and stays inside its original approval window.
    let mut fresh_p1 = write_request();
    fresh_p1["action_kind"] = json!("git_remote");
    fresh_p1["attributes"]["verb"] = json!("git.push");
    fresh_p1["attributes"]["resource_ref_0"] = json!("git:repo:feat/documentation");
    let (status, fresh_first) = post_value(&app, "/v1/evaluate", &fresh_p1, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fresh_first["decision"], "require_approval");
    let mut extended = extended_request(&fresh_p1);
    extended["authorization_evaluation_id"] = json!(Uuid::new_v4().to_string());
    extended["approval_resolution"] = json!({
        "approval_id": "approval-3", "previous_evaluation_id": fresh_first["evaluation_id"],
        "decision":"approved", "actor_id":"operator", "decided_at_ms":now_ms(),
        "approval_digest": canonical_digest
    });
    let (status, second) = post_value(&app, "/v1/evaluate", &extended, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["decision"], "allow");
    assert_eq!(second["expires_at_ms"], fresh_first["expires_at_ms"]);

    for (field, value) in [
        ("action_id", "another-action"),
        ("target_scope", "project:another"),
    ] {
        let mut distinct = request.clone();
        distinct["request_id"] = json!(Uuid::new_v4().to_string());
        distinct["attributes"]["evaluation_id"] = json!(Uuid::new_v4().to_string());
        distinct[field] = json!(value);
        let (status, error) = post_value(&app, "/v1/evaluate", &distinct, &[]).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(error["error"]["code"], "APPROVAL_STATE_CONFLICT");
    }
}

#[tokio::test]
async fn a_revocation_remains_effective_across_local_revision_numbers() {
    let (_dir, _db, _store, app) = single_tenant_app(default_test_rules(), None);
    for (kind, key) in [
        ("skill_version", "skill:document@2"),
        ("control_plane", "control_plane:scheduler"),
    ] {
        for revision in [4, 2, 6] {
            let (status, receipt) = post_value(
                &app,
                "/v1/revocations",
                &revocation(kind, key, revision),
                &[],
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(receipt["revision"], revision);
        }
        let mut affected = write_request();
        let attributes = affected["attributes"].as_object_mut().unwrap();
        if kind == "skill_version" {
            attributes.insert("skill_id".into(), json!("document"));
            attributes.insert("skill_version".into(), json!("2"));
        } else {
            attributes.remove("agent_id");
            attributes.insert("subject_kind".into(), json!("control_plane"));
            attributes.insert("cause_ref".into(), json!(key));
        }
        let (status, decision) = post_value(&app, "/v1/evaluate", &affected, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(decision["reason_code"], "SUBJECT_REVOKED");
    }
    let (status, unrelated) = post_value(&app, "/v1/evaluate", &write_request(), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unrelated["decision"], "allow");
}

#[tokio::test]
async fn review_failure_policy_uses_the_remaining_budget_without_an_upstream_call() {
    use agentsandbox::guard_v1::policy::JevFailurePolicy;
    let rules = GuardV1PolicyRules {
        jev_fail_mode: JevFailurePolicy::RequireApproval,
        ..default_test_rules()
    };
    let jev = JevBackend::rust_rules(Default::default(), SelectionSource::Programmatic);
    let (_dir, _db, _store, app) = single_tenant_app(rules, Some(jev));
    let mut request = write_request();
    request["action_kind"] = json!("process_exec");
    request["attributes"]["verb"] = json!("process.exec");
    request["attributes"]["executable"] = json!("document-build");
    let (status, first) = post_value(
        &app,
        "/v1/evaluate",
        &request,
        &[("x-unleash-timeout-ms", "100")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["decision"], "require_approval");
    assert_eq!(first["reason_code"], "JEV_REVIEW_REQUIRED");
    assert!(first["expires_at_ms"].as_i64().unwrap() > now_ms());
}

#[tokio::test]
async fn expired_receipt_remains_available_to_the_audit_reader() {
    let rules = GuardV1PolicyRules {
        default_allow_ttl_ms: 2_000,
        ..default_test_rules()
    };
    let (_dir, _db, _store, app) = single_tenant_app(rules, None);
    let request = write_request();
    let (status, decision) = post_value(&app, "/v1/evaluate", &request, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decision["decision"], "allow");
    let wait = decision["expires_at_ms"]
        .as_i64()
        .unwrap()
        .saturating_sub(now_ms())
        .max(0) as u64;
    tokio::time::sleep(Duration::from_millis(wait + 2)).await;
    let (status, error) = post_value(&app, "/v1/evaluate", &request, &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"]["code"], "INVALID_DEADLINE");
    let (status, _, bytes) = send_req(
        &app,
        Method::GET,
        &format!(
            "/v1/audit/eval:{}",
            decision["evaluation_id"].as_str().unwrap()
        ),
        Some(VIEWER_A),
        Some(CONTRACT_V1),
        None,
        &[],
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let receipt: GuardAuditReferenceResponseV1 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(receipt.status, "expired");
    assert_eq!(receipt.decision, Some(WireGuardDecision::Allow));
}

#[tokio::test]
async fn extended_policy_reasons_fit_the_response_contract() {
    let mut rules = default_test_rules();
    rules.denied_paths.push("/workspace/archive".to_owned());
    let (_dir, _db, _store, app) = single_tenant_app(rules, None);
    let mut request = extended_request(&write_request());
    request["resources"] = json!([format!("path:/workspace/archive/{}", "notes/".repeat(90))]);
    let (status, decision) = post_value(&app, "/v1/evaluate", &request, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decision["decision"], "deny");
    let reason = &decision["reasons"][0];
    assert_eq!(reason["source"], "policy");
    assert_eq!(reason["message"], decision["reason_message"]);
    assert!(reason["message"].as_str().unwrap().len() <= 512);
}

fn single_tenant_app_for_store(store: Arc<Store>, rules: GuardV1PolicyRules) -> Router {
    let mut cfg = GuardV1Config::default();
    cfg.tenants.insert(
        "tenant-a".into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY_A.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: false,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules,
        },
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store,
            runner_token: RUNNER_A.into(),
            viewer_token: VIEWER_A.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .unwrap();
    gateway_router(state)
}

#[tokio::test]
async fn secondary_replay_request_id_is_durably_queryable_and_reserved_across_restart() {
    let dir = private_tempdir();
    let db = dir.path().join("tenant-a.sqlite");
    let rules = default_test_rules();
    let eval = write_request();
    let primary_eval_req = eval["request_id"].as_str().unwrap().to_owned();
    let eval_id = eval["attributes"]["evaluation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let secondary_eval_req = Uuid::new_v4().to_string();

    let rev = revocation("principal", "principal:secondary-replay", 1);
    let primary_rev_req = rev["request_id"].as_str().unwrap().to_owned();
    let rev_id = rev["revocation_id"].as_str().unwrap().to_owned();
    let secondary_rev_req = Uuid::new_v4().to_string();

    // Session 1: commit primary evaluation + revocation, then replay both under new request_ids.
    {
        let store = Arc::new(
            Store::open_for_tenant(&db, "tenant-a", Redactor::new(vec![]), 10_000).unwrap(),
        );
        let app = single_tenant_app_for_store(Arc::clone(&store), rules.clone());

        let (status, first_eval) = post_value(&app, "/v1/evaluate", &eval, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first_eval["decision"], "allow");

        let mut replay_eval = eval.clone();
        replay_eval["request_id"] = json!(secondary_eval_req);
        let (status, replayed_eval) = post_value(&app, "/v1/evaluate", &replay_eval, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(replayed_eval["evaluation_id"], eval_id);
        assert_eq!(replayed_eval["request_id"], secondary_eval_req);

        // Repeating the exact same secondary replay request_id stays idempotent without duplicate alias events.
        let (status, replayed_again) = post_value(&app, "/v1/evaluate", &replay_eval, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(replayed_again["evaluation_id"], eval_id);

        let (status, first_rev) = post_value(&app, "/v1/revocations", &rev, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first_rev["revocation_id"], rev_id);

        let mut replay_rev = rev.clone();
        replay_rev["request_id"] = json!(secondary_rev_req);
        let (status, replayed_rev) = post_value(&app, "/v1/revocations", &replay_rev, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(replayed_rev["revocation_id"], rev_id);
        assert_eq!(replayed_rev["request_id"], secondary_rev_req);

        // Exactly one evaluate event, one revocation event, and two alias events committed.
        let events = store.events(&EventQuery::default()).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event.kind == "control.guard_v1.evaluate")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event.kind == "control.guard_v1.revocation")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event.kind == "control.guard_v1.request_alias")
                .count(),
            2
        );
    }

    // Session 2: full Store reopen + integrity validation.
    let reopened =
        Arc::new(Store::open_for_tenant(&db, "tenant-a", Redactor::new(vec![]), 10_000).unwrap());
    assert!(reopened.integrity().unwrap().valid);
    let app = single_tenant_app_for_store(reopened, rules);

    // Both primary and secondary request_ids resolve to the exact same committed receipts.
    for (reference, expected_kind, expected_primary) in [
        (
            format!("req:{primary_eval_req}"),
            "evaluate",
            &primary_eval_req,
        ),
        (
            format!("req:{secondary_eval_req}"),
            "evaluate",
            &primary_eval_req,
        ),
        (format!("eval:{eval_id}"), "evaluate", &primary_eval_req),
        (
            format!("req:{primary_rev_req}"),
            "revocation",
            &primary_rev_req,
        ),
        (
            format!("req:{secondary_rev_req}"),
            "revocation",
            &primary_rev_req,
        ),
        (format!("rev:{rev_id}"), "revocation", &primary_rev_req),
    ] {
        let (status, _, bytes) = send_req(
            &app,
            Method::GET,
            &format!("/v1/audit/{reference}"),
            Some(VIEWER_A),
            Some(CONTRACT_V1),
            None,
            &[],
            None,
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "audit lookup failed for {reference}"
        );
        let receipt: GuardAuditReferenceResponseV1 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(receipt.kind, expected_kind);
        assert_eq!(&receipt.request_id, expected_primary);
    }

    // Reusing either secondary request_id for ANY other evaluation or revocation conflicts with 409.
    let mut conflicting_eval = write_request();
    conflicting_eval["request_id"] = json!(secondary_eval_req);
    let (status, err) = post_value(&app, "/v1/evaluate", &conflicting_eval, &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "IDEMPOTENCY_CONFLICT");

    let mut conflicting_rev_from_eval_alias = revocation("principal", "principal:other-1", 1);
    conflicting_rev_from_eval_alias["request_id"] = json!(secondary_eval_req);
    let (status, err) = post_value(
        &app,
        "/v1/revocations",
        &conflicting_rev_from_eval_alias,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "IDEMPOTENCY_CONFLICT");

    let mut conflicting_eval_from_rev_alias = write_request();
    conflicting_eval_from_rev_alias["request_id"] = json!(secondary_rev_req);
    let (status, err) =
        post_value(&app, "/v1/evaluate", &conflicting_eval_from_rev_alias, &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "IDEMPOTENCY_CONFLICT");

    let mut conflicting_rev = revocation("principal", "principal:other-2", 1);
    conflicting_rev["request_id"] = json!(secondary_rev_req);
    let (status, err) = post_value(&app, "/v1/revocations", &conflicting_rev, &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "IDEMPOTENCY_CONFLICT");
}
