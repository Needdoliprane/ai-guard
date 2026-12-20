use super::*;
use crate::audit::read_test_observer::{Call, observe};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use std::{fs, os::unix::fs::PermissionsExt};
use tower::ServiceExt;

async fn call(
    router: &Router,
    path: &str,
    token: Option<&str>,
    data: Option<Value>,
) -> anyhow::Result<(StatusCode, Value)> {
    call_with_context(router, path, token, data, None).await
}

async fn call_with_context(
    router: &Router,
    path: &str,
    token: Option<&str>,
    data: Option<Value>,
    context: Option<&str>,
) -> anyhow::Result<(StatusCode, Value)> {
    let mut request = if data.is_some() {
        Request::post(path)
    } else {
        Request::get(path)
    };
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context);
    }
    let body = if let Some(data) = data {
        request = request.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&data)?)
    } else {
        Body::empty()
    };
    let response = router.clone().oneshot(request.body(body)?).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 131_072).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

async fn read_resources(
    router: &Router,
    token: &str,
    context: &str,
) -> anyhow::Result<(StatusCode, Value)> {
    call_with_context(
        router,
        "/api/v1/human/resources",
        Some(token),
        None,
        Some(context),
    )
    .await
}

/// One request with an exact method and an admitted bearer. A POST carries an
/// empty JSON object; a present body is parsed as JSON (HEAD carries none).
async fn raw_call(
    router: &Router,
    method: axum::http::Method,
    path: &str,
    token: &str,
    context: Option<&str>,
) -> anyhow::Result<(StatusCode, Option<Value>)> {
    let post = method == axum::http::Method::POST;
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context);
    }
    let body = if post {
        request = request.header("content-type", "application/json");
        Body::from("{}")
    } else {
        Body::empty()
    };
    let response = router.clone().oneshot(request.body(body)?).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 131_072).await?;
    let value = if bytes.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&bytes)?)
    };
    Ok((status, value))
}

/// Tenant A's audit head and its count of human read receipts, from the file.
fn tenant_a_audit(root: &std::path::Path) -> anyhow::Result<(i64, i64)> {
    let db = rusqlite::Connection::open_with_flags(
        root.join("tenants/tenant-a/audit.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    Ok(db.query_row(
        "SELECT (SELECT COALESCE(MAX(seq), 0) FROM events), (SELECT COUNT(*) FROM events WHERE kind='control.identity.access')",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

fn error_code(response: &(StatusCode, Value)) -> (StatusCode, Value) {
    (response.0, response.1["error"]["code"].clone())
}

fn prepare(
    root: &std::path::Path,
    budget: u64,
    with_membership_operator: bool,
) -> anyhow::Result<(String, String)> {
    prepare_with(root, budget, with_membership_operator, |_, _| {})
}

/// `prepare`, then `tweak(manifest, issuer)` before the fixture is written.
fn prepare_with(
    root: &std::path::Path,
    budget: u64,
    with_membership_operator: bool,
    tweak: impl FnOnce(&mut Value, &str),
) -> anyhow::Result<(String, String)> {
    let config: Value = serde_json::from_str(include_str!(
        "../../../docs/setup/sso/examples/gateway.https.json"
    ))?;
    let mut provider = config["gateway"].clone();
    provider["provider"]["api_audience"] = json!("guard-api");
    provider["mapping"]["default_capabilities"] = json!([]);
    provider["mapping"]["rules"] =
        json!([{"claim_path":["roles"],"equals":"reader","capabilities":["read_metadata"]}]);
    let issuer = provider["provider"]["issuer"].as_str().unwrap().to_owned();
    let client = provider["provider"]["cli_client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut manifest = json!({"version":2,"gateway":provider,"authentication_policy":config["authentication_audit"]["policy"],
        "capacity_plan":config["authentication_audit"]["capacity_plan"],"ca_bundle_pem":include_str!("../../../tests/diagnose_support/fixtures/public-test-root.pem"),
        "tenants":[{"tenant_id":"tenant-a","organization_id":"org-a","identities":[
            {"principal":{"kind":"human_oidc","issuer":issuer,"subject":"reader"},"display_name":"Fixture Reader","capabilities":["read_metadata"]}]},
            {"tenant_id":"tenant-b","organization_id":"org-b","identities":[]}]});
    if with_membership_operator {
        let rights = json!(["read_memberships", "manage_memberships"]);
        let rule = json!({
            "claim_path": ["roles"],
            "equals": "membership-operator",
            "capabilities": rights,
        });
        let operator = json!({
            "principal": {"kind": "human_oidc", "issuer": issuer, "subject": "membership-operator"},
            "display_name": "Fixture Membership Operator",
            "capabilities": rights,
        });
        manifest["gateway"]["mapping"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(rule);
        manifest["tenants"][0]["identities"]
            .as_array_mut()
            .unwrap()
            .push(operator);
    }
    manifest["capacity_plan"]["tenants"][0]["capacity"]["max_records"] = json!(budget);
    tweak(&mut manifest, &issuer);
    crate::setup::prepare_owned_gateway_fixture(root, manifest)?;
    Ok((issuer, client))
}

#[tokio::test]
async fn verified_native_handler_commits_only_a_mapped_membership_and_reopen_refuses_replay()
-> anyhow::Result<()> {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    // The admission intention, its terminal and the held close of the session.
    let (issuer, client) = prepare(&root, 4, false)?;
    let token = |subject: &str, roles: &[&str], id: &str| {
        controlled::signed_token(&issuer, &client, subject, None, roles, id, 300)
    };
    let credential = token("reader", &["reader"], "eligible");
    let login = || Some(json!({"version":1,"action":{"kind":"login"}}));
    let admission = |id: &Value| Some(json!({"version":1,"intent_id":id}));
    let mut first_session = None;
    for first_start in [true, false] {
        let state = crate::setup::open_owned_gateway_fixture(&root)?;
        let oidc = state.oidc.as_ref().unwrap().clone();
        oidc.provider
            .cache_test_signing_keys(&controlled::public_jwks())?;
        let public = crate::api::gateway_router(state.clone());
        // Exercise the registered handler on the same owned state. Its public
        // route remains gated until the full native session lifecycle is adopted.
        let native = Router::new()
            .nest("/auth/oidc", crate::api::oidc::routes())
            .with_state(state.clone());
        assert_eq!(
            call(&public, "/auth/oidc/cli-profile", None, None).await?.1["native_admission_available"],
            true
        );
        let earned = call(&public, "/auth/oidc/native-intent", None, login())
            .await?
            .1["intent_id"]
            .clone();
        let owned = state.owned_human.as_ref().unwrap();
        let head = || {
            owned.inspect_authentication_for_test(|audit, access| {
                Ok(audit.verify_owned(access)?.records)
            })
        };
        let before = head()?;
        let eligible = state
            .tenants
            .iter()
            .find(|entry| entry.tenant_id == "tenant-a")
            .unwrap();
        let observations = observe(eligible.store.sqlite()?);
        let neighbor = state
            .tenants
            .iter()
            .find(|entry| entry.tenant_id == "tenant-b")
            .unwrap()
            .store
            .sqlite()?
            .clone();
        let (ready, reached) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || neighbor.modern_test_hold_mutex(ready, resume));
        reached.recv_timeout(std::time::Duration::from_secs(5))?;
        let positive = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            call(
                &native,
                "/auth/oidc/admit",
                Some(&credential),
                admission(&earned),
            ),
        )
        .await;
        release.send(())?;
        holder.join().expect("tenant B holder ended");
        let positive = positive??;
        let checked_reads = observations
            .try_iter()
            .filter(|observation| observation.call == Call::BeginChecked)
            .count();
        if first_start {
            if positive.0 != StatusCode::CREATED {
                let code = positive.1["error"]["code"].as_str();
                let committed = head().ok().and_then(|records| records.checked_sub(before));
                let stages = std::mem::take(&mut *owned.admission_observation.lock().unwrap());
                drop((public, native, oidc, state));
                let db = rusqlite::Connection::open_with_flags(
                    root.join("tenants/tenant-a/audit.sqlite"),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                );
                let count = db.and_then(|db| {
                    db.query_row(
                        "SELECT COUNT(*) FROM events WHERE kind='control.identity.access' AND json_extract(payload,'$.data.action')='identity'",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                });
                let identity_receipts = count.ok().and_then(|count| u64::try_from(count).ok());
                panic!(
                    "expected 201, got {}, admission error code {code:?}, committed Auth5 records {committed:?}, checked tenant reads {checked_reads}, committed tenant identity receipts {identity_receipts:?}, admission stages {stages:?}",
                    positive.0
                );
            }
            assert_eq!(
                checked_reads, 2,
                "one metadata observation and one audited revalidation"
            );
            let id = Uuid::parse_str(positive.1["authentication_id"].as_str().unwrap())?;
            first_session = Some(id);
            assert_eq!(positive.1["generation"], 1);
            owned.inspect_authentication_for_test(|audit, access| {
                let current = audit.session_current_owned(access, id)?.unwrap();
                assert_eq!(current.state, SessionState::Active);
                assert_eq!(current.binding.generation, 1);
                assert_eq!(
                    current.binding.principal,
                    PrincipalRefV1::HumanOidc {
                        issuer: issuer.clone(),
                        subject: "reader".into()
                    }
                );
                assert_eq!(current.binding.client_id, client);
                assert_eq!(
                    current.binding.access_fingerprint,
                    Fingerprint::access_token(&credential)
                );
                assert!(audit.fingerprint_seen_owned(access, &current.binding.access_fingerprint)?);
                Ok(())
            })?;
            assert_eq!(head()?, before + 2);
            for (subject, roles, id) in [
                ("unknown", vec!["reader"], "absent"),
                ("reader", vec![], "unmapped"),
            ] {
                let nonce = call(&public, "/auth/oidc/native-intent", None, login())
                    .await?
                    .1["intent_id"]
                    .clone();
                let rejected = call(
                    &native,
                    "/auth/oidc/admit",
                    Some(&token(subject, &roles, id)),
                    admission(&nonce),
                )
                .await?;
                assert_eq!(rejected.0, StatusCode::FORBIDDEN);
            }
            let nonce = call(&public, "/auth/oidc/native-intent", None, login())
                .await?
                .1["intent_id"]
                .clone();
            let exhausted = call(
                &native,
                "/auth/oidc/admit",
                Some(&token("reader", &["reader"], "unfunded")),
                admission(&nonce),
            )
            .await?;
            assert_eq!(exhausted.0, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(exhausted.1["error"]["code"], "audit_unavailable");
            assert_eq!(oidc.registry.lock().unwrap().sessions.len(), 1);
            assert_eq!(head()?, before + 6);
        } else {
            assert_eq!(positive.0, StatusCode::CONFLICT);
            assert_eq!(positive.1["error"]["code"], "session_conflict");
            assert_eq!(head()?, before);
            assert!(oidc.registry.lock().unwrap().sessions.is_empty());
            owned.inspect_authentication_for_test(|audit, access| {
                let history = audit
                    .session_current_owned(access, first_session.unwrap())?
                    .unwrap();
                assert_eq!(
                    history.binding.access_fingerprint,
                    Fingerprint::access_token(&credential)
                );
                Ok(())
            })?;
        }
        assert_eq!(
            call(
                &native,
                "/auth/oidc/admit",
                Some(&credential),
                admission(&earned)
            )
            .await?
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            call(&public, "/api/v1/human/identity", Some(&credential), None)
                .await?
                .0,
            if first_start {
                StatusCode::OK
            } else {
                // A reopened gateway holds no admitted session for this bearer.
                StatusCode::UNAUTHORIZED
            }
        );
        if first_start {
            let exhausted_head = head()?;
            let (status, closed) = call(
                &native,
                "/auth/oidc/logout",
                Some(&credential),
                Some(
                    json!({"version":1,"authentication_id":first_session.unwrap(),"generation":1}),
                ),
            )
            .await?;
            assert_eq!(status, StatusCode::OK);
            // Tenant A's part refuses any new admission, yet the session's held
            // close is recorded: the Logout intention and its Close.
            assert_eq!(
                closed,
                json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"recorded"})
            );
            assert_eq!(head()?, exhausted_head + 2);
            owned.inspect_authentication_for_test(|audit, access| {
                assert_eq!(
                    audit
                        .session_current_owned(access, first_session.unwrap())?
                        .unwrap()
                        .state,
                    SessionState::Closed {
                        reason: Reason::UserRequested
                    }
                );
                Ok(())
            })?;
            assert!(oidc.registry.lock().unwrap().owned_close_debt.is_empty());
            // Revocation first: access is gone.
            assert_eq!(
                error_code(
                    &call(&public, "/api/v1/human/identity", Some(&credential), None).await?
                ),
                (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
            );
        } else {
            let last = call(&public, "/auth/oidc/native-intent", None, login())
                .await?
                .1["intent_id"]
                .clone();
            let retirement = state.human_retirement().unwrap();
            retirement.retire();
            let stopped = call(
                &native,
                "/auth/oidc/admit",
                Some(&credential),
                admission(&last),
            )
            .await?;
            assert_eq!(stopped.0, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(stopped.1["error"]["code"], "identity_unavailable");
        }
    }
    Ok(())
}

async fn admit_native_session(
    public: &Router,
    native: &Router,
    token: &str,
) -> anyhow::Result<Value> {
    let (status, ticket) = call(
        public,
        "/auth/oidc/native-intent",
        None,
        Some(json!({"version":1,"action":{"kind":"login"}})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let (status, session) = call(
        native,
        "/auth/oidc/admit",
        Some(token),
        Some(json!({"version":1,"intent_id":ticket["intent_id"]})),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "admission error code {:?}",
        session["error"]["code"].as_str()
    );
    Ok(session)
}

/// Supply a real delegated mutation to the fixture while the public native
/// administration route is gated. The actor has its own admitted token. Both
/// source memberships and the operator's claim ceiling come from Rust.
async fn withdraw_reader_membership(state: &GatewayState, reader: String, operator: String) {
    state
        .blocking_identity(move |state| {
            let oidc = state.oidc.as_ref().unwrap();
            let owned = state.owned_human.as_ref().unwrap();
            let operator = oidc.authenticate_owned(&operator, owned)?;
            let reader = oidc.authenticate_owned(&reader, owned)?;
            let (index, tenant) = state
                .tenants
                .iter()
                .enumerate()
                .find(|(_, tenant)| tenant.tenant_id == "tenant-a")
                .unwrap();
            let store = tenant.store.sqlite_api()?;
            let membership = |principal: &PrincipalRefV1| -> ApiResult<MembershipV1> {
                Ok(owned
                    .profile(index, store, principal, &state.redactor)?
                    .memberships
                    .into_iter()
                    .next()
                    .unwrap())
            };
            let administrator = membership(&operator.principal)?;
            let target = membership(&reader.principal)?;
            let scope = owned
                .authorize(
                    index,
                    store,
                    &operator.principal,
                    &administrator.membership_id,
                    administrator.revision,
                    ContextModeV1::Administration,
                )?
                .restrict_capabilities(operator.ceiling)
                .map_err(|error| human::store_failure(error.into()))?;
            owned.change_membership(
                index,
                store,
                &scope,
                &target.membership_id,
                &HumanMembershipChangeV1 {
                    operation_id: Uuid::new_v4().to_string(),
                    expected_revision: target.revision.to_string(),
                    capabilities: vec![],
                    active: false,
                },
            )?;
            Ok(())
        })
        .await
        .expect("the scoped nominative membership change must commit");
}

#[tokio::test]
async fn owned_native_identity_resources_and_logout_withdraw_only_the_exact_session()
-> anyhow::Result<()> {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, true)?;
    let principal = json!({"kind":"human_oidc","issuer":issuer,"subject":"reader"});
    let primary = controlled::signed_token(
        &issuer,
        &client,
        "reader",
        None,
        &["reader"],
        "first-use",
        300,
    );
    let peer = controlled::signed_token(
        &issuer,
        &client,
        "reader",
        None,
        &["reader"],
        "other-session",
        300,
    );
    let id_path = "/api/v1/human/identity";
    let (closed_id, receipt) = {
        let state = crate::setup::open_owned_gateway_fixture(&root)?;
        let oidc = state.oidc.as_ref().unwrap();
        oidc.provider
            .cache_test_signing_keys(&controlled::public_jwks())?;
        let public = crate::api::gateway_router(state.clone());
        let native = Router::new()
            .nest("/auth/oidc", crate::api::oidc::routes())
            .with_state(state.clone());
        let mut sessions = Vec::new();
        let mut contexts = Vec::new();
        for token in [&primary, &peer] {
            let session = admit_native_session(&public, &native, token).await?;
            let (status, identity) = call(&public, id_path, Some(token), None).await?;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(identity["principal"], principal);
            assert_eq!(
                identity["authentication"]["credential_id"],
                session["authentication_id"]
            );
            assert_eq!(identity["authentication"]["method"], "oidc_access_token");
            assert_eq!(identity["contexts_complete"], false);
            let offered = identity["contexts"].as_array().unwrap();
            assert_eq!(offered.len(), 1);
            assert_eq!(offered[0]["tenant_id"], "tenant-a");
            assert_eq!(offered[0]["capabilities"], json!(["read_metadata"]));
            let operations = offered[0]["operations"].as_array().unwrap();
            for (operation, availability) in [
                ("resources_read", "available"),
                ("events_read_metadata", "available"),
                ("events_stream", "available"),
                ("journal_trends_read", "available"),
                ("events_read_content", "available"),
                ("events_export", "available"),
            ] {
                assert_eq!(
                    operations
                        .iter()
                        .find(|entry| entry["operation"] == operation)
                        .unwrap()["availability"],
                    availability
                );
            }
            assert_eq!(
                identity["read_profiles"],
                json!({"broker_registry":"human_broker_registry_owned_v1","worker_registry":"human_worker_registry_owned_v1"})
            );
            contexts.push(offered[0]["id"].as_str().unwrap().to_owned());
            sessions.push(session);
        }
        let (status, page) = read_resources(&public, &primary, &contexts[0]).await?;
        assert_eq!(status, StatusCode::OK);
        let audited = tenant_a_audit(&root)?;
        // Another admitted session of the same principal cannot use it.
        assert_eq!(
            error_code(&read_resources(&public, &peer, &contexts[0]).await?),
            (StatusCode::FORBIDDEN, json!("context_invalid"))
        );
        assert_eq!(
            tenant_a_audit(&root)?,
            audited,
            "no receipt for a refused read"
        );
        let events = call_with_context(
            &public,
            "/api/v1/human/events?limit=1",
            Some(&primary),
            None,
            Some(&contexts[0]),
        )
        .await?;
        assert_eq!(events.0, StatusCode::OK);
        let (status, trends) = call_with_context(
            &public,
            "/api/v1/human/journal/trends?window=6h",
            Some(&primary),
            None,
            Some(&contexts[0]),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{trends}");
        assert_eq!(trends["buckets"].as_array().unwrap().len(), 12);
        assert!(trends["read_receipt"]["audit_event_id"].is_string());
        let content_events = call_with_context(
            &public,
            "/api/v1/human/events?limit=1&view=content&resource_kind=session&resource_id=example",
            Some(&primary),
            None,
            Some(&contexts[0]),
        )
        .await?;
        assert_eq!(content_events.0, StatusCode::FORBIDDEN);
        assert!(content_events.1.get("items").is_none());
        let close = Some(
            json!({"version":1,"authentication_id":sessions[0]["authentication_id"],"generation":sessions[0]["generation"]}),
        );
        let (_, wrong) = call(&public, "/auth/oidc/logout", Some(&peer), close.clone()).await?;
        assert_eq!(wrong["local_session"], "unknown");
        let (status, result) = call(&public, "/auth/oidc/logout", Some(&primary), close).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            result,
            json!({"version":1,"local_session":"closed","audit":"recorded","provider_logout":"not_attempted"})
        );
        let audited = tenant_a_audit(&root)?;
        assert_eq!(
            error_code(&call(&public, id_path, Some(&primary), None).await?),
            (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
        );
        let stale = read_resources(&public, &primary, &contexts[0]).await?;
        assert_eq!(
            error_code(&stale),
            (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
        );
        assert!(stale.1.get("items").is_none() && stale.1.get("read_receipt").is_none());
        assert_eq!(tenant_a_audit(&root)?, audited, "no receipt after logout");
        assert_eq!(
            read_resources(&public, &peer, &contexts[1]).await?.0,
            StatusCode::OK
        );
        let operator = controlled::signed_token(
            &issuer,
            &client,
            "membership-operator",
            None,
            &["membership-operator"],
            "operator",
            300,
        );
        admit_native_session(&public, &native, &operator).await?;
        withdraw_reader_membership(&state, peer.clone(), operator).await;
        let refused = read_resources(&public, &peer, &contexts[1]).await?;
        assert_eq!(refused.0, StatusCode::FORBIDDEN);
        assert_eq!(refused.1["error"]["code"], "context_revoked");
        assert!(refused.1.get("items").is_none() && refused.1.get("read_receipt").is_none());
        let refused = call(&public, id_path, Some(&peer), None).await?;
        assert_eq!(refused.0, StatusCode::FORBIDDEN);
        assert_eq!(refused.1["error"]["code"], "membership_required");
        assert_eq!(
            call(&public, "/auth/oidc/cli-profile", None, None).await?.1["native_admission_available"],
            true
        );
        (
            Uuid::parse_str(sessions[0]["authentication_id"].as_str().unwrap())?,
            page["read_receipt"].clone(),
        )
    };
    {
        let db = rusqlite::Connection::open_with_flags(
            root.join("tenants/tenant-a/audit.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let event: String = db.query_row(
            "SELECT payload FROM events WHERE kind='control.identity.access' AND id=?1",
            [receipt["audit_event_id"].as_str().unwrap()],
            |r| r.get(0),
        )?;
        let observed: Value = serde_json::from_str(&event)?;
        assert_eq!(observed["data"]["action"], "resources");
        assert_eq!(observed["data"]["principal"], principal);
        assert_eq!(observed["data"]["request_id"], receipt["request_id"]);
    }
    let reopened = crate::setup::open_owned_gateway_fixture(&root)?;
    reopened
        .owned_human
        .as_ref()
        .unwrap()
        .inspect_authentication_for_test(|audit, access| {
            let current = audit.session_current_owned(access, closed_id)?.unwrap();
            assert_eq!(
                current.state,
                SessionState::Closed {
                    reason: Reason::UserRequested
                }
            );
            Ok(())
        })?;
    assert_eq!(
        error_code(
            &call(
                &crate::api::gateway_router(reopened),
                id_path,
                Some(&primary),
                None
            )
            .await?
        ),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    Ok(())
}

#[tokio::test]
async fn owned_logout_without_audit_records_its_close_exactly_once_before_new_access()
-> anyhow::Result<()> {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let token =
        |id: &str| controlled::signed_token(&issuer, &client, "reader", None, &["reader"], id, 300);
    let (first, second, third) = (
        token("debt-first"),
        token("debt-second"),
        token("debt-third"),
    );
    let state = crate::setup::open_owned_gateway_fixture(&root)?;
    let oidc = state.oidc.as_ref().unwrap().clone();
    oidc.provider
        .cache_test_signing_keys(&controlled::public_jwks())?;
    let public = crate::api::gateway_router(state.clone());
    let native = Router::new()
        .nest("/auth/oidc", crate::api::oidc::routes())
        .with_state(state.clone());
    let owned = state.owned_human.as_ref().unwrap();
    let records = || {
        owned.inspect_authentication_for_test(|audit, access| {
            Ok(audit.verify_owned(access)?.records)
        })
    };
    let state_of = |id: Uuid| {
        owned.inspect_authentication_for_test(|audit, access| {
            Ok(audit.session_current_owned(access, id)?.unwrap().state)
        })
    };
    let session = admit_native_session(&public, &native, &first).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    let before = records()?;
    // The ledger refuses every write, as a full one would.
    oidc.audit.set_test_append_fault(true);
    let (status, closed) = call(
        &native,
        "/auth/oidc/logout",
        Some(&first),
        Some(json!({"version":1,"authentication_id":id,"generation":1})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        closed,
        json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"unavailable"})
    );
    // Access is removed at once; the durable close is owed.
    assert_eq!(
        error_code(&call(&public, "/api/v1/human/identity", Some(&first), None).await?),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    assert_eq!(state_of(id)?, SessionState::Active);
    assert_eq!(oidc.registry.lock().unwrap().owned_close_debt.len(), 1);
    // While the owed close cannot be recorded, no new access opens.
    let ticket = call(
        &public,
        "/auth/oidc/native-intent",
        None,
        Some(json!({"version":1,"action":{"kind":"login"}})),
    )
    .await?
    .1;
    let refused = call(
        &native,
        "/auth/oidc/admit",
        Some(&second),
        Some(json!({"version":1,"intent_id":ticket["intent_id"]})),
    )
    .await?;
    assert_eq!(
        error_code(&refused),
        (StatusCode::SERVICE_UNAVAILABLE, json!("audit_unavailable"))
    );
    assert_eq!(records()?, before);
    // The ledger accepts writes again: the next admission records the close first.
    oidc.audit.set_test_append_fault(false);
    admit_native_session(&public, &native, &second).await?;
    assert_eq!(
        state_of(id)?,
        SessionState::Closed {
            reason: Reason::UserRequested
        }
    );
    assert!(oidc.registry.lock().unwrap().owned_close_debt.is_empty());
    // The logout intention and its close, then this admission's two records.
    assert_eq!(records()?, before + 4);
    admit_native_session(&public, &native, &third).await?;
    assert_eq!(
        records()?,
        before + 6,
        "a settled close is never recorded twice"
    );
    Ok(())
}

/// Tenant A holds two OIDC launchers (LaunchSession) and a member without it;
/// tenant B holds its own launcher. The `launcher` claim maps LaunchSession,
/// so the claim ceiling and the membership are checked separately.
fn prepare_launch(root: &std::path::Path) -> anyhow::Result<(String, String)> {
    let config: Value = serde_json::from_str(include_str!(
        "../../../docs/setup/sso/examples/gateway.https.json"
    ))?;
    let mut provider = config["gateway"].clone();
    provider["provider"]["api_audience"] = json!("guard-api");
    provider["mapping"]["default_capabilities"] = json!([]);
    provider["mapping"]["rules"] = json!([
        {"claim_path":["roles"],"equals":"reader","capabilities":["read_metadata"]},
        {"claim_path":["roles"],"equals":"launcher","capabilities":["read_metadata","launch_session"]}
    ]);
    let issuer = provider["provider"]["issuer"].as_str().unwrap().to_owned();
    let client = provider["provider"]["cli_client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let identity = |subject: &str, name: &str, capabilities: Value| json!({"principal":{"kind":"human_oidc","issuer":issuer,"subject":subject},"display_name":name,"capabilities":capabilities});
    let launch = json!(["read_metadata", "launch_session"]);
    let manifest = json!({"version":2,"gateway":provider,"authentication_policy":config["authentication_audit"]["policy"],
        "capacity_plan":config["authentication_audit"]["capacity_plan"],"ca_bundle_pem":include_str!("../../../tests/diagnose_support/fixtures/public-test-root.pem"),
        "tenants":[
            {"tenant_id":"tenant-a","organization_id":"org-a","identities":[
                identity("launcher", "Fixture Launcher", launch.clone()),
                identity("second-launcher", "Fixture Second Launcher", launch.clone()),
                identity("member", "Fixture Member", json!(["read_metadata"]))]},
            {"tenant_id":"tenant-b","organization_id":"org-b","identities":[
                identity("b-launcher", "Fixture B Launcher", launch)]}]});
    crate::setup::prepare_owned_gateway_fixture(root, manifest)?;
    Ok((issuer, client))
}

/// The single personal context offered to an admitted OIDC session.
async fn personal_identity_context(public: &Router, token: &str) -> anyhow::Result<Value> {
    let (status, identity) = call(public, "/api/v1/human/identity", Some(token), None).await?;
    assert_eq!(status, StatusCode::OK, "identity {identity}");
    let contexts = identity["contexts"].as_array().unwrap();
    assert_eq!(contexts.len(), 1);
    Ok(contexts[0].clone())
}

/// The `(permission, availability)` the identity view reports for one operation.
fn operation_access(context: &Value, operation: &str) -> (Value, Value) {
    let entry = context["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["operation"] == operation)
        .unwrap();
    (entry["permission"].clone(), entry["availability"].clone())
}

const OWNED_PREPARE_PATH: &str = "/api/v1/human/owned/sessions/prepare";
const OWNED_LAUNCH_PATH: &str = "/api/v1/human/owned/sessions/launch";

/// The response slot of a logout run inside a Store transaction.
type LogoutSlot = std::sync::Arc<std::sync::Mutex<Option<Result<Value, StatusCode>>>>;

/// Admitted OIDC sessions on a launch fixture, with one target provisioned on
/// tenant A's offline catalog for both A launchers and the A member.
struct LaunchFixture {
    _files: tempfile::TempDir,
    root: std::path::PathBuf,
    issuer: String,
    client: String,
    state: GatewayState,
    public: Router,
    native: Router,
    target: Uuid,
    expires_at: String,
    /// Tenant A's organization scope, as its identity contexts report it.
    organization_scope: std::sync::Mutex<Option<String>>,
}

impl LaunchFixture {
    async fn new() -> anyhow::Result<Self> {
        let files = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let root = files.path().join("native");
        let (issuer, client) = prepare_launch(&root)?;
        let state = crate::setup::open_owned_gateway_fixture(&root)?;
        state
            .oidc
            .as_ref()
            .unwrap()
            .provider
            .cache_test_signing_keys(&controlled::public_jwks())?;
        let public = crate::api::gateway_router(state.clone());
        let native = Router::new()
            .nest("/auth/oidc", crate::api::oidc::routes())
            .with_state(state.clone());
        let fixture = Self {
            _files: files,
            root,
            issuer,
            client,
            state,
            public,
            native,
            target: Uuid::new_v4(),
            expires_at: (chrono::Utc::now() + chrono::Duration::minutes(10))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            organization_scope: std::sync::Mutex::new(None),
        };
        Ok(fixture)
    }

    /// Admit one bearer and return it with the opaque id of its personal context.
    async fn admit(
        &self,
        subject: &str,
        roles: &[&str],
        id: &str,
    ) -> anyhow::Result<(String, String)> {
        let bearer = self.bearer(subject, roles, id);
        admit_native_session(&self.public, &self.native, &bearer).await?;
        let context = personal_identity_context(&self.public, &bearer).await?;
        if context["tenant_id"] == "tenant-a" {
            let organization = context["organization_scope"].as_str().unwrap().to_owned();
            let mut scope = self.organization_scope.lock().unwrap();
            assert!(scope.as_ref().is_none_or(|known| *known == organization));
            *scope = Some(organization);
        }
        Ok((bearer, context["id"].as_str().unwrap().to_owned()))
    }

    fn bearer(&self, subject: &str, roles: &[&str], id: &str) -> String {
        controlled::signed_token(&self.issuer, &self.client, subject, None, roles, id, 300)
    }

    fn principal(&self, subject: &str) -> PrincipalRefV1 {
        PrincipalRefV1::HumanOidc {
            issuer: self.issuer.clone(),
            subject: subject.into(),
        }
    }

    /// Offline catalog provisioning on A only, for the given launchers.
    fn provision_target(&self, launchers: &[&str]) -> anyhow::Result<()> {
        self.provision_target_record(self.target, 1, launchers, None, true, None)
    }

    fn provision_discovery_target(
        &self,
        id: Uuid,
        revision: u64,
        launchers: &[&str],
        display_name: Option<&str>,
        active: bool,
    ) -> anyhow::Result<()> {
        self.provision_target_record(
            id,
            revision,
            launchers,
            display_name,
            active,
            Some(
                crate::control::session_execution::SessionExecutionTargetV1 {
                    version: 1,
                    broker_id: Uuid::new_v4(),
                    broker_profile_id: "local".into(),
                    source_identity_hash: "c".repeat(64),
                    template: crate::api::owned_executions::fixture::fixture_template(),
                },
            ),
        )
    }

    fn provision_target_record(
        &self,
        id: Uuid,
        revision: u64,
        launchers: &[&str],
        display_name: Option<&str>,
        active: bool,
        execution: Option<crate::control::session_execution::SessionExecutionTargetV1>,
    ) -> anyhow::Result<()> {
        let owned = self.state.owned_human.as_ref().unwrap();
        let (index, tenant) = self
            .state
            .tenants
            .iter()
            .enumerate()
            .find(|(_, tenant)| tenant.tenant_id == "tenant-a")
            .unwrap();
        let mut launchers: Vec<_> = launchers
            .iter()
            .map(|subject| self.principal(subject))
            .collect();
        launchers.sort();
        let command = crate::control::session_control::ProvisionSessionLaunchTargetV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            expected_revision: revision - 1,
            target: crate::control::session_control::SessionLaunchTargetRecordV1 {
                display_name: display_name.map(str::to_owned),
                version: if execution.is_some() { 2 } else { 1 },
                launch_target_id: id,
                revision,
                tenant_id: "tenant-a".into(),
                organization_scope: self
                    .organization_scope
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("admit a tenant A session before provisioning"),
                active,
                launchers,
                execution,
            },
        };
        let epoch = owned.owner.try_write_epoch()?;
        tenant
            .store
            .sqlite()?
            .provision_session_launch_target_scoped(&epoch, &owned.sources[index], &command)?;
        Ok(())
    }

    /// Advance only tenant A's SQLite control clock inside this test fixture so
    /// preparation expiration tests stay deterministic under parallel load.
    fn advance_tenant_a_clock(&self, seconds: i64) -> anyhow::Result<()> {
        let tenant = self
            .state
            .tenants
            .iter()
            .find(|tenant| tenant.tenant_id == "tenant-a")
            .unwrap();
        tenant.store.sqlite()?.advance_test_clock(seconds);
        Ok(())
    }

    async fn prepare(
        &self,
        bearer: &str,
        context: &str,
        operation: Uuid,
    ) -> anyhow::Result<(StatusCode, Value)> {
        call_with_context(
            &self.public,
            OWNED_PREPARE_PATH,
            Some(bearer),
            Some(
                json!({"version":1,"operation_id":operation,"launch_target_id":self.target,
                "expected_target_revision":1,"expires_at":self.expires_at}),
            ),
            Some(context),
        )
        .await
    }

    /// The registered session id of an admitted bearer.
    fn session_id(&self, bearer: &str) -> Uuid {
        self.state
            .oidc
            .as_ref()
            .unwrap()
            .registry
            .lock()
            .unwrap()
            .sessions
            .values()
            .find(|session| session.proof.digest == raw_digest(bearer))
            .map(|session| session.binding.session_id)
            .unwrap()
    }

    /// Run the real owned logout of `bearer` inside the next owned Store
    /// transaction, after the handler's checks, while that operation holds the
    /// owner write epoch. Returns the slot that receives the logout response.
    fn logout_at_commit(&self, bearer: &str) -> LogoutSlot {
        let id = self.session_id(bearer);
        let logged_out = std::sync::Arc::new(std::sync::Mutex::new(None));
        let state = self.state.clone();
        let raw = bearer.to_owned();
        let slot = logged_out.clone();
        *self.state.human.before_session_commit.lock().unwrap() = Some(Box::new(move || {
            let owned = state.owned_human.as_ref().unwrap();
            let oidc = state.oidc.as_ref().unwrap();
            let body: Logout =
                serde_json::from_value(json!({"version":1,"authentication_id":id,"generation":1}))
                    .unwrap();
            let response = owned_native_logout(
                &state,
                owned,
                oidc,
                &axum::http::HeaderMap::new(),
                body,
                Some(&raw),
                None,
            );
            *slot.lock().unwrap() = Some(
                response
                    .map(|outcome| outcome.into_json_without_provider().0)
                    .map_err(|e| e.0),
            );
        }));
        logged_out
    }

    /// Retained launches of one tenant, read from its file.
    fn launches(&self, tenant: &str) -> anyhow::Result<i64> {
        let db = rusqlite::Connection::open_with_flags(
            self.root.join(format!("tenants/{tenant}/audit.sqlite")),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Ok(
            db.query_row("SELECT COUNT(*) FROM session_launches", [], |row| {
                row.get(0)
            })?,
        )
    }

    /// Retained preparations of one tenant, read from its file.
    fn preparations(&self, tenant: &str) -> anyhow::Result<Vec<String>> {
        let db = rusqlite::Connection::open_with_flags(
            self.root.join(format!("tenants/{tenant}/audit.sqlite")),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut statement = db.prepare("SELECT principal_key FROM session_preparations")?;
        let keys = statement
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(keys)
    }
}

#[tokio::test]
async fn target_discovery_pages_only_current_nominative_metadata() -> anyhow::Result<()> {
    const PATH: &str = "/api/v1/human/owned/sessions/targets";
    let fixture = LaunchFixture::new().await?;
    let (bearer, context) = fixture
        .admit("launcher", &["launcher"], "list-owner")
        .await?;
    let (other, other_context) = fixture
        .admit("second-launcher", &["launcher"], "list-other")
        .await?;
    let (member, member_context) = fixture
        .admit("member", &["launcher"], "list-member")
        .await?;
    let named = fixture.target;
    let unnamed = Uuid::new_v4();
    fixture.provision_discovery_target(
        Uuid::new_v4(),
        1,
        &["member"],
        Some("Autre compte"),
        true,
    )?;
    fixture.provision_discovery_target(named, 1, &["launcher"], Some("Atelier local"), true)?;
    fixture.provision_discovery_target(Uuid::new_v4(), 1, &["launcher"], Some("Retirée"), false)?;
    fixture.provision_discovery_target(unnamed, 1, &["launcher"], None, true)?;
    let first = format!("{PATH}?limit=1");
    let (status, page) =
        call_with_context(&fixture.public, &first, Some(&bearer), None, Some(&context)).await?;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["count_scope"], "page");
    assert_eq!(page["context_id"], context);
    assert_eq!(
        page["items"],
        json!([{"launch_target_id":named,"display_name":"Atelier local","revision":"1"}])
    );
    let receipt = &page["read_receipt"]["audit_event_id"];
    assert!(Uuid::parse_str(receipt.as_str().unwrap()).is_ok());
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = format!("{first}&cursor={cursor}");
    let (status, last) =
        call_with_context(&fixture.public, &next, Some(&bearer), None, Some(&context)).await?;
    assert_eq!(status, StatusCode::OK, "{last}");
    assert_eq!(
        last["items"],
        json!([{"launch_target_id":unnamed,"display_name":null,"revision":"1"}])
    );
    assert_eq!(last["has_more"], false);
    assert!(last["next_cursor"].is_null());
    assert_ne!(&last["read_receipt"]["audit_event_id"], receipt);
    let (status, _) = call_with_context(
        &fixture.public,
        &next,
        Some(&other),
        None,
        Some(&other_context),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, empty) = call_with_context(
        &fixture.public,
        PATH,
        Some(&other),
        None,
        Some(&other_context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["items"], json!([]));
    assert!(empty["read_receipt"]["audit_event_id"].is_string());
    let (status, _) = call_with_context(
        &fixture.public,
        PATH,
        Some(&member),
        None,
        Some(&member_context),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A public choice is never a grant. Prepare resolves the current revision
    // and checks the current launcher independently of the earlier read.
    fixture.provision_discovery_target(named, 2, &["launcher"], Some("Atelier révisé"), true)?;
    let (status, changed) = fixture.prepare(&bearer, &context, Uuid::new_v4()).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{changed}");
    assert_eq!(changed["error"]["retry_action"], "reread");
    fixture.provision_discovery_target(named, 3, &["other"], Some("Atelier révisé"), true)?;
    let (status, removed) = fixture.prepare(&bearer, &context, Uuid::new_v4()).await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "{removed}");
    Ok(())
}

/// A user may reach an authorized target beyond a full window of other
/// principals' targets without receiving any metadata about those targets.
#[tokio::test]
async fn target_discovery_continues_across_an_empty_authorized_page() -> anyhow::Result<()> {
    const PATH: &str = "/api/v1/human/owned/sessions/targets";
    let fixture = LaunchFixture::new().await?;
    // Resolve the actual tenant A organization before offline provisioning.
    // The launcher receives its own fresh admission after the catalog is ready.
    fixture
        .admit("member", &["launcher"], "sparse-catalog-scope")
        .await?;
    for _ in 0..crate::audit::session_prepare::targets::MAX_CATALOG_ROWS_PER_READ {
        fixture.provision_discovery_target(Uuid::new_v4(), 1, &["member"], None, true)?;
    }
    let named = Uuid::new_v4();
    fixture.provision_discovery_target(named, 1, &["launcher"], Some("Atelier"), true)?;
    // Populate the offline catalog before starting the bounded OIDC admission.
    let (bearer, context) = fixture
        .admit("launcher", &["launcher"], "sparse-owner")
        .await?;
    let (status, page) =
        call_with_context(&fixture.public, PATH, Some(&bearer), None, Some(&context)).await?;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"], json!([]));
    assert_eq!(page["has_more"], true);
    let next = format!("{PATH}?cursor={}", page["next_cursor"].as_str().unwrap());
    let (status, last) =
        call_with_context(&fixture.public, &next, Some(&bearer), None, Some(&context)).await?;
    assert_eq!(status, StatusCode::OK, "{last}");
    assert_eq!(
        last["items"],
        json!([{"launch_target_id":named,"display_name":"Atelier","revision":"1"}])
    );
    assert_eq!(last["has_more"], false);
    assert!(last["next_cursor"].is_null());
    Ok(())
}

#[tokio::test]
async fn owned_oidc_identity_reports_launch_rights_from_ceiling_and_membership()
-> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    for (subject, roles, id, permission) in [
        ("launcher", &["launcher"][..], "rights-launcher", "granted"),
        // The membership holds LaunchSession, the claim ceiling does not.
        ("launcher", &["reader"][..], "rights-ceiling", "not_granted"),
        // The claim ceiling holds LaunchSession, the membership does not.
        ("member", &["launcher"][..], "rights-member", "not_granted"),
    ] {
        let bearer = fixture.bearer(subject, roles, id);
        admit_native_session(&fixture.public, &fixture.native, &bearer).await?;
        let context = personal_identity_context(&fixture.public, &bearer).await?;
        assert_eq!(context["tenant_id"], "tenant-a");
        for operation in ["session_launch_prepare", "session_launch"] {
            // The route serves OIDC proofs; the permission is the context's own.
            assert_eq!(
                operation_access(&context, operation),
                (json!(permission), json!("available")),
                "{subject} {id} {operation}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn owned_oidc_human_prepares_rereads_and_launches_only_its_own_preparation()
-> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (launcher, launcher_context) = fixture
        .admit("launcher", &["launcher"], "own-launcher")
        .await?;
    let (second, second_context) = fixture
        .admit("second-launcher", &["launcher"], "own-second")
        .await?;
    let (member, member_context) = fixture.admit("member", &["launcher"], "own-member").await?;
    fixture.provision_target(&["launcher", "second-launcher", "member"])?;
    let operation = Uuid::new_v4();
    let (status, prepared) = fixture
        .prepare(&launcher, &launcher_context, operation)
        .await?;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    assert_eq!(prepared["replayed"], false);
    let preparation = format!("/api/v1/human/owned/sessions/preparations/{operation}");
    let (status, reread) = call_with_context(
        &fixture.public,
        &preparation,
        Some(&launcher),
        None,
        Some(&launcher_context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{reread}");
    assert_eq!(reread["input_hash"], prepared["input_hash"]);
    // Another launcher of the same tenant cannot read or consume it.
    let audited = tenant_a_audit(&fixture.root)?;
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                &preparation,
                Some(&second),
                None,
                Some(&second_context)
            )
            .await?
        ),
        (StatusCode::FORBIDDEN, json!("permission_denied"))
    );
    let launch = json!({"version":1,"operation_id":Uuid::new_v4(),"launch_target_id":fixture.target,
        "expected_target_revision":1,"preparation_operation_id":operation,
        "preparation_input_hash":prepared["input_hash"]});
    for (bearer, context) in [(&second, &second_context), (&member, &member_context)] {
        assert_eq!(
            error_code(
                &call_with_context(
                    &fixture.public,
                    OWNED_LAUNCH_PATH,
                    Some(bearer),
                    Some(launch.clone()),
                    Some(context)
                )
                .await?
            ),
            (StatusCode::FORBIDDEN, json!("permission_denied"))
        );
    }
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    let (status, launched) = call_with_context(
        &fixture.public,
        OWNED_LAUNCH_PATH,
        Some(&launcher),
        Some(launch),
        Some(&launcher_context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{launched}");
    assert_eq!(launched["replayed"], false);
    assert!(!launched["session_id"].as_str().unwrap().is_empty());
    assert_eq!(
        fixture.preparations("tenant-a")?,
        vec![fixture.principal("launcher").key()?]
    );
    Ok(())
}

#[tokio::test]
async fn owned_oidc_prepare_refuses_missing_launch_session_and_another_tenant() -> anyhow::Result<()>
{
    let fixture = LaunchFixture::new().await?;
    let (_launcher, launcher_context) = fixture
        .admit("launcher", &["launcher"], "refuse-launcher")
        .await?;
    let (ceiling, ceiling_context) = fixture
        .admit("launcher", &["reader"], "refuse-ceiling")
        .await?;
    let (member, member_context) = fixture
        .admit("member", &["launcher"], "refuse-member")
        .await?;
    let (other, other_context) = fixture
        .admit("b-launcher", &["launcher"], "refuse-other")
        .await?;
    // Both A principals pass the ACL: the refusals come from LaunchSession.
    fixture.provision_target(&["launcher", "member"])?;
    let audited = tenant_a_audit(&fixture.root)?;
    for (bearer, context) in [(&ceiling, &ceiling_context), (&member, &member_context)] {
        assert_eq!(
            error_code(&fixture.prepare(bearer, context, Uuid::new_v4()).await?),
            (StatusCode::FORBIDDEN, json!("permission_denied"))
        );
    }
    // Tenant B's proof cannot borrow A's context, nor reach A's target from B.
    assert_eq!(
        error_code(
            &fixture
                .prepare(&other, &launcher_context, Uuid::new_v4())
                .await?
        ),
        (StatusCode::FORBIDDEN, json!("context_invalid"))
    );
    assert_eq!(
        error_code(
            &fixture
                .prepare(&other, &other_context, Uuid::new_v4())
                .await?
        ),
        (StatusCode::NOT_FOUND, json!("not_found"))
    );
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    assert!(fixture.preparations("tenant-a")?.is_empty());
    assert!(fixture.preparations("tenant-b")?.is_empty());
    Ok(())
}

#[tokio::test]
async fn owned_logout_landing_inside_a_prepare_rolls_it_back() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (launcher, context) = fixture
        .admit("launcher", &["launcher"], "race-launcher")
        .await?;
    fixture.provision_target(&["launcher"])?;
    let id = fixture.session_id(&launcher);
    let logged_out = fixture.logout_at_commit(&launcher);
    let audited = tenant_a_audit(&fixture.root)?;
    assert_eq!(
        error_code(&fixture.prepare(&launcher, &context, Uuid::new_v4()).await?),
        (StatusCode::FORBIDDEN, json!("context_revoked"))
    );
    assert_eq!(
        logged_out.lock().unwrap().take(),
        Some(Ok(
            json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"unavailable"})
        ))
    );
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    assert!(fixture.preparations("tenant-a")?.is_empty());
    // The owed close is recorded by the next admission.
    fixture
        .admit("launcher", &["launcher"], "race-next")
        .await?;
    fixture
        .state
        .owned_human
        .as_ref()
        .unwrap()
        .inspect_authentication_for_test(|audit, access| {
            assert_eq!(
                audit.session_current_owned(access, id)?.unwrap().state,
                SessionState::Closed {
                    reason: Reason::UserRequested
                }
            );
            Ok(())
        })?;
    Ok(())
}

// Check the public contract independently from the selection of HTTP test cases below.
#[test]
fn owned_oidc_allowlist_excludes_methods_and_reads_closed_by_contract() {
    let routes = &crate::api::human::OWNED_OIDC_ROUTES;
    for documented_read in [
        "/human/identity",
        "/human/admin/configuration",
        "/human/export",
        "/human/ephemeral-sandboxes",
        "/human/persistent-workspaces",
    ] {
        assert!(
            routes.contains(&(axum::http::Method::GET, documented_read)),
            "missing documented OIDC read: GET {documented_read}"
        );
    }
    for opus_029_post in [
        "/human/ephemeral-sandboxes/{operation_id}/kill",
        "/human/persistent-workspaces/{workspace_id}/pause",
        "/human/persistent-workspaces/{workspace_id}/kill",
        "/human/data-workspaces/{data_workspace_id}/kill-switch",
    ] {
        assert!(
            routes.contains(&(axum::http::Method::POST, opus_029_post)),
            "OPUS-029: missing documented OIDC control route: POST {opus_029_post}"
        );
    }
    for (method, path) in routes {
        assert_ne!(
            method.as_str(),
            "HEAD",
            "unexpected OIDC admission: HEAD {path}"
        );
        let administration =
            path.starts_with("/human/admin/") || path.starts_with("/human/owned/admin/");
        if administration {
            assert_eq!(
                method.as_str(),
                "GET",
                "unexpected OIDC administration method on {path}"
            );
        }
    }
}

#[tokio::test]
async fn admitted_oidc_bearer_is_refused_on_every_owned_route_outside_the_allowlist()
-> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (bearer, context) = fixture
        .admit("launcher", &["launcher"], "allowlist")
        .await?;
    let owned = fixture.state.owned_human.as_ref().unwrap();
    let records = || {
        owned.inspect_authentication_for_test(|audit, access| {
            Ok(audit.verify_owned(access)?.records)
        })
    };
    let (audited, authenticated) = (tenant_a_audit(&fixture.root)?, records()?);
    let concrete = |template: &str| {
        template
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "00000000-0000-4000-8000-000000000001"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    };
    let allowed = |method: &axum::http::Method, template: &str| {
        crate::api::human::OWNED_OIDC_ROUTES
            .iter()
            .any(|(allowed, route)| {
                allowed == method && template.strip_prefix(crate::api::API_PREFIX) == Some(*route)
            })
    };
    // The routes table drives every human route; the session journey routes
    // outside the gate table are listed explicitly.
    let mut cases: Vec<(axum::http::Method, String)> = Vec::new();
    for (template, methods) in crate::api::human_sources::REGISTERED_ROUTES {
        if !template.starts_with("/api/v1/human/") {
            continue;
        }
        for method in *methods {
            let method = axum::http::Method::from_bytes(method.as_bytes())?;
            if !allowed(&method, template)
                && !cases.contains(&(method.clone(), template.to_string()))
            {
                cases.push((method, template.to_string()));
            }
        }
    }
    for (method, template) in [
        ("POST", "/api/v1/human/admin/grants"),
        ("POST", "/api/v1/human/owned/admin/grants"),
        ("POST", "/api/v1/human/admin/memberships/{membership_id}"),
        (
            "POST",
            "/api/v1/human/owned/admin/memberships/{membership_id}",
        ),
        ("POST", "/api/v1/human/owned/admin/workers/{id}/settle"),
        (
            "HEAD",
            "/api/v1/human/owned/sessions/messages/{operation_id}",
        ),
        (
            "HEAD",
            "/api/v1/human/owned/sessions/preparations/{operation_id}",
        ),
        ("HEAD", "/api/v1/human/identity"),
        ("HEAD", "/api/v1/human/resources"),
    ] {
        let method = axum::http::Method::from_bytes(method.as_bytes())?;
        assert!(!allowed(&method, template));
        if !cases.contains(&(method.clone(), template.to_string())) {
            cases.push((method, template.to_string()));
        }
    }
    assert!(cases.len() > 20, "{} cases", cases.len());
    for (method, template) in cases {
        let head = method == axum::http::Method::HEAD;
        let (status, body) = raw_call(
            &fixture.public,
            method.clone(),
            &concrete(&template),
            &bearer,
            Some(&context),
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {template}"
        );
        if !head {
            assert_eq!(
                body.as_ref().map(|body| body["error"]["code"].clone()),
                Some(json!("identity_unavailable")),
                "{method} {template}"
            );
        }
    }
    // Control: without any bearer the routes that the owned route gate admits
    // answer an authentication refusal, so the 503 above is the bearer gate's.
    // The owned OIDC fixture has no local credential, so this no-bearer control
    // stands in for a local-credential control on these routes.
    for (method, path) in [
        ("POST", "/api/v1/human/owned/admin/grants"),
        (
            "POST",
            "/api/v1/human/owned/admin/workers/00000000-0000-4000-8000-000000000001/settle",
        ),
    ] {
        let mut request = Request::builder().method(method).uri(path);
        let body = if method == "POST" {
            request = request.header("content-type", "application/json");
            Body::from("{}")
        } else {
            Body::empty()
        };
        let response = fixture.public.clone().oneshot(request.body(body)?).await?;
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await?)?;
        assert_eq!(
            (status, body["error"]["code"].clone()),
            (StatusCode::UNAUTHORIZED, json!("authentication_required")),
            "{method} {path}"
        );
    }
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    assert_eq!(records()?, authenticated);
    Ok(())
}

/// One owned fixture with its public and native routers.
async fn owned_routers(
    root: &std::path::Path,
) -> anyhow::Result<(GatewayState, std::sync::Arc<OidcGateway>, Router, Router)> {
    let state = crate::setup::open_owned_gateway_fixture(root)?;
    let oidc = state.oidc.as_ref().unwrap().clone();
    oidc.provider
        .cache_test_signing_keys(&controlled::public_jwks())?;
    let public = crate::api::gateway_router(state.clone());
    let native = Router::new()
        .nest("/auth/oidc", crate::api::oidc::routes())
        .with_state(state.clone());
    Ok((state, oidc, public, native))
}

fn owned_tempdir() -> anyhow::Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?)
}

/// An owed close holds back only the owned admissions of its own tenants, and
/// a close whose durable session cannot settle is kept, never dropped.
#[tokio::test]
async fn an_owed_close_holds_back_only_its_own_tenants_admissions() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare_with(&root, 16, false, |manifest, issuer| {
        manifest["tenants"][1]["identities"] = json!([{
            "principal":{"kind":"human_oidc","issuer":issuer,"subject":"reader-b"},
            "display_name":"Fixture B Reader","capabilities":["read_metadata"]}]);
    })?;
    let token = |subject: &str, id: &str| {
        controlled::signed_token(&issuer, &client, subject, None, &["reader"], id, 300)
    };
    let (_state, oidc, public, native) = owned_routers(&root).await?;
    let profile = call(&public, "/auth/oidc/cli-profile", None, None).await?;
    assert_eq!(profile.0, StatusCode::OK);
    assert!(profile.1.get("owned_close_debt").is_none());
    let first = token("reader", "owed-a");
    admit_native_session(&public, &native, &first).await?;
    {
        let mut registry = oidc.registry.lock().unwrap();
        let session = registry
            .sessions
            .values()
            .find(|session| session.proof.digest == raw_digest(&first))
            .unwrap();
        // A durable session that does not exist cannot settle.
        let mut binding = session.binding.clone();
        binding.session_id = Uuid::new_v4();
        let owner = session.capacity_tenant;
        assert!(
            owner.is_some(),
            "the admission read back its charged tenant"
        );
        let debt = OwnedCloseDebt::new(&oidc, binding, CloseKind::Logout, owner);
        owe_owned_close(&mut registry, debt);
    }
    // One tenant now owes a close. Changing that private state must not
    // change the public response, even for an unauthenticated observer.
    let profile_with_debt = call(&public, "/auth/oidc/cli-profile", None, None).await?;
    assert_eq!(profile_with_debt, profile);
    admit_native_session(&public, &native, &token("reader-b", "free-b")).await?;
    let ticket = call(
        &public,
        "/auth/oidc/native-intent",
        None,
        Some(json!({"version":1,"action":{"kind":"login"}})),
    )
    .await?
    .1;
    let records = owned_records(&_state)?;
    let refused = call(
        &native,
        "/auth/oidc/admit",
        Some(&token("reader", "held-a")),
        Some(json!({"version":1,"intent_id":ticket["intent_id"]})),
    )
    .await?;
    assert_eq!(
        error_code(&refused),
        (StatusCode::SERVICE_UNAVAILABLE, json!("audit_unavailable"))
    );
    // Refused before its durable intention: the attempt wrote nothing.
    assert_eq!(owned_records(&_state)?, records);
    {
        let registry = oidc.registry.lock().unwrap();
        assert_eq!(registry.owned_close_debt.len(), 1);
        let status = owned_close_debt_status(&registry);
        assert_eq!(status.count, 1);
        assert_eq!(status.last_failure, Some("durable_state_unsettled"));
        assert!(!status.latched);
    }
    oidc.registry.lock().unwrap().owned_close_debt.clear();
    admit_native_session(&public, &native, &token("reader", "after-a")).await?;
    Ok(())
}

/// A concurrent read epoch only delays an owned logout: its close is recorded,
/// not owed, while the reader releases the gate within the bounded wait.
#[tokio::test]
async fn owned_logout_waits_briefly_for_a_concurrent_read_epoch() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let first =
        controlled::signed_token(&issuer, &client, "reader", None, &["reader"], "wait", 300);
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let session = admit_native_session(&public, &native, &first).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    let owned = state.owned_human.as_ref().unwrap();
    let reader = owned.owner.try_read_epoch()?;
    let (logout, ()) = tokio::join!(
        call(
            &native,
            "/auth/oidc/logout",
            Some(&first),
            Some(json!({"version":1,"authentication_id":id,"generation":1})),
        ),
        async {
            // Released once the logout is waiting, not after a guessed delay.
            owned.write_epoch_waiting.notified().await;
            drop(reader);
        }
    );
    let (status, closed) = logout?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(closed["audit"], "recorded", "{closed}");
    assert!(oidc.registry.lock().unwrap().owned_close_debt.is_empty());
    owned.inspect_authentication_for_test(|audit, access| {
        assert_eq!(
            audit.session_current_owned(access, id)?.unwrap().state,
            SessionState::Closed {
                reason: Reason::UserRequested
            }
        );
        Ok(())
    })?;
    Ok(())
}

/// An expired owned bearer is refused from memory, before any Auth5 read:
/// with the exclusive gate held, a read would answer 503 instead.
#[tokio::test]
async fn an_expired_owned_bearer_is_refused_before_any_auth5_read() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let first = controlled::signed_token(
        &issuer,
        &client,
        "reader",
        None,
        &["reader"],
        "expired",
        300,
    );
    let (state, oidc, public, native) = owned_routers(&root).await?;
    admit_native_session(&public, &native, &first).await?;
    oidc.registry
        .lock()
        .unwrap()
        .sessions
        .values_mut()
        .find(|session| session.proof.digest == raw_digest(&first))
        .unwrap()
        .proof
        .deadline = Instant::now();
    let gate = state
        .owned_human
        .as_ref()
        .unwrap()
        .owner
        .try_write_epoch()?;
    let refused = call(&public, "/api/v1/human/identity", Some(&first), None).await?;
    drop(gate);
    assert_eq!(
        error_code(&refused),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    Ok(())
}

/// The owned profile serves no native refresh: an admitted session's refresh
/// is refused before any registry or ledger change.
#[tokio::test]
async fn an_admitted_owned_session_cannot_start_a_native_refresh() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let first = controlled::signed_token(
        &issuer,
        &client,
        "reader",
        None,
        &["reader"],
        "refresh",
        300,
    );
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let session = admit_native_session(&public, &native, &first).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    let owned = state.owned_human.as_ref().unwrap();
    let records = || {
        owned.inspect_authentication_for_test(|audit, access| {
            Ok(audit.verify_owned(access)?.records)
        })
    };
    let before = records()?;
    let refused = call(
        &public,
        "/auth/oidc/native-intent",
        Some(&first),
        Some(
            json!({"version":1,"action":{"kind":"refresh","authentication_id":id,"generation":1}}),
        ),
    )
    .await?;
    assert_eq!(
        error_code(&refused),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("identity_unavailable")
        )
    );
    {
        let registry = oidc.registry.lock().unwrap();
        let session = registry.sessions.get(&id.to_string()).unwrap();
        assert!(!session.rotating && session.pending_refresh.is_none());
    }
    assert_eq!(records()?, before);
    Ok(())
}

/// A logout landing inside a launch rolls the launch back: no launch row, no
/// grant and no audit event; the preparation stays retained.
#[tokio::test]
async fn owned_logout_landing_inside_a_launch_rolls_it_back() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (launcher, context) = fixture
        .admit("launcher", &["launcher"], "launch-race")
        .await?;
    fixture.provision_target(&["launcher"])?;
    let operation = Uuid::new_v4();
    let (status, prepared) = fixture.prepare(&launcher, &context, operation).await?;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    let logged_out = fixture.logout_at_commit(&launcher);
    let audited = tenant_a_audit(&fixture.root)?;
    let launch = json!({"version":1,"operation_id":Uuid::new_v4(),"launch_target_id":fixture.target,
        "expected_target_revision":1,"preparation_operation_id":operation,
        "preparation_input_hash":prepared["input_hash"]});
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_LAUNCH_PATH,
                Some(&launcher),
                Some(launch),
                Some(&context),
            )
            .await?
        ),
        (StatusCode::FORBIDDEN, json!("context_revoked"))
    );
    assert_eq!(
        logged_out.lock().unwrap().take(),
        Some(Ok(
            json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"unavailable"})
        ))
    );
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    assert_eq!(fixture.launches("tenant-a")?, 0);
    assert_eq!(
        fixture.preparations("tenant-a")?,
        vec![fixture.principal("launcher").key()?]
    );
    Ok(())
}

/// The registry is re-checked immediately before COMMIT: an OIDC session
/// withdrawn there is its own refusal, distinct from a revoked local identity.
#[tokio::test]
async fn an_oidc_session_withdrawn_just_before_commit_is_its_own_refusal() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (launcher, context) = fixture
        .admit("launcher", &["launcher"], "withdrawn")
        .await?;
    fixture.provision_target(&["launcher"])?;
    let key = fixture.session_id(&launcher).to_string();
    let oidc = fixture.state.oidc.as_ref().unwrap().clone();
    *fixture.state.human.before_session_commit.lock().unwrap() = Some(Box::new(move || {
        oidc.registry.lock().unwrap().sessions.remove(&key);
    }));
    let audited = tenant_a_audit(&fixture.root)?;
    assert_eq!(
        error_code(&fixture.prepare(&launcher, &context, Uuid::new_v4()).await?),
        (StatusCode::UNAUTHORIZED, json!("oidc_session_closed"))
    );
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    assert!(fixture.preparations("tenant-a")?.is_empty());
    Ok(())
}

/// An expired OIDC session that has not yet been swept out of `registry.sessions`
/// (still present, `!rotating`) must be refused at the pre-COMMIT linearization
/// point for both prepare and launch, leaving the Store untouched.
#[tokio::test]
async fn an_oidc_session_expired_just_before_commit_is_refused() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (launcher, context) = fixture
        .admit("launcher", &["launcher"], "expired-at-prepare")
        .await?;
    fixture.provision_target(&["launcher"])?;
    let key = fixture.session_id(&launcher).to_string();
    let oidc = fixture.state.oidc.as_ref().unwrap().clone();
    let expire_key = key.clone();
    *fixture.state.human.before_session_commit.lock().unwrap() = Some(Box::new(move || {
        let mut registry = oidc.registry.lock().unwrap();
        let session = registry.sessions.get_mut(&expire_key).unwrap();
        session.proof.expires_at = chrono::Utc::now().timestamp() - 1;
    }));
    let audited = tenant_a_audit(&fixture.root)?;
    assert_eq!(
        error_code(&fixture.prepare(&launcher, &context, Uuid::new_v4()).await?),
        (StatusCode::UNAUTHORIZED, json!("oidc_session_closed"))
    );
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    assert!(fixture.preparations("tenant-a")?.is_empty());
    {
        let registry = fixture
            .state
            .oidc
            .as_ref()
            .unwrap()
            .registry
            .lock()
            .unwrap();
        let session = registry.sessions.get(&key).unwrap();
        assert!(!session.rotating);
    }

    // Also prove monotonic deadline expiry just before a launch COMMIT.
    let (second, second_context) = fixture
        .admit("launcher", &["launcher"], "expired-at-launch")
        .await?;
    let operation = Uuid::new_v4();
    let (status, prepared) = fixture.prepare(&second, &second_context, operation).await?;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    let second_key = fixture.session_id(&second).to_string();
    let oidc = fixture.state.oidc.as_ref().unwrap().clone();
    let deadline_key = second_key.clone();
    *fixture.state.human.before_session_commit.lock().unwrap() = Some(Box::new(move || {
        let mut registry = oidc.registry.lock().unwrap();
        let session = registry.sessions.get_mut(&deadline_key).unwrap();
        session.proof.deadline = Instant::now();
    }));
    let audited_before_launch = tenant_a_audit(&fixture.root)?;
    let launch = json!({
        "version": 1,
        "operation_id": Uuid::new_v4(),
        "launch_target_id": fixture.target,
        "expected_target_revision": 1,
        "preparation_operation_id": operation,
        "preparation_input_hash": prepared["input_hash"],
    });
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_LAUNCH_PATH,
                Some(&second),
                Some(launch),
                Some(&second_context),
            )
            .await?
        ),
        (StatusCode::UNAUTHORIZED, json!("oidc_session_closed"))
    );
    assert_eq!(tenant_a_audit(&fixture.root)?, audited_before_launch);
    assert_eq!(fixture.launches("tenant-a")?, 0);
    {
        let registry = fixture
            .state
            .oidc
            .as_ref()
            .unwrap()
            .registry
            .lock()
            .unwrap();
        let session = registry.sessions.get(&second_key).unwrap();
        assert!(!session.rotating);
    }
    Ok(())
}

/// identity_sync retires the contexts it has just registered for an OIDC
/// session when a source's discovery generation changes under it.
#[tokio::test]
async fn identity_sync_retires_fresh_oidc_contexts_when_a_generation_changes() -> anyhow::Result<()>
{
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let first = controlled::signed_token(
        &issuer,
        &client,
        "reader",
        None,
        &["reader"],
        "generation",
        300,
    );
    let (state, oidc, public, native) = owned_routers(&root).await?;
    admit_native_session(&public, &native, &first).await?;
    let proof = oidc
        .registry
        .lock()
        .unwrap()
        .sessions
        .values()
        .find(|session| session.proof.digest == raw_digest(&first))
        .map(|session| session.proof.clone())
        .unwrap();
    // Positive control: an unchanged generation keeps the registered contexts.
    let (status, _) = call(&public, "/api/v1/human/identity", Some(&first), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(state.human.live_oidc_contexts(&proof) > 0);
    let index = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == "tenant-a")
        .unwrap();
    let changed = state.clone();
    *state.human.before_identity_generation_check.lock().unwrap() = Some(Box::new(move || {
        changed
            .owned_human
            .as_ref()
            .unwrap()
            .advance_discovery_generation_for_test(index);
    }));
    let refused = call(&public, "/api/v1/human/identity", Some(&first), None).await?;
    assert_eq!(
        error_code(&refused),
        (StatusCode::FORBIDDEN, json!("context_revoked"))
    );
    assert_eq!(state.human.live_oidc_contexts(&proof), 0);
    Ok(())
}

fn reader_token(issuer: &str, client: &str, id: &str) -> String {
    controlled::signed_token(issuer, client, "reader", None, &["reader"], id, 300)
}

fn owned_session_state(state: &GatewayState, id: Uuid) -> anyhow::Result<Option<SessionState>> {
    state
        .owned_human
        .as_ref()
        .unwrap()
        .inspect_authentication_for_test(|audit, access| {
            Ok(audit
                .session_current_owned(access, id)?
                .map(|current| current.state))
        })
}

fn owned_records(state: &GatewayState) -> anyhow::Result<u64> {
    state
        .owned_human
        .as_ref()
        .unwrap()
        .inspect_authentication_for_test(|audit, access| Ok(audit.verify_owned(access)?.records))
}

/// A restart re-admits no session: the startup reconciliation closes each one
/// a previous process left durably Active (Expiration, `interrupted`) before
/// serving, and the tenant admits again.
#[tokio::test]
async fn owned_startup_closes_every_session_a_previous_process_left_active() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    // Two admissions with their held closes fit tenant A's part.
    let (issuer, client) = prepare(&root, 8, false)?;
    let left = reader_token(&issuer, &client, "left-active");
    let (id, left_active) = {
        let (state, _oidc, public, native) = owned_routers(&root).await?;
        let session = admit_native_session(&public, &native, &left).await?;
        let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
        assert_eq!(owned_session_state(&state, id)?, Some(SessionState::Active));
        // The process ends without a logout.
        (id, owned_records(&state)?)
    };
    let reconciled = {
        let (state, oidc, public, _native) = owned_routers(&root).await?;
        assert_eq!(
            owned_session_state(&state, id)?,
            Some(SessionState::Closed {
                reason: Reason::Interrupted
            })
        );
        assert!(oidc.registry.lock().unwrap().owned_close_debt.is_empty());
        let profile = call(&public, "/auth/oidc/cli-profile", None, None).await?.1;
        assert!(
            profile.get("owned_close_debt").is_none(),
            "anonymous cli-profile must not expose global close-debt state: {profile}"
        );
        owned_records(&state)?
    };
    // A startup with nothing left Active writes only what any startup does
    // (its source incarnation): the reconciliation above wrote exactly the
    // Expiration intention and its close on top of that.
    let (state, _oidc, public, native) = owned_routers(&root).await?;
    let plain = owned_records(&state)? - reconciled;
    assert_eq!(
        plain, 1,
        "a startup appends its source incarnation, nothing else"
    );
    assert_eq!(reconciled - left_active, plain + 2);
    assert_eq!(
        error_code(&call(&public, "/api/v1/human/identity", Some(&left), None).await?),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    admit_native_session(&public, &native, &reader_token(&issuer, &client, "after")).await?;
    Ok(())
}

/// An admitted owned session that is no longer fresh is retired by the next
/// owned admission of its tenant: its contexts end and its Expiration close is
/// recorded before the new session opens.
#[tokio::test]
async fn an_expired_owned_session_is_closed_by_the_next_admission_of_its_tenant()
-> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let expiring = reader_token(&issuer, &client, "expiring");
    let session = admit_native_session(&public, &native, &expiring).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    let (status, _) = call(&public, "/api/v1/human/identity", Some(&expiring), None).await?;
    assert_eq!(status, StatusCode::OK);
    let proof = {
        let mut registry = oidc.registry.lock().unwrap();
        let session = registry.sessions.get_mut(&id.to_string()).unwrap();
        // Past its absolute deadline: no longer fresh, still registered.
        session.proof.deadline = Instant::now();
        session.proof.clone()
    };
    assert!(state.human.live_oidc_contexts(&proof) > 0);
    assert_eq!(
        error_code(&call(&public, "/api/v1/human/identity", Some(&expiring), None).await?),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    assert_eq!(owned_session_state(&state, id)?, Some(SessionState::Active));
    admit_native_session(&public, &native, &reader_token(&issuer, &client, "next")).await?;
    {
        let registry = oidc.registry.lock().unwrap();
        assert!(!registry.sessions.contains_key(&id.to_string()));
        assert!(registry.owned_close_debt.is_empty());
    }
    assert_eq!(state.human.live_oidc_contexts(&proof), 0);
    assert_eq!(
        owned_session_state(&state, id)?,
        Some(SessionState::Closed {
            reason: Reason::Expired
        })
    );
    Ok(())
}

/// OPUS-179: an owned Web session that is no longer fresh is swept like a
/// native one. Reaching the 64-session per-principal cap with expired Web
/// sessions no longer locks out the principal with `429 capacity_exhausted`:
/// the next admission retires the expired Web sessions, records their Expired
/// closes in Auth5, and opens.
#[tokio::test]
async fn opus_179_expired_owned_web_sessions_are_swept_and_never_lock_out_their_principal()
-> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 128, false)?;
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let web_client = oidc.config.provider.web_client_id.clone();
    let mut expired_web = Vec::new();
    for index in 0..2u8 {
        let raw = controlled::signed_token(
            &issuer,
            &web_client,
            "reader",
            None,
            &["reader"],
            &format!("web-{index}"),
            300,
        );
        let access = oidc.provider.verify_access(&raw).await.unwrap();
        // What the callback holds while it installs: its exchange marker.
        let (key, transaction, session) = ([index; 32], Uuid::new_v4(), Uuid::new_v4());
        oidc.registry.lock().unwrap().exchanging.insert(
            key,
            ExchangeMarker {
                transaction_id: transaction,
                session_id: session,
                expected_correlation_token: [0; 32],
                created: Instant::now(),
            },
        );
        let binding = state
            .blocking_identity(move |state| {
                let oidc = configured(&state)?;
                let record = record(
                    &oidc,
                    Action::Login,
                    session,
                    &oidc.config.provider.web_client_id,
                    None,
                    Some(transaction),
                    Uuid::new_v4(),
                );
                install(
                    &state,
                    &oidc,
                    NewAdmission {
                        record,
                        access,
                        raw: &raw,
                        refresh: None,
                        logout_context: None,
                        kind: SessionKind::WebPkce,
                        browser_transaction: Some((key, transaction)),
                    },
                )
            })
            .await
            .unwrap();
        // Delivered: the callback drops its marker once installed.
        oidc.registry.lock().unwrap().exchanging.remove(&key);
        assert_eq!(
            owned_session_state(&state, binding.session_id)?,
            Some(SessionState::Active)
        );
        expired_web.push(binding.session_id);
    }
    // Fill the remaining 62 slots of the 64-session per-principal cap with
    // fresh Web sessions so the principal is exactly at cap before expiry sweep,
    // without overflowing MAX_EPOCH_TIME in unoptimized debug builds.
    let mut fresh_web = Vec::new();
    {
        let mut registry = oidc.registry.lock().unwrap();
        let template_id = expired_web[0].to_string();
        let template_proof = registry.sessions[&template_id].proof.clone();
        let template_binding = registry.sessions[&template_id].binding.clone();
        let template_access = Arc::clone(&registry.sessions[&template_id].access);
        let template_created = registry.sessions[&template_id].created;
        let template_used = registry.sessions[&template_id].used;
        let template_max_expiry = registry.sessions[&template_id].maximum_expiry;
        let template_capacity_tenant = registry.sessions[&template_id].capacity_tenant;
        for index in 2..64u8 {
            let sid = Uuid::new_v4();
            let mut proof = template_proof.clone();
            proof.authentication_id = sid.to_string();
            proof.digest[0] ^= index;
            let mut binding = template_binding.clone();
            binding.session_id = sid;
            registry.sessions.insert(
                sid.to_string(),
                Session {
                    proof,
                    binding,
                    access: Arc::clone(&template_access),
                    logout_context: None,
                    created: template_created,
                    used: template_used,
                    rotating: false,
                    pending_refresh: None,
                    maximum_expiry: template_max_expiry,
                    registry_tenants: None,
                    capacity_tenant: template_capacity_tenant,
                },
            );
            fresh_web.push(sid);
        }
        assert_eq!(registry.sessions.len(), 64);
        // Past their absolute deadline: no longer fresh, still registered.
        for id in &expired_web {
            registry
                .sessions
                .get_mut(&id.to_string())
                .unwrap()
                .proof
                .deadline = Instant::now();
        }
    }
    admit_native_session(&public, &native, &reader_token(&issuer, &client, "next")).await?;
    {
        let registry = oidc.registry.lock().unwrap();
        assert!(registry.owned_close_debt.is_empty());
        for id in &expired_web {
            assert!(!registry.sessions.contains_key(&id.to_string()), "{id}");
        }
        for id in &fresh_web {
            assert!(registry.sessions.contains_key(&id.to_string()), "{id}");
        }
    }
    for id in &expired_web {
        assert_eq!(
            owned_session_state(&state, *id)?,
            Some(SessionState::Closed {
                reason: Reason::Expired,
            }),
            "{id}"
        );
    }
    Ok(())
}

/// A logout whose bounded wait ends with the gate still held owes its close
/// as `write_gate_busy`, reported by the CLI profile; access is already gone,
/// and the next admission of its tenant records the close.
#[tokio::test]
async fn an_owned_logout_past_its_bounded_wait_owes_a_write_gate_busy_close() -> anyhow::Result<()>
{
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let first = reader_token(&issuer, &client, "busy");
    let session = admit_native_session(&public, &native, &first).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    let owned = state.owned_human.as_ref().unwrap();
    // Held past the logout's 250 ms wait.
    let reader = owned.owner.try_read_epoch()?;
    let (status, closed) = call(
        &native,
        "/auth/oidc/logout",
        Some(&first),
        Some(json!({"version":1,"authentication_id":id,"generation":1})),
    )
    .await?;
    drop(reader);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        closed,
        json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"unavailable"})
    );
    // Anonymous CLI profile must not expose process-wide close-debt state;
    // tenant-scoped close-debt details stay on the authenticated admin route.
    let profile = call(&public, "/auth/oidc/cli-profile", None, None).await?.1;
    assert!(
        profile.get("owned_close_debt").is_none(),
        "anonymous cli-profile must omit owned_close_debt: {profile}"
    );
    let entries = oidc.owned_close_debt_entries().unwrap();
    assert_eq!(
        entries
            .iter()
            .take(4)
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>(),
        vec![
            "oidc_close_debt=owed",
            "oidc_close_debt_count=1",
            "oidc_close_debt_unattributed=0",
            "oidc_close_debt_unattributed_dropped=0"
        ]
    );
    assert_eq!(
        entries[5],
        ("oidc_close_debt_last_failure", "write_gate_busy".to_owned())
    );
    assert_eq!(owned_session_state(&state, id)?, Some(SessionState::Active));
    assert_eq!(
        error_code(&call(&public, "/api/v1/human/identity", Some(&first), None).await?),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    admit_native_session(&public, &native, &reader_token(&issuer, &client, "after")).await?;
    assert!(oidc.registry.lock().unwrap().owned_close_debt.is_empty());
    assert_eq!(
        owned_session_state(&state, id)?,
        Some(SessionState::Closed {
            reason: Reason::UserRequested
        })
    );
    Ok(())
}

/// The owned profile refuses `/auth/oidc/status` at the gateway, and the
/// handler itself never reaps an owned session through the legacy ledger.
#[tokio::test]
async fn owned_status_is_refused_and_never_reaps_an_owned_session() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let session =
        admit_native_session(&public, &native, &reader_token(&issuer, &client, "status")).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    oidc.registry
        .lock()
        .unwrap()
        .sessions
        .get_mut(&id.to_string())
        .unwrap()
        .proof
        .deadline = Instant::now();
    let records = owned_records(&state)?;
    let (status, body) = call(&public, "/auth/oidc/status", None, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("owned_close_debt").is_none(), "{body}");
    assert!(
        oidc.registry
            .lock()
            .unwrap()
            .sessions
            .contains_key(&id.to_string())
    );
    assert_eq!(owned_session_state(&state, id)?, Some(SessionState::Active));
    assert_eq!(owned_records(&state)?, records);
    Ok(())
}

/// A bare owed close for one owner, on a binding no durable session has.
fn unbacked_debt(owner: Option<RegistryTenantKey>) -> OwnedCloseDebt {
    let issuer = "https://issuer.example";
    let principal = PrincipalRefV1::HumanOidc {
        issuer: issuer.into(),
        subject: "unbacked".into(),
    };
    let session_id = Uuid::new_v4();
    OwnedCloseDebt {
        binding: SessionBinding {
            session_id,
            generation: 1,
            principal: principal.clone(),
            issuer: issuer.into(),
            client_id: "cli".into(),
            kind: SessionKind::NativeCli,
            access_fingerprint: Fingerprint::access_token("unbacked"),
            refresh_fingerprint: None,
            expires_at_unix_seconds: 0,
        },
        intention: AuthenticationRecordV1 {
            operation_id: Uuid::new_v4(),
            action: Action::Logout,
            phase: Phase::Intention,
            issuer: issuer.into(),
            client_id: "cli".into(),
            principal: Some(principal),
            transaction_id: None,
            session_id: Some(session_id),
            causal: None,
        },
        kind: CloseKind::Logout,
        owner,
        since: Instant::now(),
        reason: CloseDebtReason::InFlight,
    }
}

/// The admission gate's branches: a close charged to one tenant holds back
/// only the admissions that include it, an unattributed close (`None`) holds
/// back none, and an admission without verified tenants waits for any charged
/// close or latch. Each tenant, and the unattributed closes, has its own share
/// of the bound: beyond it only that tenant is latched, never another, and an
/// unattributed close is dropped and counted.
#[test]
fn the_close_debt_gate_follows_the_charged_tenant_and_its_share() {
    let limits = RegistryTenantLimits::new(["tenant-a".to_owned(), "tenant-b".to_owned()]).unwrap();
    let a = limits
        .verified_memberships(&["tenant-a".to_owned()])
        .unwrap();
    let b = limits
        .verified_memberships(&["tenant-b".to_owned()])
        .unwrap();
    let both = limits
        .verified_memberships(&["tenant-a".to_owned(), "tenant-b".to_owned()])
        .unwrap();
    let key_a = a.keys().next().unwrap();
    let key_b = b.keys().next().unwrap();
    let mut registry = Registry {
        tenant_limits: Some(limits),
        ..Registry::default()
    };
    let gate = |registry: &Registry| {
        [
            owes_owned_close(registry, None),
            owes_owned_close(registry, Some(&a)),
            owes_owned_close(registry, Some(&b)),
            owes_owned_close(registry, Some(&both)),
        ]
    };
    assert_eq!(gate(&registry), [false; 4]);
    owe_owned_close(&mut registry, unbacked_debt(Some(key_a)));
    assert_eq!(gate(&registry), [true, true, false, true]);
    registry.owned_close_debt.clear();
    owe_owned_close(&mut registry, unbacked_debt(None));
    assert_eq!(
        gate(&registry),
        [false; 4],
        "an unattributed close gates nothing"
    );
    assert_eq!(owned_close_debt_status(&registry).unattributed, 1);
    assert_eq!(
        owned_close_debt_presence(&registry),
        crate::oidc::OwnedCloseDebtPresenceV1 {
            owed: true,
            latched: false,
        }
    );
    registry.owned_close_debt.clear();
    // One close per session, whatever its intention.
    let first = unbacked_debt(Some(key_b));
    let mut again = unbacked_debt(Some(key_b));
    again.binding.session_id = first.binding.session_id;
    owe_owned_close(&mut registry, first);
    owe_owned_close(&mut registry, again);
    assert_eq!(registry.owned_close_debt.len(), 1);
    registry.owned_close_debt.clear();
    // Two tenants and the unattributed closes share the bound in thirds.
    let share = OWNED_CLOSE_DEBT_CAPACITY / 3;
    for _ in 0..share {
        owe_owned_close(&mut registry, unbacked_debt(Some(key_b)));
    }
    assert_eq!(registry.owned_close_debt.len(), share);
    assert!(registry.owned_close_latched.is_empty());
    // B's backlog fills only B's share: A still owes below its own.
    owe_owned_close(&mut registry, unbacked_debt(Some(key_a)));
    assert!(registry.owned_close_latched.is_empty());
    owe_owned_close(&mut registry, unbacked_debt(Some(key_b)));
    assert_eq!(registry.owned_close_latched, vec![key_b]);
    assert_eq!(registry.owned_close_debt.len(), share + 1);
    for _ in 0..share {
        owe_owned_close(&mut registry, unbacked_debt(None));
    }
    owe_owned_close(&mut registry, unbacked_debt(None));
    assert_eq!(registry.owned_close_unattributed_dropped, 1);
    assert_eq!(registry.owned_close_latched, vec![key_b]);
    registry.owned_close_debt.clear();
    assert_eq!(gate(&registry), [true, false, true, true]);
    assert_eq!(
        owned_close_debt_presence(&registry),
        crate::oidc::OwnedCloseDebtPresenceV1 {
            owed: true,
            latched: true,
        }
    );
    // Tenant A's administrator view must never observe tenant B's latch or
    // platform-wide unattributed close debt.
    let status_a = owned_close_debt_status_for_tenant(&registry, "tenant-a");
    assert_eq!(status_a.count, 0);
    assert_eq!(status_a.unattributed, 0);
    assert_eq!(status_a.unattributed_dropped, 0);
    assert!(!status_a.latched);
    assert_eq!(status_a.last_failure, None);
    let status_b = owned_close_debt_status_for_tenant(&registry, "tenant-b");
    assert!(status_b.latched);
    assert_eq!(status_b.unattributed, 0);
    assert_eq!(status_b.unattributed_dropped, 0);
}

/// A failed read-back of an admission's charged tenant never owes for every
/// tenant: a single membership names the charged tenant, and a session with
/// several stays unattributed, gates no admission and is reported, then
/// settled by the next logout.
#[tokio::test]
async fn an_unread_charged_tenant_never_holds_back_every_tenant() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare_with(&root, 16, false, |manifest, issuer| {
        manifest["tenants"][1]["identities"] = json!([
            {"principal":{"kind":"human_oidc","issuer":issuer,"subject":"dual"},
             "display_name":"Fixture Dual Reader","capabilities":["read_metadata"]}]);
        manifest["tenants"][0]["identities"]
            .as_array_mut()
            .unwrap()
            .push(
                json!({"principal":{"kind":"human_oidc","issuer":issuer,"subject":"dual"},
                "display_name":"Fixture Dual Reader","capabilities":["read_metadata"]}),
            );
    })?;
    let token = |subject: &str, id: &str| {
        controlled::signed_token(&issuer, &client, subject, None, &["reader"], id, 300)
    };
    let (state, oidc, public, native) = owned_routers(&root).await?;
    oidc.charged_tenant_read_fault
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let single = token("reader", "single");
    let dual = token("dual", "dual");
    admit_native_session(&public, &native, &single).await?;
    let session = admit_native_session(&public, &native, &dual).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    oidc.charged_tenant_read_fault
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let a = {
        let registry = oidc.registry.lock().unwrap();
        let a = registry
            .tenant_limits
            .as_ref()
            .unwrap()
            .verified_memberships(&["tenant-a".to_owned()])
            .unwrap()
            .keys()
            .next();
        let owner = |raw: &str| {
            registry
                .sessions
                .values()
                .find(|session| session.proof.digest == raw_digest(raw))
                .unwrap()
                .capacity_tenant
        };
        assert_eq!(
            owner(&single),
            a,
            "a single membership names the charged tenant"
        );
        assert_eq!(owner(&dual), None, "several memberships stay unattributed");
        a
    };
    assert!(a.is_some());
    // The dual session's logout cannot record its close: it is owed, unattributed.
    oidc.audit.set_test_append_fault(true);
    let (status, closed) = call(
        &native,
        "/auth/oidc/logout",
        Some(&dual),
        Some(json!({"version":1,"authentication_id":id,"generation":1})),
    )
    .await?;
    oidc.audit.set_test_append_fault(false);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(closed["audit"], "unavailable");
    {
        let registry = oidc.registry.lock().unwrap();
        let status = owned_close_debt_status(&registry);
        assert_eq!((status.count, status.unattributed), (1, 1));
    }
    // No admission waits for it, in either tenant, and it is reported.
    admit_native_session(&public, &native, &token("reader", "next-a")).await?;
    admit_native_session(&public, &native, &token("dual", "dual-again")).await?;
    assert_eq!(
        oidc.owned_close_debt_entries().unwrap()[2],
        ("oidc_close_debt_unattributed", "1".to_owned())
    );
    // The next logout settles every owed close, the unattributed one included.
    let single_id = oidc
        .registry
        .lock()
        .unwrap()
        .sessions
        .values()
        .find(|session| session.proof.digest == raw_digest(&single))
        .unwrap()
        .binding
        .session_id;
    let (status, closed) = call(
        &native,
        "/auth/oidc/logout",
        Some(&single),
        Some(json!({"version":1,"authentication_id":single_id,"generation":1})),
    )
    .await?;
    assert_eq!(
        (status, closed["audit"].clone()),
        (StatusCode::OK, json!("recorded"))
    );
    assert!(oidc.registry.lock().unwrap().owned_close_debt.is_empty());
    assert_eq!(
        owned_session_state(&state, id)?,
        Some(SessionState::Closed {
            reason: Reason::UserRequested
        })
    );
    Ok(())
}

/// An OIDC preparation is bound to the admitted session it was made from: it
/// never outlives that session, and after a logout another session of the
/// same person can neither re-read, replay nor consume it.
#[tokio::test]
async fn an_oidc_preparation_belongs_to_its_session_and_never_outlives_it() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (first, first_context) = fixture
        .admit("launcher", &["launcher"], "bound-first")
        .await?;
    fixture.provision_target(&["launcher"])?;
    let operation = Uuid::new_v4();
    let (status, prepared) = fixture.prepare(&first, &first_context, operation).await?;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    // Asked for ten minutes, retained for at most the session's own five.
    let session_deadline = fixture
        .state
        .oidc
        .as_ref()
        .unwrap()
        .registry
        .lock()
        .unwrap()
        .sessions
        .values()
        .find(|session| session.proof.digest == raw_digest(&first))
        .map(|session| session.proof.expires_at)
        .unwrap();
    let retained = chrono::DateTime::parse_from_rfc3339(prepared["expires_at"].as_str().unwrap())?;
    let requested = chrono::DateTime::parse_from_rfc3339(&fixture.expires_at)?;
    assert!(retained < requested, "{prepared}");
    assert!(retained.timestamp() <= session_deadline, "{prepared}");
    let preparation = format!("/api/v1/human/owned/sessions/preparations/{operation}");
    let (status, _) = call_with_context(
        &fixture.public,
        &preparation,
        Some(&first),
        None,
        Some(&first_context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let (status, closed) = call(
        &fixture.native,
        "/auth/oidc/logout",
        Some(&first),
        Some(json!({"version":1,"authentication_id":fixture.session_id(&first),"generation":1})),
    )
    .await?;
    assert_eq!(
        (status, closed["audit"].clone()),
        (StatusCode::OK, json!("recorded"))
    );
    let (second, second_context) = fixture
        .admit("launcher", &["launcher"], "bound-second")
        .await?;
    let audited = tenant_a_audit(&fixture.root)?;
    let refused = (StatusCode::FORBIDDEN, json!("permission_denied"));
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                &preparation,
                Some(&second),
                None,
                Some(&second_context)
            )
            .await?
        ),
        refused
    );
    assert_eq!(
        error_code(&fixture.prepare(&second, &second_context, operation).await?),
        refused
    );
    let launch = json!({"version":1,"operation_id":Uuid::new_v4(),"launch_target_id":fixture.target,
        "expected_target_revision":1,"preparation_operation_id":operation,
        "preparation_input_hash":prepared["input_hash"]});
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_LAUNCH_PATH,
                Some(&second),
                Some(launch),
                Some(&second_context)
            )
            .await?
        ),
        refused
    );
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    Ok(())
}

/// Another OIDC session of the same person replaying a preparation with
/// divergent input or attempting to consume a preparation with a wrong hash,
/// wrong target/revision, or past expiry must uniformly receive
/// `403 permission_denied` rather than leaking prior-session state as
/// `409 conflict` or `400 invalid_request`.
#[tokio::test]
async fn cross_session_oidc_replay_and_consume_do_not_leak_state() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (first, first_context) = fixture
        .admit("launcher", &["launcher"], "oracle-first")
        .await?;
    fixture.provision_target(&["launcher"])?;
    let live_op = Uuid::new_v4();
    let (status, live_prepared) = fixture.prepare(&first, &first_context, live_op).await?;
    assert_eq!(status, StatusCode::OK, "{live_prepared}");

    // Also prepare a bounded-lifetime preparation with ample headroom under
    // parallel test load, then advance only this fixture's control clock past
    // its deadline so expiration is deterministic.
    let expiring_op = Uuid::new_v4();
    let short_deadline = (chrono::Utc::now() + chrono::Duration::seconds(60))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (status, expiring_prepared) = call_with_context(
        &fixture.public,
        OWNED_PREPARE_PATH,
        Some(&first),
        Some(json!({
            "version": 1,
            "operation_id": expiring_op,
            "launch_target_id": fixture.target,
            "expected_target_revision": 1,
            "expires_at": short_deadline,
        })),
        Some(&first_context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{expiring_prepared}");
    fixture.advance_tenant_a_clock(65)?;

    // Positive control: the original session itself gets `400 invalid_request`
    // because the preparation has expired.
    let expired_launch = json!({
        "version": 1,
        "operation_id": Uuid::new_v4(),
        "launch_target_id": fixture.target,
        "expected_target_revision": 1,
        "preparation_operation_id": expiring_op,
        "preparation_input_hash": expiring_prepared["input_hash"],
    });
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_LAUNCH_PATH,
                Some(&first),
                Some(expired_launch),
                Some(&first_context),
            )
            .await?
        ),
        (StatusCode::BAD_REQUEST, json!("invalid_request"))
    );

    let (status, closed) = call(
        &fixture.native,
        "/auth/oidc/logout",
        Some(&first),
        Some(json!({"version":1,"authentication_id":fixture.session_id(&first),"generation":1})),
    )
    .await?;
    assert_eq!(
        (status, closed["audit"].clone()),
        (StatusCode::OK, json!("recorded"))
    );
    let (second, second_context) = fixture
        .admit("launcher", &["launcher"], "oracle-second")
        .await?;
    let audited = tenant_a_audit(&fixture.root)?;
    let refused = (StatusCode::FORBIDDEN, json!("permission_denied"));

    // 1. Cross-session prepare replay with divergent input_hash (different expiry
    //    and target revision) must return 403 permission_denied, not 409 conflict.
    let divergent_expiry = (chrono::Utc::now() + chrono::Duration::minutes(20))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_PREPARE_PATH,
                Some(&second),
                Some(json!({
                    "version": 1,
                    "operation_id": live_op,
                    "launch_target_id": fixture.target,
                    "expected_target_revision": 99,
                    "expires_at": divergent_expiry,
                })),
                Some(&second_context),
            )
            .await?
        ),
        refused
    );

    // 2. Cross-session launch with wrong preparation_input_hash -> 403, not 409.
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_LAUNCH_PATH,
                Some(&second),
                Some(json!({
                    "version": 1,
                    "operation_id": Uuid::new_v4(),
                    "launch_target_id": fixture.target,
                    "expected_target_revision": 1,
                    "preparation_operation_id": live_op,
                    "preparation_input_hash": "0".repeat(64),
                })),
                Some(&second_context),
            )
            .await?
        ),
        refused
    );

    // 3. Cross-session launch with wrong target/revision -> 403, not 409.
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_LAUNCH_PATH,
                Some(&second),
                Some(json!({
                    "version": 1,
                    "operation_id": Uuid::new_v4(),
                    "launch_target_id": Uuid::new_v4(),
                    "expected_target_revision": 99,
                    "preparation_operation_id": live_op,
                    "preparation_input_hash": live_prepared["input_hash"],
                })),
                Some(&second_context),
            )
            .await?
        ),
        refused
    );

    // 4. Cross-session launch against an expired preparation -> 403, not 400.
    assert_eq!(
        error_code(
            &call_with_context(
                &fixture.public,
                OWNED_LAUNCH_PATH,
                Some(&second),
                Some(json!({
                    "version": 1,
                    "operation_id": Uuid::new_v4(),
                    "launch_target_id": fixture.target,
                    "expected_target_revision": 1,
                    "preparation_operation_id": expiring_op,
                    "preparation_input_hash": expiring_prepared["input_hash"],
                })),
                Some(&second_context),
            )
            .await?
        ),
        refused
    );

    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    assert_eq!(fixture.launches("tenant-a")?, 0);
    Ok(())
}

/// A logout that can be issued no epoch at all (the owner is invalid) owes its
/// close as `source_unavailable`, not as a busy gate or an audit refusal, and
/// access is removed all the same.
#[tokio::test]
async fn an_owned_logout_without_any_epoch_owes_a_source_unavailable_close() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let first = reader_token(&issuer, &client, "no-epoch");
    let session = admit_native_session(&public, &native, &first).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    state
        .owned_human
        .as_ref()
        .unwrap()
        .owner
        .invalidate_authority(
            crate::human_authority::HumanAuthorityInvalidationReason::DurableAuthorityMismatch,
        );
    let (status, closed) = call(
        &native,
        "/auth/oidc/logout",
        Some(&first),
        Some(json!({"version":1,"authentication_id":id,"generation":1})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        closed,
        json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"unavailable"})
    );
    {
        let registry = oidc.registry.lock().unwrap();
        assert!(!registry.sessions.contains_key(&id.to_string()));
        let status = owned_close_debt_status(&registry);
        assert_eq!(status.count, 1);
        assert_eq!(status.last_failure, Some("source_unavailable"));
    }
    assert_eq!(
        error_code(&call(&public, "/api/v1/human/identity", Some(&first), None).await?),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    Ok(())
}

/// A startup debt without a charged tenant (seeded directly, as a session the
/// ledger charges to no tenant would be) holds back no admission, is reported
/// as unattributed, and is recorded by the next startup settlement.
#[tokio::test]
async fn an_unattributed_startup_debt_gates_nothing_and_is_settled() -> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let left = reader_token(&issuer, &client, "unattributed");
    let session = admit_native_session(&public, &native, &left).await?;
    let id = Uuid::parse_str(session["authentication_id"].as_str().unwrap())?;
    // As at startup: durably Active, not registered, owed without a tenant.
    let binding = oidc
        .registry
        .lock()
        .unwrap()
        .sessions
        .remove(&id.to_string())
        .unwrap()
        .binding;
    owe_startup_closes(&oidc, vec![(binding, None)]);
    assert_eq!(
        owned_close_debt_status(&oidc.registry.lock().unwrap()).unattributed,
        1
    );
    admit_native_session(&public, &native, &reader_token(&issuer, &client, "after")).await?;
    assert_eq!(owned_session_state(&state, id)?, Some(SessionState::Active));
    assert_eq!(
        oidc.owned_close_debt_entries().unwrap()[2],
        ("oidc_close_debt_unattributed", "1".to_owned())
    );
    oidc.settle_owned_startup(state.owned_human.as_ref().unwrap());
    assert!(oidc.registry.lock().unwrap().owned_close_debt.is_empty());
    assert_eq!(
        owned_session_state(&state, id)?,
        Some(SessionState::Closed {
            reason: Reason::Interrupted
        })
    );
    Ok(())
}

/// Deliverable 5 (G04/G05): `OidcGateway::initiator_session_admits` performs a
/// pure in-memory check over live admitted sessions, enforcing exact principal,
/// generation, capability ceiling, freshness, and failing closed immediately on
/// expiry, explicit logout, or gateway restart (zero token persistence).
#[tokio::test]
async fn oidc_initiator_session_admits_checks_live_session_ceiling_and_fails_closed_on_logout_expiry_and_restart()
-> anyhow::Result<()> {
    use crate::control::session_control::OidcInitiatorSessionV1;
    use crate::identity::{HumanCapabilityV1, PrincipalRefV1};
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare_with(&root, 16, false, |manifest, issuer| {
        manifest["gateway"]["mapping"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "claim_path": ["roles"],
                "equals": "launcher",
                "capabilities": ["read_metadata", "launch_session"]
            }));
        manifest["tenants"][0]["identities"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "principal": {
                    "kind": "human_oidc",
                    "issuer": issuer,
                    "subject": "launcher"
                },
                "display_name": "Fixture Launcher",
                "capabilities": ["read_metadata", "launch_session"]
            }));
    })?;
    let (state, oidc, public, native) = owned_routers(&root).await?;
    let launcher_principal = PrincipalRefV1::HumanOidc {
        issuer: issuer.clone(),
        subject: "launcher".into(),
    };
    let other_principal = PrincipalRefV1::HumanOidc {
        issuer: issuer.clone(),
        subject: "reader".into(),
    };
    let token =
        controlled::signed_token(&issuer, &client, "launcher", None, &["launcher"], "l1", 300);
    let admitted = admit_native_session(&public, &native, &token).await?;
    let auth_id = Uuid::parse_str(admitted["authentication_id"].as_str().unwrap())?;
    let session = OidcInitiatorSessionV1 {
        authentication_id: auth_id,
        generation: 1,
    };

    // Live admitted session with LaunchSession in ceiling is admitted.
    assert!(oidc.initiator_session_admits(
        &launcher_principal,
        &session,
        HumanCapabilityV1::LaunchSession,
    ));
    // Capability outside ceiling fails closed.
    assert!(!oidc.initiator_session_admits(
        &launcher_principal,
        &session,
        HumanCapabilityV1::SettleExecution,
    ));
    // Wrong principal or wrong generation fails closed.
    assert!(!oidc.initiator_session_admits(
        &other_principal,
        &session,
        HumanCapabilityV1::LaunchSession,
    ));
    assert!(!oidc.initiator_session_admits(
        &launcher_principal,
        &OidcInitiatorSessionV1 {
            authentication_id: auth_id,
            generation: 2,
        },
        HumanCapabilityV1::LaunchSession,
    ));

    // Expiry fails closed immediately.
    let saved_expiry = {
        let mut reg = oidc.registry.lock().unwrap();
        let entry = reg.sessions.get_mut(&auth_id.to_string()).unwrap();
        let prev = entry.proof.expires_at;
        entry.proof.expires_at = 1;
        prev
    };
    assert!(!oidc.initiator_session_admits(
        &launcher_principal,
        &session,
        HumanCapabilityV1::LaunchSession,
    ));
    {
        let mut reg = oidc.registry.lock().unwrap();
        reg.sessions
            .get_mut(&auth_id.to_string())
            .unwrap()
            .proof
            .expires_at = saved_expiry;
    }
    assert!(oidc.initiator_session_admits(
        &launcher_principal,
        &session,
        HumanCapabilityV1::LaunchSession,
    ));

    // Explicit logout fails closed immediately.
    let (status, _) = call(
        &native,
        "/auth/oidc/logout",
        Some(&token),
        Some(json!({"version": 1, "authentication_id": auth_id, "generation": 1})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!oidc.initiator_session_admits(
        &launcher_principal,
        &session,
        HumanCapabilityV1::LaunchSession,
    ));

    // Admit a fresh session, then simulate gateway restart: the reopened gateway
    // has an empty in-memory session registry and fails closed immediately.
    let token2 =
        controlled::signed_token(&issuer, &client, "launcher", None, &["launcher"], "l2", 300);
    let admitted2 = admit_native_session(&public, &native, &token2).await?;
    let auth_id2 = Uuid::parse_str(admitted2["authentication_id"].as_str().unwrap())?;
    let session2 = OidcInitiatorSessionV1 {
        authentication_id: auth_id2,
        generation: 1,
    };
    assert!(oidc.initiator_session_admits(
        &launcher_principal,
        &session2,
        HumanCapabilityV1::LaunchSession,
    ));
    drop(public);
    drop(native);
    drop(oidc);
    if let Some(retirement) = state.human_retirement() {
        retirement.drain().await?;
    }
    drop(state);

    let (_state2, oidc2, _public2, _native2) = owned_routers(&root).await?;
    assert!(!oidc2.initiator_session_admits(
        &launcher_principal,
        &session2,
        HumanCapabilityV1::LaunchSession,
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "requires front/dist, Node.js, Playwright, and Chromium"]
async fn chromium_oidc_refresh_withdraws_administration_and_keeps_personal_resources()
-> anyhow::Result<()> {
    use crate::{
        api::dashboard_router_with_human_mode,
        identity::{
            IdentityChangeV1, IdentityMutationV1, PrincipalRefV1, ResourceGrantV1, ResourceKindV1,
            ResourceRefV1, TrustedControlComponentV1,
        },
        model::Event,
    };
    use std::{
        path::{Path, PathBuf},
        process::Stdio,
    };

    let root_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let front = std::env::var_os("AI_GUARD_TEST_FRONT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root_dir.join("front/dist"));
    assert!(
        front.is_absolute() && front.join("index.html").is_file(),
        "build the frontend and use an absolute directory for the Chromium recipe"
    );
    let dashboard = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dashboard_origin = format!("http://{}", dashboard.local_addr()?);
    let redirect_uri = reqwest::Url::parse(&format!("{dashboard_origin}/auth/oidc/callback"))?;
    let mut browser_issuer = None;
    let issuer = controlled::ControlledIssuer::with_transport(None, |issuer| {
        let fixture = super::browser::BrowserIssuer::new(issuer, redirect_uri.clone());
        let routes = fixture.routes();
        browser_issuer = Some(fixture);
        routes
    })
    .await;
    let browser_issuer = browser_issuer.unwrap();
    let mut provider = issuer.config();
    provider.web_redirect_uri = redirect_uri.to_string();
    const OTHER_OWNER: &str = "browser-refresh-other-owner";
    let manifest = json!({
        "version": 2,
        "gateway": {
            "version": 1,
            "provider": provider,
            "provider_label": "Controlled issuer",
            "web_origin": dashboard_origin,
            "mapping": {
                "revision": "mapping-1",
                "default_capabilities": ["read_metadata"],
                "rules": [{
                    "claim_path": ["roles"],
                    "equals": super::browser::ADMIN_ROLE,
                    "capabilities": ["read_tenant_metadata"]
                }]
            }
        },
        "authentication_policy": {
            "max_records": 10000,
            "max_serialized_bytes": 4194304,
            "approved_clients": [
                {"issuer": issuer.issuer, "client_id": "web-public"},
                {"issuer": issuer.issuer, "client_id": "cli-public"}
            ]
        },
        "capacity_plan": {
            "version": 1,
            "unscoped": {"max_records": 500, "max_serialized_bytes": 1048576},
            "tenants": [{
                "tenant_id": "tenant-a",
                "capacity": {"max_records": 8000, "max_serialized_bytes": 2097152}
            }]
        },
        "ca_bundle_pem": null,
        "tenants": [{
            "tenant_id": "tenant-a",
            "organization_id": "organization-a",
            "identities": [
                {
                    "principal": {"kind": "human_oidc", "issuer": issuer.issuer, "subject": super::browser::SUBJECT},
                    "display_name": "Named OIDC reader",
                    "capabilities": ["read_metadata", "read_content", "export", "read_tenant_metadata"]
                },
                {
                    "principal": {"kind": "human_oidc", "issuer": issuer.issuer, "subject": OTHER_OWNER},
                    "display_name": "Named OIDC reader",
                    "capabilities": ["read_metadata", "read_content", "export", "read_tenant_metadata"]
                }
            ]
        }]
    });
    let files = owned_tempdir()?;
    let install = files.path().join("native");
    crate::setup::prepare_owned_gateway_fixture(&install, manifest)?;
    let state = crate::setup::open_owned_gateway_fixture(&install)?;
    {
        let owned = state.owned_human.as_ref().unwrap();
        let store = state.tenants[0].store.sqlite()?;
        let installation_id = owned.owner.closure().installation_id;
        let epoch = owned.owner.try_write_epoch()?;
        let source = &owned.sources[0];
        for (session, owner) in [
            ("fixture-personal-session", super::browser::SUBJECT),
            ("fixture-admin-only-session", OTHER_OWNER),
        ] {
            let mut event = Event::new("fixture.browser_refresh");
            event.session_id = Some(session.into());
            store.seed_fixture_events_scoped(&epoch, source, vec![event])?;
            store.mutate_identity_scoped(
                &epoch,
                source,
                &IdentityMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    actor: PrincipalRefV1::trusted_control(
                        installation_id,
                        TrustedControlComponentV1::Installer,
                    ),
                    change: IdentityChangeV1::ResourceGrant {
                        expected_revision: 0,
                        grant: ResourceGrantV1 {
                            version: 1,
                            tenant_id: "tenant-a".into(),
                            organization_scope: "organization-a".into(),
                            resource: ResourceRefV1 {
                                kind: ResourceKindV1::Session,
                                resource_id: session.into(),
                            },
                            owner: PrincipalRefV1::HumanOidc {
                                issuer: issuer.issuer.clone(),
                                subject: owner.into(),
                            },
                            revision: 1,
                            active: true,
                            shares: vec![],
                        },
                    },
                },
            )?;
        }
    }

    let gateway = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let gateway_origin = format!("http://{}", gateway.local_addr()?);
    let dashboard_app = dashboard_router_with_human_mode(
        &gateway_origin,
        None,
        front,
        Some(dashboard_origin.clone()),
        true,
    )?;
    let gateway_app = crate::api::gateway_router(state.clone());
    let gateway_task = tokio::spawn(async move { axum::serve(gateway, gateway_app).await });
    let dashboard_task = tokio::spawn(async move { axum::serve(dashboard, dashboard_app).await });

    let public_status = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?
        .get(format!("{dashboard_origin}/auth/oidc/status"))
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .send()
        .await?;
    let public_http = public_status.status();
    let public: Value = public_status.json().await.unwrap_or(Value::Null);
    assert_eq!(public_http, StatusCode::OK);
    assert_eq!(
        public,
        json!({"version":1,"enabled":true,"issuer":issuer.issuer,"provider_label":"Controlled issuer"})
    );

    let mut driver = tokio::process::Command::new("node");
    driver
        .current_dir(root_dir)
        .arg(root_dir.join("front/tests/browser_oidc_refresh.mjs"))
        .env_clear()
        .env("AI_GUARD_TEST_OIDC_DASHBOARD", &dashboard_origin)
        .env("AI_GUARD_TEST_OIDC_ISSUER", &issuer.issuer)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "NODE_PATH",
        "CODEX_PRIMARY_RUNTIME_NODE_MODULES",
        "PLAYWRIGHT_BROWSERS_PATH",
        "PLAYWRIGHT_CHROMIUM_EXECUTABLE",
        "AI_GUARD_TEST_ARTIFACT_DIR",
    ] {
        if let Some(value) = std::env::var_os(key) {
            driver.env(key, value);
        }
    }
    let result = tokio::time::timeout(Duration::from_secs(90), driver.output()).await;
    gateway_task.abort();
    dashboard_task.abort();
    let result = result
        .expect("Chromium recipe exceeded its deadline")
        .expect("could not run the Chromium driver");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap_or(Value::Null);
    let status = report["status"].as_str().unwrap_or("UNKNOWN");
    let stage = report["stage"].as_str().unwrap_or("unknown");
    let admin_purge = report["adminPurge"].as_bool().unwrap_or(false);
    let personal_read = report["personalRead"].as_bool().unwrap_or(false);
    let old_stream_closed = report["oldStreamClosed"].as_bool().unwrap_or(false);
    println!(
        "owned_oidc_chromium_refresh status={status} stage={stage} admin_purge={admin_purge} personal_read={personal_read} old_stream_closed={old_stream_closed} report={report}"
    );
    assert!(
        result.status.success()
            && report["mode"] == "oidc_signed_fixture_refresh"
            && status == "PASS"
            && stage == "complete"
            && admin_purge
            && personal_read
            && old_stream_closed,
        "Chromium recipe failed at {stage}, exit status {}, report={report}",
        result.status
    );
    assert!(
        browser_issuer.completed(),
        "the signed issuer must accept exactly one refresh exchange"
    );
    let owned = state.owned_human.as_ref().unwrap();
    let durable_records = owned
        .inspect_authentication_for_test(|audit, access| Ok(audit.verify_owned(access)?.records))?;
    assert!(
        durable_records >= 6,
        "native Auth5 must commit login and refresh phases (got {durable_records})"
    );
    Ok(())
}

#[tokio::test]
async fn gateway_oidc_cli_profile_decodes_with_shared_cli_dto() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (status, body) = call(&fixture.public, "/auth/oidc/cli-profile", None, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let decoded: crate::oidc::OidcCliProfileV1 =
        serde_json::from_value(body.clone()).expect("CLI DTO must decode real gateway profile");
    assert_eq!(decoded.version, 1);
    assert!(decoded.enabled);
    assert!(
        decoded.owned_close_debt.is_none() && body.get("owned_close_debt").is_none(),
        "anonymous cli-profile must not leak cross-tenant owned_close_debt: {body}"
    );
    Ok(())
}

#[tokio::test]
async fn dashboard_proxy_relays_admin_integrity_and_owned_session_stop_with_gateway_parity()
-> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (launcher, context) = fixture
        .admit("launcher", &["launcher"], "dashboard-parity-launcher")
        .await?;
    fixture.provision_target(&["launcher"])?;

    let front = fixture.root.join("front");
    fs::create_dir_all(&front)?;
    fs::write(
        front.join("index.html"),
        "<!doctype html><title>test</title>",
    )?;

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let gw_origin = format!("http://{}", gw_listener.local_addr()?);
    let gw_router = fixture.public.clone();
    let gw_task = tokio::spawn(async move { axum::serve(gw_listener, gw_router).await });

    let dash_router =
        crate::api::dashboard_router_with_human_mode(&gw_origin, None, front, None, true)?;

    // 1. GET /api/v1/human/admin/integrity: BOTH gateway and owned dashboard return
    //    401 authentication_required when unauthenticated (NOT 503 identity_unavailable),
    //    and identical 403 context_invalid/permission_denied for non-admin personal context.
    let (gw_unauth_status, gw_unauth) =
        call(&fixture.public, "/api/v1/human/admin/integrity", None, None).await?;
    let (dash_unauth_status, dash_unauth) =
        call(&dash_router, "/api/v1/human/admin/integrity", None, None).await?;
    assert_eq!(gw_unauth_status, StatusCode::UNAUTHORIZED, "{gw_unauth}");
    assert_eq!(
        dash_unauth_status,
        StatusCode::UNAUTHORIZED,
        "dashboard must relay /admin/integrity as 401 unauth, not 503: {dash_unauth}"
    );
    let (gw_auth_status, gw_auth) = call_with_context(
        &fixture.public,
        "/api/v1/human/admin/integrity",
        Some(&launcher),
        None,
        Some(&context),
    )
    .await?;
    let (dash_auth_status, dash_auth) = call_with_context(
        &dash_router,
        "/api/v1/human/admin/integrity",
        Some(&launcher),
        None,
        Some(&context),
    )
    .await?;
    assert_eq!(gw_auth_status, StatusCode::FORBIDDEN, "{gw_auth}");
    assert_eq!(dash_auth_status, gw_auth_status, "{dash_auth}");
    assert_eq!(dash_auth["error"]["code"], gw_auth["error"]["code"]);

    // 2. Prepare + launch a real session through the dashboard proxy, then STOP it
    //    through the dashboard proxy (must relay 200 OK, NOT 405 Method Not Allowed!).
    let prep_op = Uuid::new_v4();
    let (prep_status, prepared) = call_with_context(
        &dash_router,
        OWNED_PREPARE_PATH,
        Some(&launcher),
        Some(json!({
            "version": 1,
            "operation_id": prep_op,
            "launch_target_id": fixture.target,
            "expected_target_revision": 1,
            "expires_at": fixture.expires_at,
        })),
        Some(&context),
    )
    .await?;
    assert_eq!(prep_status, StatusCode::OK, "{prepared}");
    let (launch_status, launched) = call_with_context(
        &dash_router,
        OWNED_LAUNCH_PATH,
        Some(&launcher),
        Some(json!({
            "version": 1,
            "operation_id": Uuid::new_v4(),
            "launch_target_id": fixture.target,
            "expected_target_revision": 1,
            "preparation_operation_id": prep_op,
            "preparation_input_hash": prepared["input_hash"],
        })),
        Some(&context),
    )
    .await?;
    assert_eq!(launch_status, StatusCode::OK, "{launched}");
    let session_id = launched["session_id"].as_str().unwrap();

    let stop_path = format!("/api/v1/human/owned/sessions/{session_id}/stop");
    // Unauthenticated STOP returns 401 on BOTH gateway and dashboard (not 405).
    let (gw_stop_unauth, _) = call(
        &fixture.public,
        &stop_path,
        None,
        Some(json!({"version": 1, "operation_id": Uuid::new_v4()})),
    )
    .await?;
    let (dash_stop_unauth, dash_stop_unauth_body) = call(
        &dash_router,
        &stop_path,
        None,
        Some(json!({"version": 1, "operation_id": Uuid::new_v4()})),
    )
    .await?;
    assert_eq!(gw_stop_unauth, StatusCode::UNAUTHORIZED);
    assert_eq!(
        dash_stop_unauth,
        StatusCode::UNAUTHORIZED,
        "dashboard STOP unauth must be 401, not 405: {dash_stop_unauth_body}"
    );

    // Authorized STOP through dashboard succeeds (200 OK) and returns exact receipt.
    let stop_op = Uuid::new_v4();
    let (dash_stop_status, dash_stopped) = call_with_context(
        &dash_router,
        &stop_path,
        Some(&launcher),
        Some(json!({"version": 1, "operation_id": stop_op})),
        Some(&context),
    )
    .await?;
    assert_eq!(
        dash_stop_status,
        StatusCode::OK,
        "dashboard must relay POST /owned/sessions/{{id}}/stop: {dash_stopped}"
    );
    assert_eq!(dash_stopped["session_id"], session_id);
    assert_eq!(dash_stopped["operation_id"], stop_op.to_string());

    // Exact replay on gateway matches dashboard's receipt (full parity).
    let (gw_stop_status, gw_stopped) = call_with_context(
        &fixture.public,
        &stop_path,
        Some(&launcher),
        Some(json!({"version": 1, "operation_id": stop_op})),
        Some(&context),
    )
    .await?;
    assert_eq!(gw_stop_status, StatusCode::OK, "{gw_stopped}");
    assert_eq!(gw_stopped["audit_seq"], dash_stopped["audit_seq"]);
    assert_eq!(gw_stopped["audit_hash"], dash_stopped["audit_hash"]);

    // 3. Messages & SSE stream parity on BOTH gateway and dashboard.
    let (gw_msg_unauth, _) = call(
        &fixture.public,
        "/api/v1/human/owned/sessions/messages",
        None,
        Some(json!({})),
    )
    .await?;
    let (dash_msg_unauth, _) = call(
        &dash_router,
        "/api/v1/human/owned/sessions/messages",
        None,
        Some(json!({})),
    )
    .await?;
    assert_eq!(gw_msg_unauth, StatusCode::UNAUTHORIZED);
    assert_eq!(dash_msg_unauth, StatusCode::UNAUTHORIZED);

    let (gw_stream_unauth, _) = call(
        &fixture.public,
        "/api/v1/human/stream?view=metadata",
        None,
        None,
    )
    .await?;
    let (dash_stream_unauth, _) = call(
        &dash_router,
        "/api/v1/human/stream?view=metadata",
        None,
        None,
    )
    .await?;
    assert_eq!(gw_stream_unauth, StatusCode::UNAUTHORIZED);
    assert_eq!(dash_stream_unauth, StatusCode::UNAUTHORIZED);

    gw_task.abort();
    Ok(())
}

#[tokio::test]
async fn admitted_oidc_bearer_serves_summary_and_session_stop_and_closes_on_logout()
-> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (launcher, context) = fixture
        .admit("launcher", &["launcher"], "parity-launcher")
        .await?;
    fixture.provision_target(&["launcher"])?;

    // 360° summary read works with an admitted OIDC proof.
    let (status, summary) = call_with_context(
        &fixture.public,
        "/api/v1/human/summary?window=24h",
        Some(&launcher),
        None,
        Some(&context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["period"]["window"], "24h");

    // Prepare + launch + conversation read + STOP lifecycle works end-to-end with OIDC.
    let prep_op = Uuid::new_v4();
    let (status, prepared) = fixture.prepare(&launcher, &context, prep_op).await?;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    let launch = json!({
        "version": 1,
        "operation_id": Uuid::new_v4(),
        "launch_target_id": fixture.target,
        "expected_target_revision": 1,
        "preparation_operation_id": prep_op,
        "preparation_input_hash": prepared["input_hash"],
    });
    let (status, launched) = call_with_context(
        &fixture.public,
        OWNED_LAUNCH_PATH,
        Some(&launcher),
        Some(launch),
        Some(&context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{launched}");
    let session_id = launched["session_id"].as_str().unwrap();

    let conv_path = format!("/api/v1/human/owned/sessions/{session_id}/conversation");
    let (status, conv) = call_with_context(
        &fixture.public,
        &conv_path,
        Some(&launcher),
        None,
        Some(&context),
    )
    .await?;
    // The route is admitted for OIDC bearers (not 503 identity_unavailable);
    // lacking SendSessionMessage returns 403 permission_denied.
    assert_eq!(status, StatusCode::FORBIDDEN, "{conv}");
    assert_eq!(conv["error"]["code"], "permission_denied");

    let stop_path = format!("/api/v1/human/owned/sessions/{session_id}/stop");
    let stop = json!({"version":1,"operation_id":Uuid::new_v4()});
    let (status, stopped) = call_with_context(
        &fixture.public,
        &stop_path,
        Some(&launcher),
        Some(stop.clone()),
        Some(&context),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{stopped}");
    assert_eq!(stopped["session_id"], session_id);
    let (status, logout) = call(
        &fixture.public,
        "/auth/oidc/logout",
        Some(&launcher),
        Some(json!({"version":1,"authentication_id":fixture.session_id(&launcher),"generation":1})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(logout["local_session"], "closed");
    let audited = tenant_a_audit(&fixture.root)?;
    let replay = call_with_context(
        &fixture.public,
        &stop_path,
        Some(&launcher),
        Some(stop),
        Some(&context),
    )
    .await?;
    assert_eq!(
        error_code(&replay),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid"))
    );
    assert!(replay.1.get("audit_seq").is_none());
    assert_eq!(tenant_a_audit(&fixture.root)?, audited);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_oidc_reads_succeed_without_spurious_audit_unavailable() -> anyhow::Result<()> {
    let fixture = LaunchFixture::new().await?;
    let (bearer, context) = fixture
        .admit("launcher", &["launcher"], "concurrency")
        .await?;

    // 4 simultaneous OIDC requests (within LaunchFixture's read concurrency budget;
    // previously failed 3/4 with 503 audit_unavailable on main@96343e62).
    let mut handles = Vec::new();
    for idx in 0..4usize {
        let router = fixture.public.clone();
        let token = bearer.clone();
        let ctx = context.clone();
        let path = if idx % 2 == 0 {
            "/api/v1/human/identity"
        } else {
            "/api/v1/human/resources"
        };
        handles.push(tokio::spawn(async move {
            call_with_context(&router, path, Some(&token), None, Some(&ctx)).await
        }));
    }

    for (idx, handle) in handles.into_iter().enumerate() {
        let (status, body) = handle.await??;
        assert_eq!(
            status,
            StatusCode::OK,
            "parallel OIDC read #{idx} must succeed without 503 audit_unavailable: {body}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn oidc_admin_can_inspect_replace_and_revoke_egress_policies() -> anyhow::Result<()> {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native-oidc-egress");
    let config: Value = serde_json::from_str(include_str!(
        "../../../docs/setup/sso/examples/gateway.https.json"
    ))?;
    let mut provider = config["gateway"].clone();
    provider["provider"]["api_audience"] = json!("guard-api");
    provider["mapping"]["default_capabilities"] = json!([]);
    provider["mapping"]["rules"] = json!([
        {
            "claim_path": ["roles"],
            "equals": "egress_admin",
            "capabilities": ["read_metadata", "read_tenant_metadata", "approve_egress", "approve_launch"]
        }
    ]);
    let issuer = provider["provider"]["issuer"].as_str().unwrap().to_owned();
    let client = provider["provider"]["cli_client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let manifest = json!({
        "version": 2,
        "gateway": provider,
        "authentication_policy": config["authentication_audit"]["policy"],
        "capacity_plan": {
            "version": 1,
            "unscoped": {"max_records": 500, "max_serialized_bytes": 1048576},
            "tenants": [{
                "tenant_id": "tenant-a",
                "capacity": {"max_records": 8000, "max_serialized_bytes": 2097152}
            }]
        },
        "ca_bundle_pem": include_str!("../../../tests/diagnose_support/fixtures/public-test-root.pem"),
        "tenants": [{
            "tenant_id": "tenant-a",
            "organization_id": "org-a",
            "identities": [{
                "principal": {"kind": "human_oidc", "issuer": issuer, "subject": "oidc-egress-admin"},
                "display_name": "OIDC Egress Admin",
                "capabilities": ["read_metadata", "read_tenant_metadata", "approve_egress", "approve_launch"]
            }]
        }]
    });
    crate::setup::prepare_owned_gateway_fixture(&root, manifest)?;
    let state = crate::setup::open_owned_gateway_fixture(&root)?;
    state
        .oidc
        .as_ref()
        .unwrap()
        .provider
        .cache_test_signing_keys(&controlled::public_jwks())?;
    let public = crate::api::gateway_router(state.clone());
    let native = Router::new()
        .nest("/auth/oidc", crate::api::oidc::routes())
        .with_state(state);

    let bearer = controlled::signed_token(
        &issuer,
        &client,
        "oidc-egress-admin",
        None,
        &["egress_admin"],
        "oidc-egress-admin-session",
        300,
    );
    admit_native_session(&public, &native, &bearer).await?;
    let (id_status, id_body) = call(&public, "/api/v1/human/identity", Some(&bearer), None).await?;
    assert_eq!(id_status, StatusCode::OK, "{id_body}");
    let contexts = id_body["contexts"].as_array().unwrap();
    let admin_ctx = contexts
        .iter()
        .find(|c| c["mode"] == "administration")
        .expect("OIDC admin context")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let personal_ctx = contexts
        .iter()
        .find(|c| c["mode"] == "personal")
        .expect("OIDC personal context")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Personal context is forbidden from mutating egress policies.
    let (p_status, _) = call_with_context(
        &public,
        "/api/v1/egress/policies/inspect",
        Some(&bearer),
        Some(json!({"version": 1, "selector": {"kind": "tenant"}})),
        Some(&personal_ctx),
    )
    .await?;
    assert_eq!(p_status, StatusCode::FORBIDDEN);

    // Administration context with OIDC bearer succeeds on inspect -> replace -> list -> revoke!
    let (ins_status, ins_body) = call_with_context(
        &public,
        "/api/v1/egress/policies/inspect",
        Some(&bearer),
        Some(json!({"version": 1, "selector": {"kind": "tenant"}})),
        Some(&admin_ctx),
    )
    .await?;
    assert_eq!(
        ins_status,
        StatusCode::OK,
        "OIDC inspect failed: {ins_body}"
    );
    let scope = ins_body["scope"].clone();

    let expires_ms = u64::try_from(chrono::Utc::now().timestamp_millis() + 3_600_000).unwrap();
    let (rep_status, rep_body) = call_with_context(
        &public,
        "/api/v1/egress/policies/replace",
        Some(&bearer),
        Some(json!({
            "version": 1,
            "expected_scope": scope,
            "operation_id": Uuid::new_v4().to_string(),
            "selector": {"kind": "tenant"},
            "expected_revision": 0,
            "expected_epoch": 0,
            "policy": {
                "not_before_ms": 0,
                "expires_at_ms": expires_ms,
                "destinations": [{
                    "name": "api.github.com",
                    "port": 443,
                    "transport": "connect_tcp_opaque"
                }],
                "max_destinations": 8,
                "max_resolution_ips": 8
            },
            "tenant_ceiling": null
        })),
        Some(&admin_ctx),
    )
    .await?;
    assert_eq!(
        rep_status,
        StatusCode::OK,
        "OIDC replace failed: {rep_body}"
    );
    assert_eq!(rep_body["state"], "active");

    let (list_status, list_body) = call_with_context(
        &public,
        "/api/v1/human/egress/policies",
        Some(&bearer),
        None,
        Some(&admin_ctx),
    )
    .await?;
    assert_eq!(list_status, StatusCode::OK, "{list_body}");
    assert_eq!(list_body["items"][0]["status"], "active");
    assert_eq!(list_body["items"][0]["can_manage"], true);

    let (rev_status, rev_body) = call_with_context(
        &public,
        "/api/v1/egress/policies/revoke",
        Some(&bearer),
        Some(json!({
            "version": 1,
            "expected_scope": ins_body["scope"],
            "operation_id": Uuid::new_v4().to_string(),
            "selector": {"kind": "tenant"},
            "expected_revision": rep_body["revision"],
            "expected_epoch": rep_body["after_epoch"]
        })),
        Some(&admin_ctx),
    )
    .await?;
    assert_eq!(rev_status, StatusCode::OK, "OIDC revoke failed: {rev_body}");
    assert_eq!(rev_body["state"], "revoke_requested");
    Ok(())
}

#[tokio::test]
async fn cld_047_guard_telemetry_kill_switches_follow_authorized_data_workspaces()
-> anyhow::Result<()> {
    use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let ws_a = Uuid::new_v4();
    let ws_b = Uuid::new_v4();
    let (issuer, client) = prepare_with(&root, 16, false, |m, issuer| {
        m["gateway"]["mapping"]["rules"] = json!([{"claim_path":["roles"],"equals":"guard-admin","capabilities":["read_metadata","read_tenant_metadata"]}]);
        m["gateway"]["mapping"]["workspace_claim_paths"] = json!(["roles"]);
        m["gateway"]["mapping"]["workspace_deny_patterns"] = json!(["guard-admin"]);
        m["gateway"]["mapping"]["workspace_bindings"] = json!({"ws-a": ws_a.to_string()});
        m["gateway"]["mapping"]["workspace_include_public"] = json!(false);
        m["tenants"][0]["identities"] = json!([{"principal":{"kind":"human_oidc","issuer":issuer,"subject":"cld047-admin"},"display_name":"Admin ws-a","capabilities":["read_metadata","read_tenant_metadata"]}]);
    })?;
    let token = controlled::signed_token(
        &issuer,
        &client,
        "cld047-admin",
        None,
        &["guard-admin", "ws-a"],
        "cld047",
        300,
    );
    let state = crate::setup::open_owned_gateway_fixture(&root)?;
    state
        .oidc
        .as_ref()
        .unwrap()
        .provider
        .cache_test_signing_keys(&controlled::public_jwks())?;
    let public = crate::api::gateway_router(state.clone());
    let native = Router::new()
        .nest("/auth/oidc", crate::api::oidc::routes())
        .with_state(state.clone());
    admit_native_session(&public, &native, &token).await?;
    let (_, identity) = call(&public, "/api/v1/human/identity", Some(&token), None).await?;
    let ctx = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .expect("admin ctx")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mission_b = Uuid::new_v4();
    let ks = state.guard_v1.kill_switch();
    let record = |id: &str, scope: KillSwitchScope, reason: &str| KillSwitchRecord {
        revocation_id: id.into(),
        scope,
        reason: reason.into(),
        actor_id: "user:rh-lead".into(),
        revoked_at_ms: 1_700_000_000_000,
    };
    let tenant = "tenant-a".to_owned();
    ks.activate(record(
        "k-wsb",
        KillSwitchScope::DataWorkspace {
            tenant_id: tenant.clone(),
            data_workspace_id: ws_b,
        },
        "cld047-reason-wsb",
    ));
    ks.activate(record(
        "k-msb",
        KillSwitchScope::Mission {
            tenant_id: tenant.clone(),
            mission_id: mission_b,
        },
        "cld047-reason-mission",
    ));
    ks.activate(record(
        "k-wsa",
        KillSwitchScope::DataWorkspace {
            tenant_id: tenant.clone(),
            data_workspace_id: ws_a,
        },
        "cld047-reason-wsa",
    ));
    ks.activate(record(
        "k-ten",
        KillSwitchScope::Tenant {
            tenant_id: tenant.clone(),
        },
        "cld047-reason-tenant",
    ));
    let (status, body) = call_with_context(
        &public,
        "/api/v1/human/guard/telemetry?window=24h",
        Some(&token),
        None,
        Some(&ctx),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body["kill_switches"].to_string();
    for hidden in [
        ws_b.to_string(),
        mission_b.to_string(),
        "cld047-reason-wsb".into(),
        "cld047-reason-mission".into(),
    ] {
        assert!(!text.contains(&hidden), "CLD-047 leak {hidden}: {text}");
    }
    assert!(
        text.contains("cld047-reason-wsa") && text.contains("cld047-reason-tenant"),
        "{text}"
    );
    assert_eq!(body["kill_switches"]["active_count"], 2, "{text}");
    assert_eq!(body["kill_switches"]["total_count"], 2, "{text}");
    Ok(())
}

/// CLD-047 (rev10): the scope filter must run before the 25-item `recent` window and the
/// counters, otherwise newer kill-switches of other scopes hide the admin's own workspace.
#[tokio::test]
async fn cld_047_scoped_admin_sees_own_kill_switch_behind_newer_foreign_ones() -> anyhow::Result<()>
{
    use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let ws_a = Uuid::new_v4();
    let (issuer, client) = prepare_with(&root, 16, false, |m, issuer| {
        m["gateway"]["mapping"]["rules"] = json!([{"claim_path":["roles"],"equals":"guard-admin","capabilities":["read_metadata","read_tenant_metadata"]}]);
        m["gateway"]["mapping"]["workspace_claim_paths"] = json!(["roles"]);
        m["gateway"]["mapping"]["workspace_deny_patterns"] = json!(["guard-admin"]);
        m["gateway"]["mapping"]["workspace_bindings"] = json!({"ws-a": ws_a.to_string()});
        m["gateway"]["mapping"]["workspace_include_public"] = json!(false);
        m["tenants"][0]["identities"] = json!([{"principal":{"kind":"human_oidc","issuer":issuer,"subject":"cld047b-admin"},"display_name":"Admin ws-a","capabilities":["read_metadata","read_tenant_metadata"]}]);
    })?;
    let token = controlled::signed_token(
        &issuer,
        &client,
        "cld047b-admin",
        None,
        &["guard-admin", "ws-a"],
        "cld047b",
        300,
    );
    let state = crate::setup::open_owned_gateway_fixture(&root)?;
    state
        .oidc
        .as_ref()
        .unwrap()
        .provider
        .cache_test_signing_keys(&controlled::public_jwks())?;
    let public = crate::api::gateway_router(state.clone());
    let native = Router::new()
        .nest("/auth/oidc", crate::api::oidc::routes())
        .with_state(state.clone());
    admit_native_session(&public, &native, &token).await?;
    let (_, identity) = call(&public, "/api/v1/human/identity", Some(&token), None).await?;
    let ctx = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .expect("admin ctx")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ks = state.guard_v1.kill_switch();
    let tenant = "tenant-a".to_owned();
    let t0 = 1_700_000_000_000_i64;
    ks.activate(KillSwitchRecord {
        revocation_id: "k-wsa".into(),
        scope: KillSwitchScope::DataWorkspace {
            tenant_id: tenant.clone(),
            data_workspace_id: ws_a,
        },
        reason: "cld047b-reason-wsa".into(),
        actor_id: "user:ws-a-lead".into(),
        revoked_at_ms: t0,
    });
    // 25 newer kill-switches outside the admin's scope (missions of the tenant).
    for i in 1..=25_i64 {
        ks.activate(KillSwitchRecord {
            revocation_id: format!("k-m{i:02}"),
            scope: KillSwitchScope::Mission {
                tenant_id: tenant.clone(),
                mission_id: Uuid::new_v4(),
            },
            reason: format!("cld047b-mission-{i}"),
            actor_id: "user:other".into(),
            revoked_at_ms: t0 + i,
        });
    }
    let (status, body) = call_with_context(
        &public,
        "/api/v1/human/guard/telemetry?window=24h",
        Some(&token),
        None,
        Some(&ctx),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body["kill_switches"].to_string();
    assert!(!text.contains("cld047b-mission-"), "CLD-047 leak: {text}");
    assert!(
        text.contains("cld047b-reason-wsa"),
        "own ws-a kill-switch hidden: {text}"
    );
    assert_eq!(body["kill_switches"]["active_count"], 1, "{text}");
    Ok(())
}

/// CLD-058: `POST /human/policy/simulate` must follow the same M54 data-workspace scope as
/// `/human/guard/telemetry` (CLD-047): no oracle nor free-text reason for foreign scopes.
#[tokio::test]
async fn cld_058_policy_simulate_follows_authorized_data_workspaces() -> anyhow::Result<()> {
    use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let ws_a = Uuid::new_v4();
    let ws_b = Uuid::new_v4();
    let (issuer, client) = prepare_with(&root, 16, false, |m, issuer| {
        m["gateway"]["mapping"]["rules"] = json!([{"claim_path":["roles"],"equals":"guard-admin","capabilities":["read_metadata","read_tenant_metadata"]}]);
        m["gateway"]["mapping"]["workspace_claim_paths"] = json!(["roles"]);
        m["gateway"]["mapping"]["workspace_deny_patterns"] = json!(["guard-admin"]);
        m["gateway"]["mapping"]["workspace_bindings"] = json!({"ws-a": ws_a.to_string()});
        m["gateway"]["mapping"]["workspace_include_public"] = json!(false);
        m["tenants"][0]["identities"] = json!([{"principal":{"kind":"human_oidc","issuer":issuer,"subject":"cld058-admin"},"display_name":"Admin ws-a","capabilities":["read_metadata","read_tenant_metadata"]}]);
    })?;
    let token = controlled::signed_token(
        &issuer,
        &client,
        "cld058-admin",
        None,
        &["guard-admin", "ws-a"],
        "cld058",
        300,
    );
    let state = crate::setup::open_owned_gateway_fixture(&root)?;
    state
        .oidc
        .as_ref()
        .unwrap()
        .provider
        .cache_test_signing_keys(&controlled::public_jwks())?;
    let public = crate::api::gateway_router(state.clone());
    let native = Router::new()
        .nest("/auth/oidc", crate::api::oidc::routes())
        .with_state(state.clone());
    admit_native_session(&public, &native, &token).await?;
    let (_, identity) = call(&public, "/api/v1/human/identity", Some(&token), None).await?;
    let ctx = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .expect("admin ctx")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mission_b = Uuid::new_v4();
    let ks = state.guard_v1.kill_switch();
    let record = |id: &str, scope: KillSwitchScope, reason: &str| KillSwitchRecord {
        revocation_id: id.into(),
        scope,
        reason: reason.into(),
        actor_id: "user:rh-lead".into(),
        revoked_at_ms: 1_700_000_000_000,
    };
    let tenant = "tenant-a".to_owned();
    ks.activate(record(
        "k-wsb",
        KillSwitchScope::DataWorkspace {
            tenant_id: tenant.clone(),
            data_workspace_id: ws_b,
        },
        "cld058-reason-wsb",
    ));
    ks.activate(record(
        "k-msb",
        KillSwitchScope::Mission {
            tenant_id: tenant.clone(),
            mission_id: mission_b,
        },
        "cld058-reason-mission",
    ));
    ks.activate(record(
        "k-wsa",
        KillSwitchScope::DataWorkspace {
            tenant_id: tenant.clone(),
            data_workspace_id: ws_a,
        },
        "cld058-reason-wsa",
    ));
    let simulate = |subject_key: String| {
        let (public, token, ctx) = (public.clone(), token.clone(), ctx.clone());
        async move {
            call_with_context(
                &public,
                "/api/v1/human/policy/simulate",
                Some(&token),
                Some(json!({"version":1,"kind":"action","action_kind":"local_read","target":"/workspace/readme.txt","subject_key":subject_key})),
                Some(&ctx),
            )
            .await
        }
    };
    let (status, body) = simulate(format!("data_workspace:{ws_b}")).await?;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "CLD-058 foreign workspace: {body}"
    );
    assert!(!body.to_string().contains("cld058-reason-wsb"), "{body}");
    let (status, body) = simulate(format!("mission:{mission_b}")).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !body.to_string().contains("cld058-reason-mission"),
        "CLD-058 leak: {body}"
    );
    let (status, body) = simulate(format!("data_workspace:{ws_a}")).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason_code"], "KILL_SWITCH_ACTIVE", "{body}");
    assert!(
        body["summary_en"]
            .as_str()
            .unwrap()
            .contains("cld058-reason-wsa"),
        "{body}"
    );
    Ok(())
}

/// M138 complementary check (phase 10 lead): `GET /human/guard/telemetry` must apply the
/// caller's M54 `authorized_data_workspaces` scope to `egress.recent_blocks`, `blocked_count`,
/// `allowed_count`, `buckets[].egress_blocked`, and `active_grants` so no foreign destination,
/// session_id, or reason leaks outside authorized data workspaces.
#[tokio::test]
async fn m138_guard_telemetry_egress_follows_authorized_data_workspaces() -> anyhow::Result<()> {
    for include_public in [false, true] {
        let files = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let root = files.path().join("native");
        let ws_a = Uuid::new_v4();
        let ws_b = Uuid::new_v4();
        let (issuer, client) = prepare_with(&root, 16, false, |m, issuer| {
            m["gateway"]["mapping"]["rules"] = json!([{"claim_path":["roles"],"equals":"guard-admin","capabilities":["read_metadata","read_tenant_metadata"]}]);
            m["gateway"]["mapping"]["workspace_claim_paths"] = json!(["roles"]);
            m["gateway"]["mapping"]["workspace_deny_patterns"] = json!(["guard-admin"]);
            m["gateway"]["mapping"]["workspace_bindings"] = json!({"ws-a": ws_a.to_string()});
            m["gateway"]["mapping"]["workspace_include_public"] = json!(include_public);
            m["tenants"][0]["identities"] = json!([{"principal":{"kind":"human_oidc","issuer":issuer,"subject":"m138-egress-admin"},"display_name":"Admin ws-a","capabilities":["read_metadata","read_tenant_metadata"]}]);
        })?;
        let token = controlled::signed_token(
            &issuer,
            &client,
            "m138-egress-admin",
            None,
            &["guard-admin", "ws-a"],
            if include_public {
                "m138-pub"
            } else {
                "m138-strict"
            },
            300,
        );
        let state = crate::setup::open_owned_gateway_fixture(&root)?;
        state
            .oidc
            .as_ref()
            .unwrap()
            .provider
            .cache_test_signing_keys(&controlled::public_jwks())?;
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mk_decision = |authority: &str,
                           session_id: &str,
                           outcome: &str,
                           reason: &str,
                           dws: Option<(Uuid, &str)>| {
            let mut ev = crate::model::Event::new(crate::audit::egress_decisions::DECISION_KIND);
            ev.session_id = Some(session_id.to_owned());
            let mut data = json!({
                "request": {
                    "authority": authority,
                    "binding": { "session_id": session_id }
                },
                "decision": {
                    "outcome": outcome,
                    "reason": reason
                }
            });
            if let Some((id, slug)) = dws {
                data["data_workspace_id"] = json!(id.to_string());
                data["data_workspace_slug"] = json!(slug);
            }
            ev.data = data;
            ev
        };
        let mk_grant = |grant_id: &str, session_id: &str, dws: Option<(Uuid, &str)>| {
            let mut ev =
                crate::model::Event::new(crate::audit::egress_decisions::GRANT_ISSUED_KIND);
            ev.session_id = Some(session_id.to_owned());
            let mut data = json!({
                "grant": {
                    "grant_id": grant_id,
                    "binding": { "session_id": session_id },
                    "not_before_ms": now_ms - 60_000,
                    "expires_at_ms": now_ms + 3_600_000
                }
            });
            if let Some((id, slug)) = dws {
                data["data_workspace_id"] = json!(id.to_string());
                data["data_workspace_slug"] = json!(slug);
            }
            ev.data = data;
            ev
        };
        let store = state.tenants[0].store.sqlite_api().unwrap();
        state
            .owned_human
            .as_ref()
            .unwrap()
            .seed_fixture_egress_events(
                0,
                store,
                vec![
                    mk_decision(
                        "allowed-ws-a.example.org:443",
                        "sess-wsa-deny",
                        "deny",
                        "m138-reason-wsa",
                        Some((ws_a, "ws-a")),
                    ),
                    mk_decision(
                        "ok-ws-a.example.org:443",
                        "sess-wsa-ok",
                        "allow",
                        "policy_allow",
                        Some((ws_a, "ws-a")),
                    ),
                    mk_decision(
                        "secret-ws-b.example.org:443",
                        "sess-wsb-deny",
                        "deny",
                        "m138-reason-wsb",
                        Some((ws_b, "ws-b")),
                    ),
                    mk_decision(
                        "ok-ws-b.example.org:443",
                        "sess-wsb-ok",
                        "allow",
                        "policy_allow",
                        Some((ws_b, "ws-b")),
                    ),
                    mk_decision(
                        "unscoped-legacy.example.org:443",
                        "sess-unscoped-deny",
                        "deny",
                        "m138-reason-unscoped",
                        None,
                    ),
                    mk_grant("grant-wsa", "sess-wsa-ok", Some((ws_a, "ws-a"))),
                    mk_grant("grant-wsb", "sess-wsb-ok", Some((ws_b, "ws-b"))),
                ],
            )
            .expect("seed egress fixture events");

        let public = crate::api::gateway_router(state.clone());
        let native = Router::new()
            .nest("/auth/oidc", crate::api::oidc::routes())
            .with_state(state.clone());
        admit_native_session(&public, &native, &token).await?;
        let (_, identity) = call(&public, "/api/v1/human/identity", Some(&token), None).await?;
        let ctx = identity["contexts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["mode"] == "administration")
            .expect("admin ctx")["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let (status, body) = call_with_context(
            &public,
            "/api/v1/human/guard/telemetry?window=24h",
            Some(&token),
            None,
            Some(&ctx),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let egress_text = body["egress"].to_string();
        for forbidden in [
            "secret-ws-b.example.org:443",
            "sess-wsb-deny",
            "m138-reason-wsb",
        ] {
            assert!(
                !egress_text.contains(forbidden),
                "M138 egress leak (include_public={include_public}) {forbidden}: {egress_text}"
            );
        }
        assert!(
            egress_text.contains("allowed-ws-a.example.org:443")
                && egress_text.contains("sess-wsa-deny")
                && egress_text.contains("m138-reason-wsa"),
            "ws-a egress block must remain visible: {egress_text}"
        );
        if include_public {
            assert!(
                egress_text.contains("unscoped-legacy.example.org:443"),
                "unscoped block visible when workspace_include_public=true: {egress_text}"
            );
            assert_eq!(body["egress"]["blocked_count"], 2, "{egress_text}");
        } else {
            assert!(
                !egress_text.contains("unscoped-legacy.example.org:443")
                    && !egress_text.contains("sess-unscoped-deny")
                    && !egress_text.contains("m138-reason-unscoped"),
                "unscoped block must stay hidden when workspace_include_public=false: {egress_text}"
            );
            assert_eq!(body["egress"]["blocked_count"], 1, "{egress_text}");
        }
        assert_eq!(body["egress"]["allowed_count"], 1, "{egress_text}");
        assert_eq!(body["egress"]["active_grants"], 1, "{egress_text}");
        let bucket_blocked: u64 = body["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["egress_blocked"].as_u64().unwrap_or(0))
            .sum();
        assert_eq!(
            bucket_blocked,
            if include_public { 2 } else { 1 },
            "timeline buckets must match M54 egress_blocked count"
        );
    }
    Ok(())
}

/// P2-CONC-01: write-epoch contention during another user's `/auth/oidc/callback`
/// must fail closed with transient 503 (`retry_action="retry"`) without retiring
/// the active user's OIDC contexts, while real revocation/expiry still fails
/// closed with 401 and retires contexts immediately even under contention.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_conc_01_write_epoch_contention_never_retires_oidc_contexts_and_real_revocation_stays_fail_closed()
-> anyhow::Result<()> {
    let files = owned_tempdir()?;
    let root = files.path().join("native");
    let (issuer, client) = prepare(&root, 16, false)?;
    let (state, oidc, public, native) = owned_routers(&root).await?;

    let reader = reader_token(&issuer, &client, "p2-conc-01-reader");
    admit_native_session(&public, &native, &reader).await?;
    let (id_status, identity) =
        call(&public, "/api/v1/human/identity", Some(&reader), None).await?;
    assert_eq!(id_status, StatusCode::OK, "{identity}");
    let ctx_id = identity["contexts"]
        .as_array()
        .unwrap()
        .first()
        .expect("reader context")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let proof = oidc
        .registry
        .lock()
        .unwrap()
        .sessions
        .values()
        .find(|session| session.proof.digest == raw_digest(&reader))
        .expect("reader proof")
        .proof
        .clone();
    assert!(state.human.live_oidc_contexts(&proof) > 0);

    // Baseline read succeeds.
    let (base_status, base_body) = read_resources(&public, &reader, &ctx_id).await?;
    assert_eq!(base_status, StatusCode::OK, "{base_body}");

    // Obtain a real verified human proof BEFORE contention starts (exactly matching
    // an in-flight request that passed `FromRequestParts` and reaches `reauthenticate`
    // inside `resources_sync` / `egress` / `brokers` while another user's `/auth/oidc/callback`
    // queues for the exclusive write epoch).
    let verified = crate::api::human::authenticate_oidc_for_test(&state, &reader)
        .expect("baseline OIDC authentication must succeed");

    // 1. Reproduce NFSv4.1 /auth/oidc/callback write-epoch contention:
    //    hold one read epoch while a concurrent authentication writer waits on the
    //    exclusive write epoch (`writers_waiting > 0`), and invoke `reauthenticate`
    //    via a concurrent reader request.
    let owned = state.owned_human.as_ref().unwrap().clone();
    let held_reader = owned.owner.try_read_epoch()?;
    let owned_for_writer = owned.clone();
    let writer_task = tokio::spawn(async move {
        let write_epoch = owned_for_writer.authentication_write_epoch().await;
        drop(write_epoch);
    });
    owned.write_epoch_waiting.notified().await;
    // Wait briefly until `writers_waiting > 0` is visible to `try_read_epoch()`.
    let spin_deadline = Instant::now() + Duration::from_secs(2);
    while !owned.owner.has_writer_waiting() && Instant::now() < spin_deadline {
        tokio::task::yield_now().await;
    }
    assert!(
        owned.owner.has_writer_waiting(),
        "writer must be queued on the human authority gate"
    );

    let busy_err = crate::api::human::reauthenticate(&state, &verified)
        .expect_err("write-epoch contention must fail closed with 503");
    assert_eq!(
        busy_err.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "transient contention must return 503, got {:?}",
        busy_err
    );
    assert_eq!(busy_err.1.0["error"]["code"], "identity_unavailable");
    assert_eq!(
        busy_err.1.0["error"]["retry_action"], "retry",
        "transient GateBusy must guide clients to retry, got {}",
        busy_err.1.0
    );
    assert!(
        state.human.live_oidc_contexts(&proof) > 0,
        "P2-CONC-01: transient 503 GateBusy must NEVER retire valid OIDC contexts"
    );

    // Release contention and let writer finish.
    drop(held_reader);
    writer_task.await?;

    // Immediately after contention clears, the exact same context MUST still succeed (200 OK, never 403 context_revoked).
    let (after_status, after_body) = read_resources(&public, &reader, &ctx_id).await?;
    assert_eq!(
        after_status,
        StatusCode::OK,
        "same context must remain valid after transient contention: {after_body}"
    );

    // 2. Concurrent OIDC admission of User B alongside User A reads must never return 403 context_revoked.
    let peer = reader_token(&issuer, &client, "p2-conc-01-peer");
    let pub_a = public.clone();
    let reader_tok = reader.clone();
    let ctx_a = ctx_id.clone();
    let (admit_b, reads_a) =
        tokio::join!(admit_native_session(&public, &native, &peer), async move {
            let mut statuses = Vec::new();
            for _ in 0..4 {
                let (st, body) = read_resources(&pub_a, &reader_tok, &ctx_a).await?;
                assert_ne!(
                    st,
                    StatusCode::FORBIDDEN,
                    "concurrent OIDC admission must never cause 403 context_revoked: {body}"
                );
                assert!(
                    st == StatusCode::OK || st == StatusCode::SERVICE_UNAVAILABLE,
                    "unexpected status under concurrent OIDC admission: {st} {body}"
                );
                statuses.push(st);
            }
            anyhow::Ok(statuses)
        });
    admit_b?;
    let _ = reads_a?;
    assert!(
        state.human.live_oidc_contexts(&proof) > 0,
        "reader contexts must survive peer OIDC admission"
    );
    let (post_status, post_body) = read_resources(&public, &reader, &ctx_id).await?;
    assert_eq!(post_status, StatusCode::OK, "{post_body}");

    // 3. Fail-closed negative security oracle: real session expiry/revocation MUST STILL
    //    return 401 credential_invalid and retire OIDC contexts immediately, even while a
    //    write epoch is held.
    oidc.registry
        .lock()
        .unwrap()
        .sessions
        .values_mut()
        .find(|session| session.proof.digest == raw_digest(&reader))
        .unwrap()
        .proof
        .deadline = Instant::now();
    let write_gate = owned.owner.try_write_epoch()?;
    let revoked_err = crate::api::human::reauthenticate(&state, &verified)
        .expect_err("expired/revoked OIDC session must fail closed with 401");
    drop(write_gate);
    assert_eq!(
        (revoked_err.0, revoked_err.1.0["error"]["code"].clone()),
        (StatusCode::UNAUTHORIZED, json!("credential_invalid")),
        "real expiry/revocation must return 401 credential_invalid even under held write epoch"
    );
    assert_eq!(
        state.human.live_oidc_contexts(&proof),
        0,
        "real 401 refusal must retire all OIDC contexts immediately"
    );
    Ok(())
}
