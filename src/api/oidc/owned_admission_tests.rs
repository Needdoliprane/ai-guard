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

fn prepare(
    root: &std::path::Path,
    budget: u64,
    with_membership_operator: bool,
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
    let (issuer, client) = prepare(&root, 2, false)?;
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
            false
        );
        let earned = call(&public, "/auth/oidc/native-intent", None, login())
            .await?
            .1["intent_id"]
            .clone();
        assert_eq!(
            call(
                &public,
                "/auth/oidc/admit",
                Some(&credential),
                admission(&earned)
            )
            .await?
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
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
                StatusCode::SERVICE_UNAVAILABLE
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
            assert_eq!(
                closed,
                json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"unavailable"})
            );
            assert_eq!(head()?, exhausted_head);
            assert_eq!(
                call(&public, "/api/v1/human/identity", Some(&credential), None)
                    .await?
                    .0,
                StatusCode::SERVICE_UNAVAILABLE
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
                ("events_read_metadata", "profile_unavailable"),
            ] {
                assert_eq!(
                    operations
                        .iter()
                        .find(|entry| entry["operation"] == operation)
                        .unwrap()["availability"],
                    availability
                );
            }
            assert!(identity.get("read_profiles").is_none());
            contexts.push(offered[0]["id"].as_str().unwrap().to_owned());
            sessions.push(session);
        }
        let (status, page) = read_resources(&public, &primary, &contexts[0]).await?;
        assert_eq!(status, StatusCode::OK);
        assert_ne!(
            read_resources(&public, &peer, &contexts[0]).await?.0,
            StatusCode::OK
        );
        let events = call_with_context(
            &public,
            "/api/v1/human/events?limit=1",
            Some(&primary),
            None,
            Some(&contexts[0]),
        )
        .await?;
        assert_eq!(events.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(events.1.get("items").is_none());
        let close = Some(
            json!({"version":1,"authentication_id":sessions[0]["authentication_id"],"generation":sessions[0]["generation"]}),
        );
        assert_eq!(
            call(&public, "/auth/oidc/logout", Some(&primary), close.clone())
                .await?
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (_, wrong) = call(&native, "/auth/oidc/logout", Some(&peer), close.clone()).await?;
        assert_eq!(wrong["local_session"], "unknown");
        let (status, result) = call(&native, "/auth/oidc/logout", Some(&primary), close).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            result,
            json!({"version":1,"local_session":"closed","audit":"recorded","provider_logout":"not_attempted"})
        );
        assert_ne!(
            call(&public, id_path, Some(&primary), None).await?.0,
            StatusCode::OK
        );
        let stale = read_resources(&public, &primary, &contexts[0]).await?;
        assert_ne!(stale.0, StatusCode::OK);
        assert!(stale.1.get("items").is_none() && stale.1.get("read_receipt").is_none());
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
            false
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
    assert_ne!(
        call(
            &crate::api::gateway_router(reopened),
            id_path,
            Some(&primary),
            None
        )
        .await?
        .0,
        StatusCode::OK
    );
    Ok(())
}

/// Tenant A holds an OIDC launcher (LaunchSession) and a member without it;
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
    let manifest = json!({"version":2,"gateway":provider,"authentication_policy":config["authentication_audit"]["policy"],
        "capacity_plan":config["authentication_audit"]["capacity_plan"],"ca_bundle_pem":include_str!("../../../tests/diagnose_support/fixtures/public-test-root.pem"),
        "tenants":[
            {"tenant_id":"tenant-a","organization_id":"org-a","identities":[
                identity("launcher", "Fixture Launcher", json!(["read_metadata","launch_session"])),
                identity("member", "Fixture Member", json!(["read_metadata"]))]},
            {"tenant_id":"tenant-b","organization_id":"org-b","identities":[
                identity("b-launcher", "Fixture B Launcher", json!(["read_metadata","launch_session"]))]}]});
    crate::setup::prepare_owned_gateway_fixture(root, manifest)?;
    Ok((issuer, client))
}

/// The single personal context offered to an admitted OIDC session.
async fn personal_context(public: &Router, token: &str) -> anyhow::Result<Value> {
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

#[tokio::test]
async fn owned_oidc_human_launches_only_with_launch_session_ceiling_acl_and_own_tenant()
-> anyhow::Result<()> {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let (issuer, client) = prepare_launch(&root)?;
    let token = |subject: &str, roles: &[&str], id: &str| {
        controlled::signed_token(&issuer, &client, subject, None, roles, id, 300)
    };
    let principal = |subject: &str| PrincipalRefV1::HumanOidc {
        issuer: issuer.clone(),
        subject: subject.into(),
    };
    let launcher = token("launcher", &["launcher"], "launcher");
    // Same principal, but a claim ceiling without LaunchSession.
    let launcher_as_reader = token("launcher", &["reader"], "launcher-reader");
    // Claim ceiling with LaunchSession, membership without it.
    let member = token("member", &["launcher"], "member");
    let other_tenant = token("b-launcher", &["launcher"], "b-launcher");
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
    for bearer in [&launcher, &launcher_as_reader, &member, &other_tenant] {
        admit_native_session(&public, &native, bearer).await?;
    }
    let launcher_context = personal_context(&public, &launcher).await?;
    assert_eq!(launcher_context["tenant_id"], "tenant-a");
    for operation in ["session_launch_prepare", "session_launch"] {
        assert_eq!(
            operation_access(&launcher_context, operation),
            (json!("granted"), json!("available"))
        );
    }
    let reader_context = personal_context(&public, &launcher_as_reader).await?;
    let member_context = personal_context(&public, &member).await?;
    for context in [&reader_context, &member_context] {
        assert_eq!(context["tenant_id"], "tenant-a");
        // The route serves OIDC proofs; this context does not carry the right.
        assert_eq!(
            operation_access(context, "session_launch"),
            (json!("not_granted"), json!("available"))
        );
    }
    let other_context = personal_context(&public, &other_tenant).await?;
    assert_eq!(other_context["tenant_id"], "tenant-b");

    // Offline catalog provisioning on A only; both A principals pass the ACL,
    // so the refusals below come from the capability, not the target.
    let target = Uuid::new_v4();
    {
        let owned = state.owned_human.as_ref().unwrap();
        let (index, tenant) = state
            .tenants
            .iter()
            .enumerate()
            .find(|(_, tenant)| tenant.tenant_id == "tenant-a")
            .unwrap();
        let mut launchers = vec![principal("launcher"), principal("member")];
        launchers.sort();
        let command = crate::control::session_control::ProvisionSessionLaunchTargetV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            expected_revision: 0,
            target: crate::control::session_control::SessionLaunchTargetRecordV1 {
                version: 1,
                launch_target_id: target,
                revision: 1,
                tenant_id: "tenant-a".into(),
                organization_scope: launcher_context["organization_scope"]
                    .as_str()
                    .unwrap()
                    .into(),
                active: true,
                launchers,
            },
        };
        let epoch = owned.owner.try_write_epoch()?;
        tenant
            .store
            .sqlite()?
            .provision_session_launch_target_scoped(&epoch, &owned.sources[index], &command)?;
    }
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let prepare_body = |operation: Uuid| {
        Some(
            json!({"version":1,"operation_id":operation,"launch_target_id":target,
            "expected_target_revision":1,"expires_at":expires_at}),
        )
    };
    let prepare_path = "/api/v1/human/owned/sessions/prepare";
    let context_id = |context: &Value| context["id"].as_str().unwrap().to_owned();

    // Refusals first: none of them may retain a preparation.
    for (bearer, context) in [
        (&launcher_as_reader, &reader_context),
        (&member, &member_context),
    ] {
        let (status, body) = call_with_context(
            &public,
            prepare_path,
            Some(bearer),
            prepare_body(Uuid::new_v4()),
            Some(&context_id(context)),
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "permission_denied");
    }
    // Tenant B's proof cannot borrow A's context, nor reach A's target from B.
    let (status, body) = call_with_context(
        &public,
        prepare_path,
        Some(&other_tenant),
        prepare_body(Uuid::new_v4()),
        Some(&context_id(&launcher_context)),
    )
    .await?;
    assert_ne!(status, StatusCode::OK, "{body}");
    let (status, body) = call_with_context(
        &public,
        prepare_path,
        Some(&other_tenant),
        prepare_body(Uuid::new_v4()),
        Some(&context_id(&other_context)),
    )
    .await?;
    assert_ne!(status, StatusCode::OK, "{body}");

    // The authorized OIDC launcher prepares, re-reads and launches.
    let operation = Uuid::new_v4();
    let (status, prepared) = call_with_context(
        &public,
        prepare_path,
        Some(&launcher),
        prepare_body(operation),
        Some(&context_id(&launcher_context)),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    assert_eq!(prepared["replayed"], false);
    let (status, reread) = call_with_context(
        &public,
        &format!("/api/v1/human/owned/sessions/preparations/{operation}"),
        Some(&launcher),
        None,
        Some(&context_id(&launcher_context)),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{reread}");
    assert_eq!(reread["input_hash"], prepared["input_hash"]);
    let launch = json!({"version":1,"operation_id":Uuid::new_v4(),"launch_target_id":target,
        "expected_target_revision":1,"preparation_operation_id":operation,
        "preparation_input_hash":prepared["input_hash"]});
    let (status, launched) = call_with_context(
        &public,
        "/api/v1/human/owned/sessions/launch",
        Some(&launcher),
        Some(launch.clone()),
        Some(&context_id(&launcher_context)),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{launched}");
    assert_eq!(launched["replayed"], false);
    assert!(!launched["session_id"].as_str().unwrap().is_empty());
    // A member without LaunchSession cannot consume the launcher's preparation.
    let (status, _) = call_with_context(
        &public,
        "/api/v1/human/owned/sessions/launch",
        Some(&member),
        Some(launch),
        Some(&context_id(&member_context)),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    drop((public, native, state));
    let db = rusqlite::Connection::open_with_flags(
        root.join("tenants/tenant-a/audit.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let (preparations, launcher_key): (i64, String) = db.query_row(
        "SELECT COUNT(*), MIN(principal_key) FROM session_preparations",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(
        preparations, 1,
        "only the authorized preparation is retained"
    );
    assert_eq!(launcher_key, principal("launcher").key()?);
    let tenant_b = rusqlite::Connection::open_with_flags(
        root.join("tenants/tenant-b/audit.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let retained: i64 =
        tenant_b.query_row("SELECT COUNT(*) FROM session_preparations", [], |row| {
            row.get(0)
        })?;
    assert_eq!(retained, 0);
    Ok(())
}
