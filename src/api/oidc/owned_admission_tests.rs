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
    let mut request = if data.is_some() {
        Request::post(path)
    } else {
        Request::get(path)
    };
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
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

#[tokio::test]
async fn verified_native_handler_commits_only_a_mapped_membership_and_reopen_refuses_replay()
-> anyhow::Result<()> {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = files.path().join("native");
    let config: Value = serde_json::from_str(include_str!(
        "../../../docs/setup/sso/examples/gateway.https.json"
    ))?;
    let mut provider = config["gateway"].clone();
    provider["provider"]["api_audience"] = json!("guard-api");
    provider["mapping"]["default_capabilities"] = json!([]);
    provider["mapping"]["rules"] =
        json!([{"claim_path":["roles"],"equals":"reader","capabilities":["read_metadata"]}]);
    let issuer = provider["provider"]["issuer"].as_str().unwrap();
    let client = provider["provider"]["cli_client_id"].as_str().unwrap();
    let mut manifest = json!({"version":2,"gateway":provider,"authentication_policy":config["authentication_audit"]["policy"],
        "capacity_plan":config["authentication_audit"]["capacity_plan"],"ca_bundle_pem":include_str!("../../../tests/diagnose_support/fixtures/public-test-root.pem"),
        "tenants":[{"tenant_id":"tenant-a","organization_id":"org-a","identities":[
            {"principal":{"kind":"human_oidc","issuer":issuer,"subject":"reader"},"display_name":"Fixture Reader","capabilities":["read_metadata"]}]},
            {"tenant_id":"tenant-b","organization_id":"org-b","identities":[]}]});
    manifest["capacity_plan"]["tenants"][0]["capacity"]["max_records"] = json!(2);
    crate::setup::prepare_owned_gateway_fixture(&root, manifest)?;
    let token = |subject: &str, roles: &[&str], id: &str| {
        controlled::signed_token(issuer, client, subject, None, roles, id, 300)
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
                        issuer: issuer.into(),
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
            StatusCode::SERVICE_UNAVAILABLE
        );
        if !first_start {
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
