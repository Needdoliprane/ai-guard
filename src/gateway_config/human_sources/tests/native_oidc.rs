use super::*;
use agentsandbox::{
    api::{GatewayState, gateway_router},
    control_fs::Directory,
    policy::Policy,
    setup::SetupArgs,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use clap::Parser;
use std::{ffi::OsStr, fs, os::unix::fs::PermissionsExt};
use tower::ServiceExt;

#[derive(Parser)]
struct Setup {
    #[command(flatten)]
    args: SetupArgs,
}

async fn request(router: &Router, path: &str, body: Option<Value>) -> Result<(StatusCode, Value)> {
    let request = match body {
        Some(value) => Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&value)?))?,
        None => Request::get(path).body(Body::empty())?,
    };
    let response = router.clone().oneshot(request).await?;
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status();
    Ok((
        status,
        serde_json::from_slice(&to_bytes(response.into_body(), 131_072).await?)?,
    ))
}

fn auth5_head(root: &Path) -> Result<(i64, String)> {
    let db = rusqlite::Connection::open_with_flags(
        root.join("authentication.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?,
        1_000_005
    );
    Ok(db.query_row(
        "SELECT seq,hash FROM authentication_entries ORDER BY seq DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

#[tokio::test]
async fn fresh_auth5_validates_native_profile_and_one_use_intent_under_the_current_owner()
-> Result<()> {
    const PROFILE: &str = "/auth/oidc/cli-profile";
    const INTENT: &str = "/auth/oidc/native-intent";
    const CA: &str =
        include_str!("../../../../tests/diagnose_support/fixtures/public-test-root.pem");
    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let parent = Directory::open_existing(temporary.path())?;
    let root = temporary.path().join("native");
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../docs/setup/sso/examples/gateway.https.json"
    ))?;
    let manifest = json!({
        "version":2, "gateway":fixture["gateway"],
        "authentication_policy":fixture["authentication_audit"]["policy"],
        "capacity_plan":fixture["authentication_audit"]["capacity_plan"], "ca_bundle_pem":CA,
        "tenants":[
            {"tenant_id":"tenant-a","organization_id":"org-a","identities":[]},
            {"tenant_id":"tenant-b","organization_id":"org-b","identities":[]}
        ]
    });
    let input = parent.snapshot(&serde_json::to_vec(&manifest)?)?;
    let setup = Setup::try_parse_from([
        OsStr::new("setup"),
        OsStr::new("prepare"),
        OsStr::new("--input"),
        input.path().as_os_str(),
        OsStr::new("--output-dir"),
        root.as_os_str(),
    ])?;
    agentsandbox::setup::execute(setup.args)?;
    let registry = root.join("tenants.json");
    let tenants = load_owned_tenants(&registry)?;
    let open = || -> Result<GatewayState> {
        let redactor = Redactor::new(
            tenants
                .iter()
                .flat_map(|tenant| tenant.technical.iter())
                .flat_map(|technical| {
                    [
                        technical.runner_token.clone(),
                        technical.viewer_token.clone(),
                    ]
                })
                .collect(),
        );
        let prepared = load_owned_sources(
            &root.join("closure/manifest.json"),
            &root.join("technical-credentials.json"),
            &registry,
            Some(&root.join("oidc.json")),
            &tenants,
            agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?,
            1,
            Some(1),
            redactor.clone(),
        )?;
        GatewayState::for_owned_human_sources(
            prepared.bundle,
            prepared.credentials.context("owned envelope")?,
            tenants
                .iter()
                .map(|t| {
                    let technical = t.technical.as_ref().unwrap();
                    (
                        t.tenant_id.clone(),
                        technical.runner_token.clone(),
                        technical.viewer_token.clone(),
                    )
                })
                .collect(),
            Policy::default(),
            None,
            redactor,
        )
    };
    let login = || json!({"version":1,"action":{"kind":"login"}});
    let finish = |ticket: &Value| json!({"version":1,"action":{"kind":"finish","intent_id":ticket,"outcome":"cancelled"}});
    let abandoned = {
        let state = open()?;
        let retirement = state
            .human_retirement()
            .context("missing owned retirement")?;
        let router = gateway_router(state);
        let head = auth5_head(&root)?;
        let (status, profile) = request(&router, PROFILE, None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(profile["enabled"], true);
        assert_eq!(profile["native_admission_available"], false);
        assert_eq!(
            profile["provider"]["issuer"],
            fixture["gateway"]["provider"]["issuer"]
        );
        assert_eq!(
            profile["provider"]["cli_client_id"],
            fixture["gateway"]["provider"]["cli_client_id"]
        );
        assert_eq!(profile["ca_bundle_pem"], CA);
        assert!(profile.get("mapping").is_none() && profile.get("authentication_audit").is_none());
        let (status, ticket) = request(&router, INTENT, Some(login())).await?;
        assert_eq!(status, StatusCode::OK);
        uuid::Uuid::parse_str(ticket["intent_id"].as_str().context("missing intent")?)?;
        let (status, closed) = request(&router, INTENT, Some(finish(&ticket["intent_id"]))).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(closed["status"], "finished");
        let (status, replay) = request(&router, INTENT, Some(finish(&ticket["intent_id"]))).await?;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(replay["error"]["code"], "session_conflict");
        let (status, pending) = request(&router, INTENT, Some(login())).await?;
        assert_eq!(status, StatusCode::OK);
        let pending = pending["intent_id"].clone();
        assert!(pending != ticket["intent_id"]);
        for (path, body) in [
            ("/auth/oidc/status", None),
            (
                "/auth/oidc/admit",
                Some(json!({"version":1,"intent_id":pending})),
            ),
            (
                INTENT,
                Some(
                    json!({"version":1,"action":{"kind":"refresh","authentication_id":pending,"generation":1}}),
                ),
            ),
        ] {
            let (status, error) = request(&router, path, body).await?;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error["error"]["code"], "identity_unavailable");
        }
        retirement.retire();
        for (path, body) in [(PROFILE, None), (INTENT, Some(login()))] {
            let (status, error) = request(&router, path, body).await?;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error["error"]["code"], "identity_unavailable");
        }
        retirement.drain().await?;
        assert_eq!(
            head,
            auth5_head(&root)?,
            "anonymous tickets changed the durable Auth5 head"
        );
        pending
    };
    let router = gateway_router(open()?);
    assert_eq!(request(&router, PROFILE, None).await?.0, StatusCode::OK);
    let (status, error) = request(&router, INTENT, Some(finish(&abandoned))).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"]["code"], "session_conflict");

    // Make this temporary audit WAL read-only. The closure and configuration
    // still match, but Auth5 can no longer certify a usable audit namespace.
    let wal = root.join("authentication.sqlite-wal");
    let permissions = fs::metadata(&wal)?.permissions();
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o400))?;
    let profile_unavailable = request(&router, PROFILE, None).await;
    let intent_unavailable = request(&router, INTENT, Some(login())).await;
    fs::set_permissions(wal, permissions)?;
    for (status, error) in [profile_unavailable?, intent_unavailable?] {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error["error"]["code"], "audit_unavailable");
        assert!(error.get("intent_id").is_none() && error.get("provider").is_none());
    }
    Ok(())
}
