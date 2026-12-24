//! D5 admission oracles on the current API, not an IdP/load qualification.
//! Tokens are signed synthetic values from the existing controlled fixture.
//! Anonymous intents take the real Router producer; no Session is fabricated.
use super::*;
use axum::{body::Body, http::Request};
use tower::ServiceExt;

#[path = "admission_capacity_controls.rs"]
mod controls;
#[path = "admission_registry_tests.rs"]
mod registry_tests;

struct Fixture {
    _files: tempfile::TempDir,
    _issuer: controlled::ControlledIssuer,
    state: GatewayState,
    raw: String,
    binding: SessionBinding,
    installation_id: Uuid,
    audit_policy: AuthenticationAuditPolicyV1,
}

async fn fixture() -> Fixture {
    fixture_with_plan(1000, Some(capacity_plan(32, 483, 483))).await
}

/// Compatibility-only V3 fixture for the exact G6/G7 terminal oracles. Its
/// public gateway is freshly assembled with Store A and a new credential index.
async fn fixture_with_record_budget(max_records: u64) -> Fixture {
    fixture_with_plan(max_records, None).await
}

async fn fixture_with_plan(
    max_records: u64,
    plan: Option<AuthenticationCapacityPlanV1>,
) -> Fixture {
    let (files, state, _) = local_identity_state();
    let state = if plan.is_some() {
        state
    } else {
        let store = state.tenants[0].store.clone();
        drop(state);
        GatewayState::for_tenants(
            vec![crate::api::TenantGateway {
                tenant_id: "tenant-a".into(),
                store: store.sqlite().unwrap().clone(),
                runner_token: "synthetic-legacy-runner".repeat(3),
                viewer_token: "synthetic-legacy-viewer".repeat(3),
            }],
            crate::policy::Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap()
    };
    let issuer = controlled::ControlledIssuer::new().await;
    let principal = PrincipalRefV1::HumanOidc {
        issuer: issuer.issuer.clone(),
        subject: "synthetic-capacity-reader".into(),
    };
    for tenant in state.tenants.iter() {
        tenant
            .store
            .sqlite()
            .unwrap()
            .mutate_identity(&identity_change(IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: principal.clone(),
                    display_name: "Synthetic capacity reader".into(),
                    revision: 1,
                    active: true,
                },
            }))
            .unwrap();
        tenant
            .store
            .sqlite()
            .unwrap()
            .mutate_identity(&identity_change(IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: MembershipV1 {
                    version: 1,
                    membership_id: Uuid::new_v4().to_string(),
                    principal: principal.clone(),
                    tenant_id: tenant.tenant_id.clone(),
                    organization_scope: "organization-ab".into(),
                    revision: 1,
                    active: true,
                    capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
                },
            }))
            .unwrap();
    }
    let installation_id = Uuid::new_v4();
    let audit_policy = AuthenticationAuditPolicyV1 {
        max_records,
        max_serialized_bytes: 4 * 1024 * 1024,
        approved_clients: ["web-public", "cli-public"]
            .map(|client_id| ApprovedAuthenticationClientV1 {
                issuer: issuer.issuer.clone(),
                client_id: client_id.into(),
            })
            .to_vec(),
    };
    let path = files.path().join("authentication.sqlite");
    let audit = Arc::new(
        match plan {
            Some(plan) => AuthenticationAudit::init_new_v4(
                &path,
                installation_id,
                audit_policy.clone(),
                plan,
                Redactor::new(vec![]),
            ),
            None => AuthenticationAudit::init_new(
                &path,
                installation_id,
                audit_policy.clone(),
                Redactor::new(vec![]),
            ),
        }
        .unwrap(),
    );
    let state = state
        .with_oidc(
            OidcGateway::new(
                OidcGatewayConfigV1 {
                    version: 1,
                    provider: issuer.config(),
                    provider_label: "Controlled software fixture".into(),
                    web_origin: "http://127.0.0.1:18100".into(),
                    mapping: OidcClaimsMappingV1 {
                        revision: "capacity-red-1".into(),
                        default_capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
                        rules: vec![],
                        ..Default::default()
                    },
                },
                audit,
                None,
            )
            .unwrap(),
        )
        .unwrap();
    let raw = issuer.token(
        "cli-public",
        "synthetic-capacity-reader",
        None,
        &[],
        "capacity-red",
    );
    let oidc = state.oidc.as_ref().unwrap();
    let access = oidc.provider.verify_access(&raw).await.unwrap();
    assert_eq!(access.subject(), "synthetic-capacity-reader");
    let installed_raw = raw.clone();
    let binding = state
        .blocking_identity(move |state| {
            let oidc = configured(&state)?;
            let record = record(
                &oidc,
                Action::SessionAdmission,
                Uuid::new_v4(),
                "cli-public",
                None,
                None,
                Uuid::new_v4(),
            );
            install(
                &state,
                &oidc,
                NewAdmission {
                    record,
                    access,
                    raw: &installed_raw,
                    refresh: None,
                    logout_context: None,
                    kind: SessionKind::NativeCli,
                    browser_transaction: None,
                },
            )
        })
        .await
        .unwrap();
    assert_eq!(
        oidc.authenticate(&raw).unwrap().authentication_id,
        binding.session_id.to_string()
    );
    Fixture {
        _files: files,
        _issuer: issuer,
        state,
        raw,
        binding,
        installation_id,
        audit_policy,
    }
}

async fn request(state: &GatewayState, action: Value, bearer: Option<&str>) -> (StatusCode, Value) {
    request_from(state, action, bearer, None, None).await
}

async fn request_as(
    state: &GatewayState,
    action: Value,
    bearer: Option<&str>,
    client_tag: Option<&str>,
) -> (StatusCode, Value) {
    let peer_ip = client_tag.map(|tag| {
        let digest = Sha256::digest(tag.as_bytes());
        [127, digest[0].max(1), digest[1], digest[2].max(1)]
    });
    request_from(state, action, bearer, peer_ip, client_tag).await
}

async fn request_from(
    state: &GatewayState,
    action: Value,
    bearer: Option<&str>,
    peer_ip: Option<[u8; 4]>,
    user_agent: Option<&str>,
) -> (StatusCode, Value) {
    let mut request =
        Request::post("/auth/oidc/native-intent").header("content-type", "application/json");
    if let Some(raw) = bearer {
        request = request.header("authorization", format!("Bearer {raw}"));
    }
    if let Some(agent) = user_agent {
        request = request.header(header::USER_AGENT, agent);
    }
    let mut built = request
        .body(Body::from(json!({"version":1,"action":action}).to_string()))
        .unwrap();
    if let Some(ip) = peer_ip {
        built
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                ip, 44321,
            ))));
    }
    let response = gateway_router(state.clone()).oneshot(built).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 35_000)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn freeze_admission_clock(oidc: &OidcGateway) -> Instant {
    let mut clock = oidc.admission_test_now.lock().unwrap();
    assert!(clock.is_none(), "admission clock already frozen");
    let now = Instant::now();
    *clock = Some(now);
    now
}

fn advance_admission_clock(oidc: &OidcGateway, elapsed: Duration) {
    let mut clock = oidc.admission_test_now.lock().unwrap();
    *clock.as_mut().expect("admission clock must be frozen") += elapsed;
}

fn reset_start_window(oidc: &OidcGateway) {
    oidc.registry.lock().unwrap().rate = None;
}
fn start_count(oidc: &OidcGateway) -> u32 {
    oidc.registry
        .lock()
        .unwrap()
        .rate
        .as_ref()
        .map_or(0, StartWindow::total)
}
fn retime_full_anonymous_window(oidc: &OidcGateway) {
    let mut registry = oidc.registry.lock().unwrap();
    let window = registry
        .rate
        .as_mut()
        .expect("eight real anonymous starts required");
    assert_eq!(
        window.anonymous, 8,
        "setup: anonymous window must actually be full"
    );
    assert!(window.authenticated.is_empty());
    assert_eq!(window.total(), 8);
    // Only this actual window's started Instant changes, never a session or
    // operation deadline. A rollover before this check is a setup failure.
    window.started = Instant::now();
}

async fn refresh_and_finish(fixture: &Fixture) {
    fixture
        .state
        .oidc
        .as_ref()
        .unwrap()
        .authenticate(&fixture.raw)
        .unwrap_or_else(|_| panic!("setup: admitted session is no longer authenticated"));
    let (status, reply) = request(
        &fixture.state,
        json!({"kind":"refresh",
        "authentication_id":fixture.binding.session_id,"generation":fixture.binding.generation}),
        Some(&fixture.raw),
    )
    .await;
    if status != StatusCode::OK {
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "setup: useful refresh failed outside the admission-capacity status"
        );
        assert_eq!(
            reply["error"]["code"], "capacity_exhausted",
            "setup: useful refresh failed outside the admission-capacity oracle"
        );
    }
    assert_eq!(
        status,
        StatusCode::OK,
        "D5: anonymous admission pressure denied the real admitted native refresh; code={}",
        reply["error"]["code"]
    );
    let intent = Uuid::parse_str(reply["intent_id"].as_str().unwrap()).unwrap();
    let oidc = fixture.state.oidc.as_ref().unwrap();
    {
        let registry = oidc.registry.lock().unwrap();
        let pending = registry.native.get(&intent).unwrap();
        assert_eq!(pending.previous.as_ref(), Some(&fixture.binding));
        assert!(
            pending.intention.is_some(),
            "admission needs its real durable intention"
        );
        assert!(registry.sessions[&fixture.binding.session_id.to_string()].rotating);
    }
    let (status, _) = request(
        &fixture.state,
        json!({"kind":"finish","intent_id":intent,"outcome":"cancelled"}),
        Some(&fixture.raw),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "real pending transition must close through its normal audited path"
    );
    assert!(!oidc.registry.lock().unwrap().native.contains_key(&intent));
}

#[tokio::test]
async fn anonymous_intent_pool_cannot_deny_an_existing_native_session_refresh() {
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let mut admitted = 0;
    for index in 0..256 {
        // Capacity oracle only: advance the existing private rate-window seam
        // without wall-clock sleeps. Distinct caller buckets exercise full
        // native-channel saturation without hitting the per-bucket 28-slot cap.
        reset_start_window(oidc);
        let agent = format!("native-bucket-{}", index % 8);
        let (status, _) =
            request_as(&fixture.state, json!({"kind":"login"}), None, Some(&agent)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "setup: anonymous producer must evict oldest unverified start instead of locking out"
        );
        admitted += 1;
        assert!(
            anonymous_slots(&oidc.registry.lock().unwrap()) <= ANONYMOUS_NATIVE_START_SLOTS,
            "native anonymous pool must stay strictly bounded at ANONYMOUS_NATIVE_START_SLOTS"
        );
    }
    assert_eq!(admitted, 256);
    assert_eq!(
        anonymous_slots(&oidc.registry.lock().unwrap()),
        ANONYMOUS_NATIVE_START_SLOTS
    );
    refresh_and_finish(&fixture).await;
}

#[tokio::test]
async fn anonymous_start_rate_cannot_spend_an_admitted_session_refresh_budget() {
    let fixture = fixture().await;
    let mut admitted = 0;
    for index in 0..8 {
        let agent = format!("rate-bucket-{}", index / 4);
        let (status, value) =
            request_as(&fixture.state, json!({"kind":"login"}), None, Some(&agent)).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(value["error"]["code"], "capacity_exhausted");
            break;
        }
        assert_eq!(
            status,
            StatusCode::OK,
            "setup: anonymous producer failed before rate limit"
        );
        admitted += 1;
    }
    // Retime only the real, fully consumed anonymous class of the shared
    // window. This is not a measurement of requests per physical second.
    assert_eq!(admitted, 8, "setup: eight real Login producers required");
    retime_full_anonymous_window(fixture.state.oidc.as_ref().unwrap());
    refresh_and_finish(&fixture).await;
}

#[tokio::test]
async fn known_session_uuid_with_a_false_token_cannot_spend_the_admission_window() {
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let before = start_count(oidc);
    let (status, _) = request(
        &fixture.state,
        json!({"kind":"refresh",
        "authentication_id":fixture.binding.session_id,"generation":fixture.binding.generation}),
        Some("synthetic-unverified-access-token"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        start_count(oidc),
        before,
        "D5: an unverified bearer spent an admission budget before authentication"
    );
    assert!(oidc.registry.lock().unwrap().native.is_empty());
}

#[tokio::test]
async fn saturated_membership_reads_commit_a_funded_unscoped_terminal_without_a_session() {
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    assert_eq!(oidc.audit.format_version().unwrap(), 4);
    assert_eq!(fixture.state.tenants.len(), 2);
    let held: Vec<_> = fixture
        .state
        .tenants
        .iter()
        .flat_map(|tenant| {
            (0..store_io::TENANT_READ_CONCURRENCY)
                .map(|_| tenant.io.admit(store_io::Lane::Read, false).unwrap())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(held.len(), 2 * store_io::TENANT_READ_CONCURRENCY);
    for tenant in fixture.state.tenants.iter() {
        assert_eq!(
            tenant
                .io
                .admit(store_io::Lane::Read, false)
                .err()
                .unwrap()
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let raw = fixture._issuer.token(
        "cli-public",
        "synthetic-capacity-reader",
        None,
        &[],
        "all-membership-reads-saturated",
    );
    assert_ne!(
        raw, fixture.raw,
        "setup: a genuinely new signed proof is required"
    );
    let (status, intent) = request(&fixture.state, json!({"kind":"login"}), None).await;
    assert_eq!(status, StatusCode::OK);
    let before = oidc.audit.verify().unwrap();
    let sessions_before: BTreeSet<_> = oidc
        .registry
        .lock()
        .unwrap()
        .sessions
        .keys()
        .cloned()
        .collect();
    let response = gateway_router(fixture.state.clone())
        .oneshot(
            Request::post("/auth/oidc/admit")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {raw}"))
                .body(Body::from(
                    json!({"version":1,"intent_id":intent["intent_id"]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        response.status(),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    ));
    let after = oidc.audit.verify().unwrap();
    assert_eq!(
        after.records,
        before.records + 2,
        "the verified preflight failure must consume its funded intention and terminal, without leaving a promise pending"
    );
    assert!(after.serialized_bytes > before.serialized_bytes);
    assert_eq!(
        oidc.registry
            .lock()
            .unwrap()
            .sessions
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        sessions_before
    );
    assert!(oidc.authenticate(&raw).is_err());
    assert_eq!(
        oidc.authenticate(&fixture.raw).unwrap().authentication_id,
        fixture.binding.session_id.to_string()
    );

    // Inspect only this private fixture's two actual persisted entries. An HTTP
    // refusal without its valid terminal cannot satisfy this regression.
    let db = rusqlite::Connection::open_with_flags(
        fixture._files.path().join("authentication.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let payload = |sequence: u64| -> Value {
        let text: String = db
            .query_row(
                "SELECT payload FROM authentication_entries WHERE seq=?1",
                [i64::try_from(sequence).unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&text).unwrap()
    };
    let intention = payload(before.records + 1);
    let terminal = payload(before.records + 2);
    assert_eq!(intention["kind"], "charged");
    assert_eq!(intention["charge"]["source"], "unscoped");
    assert_eq!(intention["entry"]["kind"], "verified_initial");
    let new_session =
        Uuid::parse_str(intention["entry"]["record"]["session_id"].as_str().unwrap()).unwrap();
    assert!(oidc.audit.session_current(new_session).unwrap().is_none());
    assert_eq!(terminal["charge"]["source"], "unscoped");
    assert_eq!(terminal["entry"]["kind"], "authentication");
    assert_eq!(
        terminal["entry"]["record"]["operation_id"],
        intention["entry"]["record"]["operation_id"]
    );
    assert_eq!(
        terminal["entry"]["record"]["phase"],
        json!({"kind":"result","outcome":"unknown","reason":"interrupted"})
    );
    assert!(terminal["entry"]["record"]["principal"].is_null());
    drop(db);
    let reopened = AuthenticationAudit::open_existing(
        &fixture._files.path().join("authentication.sqlite"),
        fixture.installation_id,
        fixture.audit_policy.clone(),
        Redactor::new(vec![]),
    )
    .unwrap();
    assert_eq!(reopened.verify().unwrap(), after);
    assert!(reopened.session_current(new_session).unwrap().is_none());
    assert_eq!(
        reopened
            .session_current(fixture.binding.session_id)
            .unwrap(),
        oidc.audit
            .session_current(fixture.binding.session_id)
            .unwrap()
    );
    drop(held);
    for tenant in fixture.state.tenants.iter() {
        assert!(tenant.io.admit(store_io::Lane::Read, false).is_ok());
    }
    assert_eq!(oidc.audit.verify().unwrap(), after);
}

#[tokio::test]
async fn anonymous_start_flood_evicts_oldest_unverified_entry_and_admits_fresh_login() {
    const WEB_ORIGIN: &str = "http://127.0.0.1:18100";
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let router = gateway_router(fixture.state.clone());
    let audit_before = oidc.audit.verify().unwrap();

    // (a) Flood ANONYMOUS_WEB_START_SLOTS + 5 web login starts across 5 buckets
    // and retain the oldest 5.
    let mut oldest_starts = Vec::new();
    let web_flood_count = ANONYMOUS_WEB_START_SLOTS + 5;
    for index in 0..web_flood_count {
        reset_start_window(oidc);
        let mut start_req = Request::post("/auth/oidc/start")
            .header("content-type", "application/json")
            .header("origin", WEB_ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", "cors")
            .header(header::USER_AGENT, format!("web-flood-{}", index % 5))
            .body(Body::from(json!({"version":1}).to_string()))
            .unwrap();
        start_req
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 1, 1 + (index % 5) as u8],
                44321,
            ))));
        let response = router.clone().oneshot(start_req).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "anonymous web start {index} must evict oldest unverified entry instead of locking out"
        );
        let cookie_pair = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        let url = reqwest::Url::parse(body["authorization_url"].as_str().unwrap()).unwrap();
        let state_param = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        let slots = anonymous_slots(&oidc.registry.lock().unwrap());
        assert!(
            slots <= ANONYMOUS_WEB_START_SLOTS,
            "retained web anonymous slots exceeded cap at iteration {index}: {slots}"
        );
        if index < 5 {
            oldest_starts.push((cookie_pair, state_param));
        }
    }
    assert_eq!(
        anonymous_slots(&oidc.registry.lock().unwrap()),
        ANONYMOUS_WEB_START_SLOTS
    );
    assert_eq!(
        oidc.registry.lock().unwrap().transactions.len(),
        ANONYMOUS_WEB_START_SLOTS
    );
    assert_eq!(
        oidc.audit.verify().unwrap(),
        audit_before,
        "unverified web flood must not consume durable audit records"
    );

    // Every evicted oldest start is cleanly rejected on stale callback with 409 conflict.
    for (stale_cookie, stale_state) in &oldest_starts {
        let stale_cb = router
            .clone()
            .oneshot(
                Request::get(format!(
                    "/auth/oidc/callback?code=controlled-code&state={stale_state}"
                ))
                .header(header::COOKIE, stale_cookie)
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_cb.status(), StatusCode::CONFLICT);
    }
    assert_eq!(oidc.audit.verify().unwrap(), audit_before);

    // A legitimate fresh web login completes end-to-end while web slots are at cap.
    reset_start_window(oidc);
    let mut fresh_req = Request::post("/auth/oidc/start")
        .header("content-type", "application/json")
        .header("origin", WEB_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .header(header::USER_AGENT, "legitimate-web-client")
        .body(Body::from(json!({"version":1}).to_string()))
        .unwrap();
    fresh_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 2, 1],
            44321,
        ))));
    let fresh_start = router.clone().oneshot(fresh_req).await.unwrap();
    assert_eq!(fresh_start.status(), StatusCode::OK);
    let fresh_cookie = fresh_start.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let fresh_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(fresh_start.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    let correlation_token = fresh_body["correlation_token"].as_str().unwrap().to_owned();
    let auth_url = reqwest::Url::parse(fresh_body["authorization_url"].as_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = auth_url.query_pairs().collect();
    let expected_access = fixture._issuer.login_response(
        &params["nonce"],
        "synthetic-capacity-reader",
        "d5-fresh-web-login",
    );
    let cb_res = router
        .clone()
        .oneshot(
            Request::get(format!(
                "/auth/oidc/callback?code=controlled-code&state={}",
                params["state"]
            ))
            .header(header::COOKIE, &fresh_cookie)
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_res.status(), StatusCode::SEE_OTHER);
    let tok_res = router
        .clone()
        .oneshot(
            Request::post("/auth/oidc/tokens")
                .header("content-type", "application/json")
                .header("origin", WEB_ORIGIN)
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "cors")
                .header(header::COOKIE, &fresh_cookie)
                .body(Body::from(
                    json!({"version":1,"correlation_token":correlation_token}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::OK);
    let delivery: Value = serde_json::from_slice(
        &axum::body::to_bytes(tok_res.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(delivery["access_token"], expected_access);

    // (b) Flood ANONYMOUS_NATIVE_START_SLOTS + 5 native login starts across 5
    // buckets: oldest native intents are evicted cleanly while web transactions
    // stay intact and a fresh CLI login succeeds.
    let mut oldest_native_intents = Vec::new();
    let native_flood_count = ANONYMOUS_NATIVE_START_SLOTS + 5;
    for index in 0..native_flood_count {
        reset_start_window(oidc);
        let agent = format!("native-flood-{}", index % 5);
        let (status, reply) =
            request_as(&fixture.state, json!({"kind":"login"}), None, Some(&agent)).await;
        assert_eq!(status, StatusCode::OK);
        let intent_id = Uuid::parse_str(reply["intent_id"].as_str().unwrap()).unwrap();
        if index < 5 {
            oldest_native_intents.push(intent_id);
        }
        assert!(
            anonymous_slots(&oidc.registry.lock().unwrap()) <= ANONYMOUS_START_SLOTS,
            "retained anonymous slots exceeded cap during native flood"
        );
    }
    assert_eq!(
        oidc.registry.lock().unwrap().native.len(),
        ANONYMOUS_NATIVE_START_SLOTS
    );
    let fresh_token = fixture._issuer.token(
        "cli-public",
        "synthetic-capacity-reader",
        None,
        &[],
        "d5-fresh-cli-login",
    );
    // Evicted oldest native intent is rejected with 409 conflict.
    let stale_admit = router
        .clone()
        .oneshot(
            Request::post("/auth/oidc/admit")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {fresh_token}"))
                .body(Body::from(
                    json!({"version":1,"intent_id":oldest_native_intents[0]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_admit.status(), StatusCode::CONFLICT);
    // Fresh native login intent succeeds immediately after the flood.
    reset_start_window(oidc);
    let (status, fresh_intent) = request_as(
        &fixture.state,
        json!({"kind":"login"}),
        None,
        Some("legitimate-cli-client"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let admit = router
        .oneshot(
            Request::post("/auth/oidc/admit")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {fresh_token}"))
                .body(Body::from(
                    json!({"version":1,"intent_id":fresh_intent["intent_id"]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admit.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn anonymous_flood_never_evicts_authenticated_refresh_or_non_evictable_slots() {
    const WEB_ORIGIN: &str = "http://127.0.0.1:18100";
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let router = gateway_router(fixture.state.clone());

    // Start an authenticated native refresh (previous = Some(...)).
    let (status, refresh_reply) = request(
        &fixture.state,
        json!({
            "kind": "refresh",
            "authentication_id": fixture.binding.session_id,
            "generation": fixture.binding.generation
        }),
        Some(&fixture.raw),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let refresh_intent_id = Uuid::parse_str(refresh_reply["intent_id"].as_str().unwrap()).unwrap();

    // Flood ANONYMOUS_START_SLOTS + 10 anonymous starts across distinct buckets
    // (mixed web + native login).
    for index in 0..(ANONYMOUS_START_SLOTS + 10) {
        reset_start_window(oidc);
        let agent = format!("mixed-flood-{}", index % 10);
        if index % 2 == 0 {
            let mut web_req = Request::post("/auth/oidc/start")
                .header("content-type", "application/json")
                .header("origin", WEB_ORIGIN)
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "cors")
                .header(header::USER_AGENT, &agent)
                .body(Body::from(json!({"version":1}).to_string()))
                .unwrap();
            web_req.extensions_mut().insert(axum::extract::ConnectInfo(
                std::net::SocketAddr::from(([127, 0, 3, 1 + (index % 10) as u8], 44321)),
            ));
            let res = router.clone().oneshot(web_req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        } else {
            let (st, _) =
                request_as(&fixture.state, json!({"kind":"login"}), None, Some(&agent)).await;
            assert_eq!(st, StatusCode::OK);
        }
        let registry = oidc.registry.lock().unwrap();
        let anon = anonymous_slots(&registry);
        let owners = native_owners(&registry).count();
        assert!(anon <= ANONYMOUS_START_SLOTS);
        assert!(anon + owners <= VOLATILE_START_SLOTS);
        assert_eq!(owners, 1);
        let retained_refresh = registry
            .native
            .get(&refresh_intent_id)
            .expect("authenticated refresh intent must NEVER be evicted by anonymous flood");
        assert_eq!(retained_refresh.previous.as_ref(), Some(&fixture.binding));
        assert!(retained_refresh.intention.is_some());
    }

    // Rate-limited anonymous starts must fail closed BEFORE evicting any pending entry.
    reset_start_window(oidc);
    for index in 0..8 {
        let agent = format!("rate-fill-{}", index / 4);
        let (st, _) = request_as(&fixture.state, json!({"kind":"login"}), None, Some(&agent)).await;
        assert_eq!(st, StatusCode::OK);
    }
    retime_full_anonymous_window(oidc);
    let oldest_before: Vec<Uuid> = oidc
        .registry
        .lock()
        .unwrap()
        .native
        .keys()
        .copied()
        .collect();
    let oldest_tx_before: Vec<[u8; 32]> = oidc
        .registry
        .lock()
        .unwrap()
        .transactions
        .keys()
        .copied()
        .collect();
    let (limited_status, limited_body) =
        request(&fixture.state, json!({"kind":"login"}), None).await;
    assert_eq!(limited_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited_body["error"]["code"], "capacity_exhausted");
    {
        let registry = oidc.registry.lock().unwrap();
        assert_eq!(
            registry.native.keys().copied().collect::<BTreeSet<_>>(),
            oldest_before.into_iter().collect::<BTreeSet<_>>(),
            "rate-limited request must not evict pending native intents"
        );
        assert_eq!(
            registry
                .transactions
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            oldest_tx_before.into_iter().collect::<BTreeSet<_>>(),
            "rate-limited request must not evict pending browser transactions"
        );
    }

    // Authenticated refresh still finishes cleanly via its normal audited path.
    let (finish_status, _) = request(
        &fixture.state,
        json!({"kind":"finish","intent_id":refresh_intent_id,"outcome":"cancelled"}),
        Some(&fixture.raw),
    )
    .await;
    assert_eq!(finish_status, StatusCode::OK);
    assert!(
        !oidc
            .registry
            .lock()
            .unwrap()
            .native
            .contains_key(&refresh_intent_id)
    );

    // When all ANONYMOUS_START_SLOTS are held by non-evictable deliveries, fail closed with 429.
    {
        let mut registry = oidc.registry.lock().unwrap();
        registry.transactions.clear();
        registry.native.clear();
        registry.exchanging.clear();
        registry.deliveries.clear();
        for index in 0..ANONYMOUS_START_SLOTS {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(index as u64).to_le_bytes());
            registry.deliveries.insert(
                key,
                PendingDelivery {
                    result: Delivery::Error("login_cancelled"),
                    expected_correlation_token: [1u8; 32],
                    created: Instant::now(),
                },
            );
        }
    }
    reset_start_window(oidc);
    let (full_status, full_body) = request(&fixture.state, json!({"kind":"login"}), None).await;
    assert_eq!(full_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(full_body["error"]["code"], "capacity_exhausted");
    assert_eq!(
        oidc.registry.lock().unwrap().deliveries.len(),
        ANONYMOUS_START_SLOTS,
        "non-evictable deliveries must never be evicted by anonymous flood"
    );
}

#[tokio::test]
async fn v09_legacy_oidc_authenticate_fast_rejects_unknown_bearer_without_verifying_audit() {
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    // Replace the authentication audit file inode on disk so `audit.verify()`
    // fails closed with 503 audit_unavailable if reached.
    let audit_path = fixture._files.path().join("authentication.sqlite");
    std::fs::remove_file(&audit_path).unwrap();
    std::fs::write(&audit_path, b"corrupted-not-sqlite").unwrap();

    // An unknown non-local bearer must fast-reject with 401 credential_invalid
    // from memory without invoking audit.verify().
    let unknown = oidc
        .authenticate("arbitrary-unknown-oidc-bearer")
        .err()
        .expect("unknown bearer must fail");
    assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.1.0["error"]["code"], "credential_invalid");

    // An admitted session still runs audit.verify() and fails closed with 503.
    let known = oidc
        .authenticate(&fixture.raw)
        .err()
        .expect("known bearer with corrupted auth audit must fail");
    assert_eq!(known.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(known.1.0["error"]["code"], "audit_unavailable");
}

#[tokio::test]
async fn v13_single_anonymous_client_cannot_starve_or_evict_legitimate_web_or_cli_logins() {
    const WEB_ORIGIN: &str = "http://127.0.0.1:18100";
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let router = gateway_router(fixture.state.clone());
    freeze_admission_clock(oidc);

    // 1. Legitimate user starts one Web login and one CLI login from distinct peer IPs.
    let mut web_req = Request::post("/auth/oidc/start")
        .header("content-type", "application/json")
        .header("origin", WEB_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .header(header::USER_AGENT, "legitimate-browser-1")
        .body(Body::from(json!({"version":1}).to_string()))
        .unwrap();
    web_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 1, 1],
            40001,
        ))));
    let web_start = router.clone().oneshot(web_req).await.unwrap();
    assert_eq!(web_start.status(), StatusCode::OK);
    let legit_cookie = web_start.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let web_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(web_start.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    let legit_auth_url =
        reqwest::Url::parse(web_body["authorization_url"].as_str().unwrap()).unwrap();
    let legit_params: HashMap<_, _> = legit_auth_url.query_pairs().collect();
    let legit_state = legit_params["state"].to_string();
    let legit_nonce = legit_params["nonce"].to_string();

    let (cli_status, cli_reply) = request_from(
        &fixture.state,
        json!({"kind":"login"}),
        None,
        Some([127, 0, 1, 2]),
        Some("legitimate-cli-1"),
    )
    .await;
    assert_eq!(cli_status, StatusCode::OK);
    let legit_intent = Uuid::parse_str(cli_reply["intent_id"].as_str().unwrap()).unwrap();

    // 2. Within the same 1s window, a single noisy attacker IP hits its per-bucket
    //    cap (4/s) on the 5th request EVEN WHEN rotating User-Agent, leaving room
    //    for another legitimate peer IP.
    reset_start_window(oidc);
    for idx in 0..usize::from(ANONYMOUS_BUCKET_STARTS) {
        let rotated_ua = format!("attacker-rotated-ua-{idx}");
        let (status, _) = request_from(
            &fixture.state,
            json!({"kind":"login"}),
            None,
            Some([127, 0, 9, 1]),
            Some(&rotated_ua),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (attacker_blocked, _) = request_from(
        &fixture.state,
        json!({"kind":"login"}),
        None,
        Some([127, 0, 9, 1]),
        Some("attacker-rotated-ua-bypass-attempt"),
    )
    .await;
    assert_eq!(attacker_blocked, StatusCode::TOO_MANY_REQUESTS);

    let (legit_second, _) = request_from(
        &fixture.state,
        json!({"kind":"login"}),
        None,
        Some([127, 0, 1, 3]),
        Some("legitimate-cli-2"),
    )
    .await;
    assert_eq!(legit_second, StatusCode::OK);

    // 3. Even across repeated windows and rotating User-Agent headers, the single
    //    attacker IP never holds more than ANONYMOUS_BUCKET_SLOTS (28): its next
    //    start recycles its own oldest intent (OPUS-028), never a legitimate login.
    for idx in usize::from(ANONYMOUS_BUCKET_STARTS)..ANONYMOUS_BUCKET_SLOTS {
        reset_start_window(oidc);
        let rotated_ua = format!("attacker-rotated-slot-{idx}");
        let (status, _) = request_from(
            &fixture.state,
            json!({"kind":"login"}),
            None,
            Some([127, 0, 9, 1]),
            Some(&rotated_ua),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    reset_start_window(oidc);
    let (attacker_slot_cap, _) = request_from(
        &fixture.state,
        json!({"kind":"login"}),
        None,
        Some([127, 0, 9, 1]),
        Some("attacker-rotated-slot-overflow"),
    )
    .await;
    assert_eq!(attacker_slot_cap, StatusCode::OK);
    assert!(
        oidc.registry
            .lock()
            .unwrap()
            .native
            .contains_key(&legit_intent),
        "a saturated bucket recycles only its own intents"
    );

    // 4. Even a multi-IP native-intent flood saturating all 112 Native slots
    //    NEVER evicts the legitimate Web transaction (separate 112-slot channel).
    for index in 0..(ANONYMOUS_NATIVE_START_SLOTS + 10) {
        reset_start_window(oidc);
        let peer_ip = [127, 0, 20, (index % 8) as u8 + 1];
        let (status, _) = request_from(
            &fixture.state,
            json!({"kind":"login"}),
            None,
            Some(peer_ip),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    assert!(
        oidc.registry
            .lock()
            .unwrap()
            .native
            .contains_key(&legit_intent),
        "heaviest-bucket eviction must protect single-slot legitimate CLI login"
    );

    // Legitimate Web login still completes its callback without 409 conflict!
    fixture._issuer.login_response(
        &legit_nonce,
        "synthetic-capacity-reader",
        "v13-legit-web-survives",
    );
    let cb = router
        .oneshot(
            Request::get(format!(
                "/auth/oidc/callback?code=controlled-code&state={legit_state}"
            ))
            .header(header::COOKIE, &legit_cookie)
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn v14_oidc_start_uses_cached_discovery_without_refetching_or_contending_update_mutex() {
    const WEB_ORIGIN: &str = "http://127.0.0.1:18100";
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let router = gateway_router(fixture.state.clone());

    // Fixture setup already warmed provider discovery/JWKS via verify_access.
    let before_requests = fixture._issuer.requests().len();
    assert!(
        before_requests >= 2,
        "setup: discovery and JWKS must be warm"
    );

    // Issue 4 concurrent POST /auth/oidc/start calls across distinct peer IPs:
    // all must succeed using the warm cache with zero additional IdP HTTP calls.
    reset_start_window(oidc);
    let calls = (0..4).map(|index| {
        let router = router.clone();
        async move {
            let mut req = Request::post("/auth/oidc/start")
                .header("content-type", "application/json")
                .header("origin", WEB_ORIGIN)
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "cors")
                .body(Body::from(json!({"version":1}).to_string()))
                .unwrap();
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 30, (index + 1) as u8],
                    41000 + index as u16,
                ))));
            router.oneshot(req).await.unwrap()
        }
    });
    let responses = futures_util::future::join_all(calls).await;
    for (index, response) in responses.into_iter().enumerate() {
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "concurrent /auth/oidc/start #{index} must not contend on uncached discover()"
        );
    }
    assert_eq!(
        fixture._issuer.requests().len(),
        before_requests,
        "warm /auth/oidc/start must not bypass the discovery/JWKS cache"
    );
}

/// OPUS-028 : un start Web tel que le relaie un Pod dashboard (même pair TCP
/// pour tous les navigateurs), avec la clé client facultative du relais.
async fn relayed_web_start(
    router: &axum::Router,
    peer: [u8; 4],
    client_key: Option<&str>,
) -> StatusCode {
    let mut request = Request::post("/auth/oidc/start")
        .header("content-type", "application/json")
        .header("origin", "http://127.0.0.1:18100")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors");
    if let Some(key) = client_key {
        request = request.header("x-aiguard-client-key", key);
    }
    let mut request = request
        .body(Body::from(json!({"version":1}).to_string()))
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            peer, 40_000,
        ))));
    router.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn opus_028_shared_relay_bucket_recycles_its_oldest_start_instead_of_locking_out() {
    const DASHBOARD_POD: [u8; 4] = [10, 0, 0, 9];
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let router = gateway_router(fixture.state.clone());
    freeze_admission_clock(oidc);
    // Un login en attente d'un autre seau ne doit jamais être déplacé.
    reset_start_window(oidc);
    assert_eq!(
        relayed_web_start(&router, [127, 0, 7, 1], None).await,
        StatusCode::OK
    );
    let other: Vec<[u8; 32]> = oidc
        .registry
        .lock()
        .unwrap()
        .transactions
        .keys()
        .copied()
        .collect();
    // 28 starts abandonnés relayés par le même Pod (curl + Origin forgé) ;
    // chacun reste retenu pkce_ttl (300 s).
    let mut relayed: Vec<[u8; 32]> = Vec::new();
    for _ in 0..ANONYMOUS_BUCKET_SLOTS {
        reset_start_window(oidc);
        assert_eq!(
            relayed_web_start(&router, DASHBOARD_POD, None).await,
            StatusCode::OK
        );
        let fresh: Vec<[u8; 32]> = oidc
            .registry
            .lock()
            .unwrap()
            .transactions
            .keys()
            .copied()
            .filter(|key| !other.contains(key) && !relayed.contains(key))
            .collect();
        relayed.extend(fresh);
    }
    assert_eq!(relayed.len(), ANONYMOUS_BUCKET_SLOTS);
    // Navigateur suivant derrière le même Pod : au tip, 429 capacity_exhausted
    // pour tous les tenants jusqu'à l'expiration du premier start.
    reset_start_window(oidc);
    assert_eq!(
        relayed_web_start(&router, DASHBOARD_POD, None).await,
        StatusCode::OK,
        "a saturated bucket must recycle its own oldest unverified start"
    );
    let registry = oidc.registry.lock().unwrap();
    assert!(
        !registry.transactions.contains_key(&relayed[0]),
        "only the bucket's oldest start is recycled"
    );
    assert!(
        relayed[1..]
            .iter()
            .chain(other.iter())
            .all(|key| registry.transactions.contains_key(key)),
        "younger starts of the bucket and other buckets stay pending"
    );
    assert_eq!(registry.transactions.len(), ANONYMOUS_BUCKET_SLOTS + 1);
}

#[tokio::test]
async fn opus_028_trusted_relay_key_separates_browsers_behind_one_dashboard_pod() {
    const DASHBOARD_POD: [u8; 4] = [10, 0, 0, 9];
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    let router = crate::api::trust_relay_client_key(gateway_router(fixture.state.clone()));
    freeze_admission_clock(oidc);
    let attacker = crate::api::client_key_for_ip([192, 168, 1, 66].into());
    let browser = crate::api::client_key_for_ip([192, 168, 1, 64].into());
    for _ in 0..usize::from(ANONYMOUS_BUCKET_STARTS) {
        assert_eq!(
            relayed_web_start(&router, DASHBOARD_POD, Some(&attacker)).await,
            StatusCode::OK
        );
    }
    // Same one-second window: the noisy client is held to its own share...
    assert_eq!(
        relayed_web_start(&router, DASHBOARD_POD, Some(&attacker)).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // ...while another browser relayed by the same Pod still starts.
    assert_eq!(
        relayed_web_start(&router, DASHBOARD_POD, Some(&browser)).await,
        StatusCode::OK,
        "the trusted relay key, not the dashboard Pod, names the caller"
    );
}

#[tokio::test]
async fn opus_028_relay_key_is_ignored_without_explicit_trust_or_when_malformed() {
    let fixture = fixture().await;
    let oidc = fixture.state.oidc.as_ref().unwrap();
    freeze_admission_clock(oidc);
    let plain = gateway_router(fixture.state.clone());
    let trusted = crate::api::trust_relay_client_key(gateway_router(fixture.state.clone()));
    for index in 0..usize::from(ANONYMOUS_BUCKET_STARTS) {
        let forged = crate::api::client_key_for_ip([198, 51, 100, index as u8].into());
        assert_eq!(
            relayed_web_start(&plain, [127, 0, 9, 9], Some(&forged)).await,
            StatusCode::OK
        );
    }
    let rotated = crate::api::client_key_for_ip([198, 51, 100, 200].into());
    assert_eq!(
        relayed_web_start(&plain, [127, 0, 9, 9], Some(&rotated)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "an untrusted listener keys on the TCP peer"
    );
    for malformed in ["", "zz", "0123456789ABCDEF0123456789ABCDEF"] {
        assert_eq!(
            relayed_web_start(&trusted, [127, 0, 9, 9], Some(malformed)).await,
            StatusCode::TOO_MANY_REQUESTS,
            "a malformed key falls back to the TCP peer: {malformed:?}"
        );
    }
}
