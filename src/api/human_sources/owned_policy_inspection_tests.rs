//! Operator egress policy metadata inspection tests over owned Store15 sources.
//! Nominative human identity only; zero technical runner/viewer credentials.
use crate::{
    api::{GatewayState, gateway_router},
    audit::{HumanSourceAccess, Store},
    control::egress_policy::{
        EgressPolicyExpectedScopeV1, EgressPolicyInputV1, EgressPolicySelectorV1,
        EgressPolicyTenantCeilingV1, EgressReplacePolicyRequestV1, EgressRevokePolicyRequestV1,
    },
    egress::{Authority, EgressTransport, PolicyLimits},
    human_authority::startup::HumanOwnedStartupBundle,
    identity::*,
    model::Event,
    policy::Policy,
    redaction::Redactor,
    runner::AuditClient,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinHandle};
use tower::ServiceExt;

pub(super) const INSPECT: &str = "/api/v1/egress/policies/inspect";
pub(super) const IDENTITY: &str = "/api/v1/human/identity";
const OBSERVE: Duration = Duration::from_secs(120);
const ACTIVE: &str = "11000000-0000-4000-8000-000000000101";
const INACTIVE: &str = "11000000-0000-4000-8000-000000000102";
const ABSENT: &str = "11000000-0000-4000-8000-000000000103";

pub(super) struct Fixture {
    _files: Box<dyn Send>,
    pub(super) state: GatewayState,
    pub(super) operator_token: String,
    pub(super) operator_principal: PrincipalRefV1,
    pub(super) namespace: String,
    pub(super) database: PathBuf,
}

pub(super) fn tenant(state: &GatewayState, id: &str) -> usize {
    state
        .tenants
        .iter()
        .position(|entry| entry.tenant_id == id)
        .unwrap()
}

fn identity_change(bundle: &HumanOwnedStartupBundle, change: IdentityChangeV1) {
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap();
    let source = bundle.owner.source_token(descriptor.source_id).unwrap();
    let epoch = bundle.owner.try_write_epoch().unwrap();
    bundle
        .stores
        .get(&descriptor.source_id)
        .unwrap()
        .mutate_identity_scoped(
            &epoch,
            &source,
            &IdentityMutationV1 {
                version: 1,
                operation_id: uuid::Uuid::new_v4().to_string(),
                actor: PrincipalRefV1::LegacyControl {
                    credential_id: "synthetic-inspection-offline-setup".into(),
                    role: LegacyControlRoleV1::Runner,
                },
                change,
            },
        )
        .unwrap();
    epoch.check().unwrap();
}

impl Fixture {
    pub(super) fn new(format: u32) -> Self {
        let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(format, |legacy| {
            for session in [ACTIVE, INACTIVE] {
                let mut event = Event::new("fixture.inspection-session-created");
                event.session_id = Some(session.into());
                legacy.append(event).unwrap();
            }
        });
        let operator_token = files.operator_token().to_owned();
        let membership = files.operator_a_membership().clone();
        let bundle = files.take_startup();
        for session in [ACTIVE, INACTIVE] {
            let mut grant = ResourceGrantV1 {
                version: 1,
                tenant_id: "A".into(),
                organization_scope: membership.organization_scope.clone(),
                resource: ResourceRefV1 {
                    kind: ResourceKindV1::Session,
                    resource_id: session.into(),
                },
                owner: membership.principal.clone(),
                revision: 1,
                active: true,
                shares: vec![],
            };
            identity_change(
                &bundle,
                IdentityChangeV1::ResourceGrant {
                    expected_revision: 0,
                    grant: grant.clone(),
                },
            );
            if session == INACTIVE {
                grant.revision = 2;
                grant.active = false;
                identity_change(
                    &bundle,
                    IdentityChangeV1::ResourceGrant {
                        expected_revision: 1,
                        grant,
                    },
                );
            }
        }
        Self::from_parts(
            Box::new(files),
            bundle,
            operator_token,
            membership.principal,
            format,
        )
    }

    fn from_parts(
        files: Box<dyn Send>,
        bundle: HumanOwnedStartupBundle,
        operator_token: String,
        operator_principal: PrincipalRefV1,
        format: u32,
    ) -> Self {
        let state = GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap();
        let owned = state.owned_human.as_ref().unwrap();
        let a = tenant(&state, "A");
        let (namespace, _) = {
            let epoch = owned.owner.try_read_epoch().unwrap();
            state.tenants[a]
                .store
                .sqlite()
                .unwrap()
                .assert_owned_egress_format_for_test(&epoch, &owned.sources[a], format)
        };
        let database = owned.sources[a].descriptor().storage_binding.path();
        Self {
            _files: files,
            state,
            operator_token,
            operator_principal,
            namespace,
            database,
        }
    }

    pub(super) fn scope(&self) -> EgressPolicyExpectedScopeV1 {
        EgressPolicyExpectedScopeV1::new("A", &self.namespace).unwrap()
    }

    pub(super) async fn drain(&self) -> Result<()> {
        let retirement = self
            .state
            .human_retirement()
            .context("owned retirement absent")?;
        retirement.retire();
        tokio::time::timeout(OBSERVE, retirement.drain())
            .await
            .context("real owned drain watchdog")??;
        Ok(())
    }
}

pub(super) struct Server {
    pub(super) origin: String,
    router: Arc<Mutex<Router>>,
    pub(super) paths: Arc<Mutex<Vec<(String, String, u16)>>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<std::io::Result<()>>>,
}
impl Server {
    pub(super) async fn new(state: &GatewayState) -> Result<Self> {
        let router = Arc::new(Mutex::new(gateway_router(state.clone())));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .fallback(|request: Request| async move {
                drop(request);
                StatusCode::INTERNAL_SERVER_ERROR
            })
            .layer(middleware::from_fn({
                let router = Arc::clone(&router);
                let paths = Arc::clone(&paths);
                move |request: Request, _next: Next| {
                    let actual = router.lock().unwrap().clone();
                    let paths = Arc::clone(&paths);
                    async move {
                        let method = request.method().to_string();
                        let path = request.uri().path().to_owned();
                        let response = actual.oneshot(request).await.unwrap();
                        paths
                            .lock()
                            .unwrap()
                            .push((method, path, response.status().as_u16()));
                        response
                    }
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(Self {
            origin,
            router,
            paths,
            stop: Some(stop),
            task: Some(task),
        })
    }
    pub(super) fn replace(&self, state: &GatewayState) {
        *self.router.lock().unwrap() = gateway_router(state.clone());
    }
    pub(super) fn count(&self, method: &str, path: &str) -> usize {
        self.paths
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, p, _)| m == method && p == path)
            .count()
    }
    pub(super) async fn admin_context(
        &self,
        token: &str,
        tenant_id: &str,
    ) -> Result<(String, String)> {
        let client = AuditClient::new(&self.origin, token)?;
        let identity = tokio::time::timeout(OBSERVE, client.human_identity())
            .await
            .context("identity setup watchdog")??;
        let admin = AuditClient::select_admin_context(
            &identity,
            Some(tenant_id),
            None,
            &[
                HumanCapabilityV1::ApproveEgress,
                HumanCapabilityV1::ReadTenantMetadata,
            ],
        )?
        .id
        .clone();
        let personal = identity
            .contexts
            .iter()
            .find(|ctx| ctx.tenant_id == tenant_id && ctx.mode == ContextModeV1::Personal)
            .context("missing personal context")?
            .id
            .clone();
        Ok((admin, personal))
    }
    pub(super) async fn close(&mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(Duration::from_secs(30), &mut task).await {
                Ok(joined) => joined.context("inspection server task")??,
                Err(_) => {
                    task.abort();
                    let aborted = tokio::time::timeout(Duration::from_secs(30), &mut task).await;
                    if aborted.is_err() {
                        self.task = Some(task);
                    }
                    anyhow::bail!(
                        "inspection server cleanup watchdog; abort observed={}",
                        aborted.is_ok()
                    );
                }
            }
        }
        Ok(())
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

pub(super) fn policy() -> EgressPolicyInputV1 {
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    EgressPolicyInputV1::new(
        now.saturating_sub(60_000),
        now.checked_add(600_000).unwrap(),
        &[Authority::new("example.com", 443, EgressTransport::ConnectTcpOpaque).unwrap()],
        PolicyLimits::new(1, 1).unwrap(),
    )
    .unwrap()
}
pub(super) fn replacement(
    fixture: &Fixture,
    revision: u64,
    epoch: u64,
) -> EgressReplacePolicyRequestV1 {
    EgressReplacePolicyRequestV1::new(
        uuid::Uuid::new_v4(),
        fixture.scope(),
        EgressPolicySelectorV1::Tenant,
        revision,
        epoch,
        policy(),
        None,
    )
    .unwrap()
}
pub(super) fn selector(session: Option<&str>) -> Value {
    session.map_or_else(
        || json!({"kind": "tenant"}),
        |id| json!({"kind": "session", "session_id": id}),
    )
}

pub(super) async fn raw(
    origin: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    context: Option<&str>,
    body: Value,
) -> Result<(u16, HeaderMap, Vec<u8>)> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut request = http
        .request(method.parse()?, format!("{origin}{path}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&body)?);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context);
    }
    let mut response = request
        .send()
        .await
        .context("raw inspection transport failed")?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= 4096 - bytes.len(),
            "inspection exceeded 4096 bytes"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok((status, headers, bytes))
}

pub(super) async fn inspect(
    server: &Server,
    token: &str,
    context: &str,
    selected: Value,
) -> Result<Value> {
    let (status, headers, bytes) = raw(
        &server.origin,
        "POST",
        INSPECT,
        Some(token),
        Some(context),
        json!({"version": 1, "selector": selected}),
    )
    .await?;
    ensure!(
        status == 200,
        "expected HTTP 200 for inspection, got {status}"
    );
    ensure!(
        headers
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v == "application/json")
            && headers
                .get(header::CACHE_CONTROL)
                .is_some_and(|v| v == "no-store"),
        "inspection headers"
    );
    let value: Value = serde_json::from_slice(&bytes)?;
    let fields = value.as_object().context("inspection object absent")?;
    ensure!(
        fields.len() == 10
            && [
                "version",
                "schema_version",
                "scope",
                "selector",
                "head",
                "tenant_ceiling",
                "session_resource",
                "observed_at",
                "coverage",
                "historical"
            ]
            .iter()
            .all(|key| fields.contains_key(*key)),
        "inspection field contract"
    );
    ensure!(
        value["version"] == 1
            && value["schema_version"] == 15
            && value["selector"] == selected
            && value["coverage"] == "policy_registry_metadata"
            && value["historical"] == true,
        "inspection correlation"
    );
    chrono::DateTime::parse_from_rfc3339(
        value["observed_at"]
            .as_str()
            .context("missing observed_at")?,
    )?;
    for forbidden in [
        token,
        "example.com",
        "destinations",
        "not_before_ms",
        "expires_at_ms",
        "source_id",
        "storage_binding",
        "owner",
        "actor",
        "binding_id",
        "policy_digest",
    ] {
        ensure!(
            !String::from_utf8_lossy(&bytes).contains(forbidden),
            "inspection leaked forbidden metadata"
        );
    }
    Ok(value)
}

pub(super) fn snapshot(
    fixture: &Fixture,
) -> Result<Vec<(String, Vec<Vec<rusqlite::types::Value>>)>> {
    let db = rusqlite::Connection::open_with_flags(
        &fixture.database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut result = Vec::new();
    for table in [
        "egress_policy_meta",
        "egress_policy_revisions",
        "egress_policy_heads",
        "egress_policy_operations",
        "egress_policy_reservations",
        "audit_time_floors",
        "events",
        "quota",
    ] {
        let mut statement = db.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))?;
        let columns = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                (0..columns)
                    .map(|i| row.get(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        result.push((table.into(), rows));
    }
    Ok(result)
}

fn no_report(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let value: Value = serde_json::from_slice(bytes)?;
    for key in [
        "scope",
        "selector",
        "head",
        "tenant_ceiling",
        "session_resource",
        "observed_at",
        "coverage",
    ] {
        ensure!(
            value.get(key).is_none(),
            "refusal published usable report field"
        );
    }
    Ok(())
}

fn audit_counts(fixture: &Fixture) -> Result<(i64, i64, i64)> {
    let db = rusqlite::Connection::open_with_flags(
        &fixture.database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    Ok(db.query_row(
        "SELECT count(*),coalesce(max(seq),0),coalesce(sum(CASE WHEN kind='control.identity.access' AND json_extract(payload,'$.data.action')='identity' THEN 1 ELSE 0 END),0) FROM events",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_inspection_observes_actual_heads_ceiling_and_resource_metadata() -> Result<()> {
    let fixture = Fixture::new(15);
    let mut server = Server::new(&fixture.state).await?;
    let outcome: Result<()> = async {
        let (admin_ctx, _) = server.admin_context(&fixture.operator_token, "A").await?;
        let neighbor = crate::audit::read_test_observer::observe(
            fixture.state.tenants[tenant(&fixture.state, "B")]
                .store
                .sqlite()
                .unwrap(),
        );
        let before = snapshot(&fixture)?;
        let first = inspect(&server, &fixture.operator_token, &admin_ctx, selector(None)).await?;
        ensure!(
            first["scope"] == json!({"tenant_id": "A", "control_namespace_uuid": fixture.namespace})
                && first["head"] == json!({"presence": "absent"})
                && first["tenant_ceiling"] == json!({"status": "not_applicable"})
                && first["session_resource"] == "not_applicable",
            "actual absent tenant metadata"
        );
        for (session, presence) in [
            (ACTIVE, "active"),
            (INACTIVE, "inactive"),
            (ABSENT, "absent"),
        ] {
            let read = inspect(
                &server,
                &fixture.operator_token,
                &admin_ctx,
                selector(Some(session)),
            )
            .await?;
            ensure!(
                read["head"] == json!({"presence": "absent"})
                    && read["tenant_ceiling"] == json!({"status": "absent"})
                    && read["session_resource"] == presence,
                "actual resource presence"
            );
        }
        ensure!(
            snapshot(&fixture)? == before,
            "inspection changed registry/audit/reserve/clock"
        );
        let sdk = AuditClient::new(&server.origin, &fixture.operator_token)?;
        let request = replacement(&fixture, 0, 0);
        let receipt = sdk.egress_replace_policy(&admin_ctx, &request).await?;
        let receipt_value = serde_json::to_value(&receipt)?;
        let digest = request.policy().to_policy(1)?.digest();
        ensure!(
            receipt_value["revision"] == 1 && receipt_value["after_epoch"] == 1,
            "real tenant write"
        );
        let stable = snapshot(&fixture)?;
        let read = inspect(&server, &fixture.operator_token, &admin_ctx, selector(None)).await?;
        ensure!(
            read["head"] == json!({"presence": "present", "revision": 1, "epoch": 1, "state": "active"}),
            "actual tenant head"
        );
        let read = inspect(
            &server,
            &fixture.operator_token,
            &admin_ctx,
            selector(Some(ACTIVE)),
        )
        .await?;
        ensure!(
            read["tenant_ceiling"]
                == json!({"status": "active", "revision": 1, "epoch": 1, "digest": hex::encode(digest)}),
            "exact ceiling"
        );
        ensure!(snapshot(&fixture)? == stable, "metadata read mutated store");
        let session = EgressReplacePolicyRequestV1::new(
            uuid::Uuid::new_v4(),
            fixture.scope(),
            EgressPolicySelectorV1::Session(ACTIVE.into()),
            0,
            0,
            request.policy().clone(),
            Some(EgressPolicyTenantCeilingV1::new(1, 1, digest)?),
        )?;
        sdk.egress_replace_policy(&admin_ctx, &session).await?;
        let stable = snapshot(&fixture)?;
        let read = inspect(
            &server,
            &fixture.operator_token,
            &admin_ctx,
            selector(Some(ACTIVE)),
        )
        .await?;
        ensure!(
            read["head"] == json!({"presence": "present", "revision": 1, "epoch": 1, "state": "active"})
                && read["session_resource"] == "active",
            "actual session head"
        );
        ensure!(snapshot(&fixture)? == stable, "session read mutated store");
        let revoke = EgressRevokePolicyRequestV1::new(
            uuid::Uuid::new_v4(),
            fixture.scope(),
            EgressPolicySelectorV1::Tenant,
            1,
            1,
        )?;
        sdk.egress_revoke_policy(&admin_ctx, &revoke).await?;
        let stable = snapshot(&fixture)?;
        let read = inspect(
            &server,
            &fixture.operator_token,
            &admin_ctx,
            selector(Some(ACTIVE)),
        )
        .await?;
        ensure!(
            read["tenant_ceiling"] == json!({"status": "inactive", "revision": 1, "epoch": 2}),
            "revoked ceiling must not be absent"
        );
        ensure!(
            snapshot(&fixture)? == stable && neighbor.try_recv().is_err(),
            "read mutated or reached neighbor"
        );
        Ok(())
    }
    .await;
    let close = server.close().await;
    let drain = fixture.drain().await;
    close?;
    drain?;
    outcome
}

async fn pending_refusal(
    state: &GatewayState,
    token: Option<&str>,
    context: Option<&str>,
    expected: u16,
) -> Result<()> {
    let polls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&polls);
    let stream = futures_util::stream::poll_fn(move |_| {
        count.fetch_add(1, Ordering::AcqRel);
        std::task::Poll::Pending::<Option<Result<axum::body::Bytes, std::io::Error>>>
    });
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri(INSPECT)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "1024");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context);
    }
    let response = tokio::time::timeout(
        OBSERVE,
        gateway_router(state.clone()).oneshot(request.body(Body::from_stream(stream))?),
    )
    .await
    .context("before-body observation watchdog is not refusal")??;
    ensure!(
        response.status().as_u16() == expected && polls.load(Ordering::Acquire) == 0,
        "refusal polled body or wrong status (expected {expected}, actual {})",
        response.status().as_u16()
    );
    no_report(&to_bytes(response.into_body(), 4096).await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inspection_refuses_role_collisions_and_unreserved_methods_before_body() -> Result<()> {
    let fixture = Fixture::new(15);
    let mut server = Server::new(&fixture.state).await?;
    let outcome: Result<()> = async {
        let (admin_ctx, personal_ctx) = server.admin_context(&fixture.operator_token, "A").await?;
        inspect(&server, &fixture.operator_token, &admin_ctx, selector(None)).await?;
        let before = snapshot(&fixture)?;
        let neighbor = crate::audit::read_test_observer::observe(
            fixture.state.tenants[tenant(&fixture.state, "B")]
                .store
                .sqlite()
                .unwrap(),
        );
        pending_refusal(&fixture.state, None, Some(&admin_ctx), 401).await?;
        pending_refusal(
            &fixture.state,
            Some("synthetic-A-viewer"),
            Some(&admin_ctx),
            401,
        )
        .await?;
        pending_refusal(
            &fixture.state,
            Some(&fixture.operator_token),
            Some(&personal_ctx),
            403,
        )
        .await?;
        for (method, path) in [
            ("POST", "/control/api/v1/egress/policies/inspect"),
            ("HEAD", INSPECT),
            ("GET", INSPECT),
            ("POST", "/api/v1/egress/policies/inspect?tenant_id=B"),
            ("POST", "/api/v1/egress/policies/unknown"),
        ] {
            let (status, _, bytes) = raw(
                &server.origin,
                method,
                path,
                Some(&fixture.operator_token),
                Some(&admin_ctx),
                json!({"version": 1, "selector": selector(None)}),
            )
            .await?;
            ensure!(
                matches!(status, 400 | 404 | 405 | 503),
                "unreserved method/path was admitted: {method} {path} -> {status}"
            );
            no_report(&bytes)?;
        }
        for field in [
            "tenant_id",
            "expected_scope",
            "source_id",
            "principal",
            "actor",
            "clock",
            "operation_id",
            "unknown",
        ] {
            let mut body = json!({"version": 1, "selector": selector(None)});
            body[field] = json!("synthetic-untrusted");
            let (status, _, bytes) = raw(
                &server.origin,
                "POST",
                INSPECT,
                Some(&fixture.operator_token),
                Some(&admin_ctx),
                body,
            )
            .await?;
            ensure!(status == 400, "unknown authority/body field accepted");
            no_report(&bytes)?;
        }
        ensure!(
            snapshot(&fixture)? == before && neighbor.try_recv().is_err(),
            "refusal changed or reached neighbor"
        );
        Ok(())
    }
    .await;
    let close = server.close().await;
    let drain = fixture.drain().await;
    close?;
    drain?;
    outcome?;
    legacy_refusal().await
}

async fn legacy_refusal() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let files = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
    let path = files.path().join("legacy.sqlite");
    let store = Store::open_for_tenant(&path, "A", Redactor::new(vec![]), 10_000)?;
    store.owned_control_migrate_legacy_fixture_for_test(files.path())?;
    let state = GatewayState::for_tenants(
        vec![crate::api::TenantGateway {
            tenant_id: "A".into(),
            runner_token: "synthetic-legacy-runner".into(),
            viewer_token: "synthetic-legacy-viewer".into(),
            store: Arc::new(store),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )?;
    ensure!(
        state.owned_human.is_none(),
        "legacy witness accidentally owned"
    );
    let mut server = Server::new(&state).await?;
    let outcome: Result<()> = async {
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let before: i64 = db.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        let (status, _, bytes) = raw(
            &server.origin,
            "POST",
            INSPECT,
            Some("synthetic-legacy-runner"),
            None,
            json!({"version": 1, "selector": selector(None)}),
        )
        .await?;
        ensure!(
            matches!(status, 404 | 405 | 503),
            "legacy control admitted inspection"
        );
        no_report(&bytes)?;
        let after: i64 = db.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        ensure!(before == after, "legacy refusal mutated audit");
        Ok(())
    }
    .await;
    let close = server.close().await;
    close?;
    outcome
}

struct HeldMutex {
    release: Option<mpsc::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl HeldMutex {
    fn new(store: Arc<Store>) -> Self {
        let (ready, entered) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let worker = thread::spawn(move || store.modern_test_hold_mutex(ready, released));
        let held = Self {
            release: Some(release),
            worker: Some(worker),
        };
        entered.recv_timeout(OBSERVE).unwrap();
        held
    }
    fn close(mut self) {
        self.release.take().unwrap().send(()).unwrap();
        self.worker.take().unwrap().join().unwrap();
    }
}
impl Drop for HeldMutex {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inspection_never_publishes_unhealthy_busy_or_stale_observations() -> Result<()> {
    let fixture = Fixture::new(15);
    let mut server = Server::new(&fixture.state).await?;
    let outcome: Result<()> = async {
        let (admin_ctx, _) = server.admin_context(&fixture.operator_token, "A").await?;
        inspect(&server, &fixture.operator_token, &admin_ctx, selector(None)).await?;
        let store = Arc::clone(
            fixture.state.tenants[tenant(&fixture.state, "A")]
                .store
                .sqlite()
                .unwrap(),
        );
        store.owned_control_set_busy_timeout_for_test(713)?;
        let neighbor = crate::audit::read_test_observer::observe(
            fixture.state.tenants[tenant(&fixture.state, "B")]
                .store
                .sqlite()
                .unwrap(),
        );
        let held = HeldMutex::new(Arc::clone(&store));
        let refusal = raw(
            &server.origin,
            "POST",
            INSPECT,
            Some(&fixture.operator_token),
            Some(&admin_ctx),
            json!({"version": 1, "selector": selector(None)}),
        )
        .await;
        held.close();
        let (status, _, bytes) = refusal?;
        ensure!(status == 503, "busy mutex accepted");
        no_report(&bytes)?;
        ensure!(
            store.healthy() && store.owned_control_busy_timeout_for_test()? == 713,
            "mutex changed health/timeout"
        );
        inspect(&server, &fixture.operator_token, &admin_ctx, selector(None)).await?;
        let lock = rusqlite::Connection::open(&fixture.database)?;
        lock.execute_batch("BEGIN IMMEDIATE")?;
        let refusal = raw(
            &server.origin,
            "POST",
            INSPECT,
            Some(&fixture.operator_token),
            Some(&admin_ctx),
            json!({"version": 1, "selector": selector(None)}),
        )
        .await;
        let timeout = store.owned_control_busy_timeout_for_test()?;
        lock.execute_batch("ROLLBACK")?;
        let (status, _, bytes) = refusal?;
        ensure!(
            status == 503 && timeout == 713,
            "SQLite busy accepted/timeout lost"
        );
        no_report(&bytes)?;
        inspect(&server, &fixture.operator_token, &admin_ctx, selector(None)).await?;
        ensure!(neighbor.try_recv().is_err(), "busy reached neighbor");

        let owned = fixture.state.owned_human.as_ref().unwrap();
        let a = tenant(&fixture.state, "A");
        let principal = fixture.operator_principal.clone();
        let audited = || -> Result<_> {
            let epoch = owned.owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &owned.sources[a])?;
            store.modern_human_profile(&access, &principal, &Redactor::new(vec![]))
        };
        let positive_before = audit_counts(&fixture)?;
        ensure!(
            audited()?.account.is_some(),
            "audited positive control absent"
        );
        let positive_after = audit_counts(&fixture)?;
        ensure!(
            positive_after
                == (
                    positive_before.0 + 1,
                    positive_before.1 + 1,
                    positive_before.2 + 1
                ),
            "positive profile control did not commit a genuine identity-read audit event"
        );
        let page_limit = store.modern_test_limit_audit_pages()?;
        let mut rollback = None;
        for _ in 0..128 {
            let before = snapshot(&fixture)?;
            let usage = store.modern_test_human_usage();
            let counts = audit_counts(&fixture)?;
            match audited() {
                Ok(profile) => {
                    ensure!(
                        profile.account.is_some() && store.healthy(),
                        "successful audited control invalid"
                    );
                    ensure!(
                        audit_counts(&fixture)? == (counts.0 + 1, counts.1 + 1, counts.2 + 1),
                        "bounded successful profile read did not actually audit"
                    );
                }
                Err(error) => {
                    ensure!(
                        error.chain().any(|cause| matches!(
                            cause.downcast_ref::<rusqlite::Error>(),
                            Some(rusqlite::Error::SqliteFailure(code, _))
                                if code.code == rusqlite::ErrorCode::DiskFull
                                    && code.extended_code == rusqlite::ffi::SQLITE_FULL
                        )),
                        "page cap did not cause actual SQLITE_FULL"
                    );
                    let after = snapshot(&fixture)?;
                    ensure!(
                        before
                            .iter()
                            .filter(|(t, _)| t != "audit_time_floors")
                            .eq(after.iter().filter(|(t, _)| t != "audit_time_floors"))
                            && store.modern_test_human_usage() == usage
                            && !store.healthy(),
                        "SQLITE_FULL leaked audit data/usage or failed to latch"
                    );
                    rollback = Some(after);
                    break;
                }
            }
            ensure!(
                store.owned_control_busy_timeout_for_test()? == 713,
                "audited timeout restoration"
            );
        }
        let rollback = rollback.context("bounded page cap did not reach SQLITE_FULL")?;
        ensure!(
            store.owned_control_busy_timeout_for_test()? == 713,
            "FULL timeout restoration"
        );
        // While disk-full persists, a second audited write still fails with
        // SQLITE_FULL, keeps the store suspended, and mutates zero evidence.
        let Err(second_full) = audited() else {
            anyhow::bail!("repeated audited write under page cap must fail");
        };
        ensure!(
            second_full.chain().any(|cause| matches!(
                cause.downcast_ref::<rusqlite::Error>(),
                Some(rusqlite::Error::SqliteFailure(code, _))
                    if code.code == rusqlite::ErrorCode::DiskFull
                        && code.extended_code == rusqlite::ffi::SQLITE_FULL
            )) && snapshot(&fixture)? == rollback
                && !store.healthy()
                && store.owned_control_busy_timeout_for_test()? == 713,
            "repeated SQLITE_FULL leaked evidence or cleared suspension"
        );
        // SQLITE_FULL is a recoverable suspension (Wave 3-B V3): restoring
        // capacity alone leaves the store suspended until a subsequent access
        // completes full schema, metadata, hash-chain and control revalidation.
        page_limit.restore()?;
        ensure!(
            !store.healthy(),
            "fixture capacity restoration alone must not clear SQLITE_FULL suspension"
        );
        let (status, _, _) = raw(
            &server.origin,
            "POST",
            INSPECT,
            Some(&fixture.operator_token),
            Some(&admin_ctx),
            json!({"version": 1, "selector": selector(None)}),
        )
        .await?;
        ensure!(
            status == 200 && store.healthy() && store.owned_control_busy_timeout_for_test()? == 713,
            "inspection did not recover cleanly after SQLITE_FULL capacity restoration"
        );
        // Permanent integrity latch refuses inspection fail-closed with 503 and
        // never publishes a report or mutates durable evidence.
        let before_latch = snapshot(&fixture)?;
        store.latch_integrity_failure_for_test();
        ensure!(
            !store.healthy(),
            "integrity latch must mark store unhealthy"
        );
        let (status, _, bytes) = raw(
            &server.origin,
            "POST",
            INSPECT,
            Some(&fixture.operator_token),
            Some(&admin_ctx),
            json!({"version": 1, "selector": selector(None)}),
        )
        .await?;
        ensure!(
            status == 503
                && snapshot(&fixture)? == before_latch
                && store.owned_control_busy_timeout_for_test()? == 713,
            "latched refusal changed evidence"
        );
        no_report(&bytes)?;
        Ok(())
    }
    .await;
    let close = server.close().await;
    let drain = fixture.drain().await;
    close?;
    drain?;
    outcome?;
    damaged_source_refuses().await
}

async fn damaged_source_refuses() -> Result<()> {
    let fixture = Fixture::new(15);
    let mut server = Server::new(&fixture.state).await?;
    let (admin_ctx, _) = server.admin_context(&fixture.operator_token, "A").await?;
    inspect(&server, &fixture.operator_token, &admin_ctx, selector(None)).await?;
    let held = fixture.database.with_extension("inspection-private-held");
    std::fs::rename(&fixture.database, &held)?;
    let result = raw(
        &server.origin,
        "POST",
        INSPECT,
        Some(&fixture.operator_token),
        Some(&admin_ctx),
        json!({"version": 1, "selector": selector(None)}),
    )
    .await;
    std::fs::rename(&held, &fixture.database)?;
    let close = server.close().await;
    let retirement = fixture.state.human_retirement().unwrap();
    retirement.retire();
    let drained = tokio::time::timeout(OBSERVE, retirement.drain()).await?;
    close?;
    ensure!(
        drained
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<crate::human_authority::HumanAuthorityFailure>())
            == Some(&crate::human_authority::HumanAuthorityFailure::OwnerInvalid),
        "damaged source did not retain real invalid owner"
    );
    let (status, _, bytes) = result?;
    ensure!(status == 503, "damaged source published report");
    no_report(&bytes)?;
    Ok(())
}
