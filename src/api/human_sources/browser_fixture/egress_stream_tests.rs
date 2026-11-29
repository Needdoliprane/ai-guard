//! Owned metadata stream over a fresh native Store15 and a real runtime owned writer.
//!
//! The session egress policy revocation is appended by the owned control route
//! after the live start, so the stream delivers a genuinely new authorized
//! event. Credentials, contexts and receipts are the gateway's own; no mock
//! store, synthetic SSE frame, legacy adoption or fixture page stands in for
//! the gateway. These are gateway tests; they live here to reuse the egress
//! policy setup helpers.
use super::*;
use crate::{
    audit::HumanSourceAccess, control::review_binding::ReviewSessionPermissionV1,
    control_fs::PrivateFile, human_authority::native_fixture::NativeFixture,
    identity::TrustedControlComponentV1,
};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use futures_util::StreamExt;
use tower::ServiceExt;

const RECENT: &str = "/api/v1/human/events/recent?view=metadata&limit=10";
const STREAM: &str = "/api/v1/human/stream?view=metadata&limit=10";

async fn get(
    router: &Router,
    bearer: &str,
    path: &str,
    context: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::get(path).header("authorization", format!("Bearer {bearer}"));
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 262_144)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn personal_context(router: &Router, bearer: &str) -> String {
    let (status, identity) = get(router, bearer, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == TENANT && context["mode"] == "personal")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn open(
    router: &Router,
    bearer: &str,
    context: &str,
    path: &str,
) -> axum::response::Response {
    router
        .clone()
        .oneshot(
            Request::get(path)
                .header("authorization", format!("Bearer {bearer}"))
                .header("x-aiguard-context", context)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

/// Complete SSE frames of one open response. Keep-alive comments are skipped.
struct Frames {
    body: axum::body::BodyDataStream,
    buffer: String,
}
impl Frames {
    fn new(response: axum::response::Response) -> Self {
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("text/event-stream"))
        );
        Self {
            body: response.into_body().into_data_stream(),
            buffer: String::new(),
        }
    }
    /// `Err` when no frame completed within the bound; `Ok(None)` at the end of the body.
    async fn next(&mut self, within: Duration) -> Result<Option<(String, Value)>, ()> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if let Some(end) = self.buffer.find("\n\n") {
                let frame = self.buffer[..end].to_owned();
                self.buffer.drain(..end + 2);
                let (mut event, mut data) = (None, String::new());
                for line in frame.lines() {
                    if let Some(value) = line.strip_prefix("event:") {
                        event = Some(value.trim().to_owned());
                    } else if let Some(value) = line.strip_prefix("data:") {
                        data.push_str(value.trim_start());
                    }
                }
                match event {
                    Some(event) => return Ok(Some((event, serde_json::from_str(&data).unwrap()))),
                    None => continue,
                }
            }
            match tokio::time::timeout_at(deadline, self.body.next()).await {
                Err(_) => return Err(()),
                Ok(None) => return Ok(None),
                Ok(Some(chunk)) => self
                    .buffer
                    .push_str(std::str::from_utf8(&chunk.unwrap()).unwrap()),
            }
        }
    }
}

fn stream_receipts(database: &rusqlite::Connection) -> i64 {
    database
        .query_row(
            "SELECT COUNT(*) FROM events WHERE kind='control.identity.access' AND json_extract(payload,'$.data.action')='stream'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn installer_mutation(installation_id: Uuid, change: IdentityChangeV1) -> IdentityMutationV1 {
    IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor: PrincipalRefV1::trusted_control(
            installation_id,
            TrustedControlComponentV1::Installer,
        ),
        change,
    }
}

fn provision_native_review_binding(
    bundle: &HumanOwnedStartupBundle,
    credentials: &PrivateFile,
    owner: &PrincipalRefV1,
) -> Result<()> {
    let envelope: Value = serde_json::from_slice(credentials.bytes())
        .context("synthetic technical credentials envelope invalid")?;
    let credential_id = envelope["entries"]
        .as_array()
        .context("synthetic technical credentials entries absent")?
        .iter()
        .find(|entry| entry["tenant_id"] == TENANT && entry["role"] == "runner")
        .and_then(|entry| entry["credential_id"].as_str())
        .context("synthetic tenant runner credential_id absent")?;
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some(TENANT) && source.required_format == 15)
        .context("synthetic native Store15 source absent")?;
    let source = bundle.owner.source_token(descriptor.source_id)?;
    let store = bundle
        .stores
        .get(&descriptor.source_id)
        .context("synthetic native Store15 absent")?;
    let mut command = crate::control::review_binding::tests::provision();
    command.binding.tenant_id = TENANT.into();
    command.policy.tenant_id = TENANT.into();
    command.binding.credential_id = credential_id.into();
    command.binding.control_namespace_uuid = descriptor.durable_namespace_id.to_string();
    command.policy.control_namespace_uuid = command.binding.control_namespace_uuid.clone();
    command.binding.closure_id = bundle.owner.closure().closure_id.to_string();
    command.binding.closure_revision = bundle.owner.closure().closure_revision;
    command.binding.closure_digest = bundle.owner.closure().closure_digest.clone();
    command.binding.control_config_public_digest = bundle
        .owner
        .closure()
        .configuration
        .public_config_digest
        .clone();
    command.policy.organization_scope = "synthetic-org".into();
    command.policy.owner = owner.clone();
    command.policy.shares.clear();
    command.policy.owner_permissions = vec![ReviewSessionPermissionV1::Content];
    command.binding.session_binding_policy_digest = command.policy.digest()?;
    let epoch = bundle.owner.try_write_epoch()?;
    store.provision_review_binding(&epoch, &source, &command)?;
    epoch.check()?;
    Ok(())
}

fn provision_native_humans(
    bundle: &HumanOwnedStartupBundle,
    resource: &ResourceRefV1,
) -> Result<(String, String)> {
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some(TENANT) && source.required_format == 15)
        .context("synthetic native Store15 source absent")?;
    let installation = descriptor.installation_id;
    let source = bundle.owner.source_token(descriptor.source_id)?;
    let store = bundle
        .stores
        .get(&descriptor.source_id)
        .context("synthetic native Store15 absent")?;
    let provision = |display_name: &str| -> Result<(PrincipalRefV1, String)> {
        let principal = PrincipalRefV1::HumanLocal {
            installation_id: installation.to_string(),
            account_id: Uuid::new_v4().to_string(),
        };
        let bearer = generate_local_credential()?;
        let epoch = bundle.owner.try_write_epoch()?;
        store.provision_local_human_scoped(
            &epoch,
            &source,
            &LocalHumanProvisionV1 {
                version: 1,
                mutations: [
                    installer_mutation(
                        installation,
                        IdentityChangeV1::Account {
                            expected_revision: 0,
                            account: HumanAccountV1 {
                                version: 1,
                                principal: principal.clone(),
                                display_name: display_name.into(),
                                revision: 1,
                                active: true,
                            },
                        },
                    ),
                    installer_mutation(
                        installation,
                        IdentityChangeV1::Credential {
                            expected_revision: 0,
                            binding: LocalCredentialV1 {
                                version: 1,
                                credential_id: Uuid::new_v4().to_string(),
                                principal: principal.clone(),
                                sha256_digest: hex::encode(Sha256::digest(bearer.as_bytes())),
                                revision: 1,
                                active: true,
                                expires_at: None,
                            },
                        },
                    ),
                    installer_mutation(
                        installation,
                        IdentityChangeV1::Membership {
                            expected_revision: 0,
                            membership: MembershipV1 {
                                version: 1,
                                membership_id: Uuid::new_v4().to_string(),
                                principal: principal.clone(),
                                tenant_id: TENANT.into(),
                                organization_scope: ORGANIZATION.into(),
                                revision: 1,
                                active: true,
                                capabilities: [HumanCapabilityV1::ReadMetadata]
                                    .into_iter()
                                    .collect(),
                            },
                        },
                    ),
                ],
            },
        )?;
        epoch.check()?;
        Ok((principal, bearer))
    };
    let (owner, owner_bearer) = provision(OWNER_NAME)?;
    let (_, reader_bearer) = provision(READER_NAME)?;
    let epoch = bundle.owner.try_write_epoch()?;
    store.mutate_identity_scoped(
        &epoch,
        &source,
        &installer_mutation(
            installation,
            IdentityChangeV1::ResourceGrant {
                expected_revision: 0,
                grant: ResourceGrantV1 {
                    version: 1,
                    tenant_id: TENANT.into(),
                    organization_scope: ORGANIZATION.into(),
                    resource: resource.clone(),
                    owner,
                    revision: 1,
                    active: true,
                    shares: vec![],
                },
            },
        ),
    )?;
    epoch.check()?;
    Ok((owner_bearer, reader_bearer))
}

/// Revokes one local credential out of band, through the existing scoped
/// writer, as the offline tool does with the control stopped. The running
/// gateway did not make this change, so its next read finds a changed
/// discovery generation, requires a rebuild and closes every context.
async fn revoke_credential_out_of_band(state: &GatewayState, bearer: &str) {
    let owned = state.owned_human.as_ref().unwrap();
    let index = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == TENANT)
        .unwrap();
    let store = state.tenants[index].store.sqlite().unwrap();
    let digest: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
    let deadline = Instant::now() + Duration::from_secs(10);
    // Only this test intervention retries: the open streams poll under
    // nonblocking read epochs and the fixture writer must not race them.
    let epoch = loop {
        if let Ok(epoch) = owned.owner.try_write_epoch() {
            break epoch;
        }
        assert!(Instant::now() < deadline, "write epoch stayed busy");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let access = HumanSourceAccess::write(&epoch, &owned.sources[index]).unwrap();
    let mut binding = store
        .local_credential_binding_scoped(&access, &digest)
        .unwrap()
        .unwrap();
    let expected_revision = binding.revision;
    binding.revision += 1;
    binding.active = false;
    store
        .mutate_identity_scoped(
            &epoch,
            &owned.sources[index],
            &installer_mutation(
                owned.owner.closure().installation_id,
                IdentityChangeV1::Credential {
                    expected_revision,
                    binding,
                },
            ),
        )
        .unwrap();
    drop(access);
    drop(epoch);
}

/// A real owned gateway on a fresh native Store15 with one session, its owner
/// and a reader without any grant, the tenant and session policies installed
/// by the owned control route, and the session revocation request ready to send.
struct Journal {
    // Fields drop in declaration order: the fixture files, last, outlive the gateway.
    state: GatewayState,
    router: Router,
    servers: Servers,
    client: AuditClient,
    receipts: Vec<EgressPolicyReceiptV1>,
    revoke: EgressRevokePolicyRequestV1,
    resource: ResourceRefV1,
    owner: String,
    reader: String,
    connection: rusqlite::Connection,
    _fixture: NativeFixture,
}

async fn journal() -> Journal {
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: Uuid::new_v4().to_string(),
    };
    let fixture = NativeFixture::new_owned_local();
    // A grant needs a preceding event for its exact Session.
    let mut event = Event::new("fixture.egress-stream-session");
    event.session_id = Some(resource.resource_id.clone());
    event.source = "fixture".into();
    event.provenance = "declared".into();
    event.coverage = "generic".into();
    fixture.seed_events(TENANT, vec![event]);
    let (bundle, credentials, tokens) = fixture.owned_startup();
    provision_native_review_binding(&bundle, &credentials, fixture.principal()).unwrap();
    let (owner, reader) = provision_native_humans(&bundle, &resource).unwrap();
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some(TENANT))
        .unwrap();
    let database = descriptor.storage_binding.path();
    let scope =
        EgressPolicyExpectedScopeV1::new(TENANT, &descriptor.durable_namespace_id.to_string())
            .unwrap();
    let runner = tokens
        .iter()
        .find(|(tenant, _, _)| tenant == TENANT)
        .map(|(_, runner, _)| runner.clone())
        .unwrap();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        credentials,
        tokens,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let mut servers = Servers::new(&state).unwrap();
    let gateway = servers.bind(gateway_router(state.clone())).await.unwrap();
    let client = AuditClient::new(&format!("http://{gateway}"), &runner).unwrap();
    let mut receipts = Vec::new();
    let revoke = install_policies(&client, &scope, &resource, &mut receipts)
        .await
        .unwrap();
    let connection = rusqlite::Connection::open_with_flags(
        &database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    Journal {
        router: gateway_router(state.clone()),
        state,
        servers,
        client,
        receipts,
        revoke,
        resource,
        owner,
        reader,
        connection,
        _fixture: fixture,
    }
}

/// Failure evidence for a missing live batch, phrased so the lane receipt keeps
/// it: whether a fresh recent read lists the event, and the stream receipts.
async fn missing_batch(
    journal: &Journal,
    bearer: &str,
    context: &str,
    event_id: &str,
    got: String,
) -> String {
    let (status, page) = get(&journal.router, bearer, RECENT, Some(context)).await;
    let listed = page["items"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item["metadata"]["id"] == event_id));
    format!(
        "assertion: no live batch; stream={got}; recent status={status} lists_event={listed}; stream_receipts={}",
        stream_receipts(&journal.connection)
    )
}

/// The first recent page of one account: its context and its sealed live start.
async fn live_start(journal: &Journal, bearer: &str) -> (String, String, Value) {
    let context = personal_context(&journal.router, bearer).await;
    let (status, page) = get(&journal.router, bearer, RECENT, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.get("stream_mode").is_none());
    let live = page["live_cursor"].as_str().unwrap().to_owned();
    (context, live, page)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_stream_delivers_a_new_session_event_after_the_live_start_and_closes_on_revocation() {
    let mut journal = journal().await;
    let router = journal.router.clone();
    let (owner_context, owner_live, page) = live_start(&journal, &journal.owner).await;
    let listed: Vec<&str> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["metadata"]["id"].as_str().unwrap())
        .collect();
    assert!(
        listed.contains(&journal.receipts[1].event_id()),
        "assertion: session policy listed"
    );
    assert!(
        !listed.contains(&journal.receipts[0].event_id()),
        "assertion: tenant policy has no session"
    );
    let (reader_context, reader_live, reader_page) = live_start(&journal, &journal.reader).await;
    assert!(reader_page["items"].as_array().unwrap().is_empty());

    let before = stream_receipts(&journal.connection);
    // A content stream closes before any stream capacity or Store read, and a
    // stream without a sealed start would replay the whole history: refused.
    let response = open(
        &router,
        &journal.owner,
        &owner_context,
        &format!("/api/v1/human/stream?view=content&limit=10&cursor={owner_live}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let response = open(&router, &journal.owner, &owner_context, STREAM).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let refused: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(refused["error"]["code"], "invalid_cursor");
    let mut owner_stream = Frames::new(
        open(
            &router,
            &journal.owner,
            &owner_context,
            &format!("{STREAM}&cursor={owner_live}"),
        )
        .await,
    );
    let mut reader_stream = Frames::new(
        open(
            &router,
            &journal.reader,
            &reader_context,
            &format!("{STREAM}&cursor={reader_live}"),
        )
        .await,
    );
    // No replay of the page already read, and an empty poll records nothing.
    assert!(
        owner_stream
            .next(Duration::from_millis(2_500))
            .await
            .is_err()
    );
    assert_eq!(stream_receipts(&journal.connection), before);

    let revoked = journal
        .client
        .egress_revoke_policy(&journal.revoke)
        .await
        .unwrap();
    assert_eq!(revoked.state(), EgressPolicyStateV1::RevokeRequested);
    let delivered = owner_stream.next(Duration::from_secs(30)).await;
    let Ok(Some((event, batch))) = delivered else {
        let got = format!("{delivered:?}");
        panic!(
            "{}",
            missing_batch(
                &journal,
                &journal.owner,
                &owner_context,
                revoked.event_id(),
                got
            )
            .await
        );
    };
    assert_eq!(event, "human_audit", "assertion: {batch}");
    assert_eq!(batch["view"], "metadata");
    assert_eq!(batch["context_id"], owner_context.as_str());
    let items = batch["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{batch}");
    assert_eq!(items[0]["metadata"]["id"], revoked.event_id());
    assert_eq!(items[0]["metadata"]["kind"], REVOKE_REQUESTED);
    assert_eq!(
        items[0]["metadata"]["resource"]["resource_id"],
        journal.resource.resource_id.as_str()
    );
    assert!(items[0]["content"].is_null());
    assert_eq!(
        stream_receipts(&journal.connection),
        before + 1,
        "assertion: exactly the delivered batch has a durable stream receipt"
    );
    // The reader holds no grant on this session: nothing reaches its stream.
    assert!(
        reader_stream
            .next(Duration::from_millis(2_500))
            .await
            .is_err()
    );
    assert_eq!(stream_receipts(&journal.connection), before + 1);

    // An identity change the gateway did not make closes every context: both
    // open streams end with the refusal (the reader's proves it was polling),
    // then EOF, and the source stays closed until the operator rebuilds it.
    revoke_credential_out_of_band(&journal.state, &journal.owner).await;
    for (name, stream) in [("owner", &mut owner_stream), ("reader", &mut reader_stream)] {
        let (event, refusal) = stream
            .next(Duration::from_secs(30))
            .await
            .unwrap_or_else(|_| panic!("assertion: {name}: the next poll observes the change"))
            .unwrap_or_else(|| panic!("assertion: {name}: the refusal precedes the end"));
        assert_eq!(event, "error", "{name}: {refusal}");
        assert_eq!(
            refusal["error"]["code"], "identity_unavailable",
            "{name}: {refusal}"
        );
        assert_eq!(
            refusal["error"]["retry_action"], "contact_operator",
            "{name}: {refusal}"
        );
        assert!(refusal.get("items").is_none());
        assert!(
            matches!(stream.next(Duration::from_secs(5)).await, Ok(None)),
            "assertion: {name}: the stream ends after its refusal"
        );
    }
    let response = open(
        &router,
        &journal.owner,
        &owner_context,
        &format!("{STREAM}&cursor={owner_live}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stream_receipts(&journal.connection), before + 1);
    drop(owner_stream);
    drop(reader_stream);
    drop(router);
    journal.servers.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_stream_withholds_a_batch_read_before_an_identity_change() {
    let mut journal = journal().await;
    let router = journal.router.clone();
    let (context, live, _) = live_start(&journal, &journal.owner).await;
    let before = stream_receipts(&journal.connection);
    let mut stream = Frames::new(
        open(
            &router,
            &journal.owner,
            &context,
            &format!("{STREAM}&cursor={live}"),
        )
        .await,
    );
    assert!(
        stream.next(Duration::from_millis(1_500)).await.is_err(),
        "assertion: the live start replays nothing"
    );
    // The next non-empty batch pauses after its checked read committed. The
    // SSE body only advances while it is read, so a task keeps reading it.
    let (reached, release) = crate::api::human::event_read_test_hook::install(&journal.state);
    let reading = tokio::spawn(async move {
        let frame = stream.next(Duration::from_secs(60)).await;
        (stream, frame)
    });
    let revoked = journal
        .client
        .egress_revoke_policy(&journal.revoke)
        .await
        .unwrap();
    let paused = tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap();
    if paused.is_err() {
        drop(release);
        crate::api::human::event_read_test_hook::uninstall(&journal.state);
        let (_, frame) = reading.await.unwrap();
        let got = format!("{frame:?}");
        panic!(
            "{}",
            missing_batch(&journal, &journal.owner, &context, revoked.event_id(), got).await
        );
    }
    assert_eq!(
        stream_receipts(&journal.connection),
        before + 1,
        "assertion: the batch read is audited before any publication"
    );
    revoke_credential_out_of_band(&journal.state, &journal.owner).await;
    drop(release);
    let (mut stream, frame) = reading.await.unwrap();
    let Ok(Some((event, refusal))) = frame else {
        panic!("assertion: the paused poll ends with a refusal, got {frame:?}");
    };
    assert_eq!(event, "error", "assertion: {refusal}");
    assert!(
        !refusal.to_string().contains(revoked.event_id()),
        "assertion: the withheld batch never reaches the client"
    );
    let end = stream.next(Duration::from_secs(5)).await;
    assert!(
        matches!(end, Ok(None)),
        "assertion: EOF after the refusal, got {end:?}"
    );
    assert_eq!(stream_receipts(&journal.connection), before + 1);
    drop(stream);
    drop(router);
    journal.servers.close().await.unwrap();
}
