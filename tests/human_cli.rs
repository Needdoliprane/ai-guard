//! Product CLI regressions over private files, real SQLite and the human router.
//! No IdP, provider model, container engine or external service is required.
mod support;

use agentsandbox::{
    api::{GatewayState, TenantGateway, gateway_router},
    audit::{EventQuery, Store},
    identity::*,
    model::Event,
    policy::Policy,
    redaction::Redactor,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tower::ServiceExt;
use uuid::Uuid;

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}
fn success(output: &Output) {
    assert!(
        output.status.success(),
        "human CLI exited with {:?}",
        output.status.code()
    );
}
fn failure(output: &Output) {
    assert!(!output.status.success());
}
fn json_output(output: &Output) -> Value {
    success(output);
    serde_json::from_slice(&output.stdout).unwrap()
}
fn no_secret(output: &Output, secret: &str) {
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(secret),
        "credential appeared in stdout"
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains(secret),
        "credential appeared in stderr"
    );
}
fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
fn initialized(path: &Path, tenant: &str, identity: bool) {
    let store = Store::create_supervised_for_tenant(
        path,
        tenant,
        Redactor::new(vec![]),
        5000,
        &path.with_extension("before-v3.sqlite"),
    )
    .unwrap();
    if identity {
        store
            .migrate_identity_v4(&path.with_extension("before-v4.sqlite"))
            .unwrap();
    }
}
fn initialized_for_http(path: &Path, tenant: &str) {
    initialized(path, tenant, true);
    let audit = store(path, tenant);
    audit
        .migrate_human_access_v5(&path.with_extension("before-v5.sqlite"))
        .unwrap();
    assert_eq!(audit.supervision_state().unwrap().schema_version, 5);
    assert!(!audit.supervision_state().unwrap().active);
}
fn public_authorization(value: &Value) {
    assert!(
        value.get("authorization_revision").is_none(),
        "tenant-global authorization revision must stay private"
    );
    let version = value["authorization_version"].as_str().unwrap();
    assert!(
        version.len() == 64
            && version
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "public authorization version must be opaque lowercase hex"
    );
}
fn store(path: &Path, tenant: &str) -> Store {
    Store::open_existing_for_tenant(path, tenant, Redactor::new(vec![]), 5000).unwrap()
}
fn provision_local_human_fixture(
    audit: &Store,
    tenant: &str,
    output: &Path,
    name: &str,
) -> LocalHumanProvisionV1 {
    let namespace = audit
        .supervision_state()
        .unwrap()
        .control_namespace_uuid
        .unwrap();
    let secret = generate_local_credential().unwrap();
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: namespace.clone(),
        account_id: Uuid::new_v4().to_string(),
    };
    let actor = PrincipalRefV1::LegacyControl {
        credential_id: format!("test-fixture:namespace:{namespace}"),
        role: LegacyControlRoleV1::Runner,
    };
    let provision = LocalHumanProvisionV1 {
        version: 1,
        mutations: [
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: principal.clone(),
                    display_name: name.into(),
                    revision: 1,
                    active: true,
                },
            },
            IdentityChangeV1::Credential {
                expected_revision: 0,
                binding: LocalCredentialV1 {
                    version: 1,
                    credential_id: Uuid::new_v4().to_string(),
                    principal: principal.clone(),
                    sha256_digest: hex::encode(Sha256::digest(secret.as_bytes())),
                    revision: 1,
                    active: true,
                    expires_at: None,
                },
            },
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: MembershipV1 {
                    version: 1,
                    membership_id: Uuid::new_v4().to_string(),
                    principal,
                    tenant_id: tenant.into(),
                    organization_scope: "organization-a".into(),
                    revision: 1,
                    active: true,
                    capabilities: BTreeSet::from([
                        HumanCapabilityV1::ReadMetadata,
                        HumanCapabilityV1::ReadContent,
                        HumanCapabilityV1::Export,
                    ]),
                },
            },
        ]
        .map(|change| IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor: actor.clone(),
            change,
        }),
    };
    audit.provision_local_human(&provision).unwrap();
    std::fs::create_dir(output).unwrap();
    std::fs::set_permissions(output, std::fs::Permissions::from_mode(0o700)).unwrap();
    private_file(&output.join("credential"), format!("{secret}\n").as_bytes());
    provision
}
fn secret(path: &Path) -> String {
    std::fs::read_to_string(path.join("credential"))
        .unwrap()
        .trim_end_matches('\n')
        .to_owned()
}
fn account(input: &LocalHumanProvisionV1) -> HumanAccountV1 {
    let IdentityChangeV1::Account { account, .. } = &input.mutations[0].change else {
        panic!("typed account preparation")
    };
    account.clone()
}
fn membership(input: &LocalHumanProvisionV1) -> MembershipV1 {
    let IdentityChangeV1::Membership { membership, .. } = &input.mutations[2].change else {
        panic!("typed membership preparation")
    };
    membership.clone()
}
fn mutation(actor: &PrincipalRefV1, change: IdentityChangeV1) -> IdentityMutationV1 {
    IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor: actor.clone(),
        change,
    }
}

#[test]
fn removed_legacy_offline_human_subcommands_are_refused() {
    for subcommand in ["provision", "resume-provision", "apply"] {
        let output = command()
            .args(["human", subcommand, "--help"])
            .output()
            .unwrap();
        failure(&output);
    }
}

struct HumanFixture {
    directory: tempfile::TempDir,
    store_a: Arc<Store>,
    store_b: Arc<Store>,
    a1: LocalHumanProvisionV1,
    credential_a1: PathBuf,
    credential_a2: PathBuf,
    credential_b1: PathBuf,
    resource: ResourceRefV1,
}
impl HumanFixture {
    fn new(events: usize) -> Self {
        let directory = support::private_tempdir();
        let data_a = directory.path().join("a.sqlite");
        let data_b = directory.path().join("b.sqlite");
        initialized_for_http(&data_a, "tenant-a");
        initialized_for_http(&data_b, "tenant-b");
        let store_a = Arc::new(store(&data_a, "tenant-a"));
        let store_b = Arc::new(store(&data_b, "tenant-b"));
        let out_a1 = directory.path().join("a1");
        let out_a2 = directory.path().join("a2");
        let out_b1 = directory.path().join("b1");
        let a1 = provision_local_human_fixture(&store_a, "tenant-a", &out_a1, "A1");
        let a2 = provision_local_human_fixture(&store_a, "tenant-a", &out_a2, "A2");
        let b1 = provision_local_human_fixture(&store_b, "tenant-b", &out_b1, "B1");
        let resource = ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: "session/a?b=é".into(),
        };
        let bearer = secret(&out_a1);
        let mut a1_observation = None;
        for index in 0..events {
            let mut event = Event::new("agent.output");
            event.session_id = Some(resource.resource_id.clone());
            event.data = json!({"text":format!("output-{index}"),"echo":bearer});
            let observed = store_a.append(event).unwrap();
            if a1_observation.is_none() {
                a1_observation = Some(observed);
            }
        }
        // Resource grants follow actual durable observations. The A1 results
        // stay exactly at the requested count; the other sessions remain
        // separate facts in their respective authorized resource/tenant.
        // Transport-only new(0) fixtures need no grants or business activity.
        if let Some(a1_observation) = a1_observation {
            let a2_resource = ResourceRefV1 {
                kind: ResourceKindV1::Session,
                resource_id: "a2-private".into(),
            };
            let b1_resource = ResourceRefV1 {
                kind: ResourceKindV1::Session,
                resource_id: "b1-private".into(),
            };
            let mut a2_event = Event::new("session.observed");
            a2_event.session_id = Some(a2_resource.resource_id.clone());
            let a2_observation = store_a.append(a2_event).unwrap();
            let mut b1_event = Event::new("session.observed");
            b1_event.session_id = Some(b1_resource.resource_id.clone());
            let b1_observation = store_b.append(b1_event).unwrap();
            for (audit, input, resource, known) in [
                (&store_a, &a1, resource.clone(), a1_observation),
                (&store_a, &a2, a2_resource, a2_observation),
                (&store_b, &b1, b1_resource, b1_observation),
            ] {
                assert_eq!(
                    known.event.session_id.as_deref(),
                    Some(resource.resource_id.as_str())
                );
                assert!(!known.event.kind.starts_with("control.identity."));
                let receipt = audit
                    .mutate_identity(&mutation(
                        &input.mutations[0].actor,
                        IdentityChangeV1::ResourceGrant {
                            expected_revision: 0,
                            grant: ResourceGrantV1 {
                                version: 1,
                                tenant_id: audit.tenant_id().into(),
                                organization_scope: "organization-a".into(),
                                resource,
                                owner: account(input).principal,
                                revision: 1,
                                active: true,
                                shares: vec![],
                            },
                        },
                    ))
                    .unwrap();
                assert!(receipt.audit_seq > known.seq);
            }
        }
        Self {
            directory,
            store_a,
            store_b,
            a1,
            credential_a1: out_a1.join("credential"),
            credential_a2: out_a2.join("credential"),
            credential_b1: out_b1.join("credential"),
            resource,
        }
    }
    fn router(&self) -> axum::Router {
        gateway_router(
            GatewayState::for_tenants(
                vec![
                    TenantGateway {
                        tenant_id: "tenant-a".into(),
                        store: self.store_a.clone(),
                        runner_token: "runner-a-private-test".into(),
                        viewer_token: "viewer-a-private-test".into(),
                    },
                    TenantGateway {
                        tenant_id: "tenant-b".into(),
                        store: self.store_b.clone(),
                        runner_token: "runner-b-private-test".into(),
                        viewer_token: "viewer-b-private-test".into(),
                    },
                ],
                Policy::default(),
                None,
                Redactor::new(vec![]),
            )
            .unwrap(),
        )
    }
}
async fn serve(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (origin, task)
}
async fn read(origin: &str, credential: &Path, subcommand: &str, args: &[&str]) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
        .kill_on_drop(true)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .args([
            "human",
            subcommand,
            "--gateway",
            origin,
            "--credential-file",
        ])
        .arg(credential)
        .args(args)
        .output()
        .await
        .unwrap()
}
async fn context(origin: &str, credential: &Path) -> String {
    let identity = json_output(&read(origin, credential, "identity", &[]).await);
    public_authorization(&identity["contexts"][0]);
    identity["contexts"][0]["id"].as_str().unwrap().to_owned()
}
fn selection<'a>(context: &'a str, resource: &'a str, view: &'a str) -> Vec<&'a str> {
    vec![
        "--context",
        context,
        "--resource-kind",
        "session",
        "--resource-id",
        resource,
        "--view",
        view,
    ]
}

#[tokio::test]
async fn loopback_resource_page_waits_for_delayed_headers_without_repeating_the_read() {
    let fixture = HumanFixture::new(0);
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&requests);
    let router = fixture.router().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let observed = Arc::clone(&observed);
            async move {
                if request.uri().path() != "/api/v1/human/resources" {
                    return next.run(request).await;
                }
                observed.fetch_add(1, Ordering::SeqCst);
                let release_at = tokio::time::Instant::now() + Duration::from_secs(6);
                let response = next.run(request).await;
                tokio::time::sleep_until(release_at).await;
                response
            }
        },
    ));
    let (origin, server) = serve(router).await;
    let selected = context(&origin, &fixture.credential_a1).await;
    let before = fixture.store_a.head().unwrap();
    let output = read(
        &origin,
        &fixture.credential_a1,
        "resources",
        &["--context", &selected],
    )
    .await;
    let page = json_output(&output);
    assert_eq!(page["context_id"], selected);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    let events = fixture
        .store_a
        .events(&EventQuery {
            after: Some(before),
            kind: Some("control.identity.access".into()),
            ..Default::default()
        })
        .unwrap();
    let [committed] = events.as_slice() else {
        panic!("expected one committed access event")
    };
    let receipt = &page["read_receipt"];
    assert_eq!(committed.event.data["action"], "resources");
    assert_eq!(receipt["audit_event_id"], committed.event.id);
    assert_eq!(receipt["request_id"], committed.event.data["request_id"]);
    assert_eq!(receipt["received_at"], committed.received_at);
    server.abort();
}

#[tokio::test]
async fn human_cli_reads_exact_context_and_resource_exports_privately_and_observes_revocation() {
    let fixture = HumanFixture::new(2);
    let (origin, server) = serve(fixture.router()).await;
    let bearer = std::fs::read_to_string(&fixture.credential_a1).unwrap();
    let bearer = bearer.trim();
    let offered = read(&origin, &fixture.credential_a1, "resources", &[]).await;
    assert_eq!(
        json_output(&offered)["status"],
        "context_selection_required"
    );
    no_secret(&offered, bearer);
    let ctx = context(&origin, &fixture.credential_a1).await;
    let page = read(
        &origin,
        &fixture.credential_a1,
        "resources",
        &["--context", &ctx],
    )
    .await;
    let value = json_output(&page);
    assert_eq!(value["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        value["items"][0]["resource"]["resource_id"],
        fixture.resource.resource_id
    );
    public_authorization(&value);
    let metadata = read(
        &origin,
        &fixture.credential_a1,
        "events",
        &selection(&ctx, &fixture.resource.resource_id, "metadata"),
    )
    .await;
    let value = json_output(&metadata);
    public_authorization(&value);
    assert_eq!(value["items"].as_array().unwrap().len(), 2);
    assert!(value["items"][0]["content"].is_null());
    no_secret(&metadata, bearer);
    let content = read(
        &origin,
        &fixture.credential_a1,
        "events",
        &selection(&ctx, &fixture.resource.resource_id, "content"),
    )
    .await;
    assert!(json_output(&content)["items"][0]["content"].is_object());
    no_secret(&content, bearer);
    let foreign = context(&origin, &fixture.credential_b1).await;
    let refused = read(
        &origin,
        &fixture.credential_a1,
        "resources",
        &["--context", &foreign],
    )
    .await;
    failure(&refused);
    no_secret(&refused, bearer);
    let a2 = context(&origin, &fixture.credential_a2).await;
    let inaccessible = read(
        &origin,
        &fixture.credential_a2,
        "events",
        &selection(&a2, &fixture.resource.resource_id, "metadata"),
    )
    .await;
    failure(&inaccessible);
    let final_dir = fixture.directory.path().join("export-a1");
    let mut args = selection(&ctx, &fixture.resource.resource_id, "content");
    args.extend(["--output-dir", final_dir.to_str().unwrap()]);
    let exported = read(&origin, &fixture.credential_a1, "export", &args).await;
    let exported_value = json_output(&exported);
    assert_eq!(exported_value["selection_complete"], true);
    public_authorization(&exported_value);
    no_secret(&exported, bearer);
    assert!(final_dir.join("completion.json").exists());
    assert!(
        !fixture
            .directory
            .path()
            .join("export-a1.preparing")
            .exists()
    );
    let manifest = std::fs::read(final_dir.join("completion.json")).unwrap();
    public_authorization(&serde_json::from_slice::<Value>(&manifest).unwrap());
    let page = std::fs::read(final_dir.join("page-0001.json")).unwrap();
    assert!(!String::from_utf8_lossy(&page).contains(bearer));
    assert_eq!(
        std::fs::metadata(final_dir.join("page-0001.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
    failure(&read(&origin, &fixture.credential_a1, "export", &args).await);
    assert!(std::fs::read(final_dir.join("completion.json")).unwrap() == manifest);
    let mut member = membership(&fixture.a1);
    member.active = false;
    member.revision = 2;
    fixture
        .store_a
        .mutate_identity(&mutation(
            &fixture.a1.mutations[0].actor,
            IdentityChangeV1::Membership {
                expected_revision: 1,
                membership: member,
            },
        ))
        .unwrap();
    let revoked = read(
        &origin,
        &fixture.credential_a1,
        "resources",
        &["--context", &ctx],
    )
    .await;
    failure(&revoked);
    assert!(String::from_utf8_lossy(&revoked.stderr).contains("context_revoked"));
    no_secret(&revoked, bearer);
    let IdentityChangeV1::Credential { binding, .. } = &fixture.a1.mutations[1].change else {
        panic!("typed credential")
    };
    let mut binding = binding.clone();
    binding.expires_at = Some("2000-01-01T00:00:00Z".into());
    binding.revision = 2;
    fixture
        .store_a
        .mutate_identity(&mutation(
            &fixture.a1.mutations[0].actor,
            IdentityChangeV1::Credential {
                expected_revision: 1,
                binding: binding.clone(),
            },
        ))
        .unwrap();
    let expired = read(&origin, &fixture.credential_a1, "identity", &[]).await;
    failure(&expired);
    assert!(String::from_utf8_lossy(&expired.stderr).contains("credential_expired"));
    no_secret(&expired, bearer);
    binding.active = false;
    binding.revision = 3;
    fixture
        .store_a
        .mutate_identity(&mutation(
            &fixture.a1.mutations[0].actor,
            IdentityChangeV1::Credential {
                expected_revision: 2,
                binding,
            },
        ))
        .unwrap();
    let revoked = read(&origin, &fixture.credential_a1, "identity", &[]).await;
    failure(&revoked);
    no_secret(&revoked, bearer);
    server.abort();
}

#[tokio::test]
async fn export_retains_complete_pages_on_transport_failure_and_resumes_exact_snapshot() {
    let fixture = HumanFixture::new(101);
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let router=fixture.router().layer(axum::middleware::from_fn(move |request:axum::extract::Request,next:axum::middleware::Next| {
        let observed=observed.clone();
        async move {
            use axum::response::IntoResponse;
            if request.uri().path()=="/api/v1/human/export" && observed.fetch_add(1,Ordering::SeqCst)==1 {
                return (axum::http::StatusCode::SERVICE_UNAVAILABLE,[("cache-control","no-store")],axum::Json(json!({"error":{"code":"audit_unavailable","message":"injected transport outage","retry_action":"retry"}}))).into_response();
            }
            next.run(request).await
        }
    }));
    let (origin, server) = serve(router).await;
    let ctx = context(&origin, &fixture.credential_a1).await;
    let final_dir = fixture.directory.path().join("resumable");
    let mut args = selection(&ctx, &fixture.resource.resource_id, "metadata");
    args.extend(["--output-dir", final_dir.to_str().unwrap()]);
    let interrupted = read(&origin, &fixture.credential_a1, "export", &args).await;
    failure(&interrupted);
    assert!(!final_dir.exists());
    let stage = fixture.directory.path().join("resumable.preparing");
    assert!(stage.join("page-0001.json").exists());
    assert!(!stage.join("completion.json").exists());
    {
        let plan: Value =
            serde_json::from_slice(&std::fs::read(stage.join("selection.json")).unwrap()).unwrap();
        let token = std::fs::read_to_string(&fixture.credential_a1).unwrap();
        assert_eq!(
            plan["credential_digest"],
            hex::encode(Sha256::digest(token.trim().as_bytes()))
        );
    }
    let retained_page = std::fs::read(stage.join("page-0001.json")).unwrap();
    let retained_lock = std::fs::File::open(stage.join("selection.json")).unwrap();
    // SAFETY: this test owns a valid private non-SQLite record descriptor.
    assert_eq!(
        unsafe { libc::flock(retained_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let busy = read(
        &origin,
        &fixture.credential_a1,
        "resume-export",
        &[
            "--context",
            &ctx,
            "--output-dir",
            final_dir.to_str().unwrap(),
        ],
    )
    .await;
    failure(&busy);
    assert!(std::fs::read(stage.join("page-0001.json")).unwrap() == retained_page);
    drop(retained_lock);
    let resumed = read(
        &origin,
        &fixture.credential_a1,
        "resume-export",
        &[
            "--context",
            &ctx,
            "--output-dir",
            final_dir.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(json_output(&resumed)["pages"], 2);
    assert!(std::fs::read(final_dir.join("page-0001.json")).unwrap() == retained_page);
    assert!(!stage.exists());
    assert!(final_dir.join("completion.json").exists());
    server.abort();
}

#[tokio::test]
async fn export_revocation_between_batches_preserves_prefix_without_publication() {
    let fixture = HumanFixture::new(101);
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let audit = fixture.store_a.clone();
    let mut member = membership(&fixture.a1);
    member.active = false;
    member.revision = 2;
    let revoke = mutation(
        &fixture.a1.mutations[0].actor,
        IdentityChangeV1::Membership {
            expected_revision: 1,
            membership: member,
        },
    );
    let router = fixture.router().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let observed = observed.clone();
            let audit = audit.clone();
            let revoke = revoke.clone();
            async move {
                if request.uri().path() == "/api/v1/human/export"
                    && observed.fetch_add(1, Ordering::SeqCst) == 1
                {
                    audit.mutate_identity(&revoke).unwrap();
                }
                next.run(request).await
            }
        },
    ));
    let (origin, server) = serve(router).await;
    let ctx = context(&origin, &fixture.credential_a1).await;
    let final_dir = fixture.directory.path().join("revoked-export");
    let mut args = selection(&ctx, &fixture.resource.resource_id, "metadata");
    args.extend(["--output-dir", final_dir.to_str().unwrap()]);
    let refused = read(&origin, &fixture.credential_a1, "export", &args).await;
    failure(&refused);
    assert!(String::from_utf8_lossy(&refused.stderr).contains("context_revoked"));
    assert!(!final_dir.exists());
    let stage = fixture.directory.path().join("revoked-export.preparing");
    assert!(stage.join("page-0001.json").exists());
    assert!(!stage.join("page-0002.json").exists());
    assert!(!stage.join("completion.json").exists());
    let retained = std::fs::read(stage.join("page-0001.json")).unwrap();
    failure(
        &read(
            &origin,
            &fixture.credential_a1,
            "resume-export",
            &[
                "--context",
                &ctx,
                "--output-dir",
                final_dir.to_str().unwrap(),
            ],
        )
        .await,
    );
    assert!(std::fs::read(stage.join("page-0001.json")).unwrap() == retained);
    assert!(!final_dir.exists());
    server.abort();
}

#[tokio::test]
async fn bearer_file_modes_invalid_origins_and_redirects_never_send_or_print_credentials() {
    let fixture = HumanFixture::new(0);
    let bearer = std::fs::read_to_string(&fixture.credential_a1).unwrap();
    let bearer = bearer.trim();
    let refused = read(
        "http://example.com",
        &fixture.credential_a1,
        "identity",
        &[],
    )
    .await;
    failure(&refused);
    no_secret(&refused, bearer);
    let reached = Arc::new(AtomicUsize::new(0));
    let seen = reached.clone();
    let echoed = bearer.to_owned();
    let router = axum::Router::new()
        .route(
            "/api/v1/human/identity",
            axum::routing::get(move || {
                let echoed = echoed.clone();
                async move {
                    (
                        axum::http::StatusCode::FOUND,
                        [
                            ("location", "/leak"),
                            ("content-type", "application/json"),
                            ("cache-control", "no-store"),
                        ],
                        axum::Json(
                            json!({"error":{"code":echoed,"message":echoed,"retry_action":echoed}}),
                        ),
                    )
                }
            }),
        )
        .route(
            "/leak",
            axum::routing::get(move || {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    "leak"
                }
            }),
        );
    let (origin, server) = serve(router).await;
    let refused = read(&origin, &fixture.credential_a1, "identity", &[]).await;
    failure(&refused);
    no_secret(&refused, bearer);
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    std::fs::set_permissions(
        &fixture.credential_a1,
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    failure(&read(&origin, &fixture.credential_a1, "identity", &[]).await);
    server.abort();
}

#[tokio::test]
async fn exhausted_read_audit_budget_preserves_operator_diagnostic_in_cli() {
    let files = support::private_tempdir();
    let data = files.path().join("audit.sqlite");
    let reader = files.path().join("reader");
    initialized_for_http(&data, "tenant-a");
    let audit = store(&data, "tenant-a");
    provision_local_human_fixture(&audit, "tenant-a", &reader, "Budgeted reader");
    let bearer = secret(&reader);
    let credential = reader.join("credential");
    let mut capacity = audit.capacity_policy().clone();
    capacity.human_principal.events = 2;
    let audit = Arc::new(audit.with_capacity_policy(capacity).unwrap());
    let baseline = audit.head().unwrap();
    let router = gateway_router(GatewayState::new(
        audit.clone(),
        "budget-cli-fixture-runner".into(),
        "budget-cli-fixture-viewer".into(),
        Policy::default(),
        None,
        Redactor::new(vec![]),
    ));
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let counted = router.clone().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                next.run(request).await
            }
        },
    ));
    let (origin, server) = serve(counted).await;
    let selected = context(&origin, &credential).await;
    let args = ["--context", selected.as_str(), "--limit", "1"];
    let admitted = read(&origin, &credential, "resources", &args).await;
    no_secret(&admitted, &bearer);
    let page = json_output(&admitted);
    assert_eq!(page["context_id"], selected);
    assert_eq!(page["coverage"], "authorized_selection");
    assert!(page["read_receipt"]["audit_event_id"].is_string());
    assert_eq!(audit.head().unwrap(), baseline + 2);

    let actual = router
        .oneshot(
            axum::http::Request::get("/api/v1/human/resources?limit=1")
                .header("authorization", format!("Bearer {bearer}"))
                .header("x-aiguard-context", &selected)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(actual.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    let body = axum::body::to_bytes(actual.into_body(), 4096)
        .await
        .unwrap();
    let envelope: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(envelope["error"]["code"], "audit_read_budget_exhausted");
    assert_eq!(envelope["error"]["retry_action"], "contact_operator");

    let refused = read(&origin, &credential, "resources", &args).await;
    no_secret(&refused, &bearer);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    assert_eq!(audit.head().unwrap(), baseline + 2);
    assert!(audit.integrity().unwrap().valid);
    let diagnostic = String::from_utf8_lossy(&refused.stderr);
    assert!(
        diagnostic.contains("HTTP 429, audit_read_budget_exhausted, retry_action=contact_operator"),
        "CLI must preserve the expected public audit-budget diagnostic"
    );
    assert!(diagnostic.contains("preserve the existing audit and contact the operator"));
    assert!(!diagnostic.contains(envelope["error"]["message"].as_str().unwrap()));
    server.abort();
}

#[tokio::test]
async fn migration_error_preserves_public_code_and_local_guidance_without_hostile_body() {
    let fixture = HumanFixture::new(0);
    let bearer = std::fs::read_to_string(&fixture.credential_a1).unwrap();
    let bearer = bearer.trim().to_owned();
    let echoed = bearer.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let router = axum::Router::new().route("/api/v1/human/identity", axum::routing::get(move || {
        let echoed = echoed.clone();
        let observed = observed.clone();
        async move {
            use axum::http::StatusCode;
            let (status, code, action) = match observed.fetch_add(1, Ordering::SeqCst) {
                0 => (StatusCode::SERVICE_UNAVAILABLE, "migration_required", "contact_operator"),
                1 => (StatusCode::SERVICE_UNAVAILABLE, "unsupported_future_code", "contact_operator"),
                2 => (StatusCode::SERVICE_UNAVAILABLE, "audit_read_budget_exhausted", "contact_operator"),
                _ => (StatusCode::TOO_MANY_REQUESTS, "audit_read_budget_exhausted", "retry"),
            };
            (status,[("cache-control","no-store")],axum::Json(json!({"error":{
                "code":code,"retry_action":action, "message":format!("hostile-message-marker {echoed} https://example.invalid/private?bearer={echoed}")
            }})))
        }
    }));
    let (origin, server) = serve(router).await;
    let output = read(&origin, &fixture.credential_a1, "identity", &[]).await;
    failure(&output);
    no_secret(&output, &bearer);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("HTTP 503"));
    assert!(stderr.contains("migration_required"));
    assert!(stderr.contains("contact_operator"));
    assert!(stderr.contains("stop") && stderr.contains("backup"));
    assert!(
        !stderr.contains("hostile-message-marker")
            && !stderr.contains("example.invalid")
            && !stderr.contains("protocol_error")
    );
    for status in [503, 503, 429] {
        let unknown = read(&origin, &fixture.credential_a1, "identity", &[]).await;
        failure(&unknown);
        no_secret(&unknown, &bearer);
        assert!(unknown.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&unknown.stderr);
        assert!(stderr.contains(&format!(
            "HTTP {status}, protocol_error, retry_action=contact_operator"
        )));
        assert!(
            !stderr.contains("unsupported_future_code")
                && !stderr.contains("audit_read_budget_exhausted")
                && !stderr.contains("hostile-message-marker")
                && !stderr.contains("example.invalid")
        );
    }
    assert_eq!(requests.load(Ordering::SeqCst), 4);
    server.abort();
}

#[tokio::test]
async fn public_authorization_version_refuses_numeric_or_noncanonical_hex() {
    let fixture = HumanFixture::new(0);
    let bearer = std::fs::read_to_string(&fixture.credential_a1).unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let router = axum::Router::new().route("/api/v1/human/resources", axum::routing::get(move || {
        let observed = observed.clone();
        async move {
            let version = if observed.fetch_add(1,Ordering::SeqCst) == 0 { "7".to_owned() } else { "A".repeat(64) };
            ([("cache-control","no-store")],axum::Json(json!({
                "version":1,"context_id":"offered-test-context","authorization_version":version,
                "items":[],"next_cursor":null,"has_more":false,"coverage":"authorized_selection",
                "read_receipt":{"request_id":Uuid::new_v4().to_string(),"audit_event_id":Uuid::new_v4().to_string(),"received_at":chrono::Utc::now().to_rfc3339()}
            })))
        }
    }));
    let (origin, server) = serve(router).await;
    for _ in 0..2 {
        let output = read(
            &origin,
            &fixture.credential_a1,
            "resources",
            &["--context", "offered-test-context"],
        )
        .await;
        failure(&output);
        no_secret(&output, bearer.trim());
        assert!(String::from_utf8_lossy(&output.stderr).contains("opaque authorization version"));
    }
    server.abort();
}

#[test]
fn human_gateway_ca_configuration_is_rejected_before_credentials_or_http() {
    let temp = support::private_tempdir();
    let missing_credential = temp.path().join("credential-must-not-be-opened");
    for (label, bytes) in [
        ("invalid", b"not a PEM certificate".to_vec()),
        (
            "key",
            b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n".to_vec(),
        ),
        (
            "unknown-section",
            b"-----BEGIN OPAQUE TEST BLOCK-----\nAA==\n-----END OPAQUE TEST BLOCK-----\n".to_vec(),
        ),
        ("oversized", vec![b' '; 65_537]),
    ] {
        let ca = temp.path().join(label);
        private_file(&ca, &bytes);
        for mode in ["identity", "sso"] {
            let mut cmd = command();
            cmd.env_clear()
                .args([
                    "human",
                    mode,
                    "--gateway",
                    "https://127.0.0.1:9",
                    "--gateway-ca-file",
                ])
                .arg(&ca);
            if mode == "identity" {
                cmd.arg("--credential-file").arg(&missing_credential);
            } else {
                cmd.args(["--browser", "manual"]);
            }
            let rejected = cmd.output().unwrap();
            failure(&rejected);
            let stderr = String::from_utf8_lossy(&rejected.stderr);
            assert!(
                stderr.contains("gateway CA configuration is invalid or unavailable"),
                "invalid CA must fail as configuration, before credentials or HTTP; unknown option is not an accepted refusal"
            );
            assert!(!stderr.contains(ca.to_str().unwrap()));
            assert!(!stderr.contains(missing_credential.to_str().unwrap()));
            assert!(!stderr.contains("BEGIN "));
        }
    }
}

#[test]
fn human_gateway_ca_requires_https_in_both_modes() {
    let temp = support::private_tempdir();
    // No file is needed: an explicit CA on HTTP is an incompatible choice,
    // rejected before either trust or credential paths are opened.
    let ca = temp.path().join("not-opened.pem");
    for mode in ["identity", "sso"] {
        let mut cmd = command();
        cmd.env_clear()
            .args([
                "human",
                mode,
                "--gateway",
                "http://127.0.0.1:9",
                "--gateway-ca-file",
            ])
            .arg(&ca);
        if mode == "identity" {
            cmd.arg("--credential-file")
                .arg(temp.path().join("not-opened-credential"));
        } else {
            cmd.args(["--browser", "manual"]);
        }
        let rejected = cmd.output().unwrap();
        failure(&rejected);
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(stderr.contains("--gateway-ca-file requires an HTTPS gateway origin"));
        assert!(!stderr.contains(ca.to_str().unwrap()));
    }
}
