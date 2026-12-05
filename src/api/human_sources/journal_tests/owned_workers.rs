use super::*;
use crate::human_authority::startup::HumanOwnedStartupBundle;
use sha2::{Digest, Sha256};

const WORKERS: &str = "/api/v1/human/workers?limit=1";
const RECEIPT_KIND: &str = "control.identity.workers.access";

pub(in crate::api::human_sources) fn reserve_workload_fixture_worker(
    store: &Store,
) -> crate::control::WorkerV1 {
    use crate::control::*;
    use crate::model::{CommandSpec, DecisionRequest, Outcome};
    let session_id = uuid::Uuid::new_v4().to_string();
    let request = DecisionRequest {
        request_id: uuid::Uuid::new_v4().to_string(),
        profile: "strict".into(),
        command: CommandSpec {
            argv: vec!["/usr/bin/id".into()],
            cwd: "/workspace".into(),
        },
        project_id: None,
        sandbox_id: None,
        agent_id: None,
        session_id: Some(session_id.clone()),
        correlation_id: None,
        trace_id: None,
        human_approved: false,
        approval_hash: None,
        execution_mode: None,
        provider_resolution: None,
    };
    let policy = Policy::default();
    let decision = crate::policy::evaluate(&policy, &request);
    assert_eq!(decision.outcome, Outcome::Allow);
    let stored = store
        .decision(&request, Some((decision, json!(null))))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.event.decision.as_ref().unwrap().outcome,
        Outcome::Allow
    );
    let admission = SupervisedAdmissionV1 {
        version: 1,
        protocol: SupervisionProtocolV1::BrokerSupervisionV1,
        intent_hash: hex::encode(Sha256::digest(request.request_id.as_bytes())),
        admission: AdmissionV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            receipt: DecisionReceiptV1 {
                version: 1,
                request_id: request.request_id.clone(),
                request_hash: crate::policy::request_hash(&request),
                phase: DecisionPhaseV1::Initial,
                audit_seq: stored.seq,
                audit_hash: stored.hash.clone(),
            },
            launch: LaunchSpecV1 {
                conversation: None,
                version: 1,
                session_id,
                command: request.command.clone(),
                profile: request.profile.clone(),
                runtime_kind: RuntimeKindV1::Docker,
                authority_id: uuid::Uuid::new_v4().to_string(),
                image_ref: "worker:fixture".into(),
                image_id: format!("sha256:{}", "aa".repeat(32)),
                network: NetworkV1::None,
                cpu_millis: 2000,
                memory_bytes: 1_073_741_824,
                pids_limit: 256,
                timeout_seconds: 600,
                security_preset: SecurityPresetV1::FixedSandboxV2,
                restart_policy: RestartPolicyV1::No,
                workspace_manifest_digest: "bb".repeat(32),
                workspace_import_policy_version: 1,
                provider: "generic".into(),
                capture_output: false,
                credential_binding_id: None,
                credential_names: vec![],
                provider_resolution: None,
                egress: None,
            },
            decision_request: request,
        },
    };
    let result = store
        .admit_supervised(
            &admission,
            &policy,
            crate::policy::evaluate(&policy, &admission.admission.decision_request),
            json!(null),
            &QuotaPolicyV1::default(),
        )
        .unwrap();
    assert!(result.accepted);
    assert!(!result.replayed);
    assert!(result.refusal.is_none());
    assert!(result.receipt.audit_seq > stored.seq);
    let worker = result
        .worker
        .expect("actual admission must reserve a worker");
    let persisted = store.worker(&worker.worker_id).unwrap().unwrap();
    assert_eq!(persisted.worker_id, worker.worker_id);
    assert_eq!(persisted.attempt.attempt_id, worker.attempt.attempt_id);
    assert!(persisted.quota_held);
    assert_eq!(persisted.state, WorkerStateV1::Reserved);
    assert!(persisted.attempt.container_id.is_none());
    persisted
}

pub(super) fn provision_reader(
    bundle: &HumanOwnedStartupBundle,
    capability: HumanCapabilityV1,
) -> String {
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap();
    let source = bundle.owner.source_token(descriptor.source_id).unwrap();
    let store = bundle.stores.get(&descriptor.source_id).unwrap();
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: descriptor.installation_id.to_string(),
        account_id: uuid::Uuid::new_v4().to_string(),
    };
    let bearer = generate_local_credential().unwrap();
    let epoch = bundle.owner.try_write_epoch().unwrap();
    store
        .provision_local_human_scoped(
            &epoch,
            &source,
            &LocalHumanProvisionV1 {
                version: 1,
                mutations: [
                    change(IdentityChangeV1::Account {
                        expected_revision: 0,
                        account: HumanAccountV1 {
                            version: 1,
                            principal: principal.clone(),
                            display_name: "Synthetic worker registry reader".into(),
                            revision: 1,
                            active: true,
                        },
                    }),
                    change(IdentityChangeV1::Credential {
                        expected_revision: 0,
                        binding: LocalCredentialV1 {
                            version: 1,
                            credential_id: uuid::Uuid::new_v4().to_string(),
                            principal: principal.clone(),
                            sha256_digest: hex::encode(Sha256::digest(bearer.as_bytes())),
                            revision: 1,
                            active: true,
                            expires_at: None,
                        },
                    }),
                    change(IdentityChangeV1::Membership {
                        expected_revision: 0,
                        membership: MembershipV1 {
                            version: 1,
                            membership_id: uuid::Uuid::new_v4().to_string(),
                            principal,
                            tenant_id: "A".into(),
                            organization_scope: "synthetic-owned-worker-registry".into(),
                            revision: 1,
                            active: true,
                            capabilities: [HumanCapabilityV1::ReadMetadata, capability]
                                .into_iter()
                                .collect(),
                        },
                    }),
                ],
            },
        )
        .unwrap();
    epoch.check().unwrap();
    bearer
}

pub(super) async fn read(
    router: &Router,
    bearer: &str,
    path: &str,
    context: Option<&Value>,
) -> (StatusCode, Value) {
    let mut request =
        axum::http::Request::get(path).header("authorization", format!("Bearer {bearer}"));
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context["id"].as_str().unwrap());
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 262_144)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

pub(super) fn context<'a>(identity: &'a Value, mode: &str) -> &'a Value {
    identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "A" && context["mode"] == mode)
        .expect("the gateway offers the expected fixture context")
}

async fn owned_workers_on(format: u32, worker_count: usize) {
    let mut workers = Vec::new();
    let mut fixture = Store::owned_control_fixture_with_legacy_setup_for_test(format, |legacy| {
        workers.extend((0..worker_count).map(|_| reserve_workload_fixture_worker(legacy)));
    });
    workers.sort_unstable_by(|left, right| left.worker_id.cmp(&right.worker_id));
    let bundle = fixture.take_startup();
    let reader = provision_reader(&bundle, HumanCapabilityV1::ReadWorkerRegistry);
    let other_admin = provision_reader(&bundle, HumanCapabilityV1::ReadBrokerRegistry);
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap();
    assert_eq!(descriptor.required_format, format);
    let source = descriptor.storage_binding.path();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let router = gateway_router(state.clone());
    let (status, identity) = read(&router, &reader, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK);
    let admin = context(&identity, "administration");
    assert_eq!(
        identity["read_profiles"]["worker_registry"],
        "human_worker_registry_owned_v1"
    );
    assert!(
        identity["read_profiles"]
            .get("federation_registry")
            .is_none()
    );
    let operations = admin["operations"].as_array().unwrap();
    let worker_access = operations
        .iter()
        .find(|entry| entry["operation"] == "workers_read")
        .unwrap();
    assert_eq!(worker_access["availability"], "available");
    assert_eq!(worker_access["permission"], "granted");
    assert!(
        !operations
            .iter()
            .any(|entry| entry["operation"] == "federation_read")
    );

    let database = rusqlite::Connection::open_with_flags(
        source,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let last_worker = workers.last().unwrap();
    let query = format!("{WORKERS}&q={}", last_worker.worker_id.to_ascii_uppercase());
    let (status, found) = read(&router, &reader, &query, Some(admin)).await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert_eq!(found["items"][0]["worker_id"], last_worker.worker_id);
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["count_scope"], "page");
    let mut path = WORKERS.to_owned();
    let mut previous_receipt_seq = 0;
    for (index, worker) in workers.iter().enumerate() {
        let (status, body) = read(&router, &reader, &path, Some(admin)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["context_id"], admin["id"]);
        assert_eq!(
            body["authorization_version"],
            admin["authorization_version"]
        );
        let page: HumanWorkerRegistryPageV1 = serde_json::from_value(body).unwrap();
        assert_eq!(page.source, "tenant_worker_broker_registry");
        assert_eq!(page.consistency, "snapshot_per_page");
        assert_eq!(page.runtime_inventory, "unknown");
        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_eq!(item.worker_id, worker.worker_id);
        assert_eq!(item.attempt_id, worker.attempt.attempt_id);
        assert_eq!(item.session_id, worker.launch.session_id);
        assert_eq!(item.session_provenance, "declared");
        assert_eq!(item.state, crate::control::WorkerStateV1::Reserved);
        assert!(item.quota_held && item.last_observation.is_none());

        let receipt = &page.read_receipt;
        let (seq, payload, received_at): (i64, String, String) = database
            .query_row(
                "SELECT seq,payload,received_at FROM events WHERE kind=?1 AND id=?2",
                rusqlite::params![RECEIPT_KIND, receipt.audit_event_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let audited: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(audited["data"]["principal"], identity["principal"]);
        assert_eq!(audited["data"]["mode"], "administration");
        assert_eq!(audited["data"]["request_id"], receipt.request_id);
        assert_eq!(audited["data"]["result_count"], 1);
        assert_eq!(received_at, receipt.received_at);
        assert!(seq > previous_receipt_seq, "each page has its own receipt");
        previous_receipt_seq = seq;

        assert_eq!(page.has_more, index + 1 < workers.len());
        if page.has_more {
            path = format!("{WORKERS}&cursor={}", page.next_cursor.as_deref().unwrap());
        } else {
            assert!(page.next_cursor.is_none());
        }
    }

    let (status, other_identity) =
        read(&router, &other_admin, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK);
    for (bearer, selected) in [
        (&reader, context(&identity, "personal")),
        (&other_admin, context(&other_identity, "administration")),
    ] {
        let (status, denied) = read(&router, bearer, WORKERS, Some(selected)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(denied["error"]["code"], "permission_denied");
        assert!(denied.get("items").is_none());
        assert!(denied.get("read_receipt").is_none());
    }
    let count: i64 = database
        .query_row(
            "SELECT count(*) FROM events WHERE kind=?1",
            [RECEIPT_KIND],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count,
        i64::try_from(worker_count + 1).unwrap(),
        "refused reads must not append a receipt"
    );
    worker_credential_revoked_after_read_refuses_publication(
        &state,
        router,
        &database,
        reader,
        admin.clone(),
        previous_receipt_seq,
    )
    .await;
}

async fn worker_credential_revoked_after_read_refuses_publication(
    state: &GatewayState,
    router: Router,
    database: &rusqlite::Connection,
    bearer: String,
    context: Value,
    previous_receipt_seq: i64,
) {
    // Both waits include real authentication and source validation. The
    // durable receipt and the publication hook establish the ordering.
    const REQUEST_WATCHDOG: Duration = Duration::from_secs(60);
    let digest: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
    let (reached, release) = human::install_registry_publication_pause(state);
    let mut pending =
        tokio::spawn(async move { read(&router, &bearer, WORKERS, Some(&context)).await });
    let committed = tokio::task::spawn_blocking(move || reached.recv_timeout(REQUEST_WATCHDOG));
    tokio::select! {
        signal = committed => signal.expect("publication watcher panicked")
            .expect("worker read did not reach its post-commit publication hook"),
        response = &mut pending => {
            let (status, body) = response.expect("worker request panicked before publication");
            let code = body["error"]["code"].as_str().unwrap_or("no error code");
            panic!("worker read returned {status} ({code}) before its publication hook");
        }
    }
    let (audit_id, payload): (String, String) = database
        .query_row(
            "SELECT id,payload FROM events WHERE kind=?1 AND seq>?2",
            rusqlite::params![RECEIPT_KIND, previous_receipt_seq],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("the registry barrier follows a durable receipt");
    let audited: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(audited["data"]["result_count"], 1);

    let owned = state.owned_human.as_ref().unwrap();
    let index = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == "A")
        .unwrap();
    let source = &owned.sources[index];
    let store = state.tenants[index].store.sqlite().unwrap();
    let epoch = owned.owner.try_write_epoch().unwrap();
    let access = HumanSourceAccess::write(&epoch, source).unwrap();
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
            source,
            &change(IdentityChangeV1::Credential {
                expected_revision,
                binding,
            }),
        )
        .unwrap();
    drop(epoch);
    drop(release);

    let (status, body) = tokio::time::timeout(REQUEST_WATCHDOG, pending)
        .await
        .expect("worker read did not finish after releasing the publication hook")
        .expect("worker request panicked after publication was released");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "identity_unavailable");
    assert_eq!(body["error"]["retry_action"], "contact_operator");
    assert!(body.get("items").is_none());
    assert!(body.get("read_receipt").is_none());
    assert!(body.get("next_cursor").is_none());
    let retained: String = database
        .query_row(
            "SELECT payload FROM events WHERE id=?1",
            [&audit_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, payload, "the committed read stays in the audit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_workers_format15_returns_registered_metadata_and_durable_receipt() {
    owned_workers_on(15, 2).await;
}
