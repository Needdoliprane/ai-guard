//! Owned provider-activity batches against a real tenant Store 15, its owned
//! broker authentication and, for the broker half, the real collector, spool,
//! forwarder and owned sink over loopback HTTP.
//!
//! Temporary fixture: the workers are admitted on the legacy Store before the
//! owned migration (`owned_control_fixture_with_legacy_setup_for_test`),
//! because no native path reserves a worker on a fresh Store yet. Port these
//! tests to the native broker fixture once the execution profile reserves one.
//! The HTTP handler below stands in for the execution gate of the
//! `ProviderActivity` member: it authenticates the bearer in the Store, then
//! calls the same Store entry. Runtime facts are synthetic; no engine,
//! provider or external network is used.
use super::*;
use crate::{
    audit::{HumanEventFilterV1, OwnedBrokerBindingStepV1},
    broker_registry::{BrokerAuthorityV1, BrokerGrantMutationV1, BrokerRuntimeKindV1},
    control::*,
    control_fs::{Directory, absolute_path},
    human_authority::{HumanAuthorityFailure, startup::HumanOwnedStartupBundle},
    identity::{
        ContextModeV1, HumanCapabilityV1, HumanReadViewV1, IdentityChangeV1, IdentityMutationV1,
        LegacyControlRoleV1, PrincipalRefV1, ResourceGrantV1, ResourceKindV1, ResourceRefV1,
    },
    model::{CommandSpec, DecisionRequest},
    policy::{self, Policy},
    provider_activity::{
        ActivityChannel, ActivityClient, ActivityCollector, ActivityContext, ActivityLimits,
        ActivitySpool, OwnedActivitySink, forward,
        wire::{OwnedProviderActivityEventV1, OwnedProviderActivityRequestV1},
    },
    redaction::Redactor,
    relay::RelayEndpointV1,
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Duration};
use uuid::Uuid;

#[path = "../../../tests/support/relay_admission_fixture.rs"]
#[allow(dead_code)]
mod relay_fixture;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const BROKER_A: &str = "synthetic-owned-activity-broker-a-bearer-00000000000";
const BROKER_B: &str = "synthetic-owned-activity-broker-b-bearer-00000000000";
const AUTHORITY_A: &str = "6f1d3c52-8a8e-4a63-9a2b-2f0d5e0c7a41";
const AUTHORITY_B: &str = "0b7c41a2-5d3e-4f60-8c19-7e2a9d4b6c13";
const PROJECT: &str = "fixture-project";
const SANDBOX: &str = "fixture-sandbox";
const AGENT: &str = "fixture-agent";
const CLAUDE_STREAM: &str =
    include_str!("../../../tests/adapters_fixtures/claude-code.stream.jsonl");
const CLAUDE_HOOKS: &str = include_str!("../../../tests/adapters_fixtures/claude-code.hooks.jsonl");
const CODEX_EXEC: &str = include_str!("../../../tests/adapters_fixtures/codex.exec.jsonl");

/// Repeat one setup step only when its two-second owner epoch expired on a
/// loaded host; the operation under test is never repeated.
fn fresh<T>(mut step: impl FnMut() -> anyhow::Result<T>) -> T {
    let mut last = None;
    for _ in 0..5 {
        match step() {
            Ok(value) => return value,
            Err(error)
                if error.downcast_ref::<HumanAuthorityFailure>()
                    == Some(&HumanAuthorityFailure::EpochExpired) =>
            {
                last = Some(error);
            }
            Err(error) => panic!("{error:#}"),
        }
    }
    panic!("{:#}", last.unwrap())
}

/// A real decision and admission whose request names the fixture project,
/// sandbox and agent, under a chosen execution authority.
fn admission(store: &Store, authority: &str) -> AdmissionV1 {
    let mut admission = relay_fixture::decision_admission(store);
    let mut request = admission.decision_request.clone();
    request.request_id = Uuid::new_v4().to_string();
    request.project_id = Some(PROJECT.into());
    request.sandbox_id = Some(SANDBOX.into());
    request.agent_id = Some(AGENT.into());
    let policy = Policy::default();
    let stored = store
        .decision(
            &request,
            Some((policy::evaluate(&policy, &request), json!(null))),
        )
        .unwrap()
        .unwrap();
    admission.receipt = DecisionReceiptV1 {
        version: 1,
        request_id: request.request_id.clone(),
        request_hash: policy::request_hash(&request),
        phase: DecisionPhaseV1::Initial,
        audit_seq: stored.seq,
        audit_hash: stored.hash,
    };
    admission.launch.session_id = request.session_id.clone().unwrap();
    admission.launch.authority_id = authority.into();
    admission.decision_request = request;
    admission
}

struct Owned {
    bundle: HumanOwnedStartupBundle,
    a: Uuid,
    b: Uuid,
    claude: WorkerV1,
    codex: WorkerV1,
    foreign: WorkerV1,
    broker_a: String,
}

fn source_id(bundle: &HumanOwnedStartupBundle, tenant: &str) -> Uuid {
    bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some(tenant))
        .unwrap()
        .source_id
}

fn grant(authority: &str) -> BrokerGrantMutationV1 {
    BrokerGrantMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        broker_id: Uuid::new_v4().to_string(),
        expected_revision: None,
        credential_id: Uuid::new_v4().to_string(),
        incarnation_id: Uuid::new_v4().to_string(),
        authorities: vec![BrokerAuthorityV1 {
            authority_id: authority.into(),
            runtime_kind: BrokerRuntimeKindV1::Docker,
        }],
        lease_seconds: 300,
        not_after: "2100-01-01T00:00:00.000Z".into(),
    }
}

fn enroll(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    grant: &BrokerGrantMutationV1,
    bearer: &str,
) {
    let token = bundle.owner.source_token(source).unwrap();
    let store = bundle.stores.get(&source).unwrap();
    let binding = WorkloadBindingIssueV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        credential_id: grant.credential_id.clone(),
        expected_revision: 0,
        subject: WorkloadSubjectV1::Broker {
            broker_id: grant.broker_id.clone(),
            incarnation_id: grant.incarnation_id.clone(),
        },
        sha256_digest: hex::encode(Sha256::digest(bearer.as_bytes())),
        expires_at: grant.not_after.clone(),
    };
    fresh(|| {
        let epoch = bundle.owner.try_write_epoch()?;
        store.owned_broker_grant(&epoch, &token, grant).map(|_| ())
    });
    fresh(|| {
        let epoch = bundle.owner.try_write_epoch()?;
        store
            .owned_broker_binding_issue(&epoch, &token, OwnedBrokerBindingStepV1::Issue, &binding)
            .map(|_| ())
    });
}

/// Tenant A: a Claude and a Codex worker under broker A's authority, and a
/// worker under another authority. Tenant B: broker B, no worker. The
/// fixture's review owner may read the Claude session's metadata.
fn owned() -> (Box<dyn Send>, Arc<Owned>) {
    let mut seeded = None;
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(15, |legacy| {
        let claude = relay_fixture::running_from(legacy, admission(legacy, AUTHORITY_A));
        let codex = relay_fixture::running_from(legacy, admission(legacy, AUTHORITY_A));
        let foreign = relay_fixture::running_now(legacy);
        seeded = Some((claude, codex, foreign));
    });
    let (claude, codex, foreign) = seeded.unwrap();
    let (bundle, _, _) = files.take_startup();
    let (a, b) = (source_id(&bundle, "A"), source_id(&bundle, "B"));
    let grant_a = grant(AUTHORITY_A);
    enroll(&bundle, a, &grant_a, BROKER_A);
    enroll(&bundle, b, &grant(AUTHORITY_B), BROKER_B);
    let token = bundle.owner.source_token(a).unwrap();
    let store = bundle.stores.get(&a).unwrap();
    let principal = crate::control::review_binding::tests::provision().policy;
    let identity = |change| {
        let mutation = IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor: PrincipalRefV1::LegacyControl {
                credential_id: "synthetic-provider-activity-setup".into(),
                role: LegacyControlRoleV1::Runner,
            },
            change,
        };
        fresh(|| {
            let epoch = bundle.owner.try_write_epoch()?;
            store
                .mutate_identity_scoped(&epoch, &token, &mutation)
                .map(|_| ())
        });
    };
    identity(IdentityChangeV1::ResourceGrant {
        expected_revision: 0,
        grant: ResourceGrantV1 {
            version: 1,
            tenant_id: "A".into(),
            organization_scope: principal.organization_scope.clone(),
            resource: ResourceRefV1 {
                kind: ResourceKindV1::Session,
                resource_id: claude.launch.session_id.clone(),
            },
            owner: principal.owner.clone(),
            revision: 1,
            active: true,
            shares: Vec::new(),
        },
    });
    let mut membership = fresh(|| {
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        Ok(store
            .modern_human_profile(&access, &principal.owner, &Redactor::new(vec![]))?
            .memberships
            .remove(0))
    });
    let previous = membership.revision;
    membership.revision += 1;
    membership
        .capabilities
        .insert(HumanCapabilityV1::ReadMetadata);
    identity(IdentityChangeV1::Membership {
        expected_revision: previous,
        membership,
    });
    let owned = Owned {
        bundle,
        a,
        b,
        claude,
        codex,
        foreign,
        broker_a: grant_a.broker_id,
    };
    (Box::new(files), Arc::new(owned))
}

impl Owned {
    fn store(&self, source: Uuid) -> &Store {
        self.bundle.stores.get(&source).unwrap()
    }

    /// One owned operation of the broker holding `bearer` in `source`, as the
    /// execution gate runs it: bearer authentication in the retained source
    /// inside the discovery window, then the Store entry.
    fn post(
        &self,
        source: Uuid,
        bearer: &str,
        worker_id: &str,
        request: &OwnedProviderActivityRequestV1,
    ) -> OwnedChecked<OwnedProviderActivityResultV1> {
        let token = self.bundle.owner.source_token(source).unwrap();
        let store = self.store(source);
        let epoch = self
            .bundle
            .owner
            .try_read_epoch()
            .map_err(|_| Code::SupervisionUnavailable)?;
        let access =
            HumanSourceAccess::read(&epoch, &token).map_err(|_| Code::SupervisionUnavailable)?;
        let facts = OwnedRetainedSourceFacts::from_token(&token)?;
        let generation = store
            .modern_discovery_generation(&access)
            .map_err(|error| store.owned_failure_code(&error))?;
        let window = OwnedBrokerWindow::new(generation, bearer);
        let broker = store.owned_window_authenticate(&access, &window, &facts)?;
        store.owned_provider_activity(&access, &window, &facts, &broker, worker_id, request)
    }
}

/// Count, head and byte total of one tenant's events, read independently.
fn snapshot(store: &Store) -> (i64, String, i64) {
    store
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*),COALESCE((SELECT hash FROM events ORDER BY seq DESC LIMIT 1),''),COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

fn stored(store: &Store, id: &str) -> Option<Event> {
    store
        .db
        .lock()
        .unwrap()
        .query_row("SELECT payload FROM events WHERE id=?1", [id], |row| {
            row.get::<_, String>(0)
        })
        .ok()
        .map(|payload| serde_json::from_str(&payload).unwrap())
}

fn session(worker: &WorkerV1) -> Uuid {
    Uuid::parse_str(&worker.launch.session_id).unwrap()
}

/// An event shaped as the collector stamps it for this worker and position.
fn event(worker: &WorkerV1, seq: u64, kind: &str, text: &str) -> OwnedProviderActivityEventV1 {
    let mut event = Event::new(kind);
    event.id = crate::provider_activity::spool::event_id(session(worker), seq);
    event.source = "claude-adapter".into();
    event.provenance = "declared".into();
    event.coverage = "native".into();
    event.session_id = Some(worker.launch.session_id.clone());
    event.project_id = Some(PROJECT.into());
    event.sandbox_id = Some(SANDBOX.into());
    event.agent_id = Some(AGENT.into());
    event.data = json!({"text":text,"activity":{
        "version":1,"channel":"stdout","record_seq":seq,"client":"claude-code",
        "interactive":false,"client_version_label":null,
        "worker_id":worker.worker_id,"attempt_id":worker.attempt.attempt_id,
        "received_at":"2026-11-29T12:00:00.000Z"
    }});
    OwnedProviderActivityEventV1 { seq, event }
}

fn batch(
    worker: &WorkerV1,
    events: Vec<OwnedProviderActivityEventV1>,
) -> OwnedProviderActivityRequestV1 {
    OwnedProviderActivityRequestV1 {
        version: 1,
        attempt_id: worker.attempt.attempt_id.clone(),
        events,
    }
}

/// The owned human metadata page of the fixture owner in tenant A, through
/// the same checked Store reads as `GET /api/v1/human/events`.
fn human_metadata(owned: &Owned) -> Vec<(String, String, String, String)> {
    let token = owned.bundle.owner.source_token(owned.a).unwrap();
    let store = owned.store(owned.a);
    let principal = crate::control::review_binding::tests::provision()
        .policy
        .owner;
    let member = fresh(|| {
        let epoch = owned.bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let profile = store.modern_human_profile(&access, &principal, &Redactor::new(vec![]))?;
        Ok(profile.memberships[0].clone())
    });
    let scope = fresh(|| {
        let epoch = owned.bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        store.modern_authorize_human_context(
            &access,
            &principal,
            &member.membership_id,
            member.revision,
            ContextModeV1::Personal,
        )
    });
    let filter = HumanEventFilterV1 {
        view: HumanReadViewV1::Metadata,
        resource: None,
        event_id: None,
        export: false,
        stream: false,
    };
    fresh(|| {
        let epoch = owned.bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let poll = store.modern_human_events(
            &access,
            &scope,
            &filter,
            0,
            None,
            100,
            &Redactor::new(vec![]),
        )?;
        Ok(poll
            .page
            .map(|page| page.items)
            .unwrap_or_default()
            .into_iter()
            .map(|item| {
                let metadata = item.metadata;
                (
                    metadata.id,
                    metadata.kind,
                    metadata.source,
                    metadata.provenance,
                )
            })
            .collect())
    })
}

#[test]
fn an_accepted_batch_is_durable_attributed_listed_and_replayed_exactly() {
    let (_files, owned) = owned();
    let worker = &owned.claude;
    let request = batch(
        worker,
        vec![
            event(worker, 1, "message.declared", "visible assistant text"),
            event(worker, 2, "tool.requested", "declared tool call"),
        ],
    );
    let (a, b) = (owned.store(owned.a), owned.store(owned.b));
    let before = snapshot(a);
    let other = snapshot(b);

    let result = owned
        .post(owned.a, BROKER_A, &worker.worker_id, &request)
        .unwrap();
    assert!(result.acknowledges(&worker.worker_id, &request));
    assert_eq!(result.session_id, worker.launch.session_id);
    assert_eq!(result.broker_id, owned.broker_a);
    let after = snapshot(a);
    assert_eq!(
        after.0,
        before.0 + 2,
        "both events are durable before the result"
    );
    for (row, entry) in result.stored.iter().zip(&request.events) {
        let durable = stored(a, &row.id).expect("acknowledged event is durable");
        assert_eq!(
            (
                durable.kind.as_str(),
                durable.source.as_str(),
                durable.provenance.as_str()
            ),
            (entry.event.kind.as_str(), "claude-adapter", "declared")
        );
        assert_eq!(durable.session_id, entry.event.session_id);
        assert_eq!(durable.data["delivery"]["broker_id"], json!(owned.broker_a));
    }
    assert_eq!(snapshot(b), other, "tenant B is untouched");

    // The authorized journal of tenant A lists the batch with its provenance.
    let listed = human_metadata(&owned);
    for entry in &request.events {
        let item = listed
            .iter()
            .find(|item| item.0 == entry.event.id)
            .expect("the stored event is in the authorized journal");
        assert_eq!(
            (item.1.as_str(), item.2.as_str(), item.3.as_str()),
            (entry.event.kind.as_str(), "claude-adapter", "declared")
        );
    }

    // An exact replay returns the same rows and appends nothing.
    let current = snapshot(a);
    let replay = owned
        .post(owned.a, BROKER_A, &worker.worker_id, &request)
        .unwrap();
    assert_eq!(replay.stored, result.stored);
    assert_eq!(snapshot(a), current);

    // A different payload under a stored position conflicts and rolls back
    // the whole batch, including its new event.
    let mut divergent = event(worker, 2, "tool.requested", "altered after acknowledgement");
    divergent.event.timestamp = request.events[1].event.timestamp.clone();
    let mut conflict = batch(
        worker,
        vec![event(worker, 3, "message.declared", "never stored")],
    );
    conflict.events.insert(0, divergent);
    conflict.events.sort_by_key(|entry| entry.seq);
    assert_eq!(
        owned.post(owned.a, BROKER_A, &worker.worker_id, &conflict),
        Err(Code::OperationConflict)
    );
    assert_eq!(snapshot(a), current);
    assert!(stored(a, &conflict.events[1].event.id).is_none());
}

#[test]
fn every_refusal_precedes_any_write_and_names_no_other_scope() {
    let (_files, owned) = owned();
    let (claude, foreign) = (&owned.claude, &owned.foreign);
    let (a, b) = (owned.store(owned.a), owned.store(owned.b));
    let before = (snapshot(a), snapshot(b));
    let post = |source, bearer, worker: &WorkerV1, request: &OwnedProviderActivityRequestV1| {
        owned.post(source, bearer, &worker.worker_id, request)
    };

    // A worker of the same tenant under an authority outside the grant.
    let mut other_authority = batch(foreign, vec![event(foreign, 1, "message.declared", "x")]);
    other_authority.events[0].event.project_id = None;
    other_authority.events[0].event.sandbox_id = None;
    other_authority.events[0].event.agent_id = None;
    assert_eq!(
        post(owned.a, BROKER_A, foreign, &other_authority),
        Err(Code::Forbidden)
    );
    // The broker's worker with another attempt.
    let mut other_attempt = batch(claude, vec![event(claude, 1, "message.declared", "x")]);
    other_attempt.attempt_id = foreign.attempt.attempt_id.clone();
    other_attempt.events[0].event.data["activity"]["attempt_id"] =
        json!(foreign.attempt.attempt_id);
    assert_eq!(
        post(owned.a, BROKER_A, claude, &other_attempt),
        Err(Code::Forbidden)
    );
    // The session comes from the admission, never from the body.
    let mut other_session = batch(claude, vec![event(claude, 1, "message.declared", "x")]);
    other_session.events[0].event.session_id = Some(foreign.launch.session_id.clone());
    assert_eq!(
        post(owned.a, BROKER_A, claude, &other_session),
        Err(Code::Forbidden)
    );
    // Correlation fields come from the admitted decision.
    let mut other_sandbox = batch(claude, vec![event(claude, 1, "message.declared", "x")]);
    other_sandbox.events[0].event.sandbox_id = Some("another-sandbox".into());
    assert_eq!(
        post(owned.a, BROKER_A, claude, &other_sandbox),
        Err(Code::Forbidden)
    );
    // Ids are the spool identities of the admitted session and position: a
    // broker cannot pre-claim another session's ids, nor shift a position.
    let mut preclaim = batch(claude, vec![event(claude, 1, "message.declared", "x")]);
    preclaim.events[0].event.id = crate::provider_activity::spool::event_id(session(foreign), 1);
    assert_eq!(
        post(owned.a, BROKER_A, claude, &preclaim),
        Err(Code::InvalidRequest)
    );
    let mut shifted = batch(claude, vec![event(claude, 1, "message.declared", "x")]);
    shifted.events[0].seq = 5;
    assert_eq!(
        post(owned.a, BROKER_A, claude, &shifted),
        Err(Code::InvalidRequest)
    );
    // A provider record never becomes an observation.
    let mut promoted = batch(claude, vec![event(claude, 1, "message.declared", "x")]);
    promoted.events[0].event.provenance = "observed".into();
    assert_eq!(
        post(owned.a, BROKER_A, claude, &promoted),
        Err(Code::InvalidRequest)
    );
    // The tenant comes from the credential: broker B cannot reach A's worker.
    let valid = batch(claude, vec![event(claude, 1, "message.declared", "x")]);
    assert_eq!(
        post(owned.b, BROKER_B, claude, &valid),
        Err(Code::Forbidden)
    );
    // An unknown bearer authenticates nowhere.
    assert_eq!(
        post(
            owned.a,
            "synthetic-unknown-provider-activity-bearer-0000000",
            claude,
            &valid
        ),
        Err(Code::AuthenticationRequired)
    );
    assert_eq!((snapshot(a), snapshot(b)), before);
}

#[test]
fn a_latched_audit_refuses_the_batch_without_any_write() {
    let (_files, owned) = owned();
    let worker = &owned.claude;
    let a = owned.store(owned.a);
    let before = snapshot(a);
    a.latch_integrity_failure_for_test();
    let request = batch(worker, vec![event(worker, 1, "message.declared", "x")]);
    assert_eq!(
        owned.post(owned.a, BROKER_A, &worker.worker_id, &request),
        Err(Code::AuditUnavailable)
    );
    assert_eq!(snapshot(a), before);
}

/// Stand-in for the execution gate: bearer, route worker, closed refusal.
async fn gate(
    axum::extract::State(owned): axum::extract::State<Arc<Owned>>,
    axum::extract::Path(worker): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned();
    let outcome = tokio::task::spawn_blocking(move || {
        let request: OwnedProviderActivityRequestV1 =
            serde_json::from_slice(&body).map_err(|_| Code::InvalidRequest)?;
        owned.post(owned.a, &bearer, &worker, &request)
    })
    .await
    .unwrap_or(Err(Code::SupervisionUnavailable));
    match outcome {
        Ok(result) => axum::Json(result).into_response(),
        Err(code) => (
            axum::http::StatusCode::from_u16(code.status()).unwrap(),
            axum::Json(code.body()),
        )
            .into_response(),
    }
}

/// The collector of one supervised execution. `admitted` says whether its
/// decision named the fixture project, sandbox and agent.
fn collector(
    root: &Directory,
    worker: &WorkerV1,
    client: ActivityClient,
    admitted: bool,
) -> ActivityCollector {
    let (spool, _) = ActivitySpool::open_or_create(root, session(worker)).unwrap();
    let field = |value: &str| admitted.then(|| value.to_owned());
    ActivityCollector::new(
        spool,
        ActivityContext {
            session: session(worker),
            session_id: Some(worker.launch.session_id.clone()),
            project_id: field(PROJECT),
            sandbox_id: field(SANDBOX),
            agent_id: field(AGENT),
            correlation_id: None,
            trace_id: None,
            worker_id: Some(worker.worker_id.clone()),
            attempt_id: Some(worker.attempt.attempt_id.clone()),
            client,
            interactive: false,
            client_version_label: None,
        },
        Redactor::new(vec![]),
        ActivityLimits::default(),
    )
    .unwrap()
}

async fn drain(
    collector: &ActivityCollector,
    sink: &OwnedActivitySink,
    budget: Duration,
) -> crate::provider_activity::ForwardOutcome {
    let (_stop, stopped) = tokio::sync::watch::channel(true);
    forward(collector.clone(), sink, stopped, budget).await
}

/// The broker half over loopback HTTP: real collectors for a Claude stream
/// with hooks and a Codex stream, durable spools, forwarder and owned sink.
/// Delivered events are durable with their provenance; a deterministic
/// refusal and an unavailable audit both stop the run without advancing the
/// marker, and reopening the spool finds every unacknowledged event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owned_sink_drains_only_acknowledged_batches_and_reports_blocked_ones() {
    let (_files, owned) = owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route(
            "/api/v1/owned/brokers/workers/{id}/provider-activity",
            axum::routing::post(gate),
        )
        .with_state(Arc::clone(&owned));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let root = Directory::open_existing(&absolute_path(temporary.path()).unwrap()).unwrap();
    let sink = |worker: &WorkerV1| {
        OwnedActivitySink::new(
            &origin,
            BROKER_A,
            &crate::tls::ClientTrust::default(),
            &worker.worker_id,
            &worker.attempt.attempt_id,
        )
        .unwrap()
    };
    let a = owned.store(owned.a);

    // Claude: stream records and hooks; Codex: exec stream.
    let claude = collector(&root, &owned.claude, ActivityClient::ClaudeCode, true);
    claude.channel_state(ActivityChannel::Stdout, "opened", None);
    for line in CLAUDE_STREAM.lines() {
        claude.stdout_line(line.as_bytes());
    }
    for line in CLAUDE_HOOKS.lines().take(4) {
        claude.hook(line, false);
    }
    let codex = collector(&root, &owned.codex, ActivityClient::Codex, true);
    codex.channel_state(ActivityChannel::Stdout, "opened", None);
    for line in CODEX_EXEC.lines() {
        codex.stdout_line(line.as_bytes());
    }
    // Harness budget for a loaded host; the product bounds are unchanged.
    for (collector, worker) in [(&claude, &owned.claude), (&codex, &owned.codex)] {
        let spooled: Vec<Event> = collector
            .pending(usize::MAX, usize::MAX)
            .into_iter()
            .map(|entry| entry.event)
            .collect();
        assert!(spooled.len() > 2, "the fixture yields provider records");
        let outcome = drain(collector, &sink(worker), Duration::from_secs(60)).await;
        assert_eq!(
            (outcome.undelivered, outcome.blocked),
            (Some(0), None),
            "{:?}",
            outcome.last_error
        );
        for event in &spooled {
            let durable = stored(a, &event.id).expect("delivered event is durable");
            assert_eq!(durable.provenance, event.provenance);
            assert_eq!(durable.session_id, event.session_id);
        }
    }

    // A deterministic refusal by the control plane: a worker outside the
    // broker's grant. The run stops after one report instead of retrying.
    let foreign = collector(&root, &owned.foreign, ActivityClient::ClaudeCode, false);
    foreign.channel_state(ActivityChannel::Stdout, "opened", None);
    let durable = snapshot(a);
    let refused = tokio::time::timeout(
        Duration::from_secs(120),
        drain(&foreign, &sink(&owned.foreign), Duration::from_secs(600)),
    )
    .await
    .expect("a forbidden batch ends the run without waiting for the drain");
    assert_eq!(refused.blocked, Some("stop"));
    assert_eq!(refused.undelivered, Some(1));
    assert_eq!(snapshot(a), durable);

    // A deterministic local refusal: the Claude spool posted as the Codex
    // attempt never leaves the broker.
    let delivered = claude.summary().unwrap().delivered_events;
    claude.channel_state(ActivityChannel::Stdout, "closed", Some("fixture end"));
    let blocked = drain(&claude, &sink(&owned.codex), Duration::from_secs(60)).await;
    assert_eq!(blocked.blocked, Some("local_contract"));
    assert_eq!(blocked.undelivered, Some(1));
    assert_eq!(snapshot(a), durable);

    // An unavailable audit waits for the operator: blocked, nothing stored.
    a.latch_integrity_failure_for_test();
    let unavailable = drain(&claude, &sink(&owned.claude), Duration::from_secs(60)).await;
    assert_eq!(unavailable.blocked, Some("wait_for_operator"));
    assert_eq!(unavailable.undelivered, Some(1));
    assert_eq!(claude.summary().unwrap().delivered_events, delivered);
    assert_eq!(snapshot(a), durable);
    drop(claude);
    let (spool, _) = ActivitySpool::reopen(&root, session(&owned.claude)).unwrap();
    assert_eq!(spool.delivered_through(), delivered);
    assert_eq!(spool.len(), delivered + 1);
    server.abort();
}
