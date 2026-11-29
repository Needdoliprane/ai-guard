//! Owned provider-activity batches against a real tenant Store 15, its owned
//! broker authentication and, for the broker half, the real collector, spool,
//! forwarder and owned sink over loopback HTTP.
//!
//! Removal debt, tracked in the register: the workers are admitted on the
//! legacy Store before the owned migration
//! (`owned_control_fixture_with_legacy_setup_for_test`), because no native
//! path reserves a worker on a fresh Store yet. These tests move to the native
//! broker fixture once the execution profile reserves one.
//! The HTTP handler below stands in for the execution gate of the
//! `ProviderActivity` member: it authenticates the bearer in the Store, then
//! calls the same Store entry. Runtime facts are synthetic; no engine,
//! provider or external network is used.
use super::*;
use crate::{
    audit::{HumanEventFilterV1, OwnedBrokerBindingStepV1, egress::EgressStoreFailure},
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
        ActivitySpool, forward,
        owned_sink::OwnedActivitySink,
        wire::{OwnedProviderActivityEventV1, OwnedProviderActivityRequestV1},
    },
    redaction::Redactor,
    relay::RelayEndpointV1,
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use anyhow::Context as _;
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
const BROKER_A2: &str = "synthetic-owned-activity-broker-a2-bearer-0000000000";
const BROKER_B: &str = "synthetic-owned-activity-broker-b-bearer-00000000000";
const BROKER_C: &str = "synthetic-owned-activity-broker-c-bearer-00000000000";
const AUTHORITY_A: &str = "6f1d3c52-8a8e-4a63-9a2b-2f0d5e0c7a41";
const AUTHORITY_B: &str = "0b7c41a2-5d3e-4f60-8c19-7e2a9d4b6c13";
const AUTHORITY_C: &str = "3a9e0d71-24c5-4b8f-9d06-51e7c2a8f4b2";
const AUTHORITY_D: &str = "8c2f5b19-6e73-4d0a-b1c4-0a9d7e3f2b65";
/// A value of the Store dictionary of the fixture (its review credentials).
const DICTIONARY_SECRET: &str = "synthetic-A-viewer";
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
    /// Admitted under broker A's authority, never started.
    reserved: WorkerV1,
    /// Admitted under broker A's authority, then cancelled before any start.
    cancelled: WorkerV1,
    /// Started under broker A's authority, exited and cleaned up.
    terminal: WorkerV1,
    grant_a: BrokerGrantMutationV1,
}

/// A reservation admitted with a quota above the default three active
/// workers, which the fixture's running workers already use.
fn admit_reserved(legacy: &Store, authority: &str) -> WorkerV1 {
    let request = relay_fixture::supervised_request(admission(legacy, authority));
    let policy = Policy::default();
    let quota = QuotaPolicyV1 {
        max_active_workers: 4,
        max_cpu_millis: 8_000,
        max_memory_bytes: 4 * 1024 * 1024 * 1024,
        ..QuotaPolicyV1::default()
    };
    legacy
        .admit_supervised(
            &request,
            &policy,
            policy::evaluate(&policy, &request.admission.decision_request),
            json!(null),
            &quota,
        )
        .unwrap()
        .worker
        .expect("the fourth reservation is admitted")
}

/// A started worker observed exited, then cleaned up: the state in which
/// the broker's terminal replay delivers retained activity.
fn exited_and_cleaned(legacy: &Store, worker: WorkerV1) -> WorkerV1 {
    let mut observation = worker.last_observation.clone().unwrap();
    let now = chrono::Utc::now();
    observation.observed_at = now.to_rfc3339();
    observation.status = RuntimeStatusV1::Exited;
    observation.running = Some(false);
    observation.finished_at = Some(now.to_rfc3339());
    observation.exit_code = Some(0);
    let exited = legacy
        .mutate_worker(&relay_fixture::mutation(
            &worker,
            WorkerTransitionV1::Observe { observation },
        ))
        .unwrap()
        .worker;
    assert_eq!(exited.state, WorkerStateV1::Terminal);
    legacy
        .mutate_worker(&relay_fixture::mutation(
            &exited,
            WorkerTransitionV1::CleanupResult {
                removed: true,
                error: None,
            },
        ))
        .unwrap()
        .worker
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

/// The owned maintenance grant and a digest-only binding of its credential.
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

/// Tenant A: a Claude and a Codex worker under broker A's authority, one
/// admitted there but never started, a worker under another authority and a
/// second broker C. Tenant B: broker B, no worker. The fixture's review owner
/// may read the Claude session's metadata.
fn owned() -> (Box<dyn Send>, Arc<Owned>) {
    let mut seeded = None;
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(15, |legacy| {
        let claude = relay_fixture::running_from(legacy, admission(legacy, AUTHORITY_A));
        let codex = relay_fixture::running_from(legacy, admission(legacy, AUTHORITY_A));
        // The terminal observation releases its quota before the next start.
        let started = relay_fixture::running_from(legacy, admission(legacy, AUTHORITY_A));
        let terminal = exited_and_cleaned(legacy, started);
        let foreign = relay_fixture::running_now(legacy);
        let pending = admit_reserved(legacy, AUTHORITY_A);
        let cancelled = legacy
            .mutate_worker(&relay_fixture::mutation(
                &pending,
                WorkerTransitionV1::CancelReserved,
            ))
            .unwrap()
            .worker;
        assert_eq!(cancelled.state, WorkerStateV1::Cancelled);
        let reserved = admit_reserved(legacy, AUTHORITY_A);
        seeded = Some((claude, codex, foreign, reserved, cancelled, terminal));
    });
    let (claude, codex, foreign, reserved, cancelled, terminal) = seeded.unwrap();
    let (bundle, _, _) = files.take_startup();
    let (a, b) = (source_id(&bundle, "A"), source_id(&bundle, "B"));
    let grant_a = grant(AUTHORITY_A);
    enroll(&bundle, a, &grant_a, BROKER_A);
    enroll(&bundle, a, &grant(AUTHORITY_C), BROKER_C);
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
        reserved,
        cancelled,
        terminal,
        grant_a,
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
        self.post_with(source, bearer, worker_id, request, |_| {})
    }

    /// The same operation, with `before_entry` run on the Store after the
    /// gate's authentication and before the Store entry.
    fn post_with(
        &self,
        source: Uuid,
        bearer: &str,
        worker_id: &str,
        request: &OwnedProviderActivityRequestV1,
        before_entry: impl FnOnce(&Store),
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
        before_entry(store);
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

/// The durable sequence and payload of one event id.
fn stored(store: &Store, id: &str) -> Option<(i64, Event)> {
    store
        .db
        .lock()
        .unwrap()
        .query_row("SELECT seq,payload FROM events WHERE id=?1", [id], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .ok()
        .map(|(seq, payload)| (seq, serde_json::from_str(&payload).unwrap()))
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

fn coverage(worker: &WorkerV1, seq: u64) -> OwnedProviderActivityEventV1 {
    let mut entry = event(worker, seq, "activity.coverage", "");
    entry.event.source = "runner".into();
    entry.event.provenance = "observed".into();
    entry.event.coverage = "partial".into();
    let activity = entry.event.data["activity"].clone();
    entry.event.data = json!({"version":1,"complete":false,"reason":"fixture","activity":activity});
    entry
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
fn an_accepted_batch_is_durable_attributed_masked_listed_and_replayed_exactly() {
    let (_files, owned) = owned();
    let worker = &owned.claude;
    let request = batch(
        worker,
        vec![
            event(worker, 1, "message.declared", "visible assistant text"),
            event(
                worker,
                2,
                "tool.requested",
                &format!("declared call naming {DICTIONARY_SECRET}"),
            ),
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
    assert_eq!(result.broker_id, owned.grant_a.broker_id);
    assert_eq!(
        snapshot(a).0,
        before.0 + 2,
        "both events are durable before the result"
    );
    for (row, entry) in result.stored.iter().zip(&request.events) {
        let (seq, durable) = stored(a, &row.id).expect("acknowledged event is durable");
        assert_eq!(row.audit_seq, seq, "the result names the durable row");
        assert_eq!(
            (
                durable.kind.as_str(),
                durable.source.as_str(),
                durable.provenance.as_str()
            ),
            (entry.event.kind.as_str(), "claude-adapter", "declared")
        );
        assert_eq!(durable.session_id, entry.event.session_id);
        assert_eq!(
            durable.data["delivery"],
            json!({"version":1,"broker_id":owned.grant_a.broker_id})
        );
    }
    // The Store dictionary masked the declared text before persistence.
    let (_, masked) = stored(a, &request.events[1].event.id).unwrap();
    assert!(
        !masked.data["text"]
            .as_str()
            .unwrap()
            .contains(DICTIONARY_SECRET)
    );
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
    let fresh_event = event(worker, 3, "message.declared", "never stored");
    let divergent_batch = batch(worker, vec![divergent, fresh_event.clone()]);
    assert_eq!(
        owned.post(owned.a, BROKER_A, &worker.worker_id, &divergent_batch),
        Err(Code::OperationConflict)
    );
    assert_eq!(snapshot(a), current);
    assert!(stored(a, &fresh_event.event.id).is_none());
}

#[test]
fn every_refusal_has_its_exact_code_and_precedes_any_write() {
    let (_files, owned) = owned();
    let (claude, foreign) = (&owned.claude, &owned.foreign);
    let (reserved, cancelled) = (&owned.reserved, &owned.cancelled);
    let (a, b) = (owned.store(owned.a), owned.store(owned.b));
    let before = (snapshot(a), snapshot(b));
    let one = |worker: &WorkerV1| batch(worker, vec![event(worker, 1, "message.declared", "x")]);
    let edit = |change: &dyn Fn(&mut OwnedProviderActivityRequestV1)| {
        let mut request = one(claude);
        change(&mut request);
        request
    };
    // The foreign worker's decision names no project, sandbox or agent.
    let mut foreign_batch = one(foreign);
    let target = &mut foreign_batch.events[0].event;
    target.project_id = None;
    target.sandbox_id = None;
    target.agent_id = None;
    let cases: Vec<(
        &str,
        Uuid,
        &str,
        &WorkerV1,
        OwnedProviderActivityRequestV1,
        Code,
    )> = vec![
        (
            "authority outside the grant",
            owned.a,
            BROKER_A,
            foreign,
            foreign_batch,
            Code::Forbidden,
        ),
        (
            "another attempt",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| {
                request.attempt_id = foreign.attempt.attempt_id.clone();
                request.events[0].event.data["activity"]["attempt_id"] =
                    json!(foreign.attempt.attempt_id);
            }),
            Code::Forbidden,
        ),
        (
            "session not of the admission",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| {
                request.events[0].event.session_id = Some(foreign.launch.session_id.clone())
            }),
            Code::Forbidden,
        ),
        (
            "sandbox not of the decision",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| request.events[0].event.sandbox_id = Some("another".into())),
            Code::Forbidden,
        ),
        (
            "trace not of the decision",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| request.events[0].event.trace_id = Some("another".into())),
            Code::Forbidden,
        ),
        (
            "id pre-claimed from another session",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| {
                request.events[0].event.id =
                    crate::provider_activity::spool::event_id(session(foreign), 1)
            }),
            Code::InvalidRequest,
        ),
        (
            "position shifted from its id",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| request.events[0].seq = 5),
            Code::InvalidRequest,
        ),
        (
            "provider record promoted to an observation",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| request.events[0].event.provenance = "observed".into()),
            Code::InvalidRequest,
        ),
        (
            "a record after the coverage",
            owned.a,
            BROKER_A,
            claude,
            batch(
                claude,
                vec![
                    coverage(claude, 1),
                    event(claude, 2, "message.declared", "x"),
                ],
            ),
            Code::InvalidRequest,
        ),
        (
            "masking would change the trusted stamp",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| {
                request.events[0].event.data["activity"]["client_version_label"] =
                    json!(DICTIONARY_SECRET)
            }),
            Code::InvalidRequest,
        ),
        (
            // Masking clips each string at 32 KiB with an explicit marker, so
            // the 128 KiB event bound is crossed by several fields together.
            "an event above the persisted bound",
            owned.a,
            BROKER_A,
            claude,
            edit(&|request| {
                let data = request.events[0].event.data.as_object_mut().unwrap();
                for key in ["text", "part_a", "part_b", "part_c", "part_d"] {
                    data.insert(key.into(), json!("x".repeat(30_000)));
                }
            }),
            Code::InvalidRequest,
        ),
        (
            "a worker that never started",
            owned.a,
            BROKER_A,
            reserved,
            one(reserved),
            Code::SequenceConflict,
        ),
        (
            "a worker cancelled before any start",
            owned.a,
            BROKER_A,
            cancelled,
            one(cancelled),
            Code::SequenceConflict,
        ),
        (
            "a second broker of the same tenant",
            owned.a,
            BROKER_C,
            claude,
            one(claude),
            Code::Forbidden,
        ),
        (
            "a broker of another tenant",
            owned.b,
            BROKER_B,
            claude,
            one(claude),
            Code::Forbidden,
        ),
        (
            "an unknown bearer",
            owned.a,
            "synthetic-unknown-provider-activity-bearer-0000000",
            claude,
            one(claude),
            Code::AuthenticationRequired,
        ),
    ];
    for (case, source, bearer, worker, request, expected) in cases {
        assert_eq!(
            owned.post(source, bearer, &worker.worker_id, &request),
            Err(expected),
            "{case}"
        );
    }
    assert_eq!((snapshot(a), snapshot(b)), before);
}

#[test]
fn an_authority_removed_from_the_current_grant_no_longer_appends() {
    let (_files, owned) = owned();
    let a = owned.store(owned.a);
    // The same broker, re-granted without the authority of its workers.
    let regrant = BrokerGrantMutationV1 {
        operation_id: Uuid::new_v4().to_string(),
        expected_revision: Some(1),
        credential_id: Uuid::new_v4().to_string(),
        incarnation_id: Uuid::new_v4().to_string(),
        authorities: vec![BrokerAuthorityV1 {
            authority_id: AUTHORITY_D.into(),
            runtime_kind: BrokerRuntimeKindV1::Docker,
        }],
        ..owned.grant_a.clone()
    };
    enroll(&owned.bundle, owned.a, &regrant, BROKER_A2);
    let before = snapshot(a);
    let worker = &owned.claude;
    let request = batch(worker, vec![event(worker, 1, "message.declared", "x")]);
    assert_eq!(
        owned.post(owned.a, BROKER_A2, &worker.worker_id, &request),
        Err(Code::Forbidden)
    );
    assert_eq!(snapshot(a), before);
}

#[test]
fn a_started_then_terminal_worker_keeps_accepting_its_retained_activity() {
    let (_files, owned) = owned();
    let worker = &owned.terminal;
    let a = owned.store(owned.a);
    let before = snapshot(a);
    let request = batch(
        worker,
        vec![
            event(worker, 1, "message.declared", "retained before the exit"),
            coverage(worker, 2),
        ],
    );
    let result = owned
        .post(owned.a, BROKER_A, &worker.worker_id, &request)
        .unwrap();
    assert!(result.acknowledges(&worker.worker_id, &request));
    assert_eq!(snapshot(a).0, before.0 + 2);
    for row in &result.stored {
        assert_eq!(stored(a, &row.id).map(|(seq, _)| seq), Some(row.audit_seq));
    }
}

fn descriptor_shortage() -> anyhow::Result<()> {
    Err(std::io::Error::from_raw_os_error(libc::EMFILE)).context("injected descriptor shortage")
}

/// Every name check of the Store backing fails with a descriptor shortage,
/// as a host out of file descriptors does. The first one an owned
/// transaction meets is the review-source comparison that precedes it.
fn starve_descriptors(store: &Store) {
    store.backing.test_hook.set(descriptor_shortage);
}

/// Only the Store's own backing check fails: the review-source comparisons,
/// which run first, still pass, so the shortage reaches the Store's storage
/// failure handling of the same transaction.
fn starve_store_check(store: &Store) {
    store.backing.test_hook.set(|| {
        if crate::audit::review_authority::comparison_probe::active().is_some() {
            return Ok(());
        }
        descriptor_shortage()
    });
}

#[test]
fn a_suspended_store_is_a_temporary_refusal_and_a_latched_one_waits_for_the_operator() {
    let (_files, owned) = owned();
    let worker = &owned.claude;
    let a = owned.store(owned.a);
    let before = snapshot(a);
    let request = batch(worker, vec![event(worker, 1, "message.declared", "x")]);
    let post_with = |starve: fn(&Store)| {
        owned.post_with(owned.a, BROKER_A, &worker.worker_id, &request, starve)
    };
    // Both shortages start after the gate's authentication. Met by the
    // review-source comparison, the shortage refuses before the Store's own
    // storage handling: temporary, neither suspended nor latched.
    assert_eq!(
        post_with(starve_descriptors),
        Err(Code::SupervisionUnavailable)
    );
    assert!(a.healthy(), "neither suspended nor latched");
    assert_eq!(snapshot(a), before);
    // The next gate authentication must run with descriptors available.
    a.backing.test_hook.set(|| Ok(()));
    // Met by the Store's own backing check, it suspends the Store and still
    // refuses as a temporary unavailability, never as an unavailable audit.
    assert_eq!(
        post_with(starve_store_check),
        Err(Code::SupervisionUnavailable)
    );
    assert!(
        !a.healthy() && a.permanently_healthy(),
        "suspended, not latched"
    );
    assert_eq!(snapshot(a), before);
    // Descriptors return: the same batch recovers the Store and is stored.
    a.backing.test_hook.set(|| Ok(()));
    let result = owned
        .post(owned.a, BROKER_A, &worker.worker_id, &request)
        .unwrap();
    assert!(result.acknowledges(&worker.worker_id, &request));
    assert!(a.healthy());
    let stored_once = snapshot(a);
    assert_eq!(stored_once.0, before.0 + 1);
    // A latched integrity failure is an unavailable audit.
    a.latch_integrity_failure_for_test();
    let later = batch(worker, vec![event(worker, 2, "message.declared", "y")]);
    assert_eq!(
        owned.post(owned.a, BROKER_A, &worker.worker_id, &later),
        Err(Code::AuditUnavailable)
    );
    assert_eq!(snapshot(a), stored_once);
}

/// Events the ordinary class can still append, computed as the append does:
/// physical capacity less durable reservations and both reserves, less the
/// events physically stored.
fn ordinary_remaining(store: &Store) -> u64 {
    let db = store.db.lock().unwrap();
    let available = crate::audit::egress::protected_capacity(
        &db,
        crate::audit::AuditCapacityV1 {
            events: store.max_events,
            bytes: store.physical_bytes,
        },
    )
    .unwrap();
    let head: i64 = db
        .query_row("SELECT COALESCE(MAX(seq),0) FROM events", [], |row| {
            row.get(0)
        })
        .unwrap();
    let stored = crate::audit::retention::ledger::stored_events(&db, head).unwrap();
    let policy = store.capacity_policy();
    available.events
        - policy.control_reserve.events
        - policy.identity_reserve.events
        - u64::try_from(stored).unwrap()
}

#[test]
fn an_exhausted_audit_refuses_mid_batch_and_rolls_the_whole_batch_back() {
    let (_files, owned) = owned();
    let worker = &owned.codex;
    let a = owned.store(owned.a);
    let mut seq = 0;
    let mut events = |count: u64| -> Vec<OwnedProviderActivityEventV1> {
        (0..count)
            .map(|_| {
                seq += 1;
                event(worker, seq, "message.declared", "budget filler")
            })
            .collect()
    };
    // A filler batch may meet an expired owner epoch on a loaded host: the
    // same batch is retried, as the broker does. The refused batch is not.
    let accept = |request: &OwnedProviderActivityRequestV1| {
        let mut outcome = owned.post(owned.a, BROKER_A, &worker.worker_id, request);
        for _ in 0..5 {
            if outcome != Err(Code::SupervisionUnavailable) {
                break;
            }
            outcome = owned.post(owned.a, BROKER_A, &worker.worker_id, request);
        }
        assert_eq!(
            outcome.map(|result| result.stored.len()),
            Ok(request.events.len())
        );
    };
    // Fill until exactly 32 ordinary events remain.
    while ordinary_remaining(a) > 96 {
        accept(&batch(worker, events(64)));
    }
    accept(&batch(worker, events(ordinary_remaining(a) - 32)));
    assert_eq!(ordinary_remaining(a), 32);

    // 64 events cross the limit at the 33rd: the whole batch is refused and
    // none of its first 32 appends survives.
    let refused = batch(worker, events(64));
    let before = snapshot(a);
    assert_eq!(
        owned.post(owned.a, BROKER_A, &worker.worker_id, &refused),
        Err(Code::AuditUnavailable)
    );
    assert_eq!(snapshot(a), before, "the refused batch left no event");
    for entry in &refused.events {
        assert!(stored(a, &entry.event.id).is_none());
    }
    assert_eq!(ordinary_remaining(a), 32);
    // Its first 32 events alone fit; one more is refused.
    let head = batch(worker, refused.events[..32].to_vec());
    accept(&head);
    assert_eq!(ordinary_remaining(a), 0);
    let tail = batch(worker, refused.events[32..33].to_vec());
    assert_eq!(
        owned.post(owned.a, BROKER_A, &worker.worker_id, &tail),
        Err(Code::AuditUnavailable)
    );
}

#[test]
fn append_refusals_are_classified_by_their_type() {
    let (_files, owned) = owned();
    let a = owned.store(owned.a);
    let predates = crate::audit::retention::RetentionFailure::new(
        crate::audit::retention::failure::code::EVENT_PREDATES_ARCHIVE,
        "fixture",
    );
    let cases: Vec<(anyhow::Error, Code)> = vec![
        (EventIdConflict.into(), Code::OperationConflict),
        (predates.into(), Code::SequenceConflict),
        (
            crate::audit::retention::RetentionFailure::new(
                crate::audit::retention::failure::code::AUDIT_CHAIN_INVALID,
                "fixture",
            )
            .into(),
            Code::SupervisionUnavailable,
        ),
        (
            PhysicalCapacityExhausted::Events.into(),
            Code::AuditUnavailable,
        ),
        (
            PhysicalCapacityExhausted::Bytes.into(),
            Code::AuditUnavailable,
        ),
        (
            EgressStoreFailure::AuditReservationExhausted.into(),
            Code::AuditUnavailable,
        ),
        (
            anyhow::anyhow!("transient fixture failure"),
            Code::SupervisionUnavailable,
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(append_failure(a, error), expected);
    }
    a.suspend_for_test(true);
    assert_eq!(
        append_failure(a, anyhow::anyhow!("transient fixture failure")),
        Code::SupervisionUnavailable
    );
    a.suspend_for_test(false);
    a.latch_integrity_failure_for_test();
    assert_eq!(
        append_failure(a, anyhow::anyhow!("transient fixture failure")),
        Code::AuditUnavailable
    );
}

/// Stand-in for the execution gate: bearer, route worker, closed execution
/// refusal envelope (`broker_execution_owned_v1`).
async fn gate(
    axum::extract::State(owned): axum::extract::State<Arc<Owned>>,
    axum::extract::Path(worker): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use crate::broker_registry::owned_execution::OwnedExecutionErrorCodeV1;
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
        Err(code) => {
            let execution = OwnedExecutionErrorCodeV1::from_supervision(code);
            (
                axum::http::StatusCode::from_u16(execution.status()).unwrap(),
                axum::Json(execution.body()),
            )
                .into_response()
        }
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

/// The broker half through the protected presence transport over loopback:
/// real collectors for a Claude stream with hooks and a Codex stream, durable
/// spools, forwarder and owned sink. Delivered events are durable with their
/// provenance and without the bearer; a deterministic refusal stops the run,
/// an unavailable audit waits without ending it early, and reopening the
/// spool finds every unacknowledged event with its marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owned_sink_drains_only_acknowledged_batches_and_classifies_refusals() {
    let (_files, owned) = owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route(
            "/control/api/v1/owned/brokers/workers/{id}/provider-activity",
            axum::routing::post(gate),
        )
        .with_state(Arc::clone(&owned));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let root = Directory::open_existing(&absolute_path(temporary.path()).unwrap()).unwrap();
    let transport: Arc<dyn crate::runner::broker::OwnedExecutionTransport> = Arc::new(
        crate::broker::presence::http::Client::build_for_test(&gateway, None, BROKER_A).unwrap(),
    );
    let control = crate::runner::broker::ExecutionControlV1::Owned(Arc::new(
        crate::runner::broker::OwnedExecutionClient::new(
            transport,
            Redactor::new(vec![BROKER_A.into()]),
            Uuid::parse_str(AUTHORITY_A).unwrap(),
        ),
    ));
    let owned_client = control.owned_client().expect("an owned execution channel");
    let sink = |worker: &WorkerV1| {
        OwnedActivitySink::new(
            Arc::clone(&owned_client),
            &worker.worker_id,
            &worker.attempt.attempt_id,
        )
        .unwrap()
    };
    let a = owned.store(owned.a);

    // Claude: stream records, hooks and one record carrying the bearer;
    // Codex: exec stream.
    let claude = collector(&root, &owned.claude, ActivityClient::ClaudeCode, true);
    claude.channel_state(ActivityChannel::Stdout, "opened", None);
    for line in CLAUDE_STREAM.lines() {
        claude.stdout_line(line.as_bytes());
    }
    for line in CLAUDE_HOOKS.lines().take(4) {
        claude.hook(line, false);
    }
    claude.channel_state(
        ActivityChannel::Stdout,
        "suspended",
        Some(&format!("fixture reason naming {BROKER_A}")),
    );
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
            let (_, durable) = stored(a, &event.id).expect("delivered event is durable");
            assert_eq!(durable.provenance, event.provenance);
            assert_eq!(durable.session_id, event.session_id);
            assert!(!serde_json::to_string(&durable).unwrap().contains(BROKER_A));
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
    assert!(
        refused
            .last_error
            .as_deref()
            .is_some_and(|text| text.contains("owned_execution_forbidden")),
        "{:?}",
        refused.last_error
    );
    assert_eq!(snapshot(a), durable);

    // A deterministic local refusal: the Claude spool posted as the Codex
    // attempt never leaves the broker.
    let delivered = claude.summary().unwrap().delivered_events;
    claude.channel_state(ActivityChannel::Stdout, "closed", Some("fixture end"));
    let blocked = drain(&claude, &sink(&owned.codex), Duration::from_secs(60)).await;
    assert_eq!(blocked.blocked, Some("local_contract"));
    assert_eq!(blocked.undelivered, Some(1));
    assert_eq!(snapshot(a), durable);

    // An unavailable audit waits for the operator: nothing stored, the run
    // is not ended as blocked, and it ends only with its drain.
    a.latch_integrity_failure_for_test();
    let waiting = drain(&claude, &sink(&owned.claude), Duration::from_secs(3)).await;
    assert_eq!(waiting.blocked, None);
    assert_eq!(waiting.undelivered, Some(1));
    assert!(
        waiting
            .last_error
            .as_deref()
            .is_some_and(|text| text.contains("owned_execution_audit_unavailable")),
        "{:?}",
        waiting.last_error
    );
    assert_eq!(claude.summary().unwrap().delivered_events, delivered);
    assert_eq!(snapshot(a), durable);
    drop(claude);
    let (spool, _) = ActivitySpool::reopen(&root, session(&owned.claude)).unwrap();
    assert_eq!(spool.delivered_through(), delivered);
    assert_eq!(spool.len(), delivered + 1);
    server.abort();
}
