//! G11 T3, ledger tranche: one attempt through the owned Kubernetes session
//! port over real HTTP. A fresh native Store15 installation is created by the
//! product's bootstrap, opened by the owned startup, activated (F) and served
//! by the real gateway router; the broker uses the owned client mode. The
//! effect requests carry the digests of the runtime builders. Kubernetes is
//! not contacted here: Pod creation, gate release, attach and start frame
//! against a peer are the driver tranche of this test.
use super::*;
use crate::{
    audit::{
        AuditCapacityPolicyV1, WorkloadAuditPolicyV1,
        kubernetes_session::owned_tests::{self as fixture, TOKEN},
    },
    broker::held_create_client::{HeldCreateClientScope, sessions::SessionControlClientV2},
    control::kubernetes_session::effects::{
        KubernetesSessionDeadlineArmV2, KubernetesSessionEffectActionV2 as Action,
        KubernetesSessionEffectDispositionV2, KubernetesSessionEffectOutcomeV2,
        KubernetesSessionEffectPolicyV2, KubernetesSessionEffectRequestV2,
        KubernetesSessionEffectResultV2, KubernetesSessionEffectSubjectV2 as Subject,
        KubernetesSessionPodEndV2, KubernetesSessionSettlementV2, KubernetesSessionStoragePolicyV2,
        KubernetesSessionTerminalV2,
    },
    control_fs::PrivateFile,
    human_authority::{
        HumanAuthorityClosureV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    runtime::kubernetes::{
        session_claim::{KubernetesSessionClaimRequestV2, KubernetesSessionStorageRequestV2},
        session_pod::{SessionPodPurposeV2, effectful_request_bytes, session_pod_name},
        session_requests::{release_finalizer_request, release_gate_request},
    },
};
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, path::PathBuf};
use uuid::Uuid;

const TENANT: &str = "tenant-a";
const CLAIM_UID: &str = "55555555-5555-4555-8555-555555555555";
const POD_UID: &str = "33333333-3333-4333-8333-333333333333";
const STAMP: &str = "2026-11-21T19:00:00.000Z";
const MAX_EVENTS: u64 = 10_000;

fn storage() -> KubernetesSessionStorageRequestV2 {
    KubernetesSessionStorageRequestV2 {
        version: 1,
        storage_class_name: "ai-guard-rwop".into(),
        capacity_mib: 1024,
    }
}

struct Served {
    _temporary: tempfile::TempDir,
    database: PathBuf,
    client: SessionControlClientV2,
    intruder: SessionControlClientV2,
    intent: KubernetesSessionReservationIntentV2,
    _server: tokio::task::JoinHandle<()>,
}

/// Fresh native installation, owned startup, F, B1 enrollment, gateway with
/// the tenant policies, served on loopback, and two owned clients: the
/// enrolled broker and an unbound bearer.
async fn serve() -> anyhow::Result<Served> {
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
    let output = temporary.path().canonicalize()?.join("native");
    let installed = crate::operations::initialize_fresh_owned_sqlite(
        &output,
        TENANT,
        MAX_EVENTS,
        None,
        |_, _| Ok("ab".repeat(32)),
    )?;
    let runner = std::fs::read_to_string(output.join("runner.token"))?;
    let viewer = std::fs::read_to_string(output.join("viewer.token"))?;
    let manifest = PrivateFile::open(&installed.manifest, 1_048_576)?;
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
    let files = closure
        .configuration
        .files
        .iter()
        .map(|file| {
            Ok((
                file.kind,
                PrivateFile::open(&file.storage_binding.path(), 1_048_576)?,
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let descriptor = closure.sources[0].clone();
    let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
    let options = HumanOwnedSourceOptions::TenantStore {
        redactor: Redactor::new(vec![runner.clone(), viewer.clone()]),
        max_events: MAX_EVENTS,
        workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
        capacity,
        retention: Default::default(),
    };
    let bundle = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
        manifest,
        configuration: HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            files,
        )?,
        sources: BTreeMap::from([(descriptor.source_id, options)]),
    })?;
    bundle.activate_native_execution()?;
    let broker = fixture::enroll(&bundle, descriptor.source_id)?;
    let (intent, policy) = fixture::intent(
        descriptor.installation_id,
        descriptor.durable_namespace_id,
        &broker,
    )?;
    let effects = KubernetesSessionEffectPolicyV2 {
        version: 1,
        claim_window_seconds: 30,
        storage: KubernetesSessionStoragePolicyV2 {
            version: 1,
            allowed_storage_classes: vec!["ai-guard-rwop".into()],
            max_capacity_mib: 4096,
        },
        authorities: vec![intent.authority().clone()],
    };
    let state = GatewayState::for_owned_human_sources(
        bundle,
        PrivateFile::open(&installed.envelope, 1_048_576)?,
        vec![(TENANT.into(), runner, viewer)],
        crate::policy::Policy::default(),
        None,
        Redactor::new(vec![]),
    )?
    .with_kubernetes_session_reservation_policies(vec![(TENANT.into(), policy)])?
    .with_kubernetes_session_effect_policies(vec![(TENANT.into(), effects)])?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let gateway = format!("http://{}/", listener.local_addr()?);
    let router = crate::api::gateway_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let client = |name: &str, bearer: &str| -> anyhow::Result<SessionControlClientV2> {
        let path = temporary.path().join(name);
        std::fs::write(&path, bearer)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(SessionControlClientV2::new_owned(
            HeldCreateClientScope {
                gateway: gateway.clone(),
                tenant_id: TENANT.into(),
                control_namespace_uuid: descriptor.durable_namespace_id.to_string(),
                broker_id: broker.broker_id.to_string(),
                credential_id: broker.credential_id.clone(),
                incarnation_id: broker.incarnation_id.to_string(),
            },
            PrivateFile::open(&path, 4097)?,
            None,
            vec![],
        )?)
    };
    let enrolled = client("broker-token", TOKEN)?;
    let intruder = client(
        "unbound-token",
        "synthetic-owned-kubernetes-unbound-bearer-0000000000",
    )?;
    Ok(Served {
        database: descriptor.storage_binding.path(),
        client: enrolled,
        intruder,
        intent,
        _server: server,
        _temporary: temporary,
    })
}

/// Read-only head and the reservations whose quota the Store still counts.
fn durable(database: &PathBuf) -> anyhow::Result<((i64, String), i64)> {
    let db = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let head = db.query_row(
        "SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let held = db.query_row(
        "SELECT COUNT(*) FROM kubernetes_session_reservations WHERE quota_held=1
         AND reservation_id NOT IN (SELECT reservation_id FROM kubernetes_session_effect_states WHERE settled=1)",
        [],
        |row| row.get(0),
    )?;
    Ok((head, held))
}

struct Chain<'a> {
    served: &'a Served,
    step: u32,
}
impl Chain<'_> {
    fn request(
        &self,
        subject: Subject,
        action: Action,
        digest: String,
    ) -> anyhow::Result<KubernetesSessionEffectRequestV2> {
        let intent = &self.served.intent;
        Ok(KubernetesSessionEffectRequestV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(TENANT)?,
            step: self.step + 1,
            subject,
            action,
            request_sha256: digest,
            object_uid: None,
            object_resource_version: None,
            storage: None,
            deadline: None,
        })
    }
    async fn applied(
        &mut self,
        request: KubernetesSessionEffectRequestV2,
        uid: &str,
    ) -> anyhow::Result<KubernetesSessionEffectRequestV2> {
        let ack = self.served.client.claim_effect(&request).await?;
        anyhow::ensure!(
            ack.disposition == KubernetesSessionEffectDispositionV2::EmitOnce,
            "a fresh claim must emit once"
        );
        self.step = ack.request.step;
        self.served
            .client
            .record_effect_result(&KubernetesSessionEffectResultV2 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                reservation_id: request.reservation_id.clone(),
                step: ack.request.step,
                claim_operation_id: ack.request.operation_id.clone(),
                request_sha256: ack.request.request_sha256.clone(),
                outcome: KubernetesSessionEffectOutcomeV2::Applied {
                    object_uid: uid.into(),
                    resource_version: Some("45".into()),
                },
                observed_at: STAMP.into(),
            })
            .await?;
        Ok(request)
    }
}

#[tokio::test]
async fn owned_port_holds_quota_after_declared_exit_and_settles_one_attempt_exactly_once() {
    let served = serve().await.unwrap();
    let client = &served.client;
    let intent = &served.intent;
    let reserved = client.reserve(intent).await.unwrap();
    assert!(!reserved.replayed && reserved.snapshot.state.quota_held);
    client.confirm(intent).await.unwrap();
    assert_eq!(durable(&served.database).unwrap().1, 1);

    let mut chain = Chain {
        served: &served,
        step: 0,
    };
    let claim_digest = KubernetesSessionClaimRequestV2::render(intent, &storage())
        .unwrap()
        .target()
        .request_sha256()
        .to_owned();
    let workspace = KubernetesSessionEffectRequestV2 {
        storage: Some(storage()),
        ..chain
            .request(Subject::WorkspaceClaim, Action::Create, claim_digest)
            .unwrap()
    };
    chain.applied(workspace, CLAIM_UID).await.unwrap();
    let (_, pod_digest) = effectful_request_bytes(intent, SessionPodPurposeV2::Session).unwrap();
    let create = chain
        .request(Subject::SessionPod, Action::Create, pod_digest)
        .unwrap();
    let create = chain.applied(create, POD_UID).await.unwrap();
    let pod_name = session_pod_name(intent.ids().unwrap().attempt_id);
    let release_digest = release_gate_request(intent.authority(), &pod_name, POD_UID, "44")
        .unwrap()
        .request_sha256;
    let release = KubernetesSessionEffectRequestV2 {
        object_uid: Some(POD_UID.into()),
        object_resource_version: Some("44".into()),
        deadline: Some(KubernetesSessionDeadlineArmV2 {
            version: 1,
            arm_id: Uuid::new_v4().to_string(),
            deadline_at: "2026-11-21T19:10:00.000Z".into(),
            enforcer_receipt_sha256: "c".repeat(64),
        }),
        ..chain
            .request(Subject::SessionPod, Action::ReleaseGate, release_digest)
            .unwrap()
    };
    chain.applied(release, POD_UID).await.unwrap();
    let attach = KubernetesSessionEffectRequestV2 {
        object_uid: Some(POD_UID.into()),
        ..chain
            .request(Subject::SessionPod, Action::Attach, "d".repeat(64))
            .unwrap()
    };
    chain.applied(attach, POD_UID).await.unwrap();

    // The worker declared its exit; the Pod is not observed terminal yet, so
    // the settlement is refused and the quota stays held.
    let settlement = |expected_last_step| KubernetesSessionSettlementV2 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: intent.reservation_id().into(),
        reservation_input_hash: intent.input_hash(TENANT).unwrap(),
        expected_last_step,
    };
    let state = client.effect_state(intent.reservation_id()).await.unwrap();
    assert!(!state.session_terminal && !state.settled);
    let before = durable(&served.database).unwrap();
    assert!(client.settle(&settlement(chain.step)).await.is_err());
    assert_eq!(
        durable(&served.database).unwrap(),
        before,
        "quota held, no trace"
    );

    // The terminal of the same Pod UID, then the finalizer and the single
    // settlement, which releases the quota.
    let state = client
        .record_terminal(&KubernetesSessionTerminalV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            subject: Subject::SessionPod,
            pod_uid: POD_UID.into(),
            end: KubernetesSessionPodEndV2::Terminated {
                container_id: "containerd://0123".into(),
                exit_code: Some(0),
                oom_killed: Some(false),
                started_at: Some(STAMP.into()),
                finished_at: Some("2026-11-21T19:05:00.000Z".into()),
            },
            observed_at: "2026-11-21T19:05:01.000Z".into(),
            declared_exit_code: Some(0),
        })
        .await
        .unwrap();
    assert!(state.session_terminal);
    assert_eq!(durable(&served.database).unwrap().1, 1);
    let finalizer_digest = release_finalizer_request(intent.authority(), &pod_name, POD_UID)
        .unwrap()
        .request_sha256;
    let finalizer = KubernetesSessionEffectRequestV2 {
        object_uid: Some(POD_UID.into()),
        ..chain
            .request(
                Subject::SessionPod,
                Action::ReleaseFinalizer,
                finalizer_digest,
            )
            .unwrap()
    };
    chain.applied(finalizer, POD_UID).await.unwrap();
    let settle = settlement(chain.step);
    let settled = client.settle(&settle).await.unwrap();
    assert!(settled.settled);
    let after = durable(&served.database).unwrap();
    assert_eq!(after.1, 0, "the settlement released the quota");

    // Replays keep the same receipt and state: no second settlement, release
    // or start, and no new event.
    assert_eq!(client.settle(&settle).await.unwrap(), settled);
    let replay = client.claim_effect(&create).await.unwrap();
    assert_eq!(
        replay.disposition,
        KubernetesSessionEffectDispositionV2::ObserveOnly
    );
    assert_eq!(durable(&served.database).unwrap(), after);
    let fresh = chain
        .request(Subject::SessionPod, Action::Create, "e".repeat(64))
        .unwrap();
    assert!(client.claim_effect(&fresh).await.is_err(), "no new start");

    // An unbound bearer is refused before any Store work, without trace.
    assert!(
        served
            .intruder
            .effect_state(intent.reservation_id())
            .await
            .is_err()
    );
    assert!(
        served
            .intruder
            .settle(&settlement(chain.step))
            .await
            .is_err()
    );
    assert_eq!(durable(&served.database).unwrap(), after);
}
