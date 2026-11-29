//! Test-only owned gateway of the G11 Kubernetes session port, shared by the
//! HTTP ledger acceptance tests (`api::kubernetes_sessions::owned`) and the
//! owned driver tests of the runtime (`runtime::kubernetes::session_driver`).
//!
//! Removal debt (R19/R20, owned by legacy-removal): the fixture still passes
//! the `runner.token` and `viewer.token` files written by the native
//! bootstrap to `for_owned_human_sources`. Switch to the owned envelope as
//! soon as it drops them; no new caller may rely on these tokens.
//!
//! A fresh native Store15 installation is created by the product's
//! bootstrap, opened by the owned startup, activated (F), enrolled with one
//! Kubernetes authority (B1) and served by the real gateway router on
//! loopback HTTP; the broker uses the owned client mode. Declared fixture
//! facts only: no Kubernetes API server is contacted here.
use crate::{
    api::GatewayState,
    audit::{
        AuditCapacityPolicyV1, WorkloadAuditPolicyV1,
        kubernetes_session::owned_tests::{self as fixture, TOKEN},
    },
    broker::held_create_client::{HeldCreateClientScope, sessions::SessionControlClientV2},
    control::kubernetes_session::{
        KubernetesSessionReservationIntentV2,
        effects::{
            KubernetesSessionEffectActionV2 as Action, KubernetesSessionEffectDispositionV2,
            KubernetesSessionEffectOutcomeV2, KubernetesSessionEffectPolicyV2,
            KubernetesSessionEffectRequestV2, KubernetesSessionEffectResultV2,
            KubernetesSessionEffectSubjectV2 as Subject, KubernetesSessionStoragePolicyV2,
        },
    },
    control_fs::PrivateFile,
    human_authority::{
        HumanAuthorityClosureV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    redaction::Redactor,
    runtime::kubernetes::session_claim::KubernetesSessionStorageRequestV2,
};
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, path::PathBuf};
use uuid::Uuid;

pub(crate) const TENANT: &str = "tenant-a";
pub(crate) const CLAIM_UID: &str = "55555555-5555-4555-8555-555555555555";
pub(crate) const POD_UID: &str = "33333333-3333-4333-8333-333333333333";
pub(crate) const STAMP: &str = "2026-11-21T19:00:00.000Z";
pub(crate) const MAX_EVENTS: u64 = 10_000;

pub(crate) fn storage() -> KubernetesSessionStorageRequestV2 {
    KubernetesSessionStorageRequestV2 {
        version: 1,
        storage_class_name: "ai-guard-rwop".into(),
        capacity_mib: 1024,
    }
}

pub(crate) struct Served {
    _temporary: tempfile::TempDir,
    /// Loopback origin of the real gateway router, with a trailing slash.
    pub(crate) gateway: String,
    pub(crate) database: PathBuf,
    pub(crate) broker: fixture::Broker,
    pub(crate) installation: Uuid,
    pub(crate) namespace: Uuid,
    pub(crate) client: SessionControlClientV2,
    pub(crate) intruder: SessionControlClientV2,
    pub(crate) intent: KubernetesSessionReservationIntentV2,
    _server: tokio::task::JoinHandle<()>,
}

/// Fresh native installation, owned startup, F, B1 enrollment, gateway with
/// the tenant policies, served on loopback, and two owned clients: the
/// enrolled broker and an unbound bearer.
pub(crate) async fn serve() -> anyhow::Result<Served> {
    serve_for(None).await
}

/// `serve` with the Kubernetes authority of a local peer, when given.
pub(crate) async fn serve_for(
    authority: Option<crate::runtime::kubernetes::KubernetesAuthorityV1>,
) -> anyhow::Result<Served> {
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
    anyhow::ensure!(
        bundle.activate_native_execution()?.is_empty(),
        "the fresh tenant must activate"
    );
    let broker = match authority {
        Some(authority) => fixture::enroll_with(&bundle, descriptor.source_id, authority)?,
        None => fixture::enroll(&bundle, descriptor.source_id)?,
    };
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
        gateway,
        database: descriptor.storage_binding.path(),
        installation: descriptor.installation_id,
        namespace: descriptor.durable_namespace_id,
        client: enrolled,
        intruder,
        intent,
        broker,
        _server: server,
        _temporary: temporary,
    })
}

impl Drop for Served {
    fn drop(&mut self) {
        self._server.abort();
    }
}

/// Read-only head and the reservations whose quota the Store still counts.
pub(crate) fn durable(database: &PathBuf) -> anyhow::Result<((i64, String), i64)> {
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

pub(crate) struct Chain<'a> {
    pub(crate) served: &'a Served,
    pub(crate) step: u32,
}
impl Chain<'_> {
    pub(crate) fn request(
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
    pub(crate) async fn applied(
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
