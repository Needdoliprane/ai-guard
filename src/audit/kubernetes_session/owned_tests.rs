//! G11 B1, C1 and F through the owned Store scope of a fresh native Store15
//! opened by the real owned startup. The owned broker is enrolled by the
//! identity-authority maintenance entries; its bearer is authenticated in its
//! own discovery window, as the gateway gate does. No Legacy store, runner,
//! migration or HTTP layer is involved; Kubernetes is not contacted.
use super::native_gates_tests::Native;
use super::*;
use crate::{
    audit::{
        HumanSourceAccess, OwnedBrokerWindow, OwnedRetainedSourceFacts,
        fresh_tenant::NativeActivationOutcomeV1,
        workload::owned_broker_identity::OwnedBrokerBindingStepV1,
    },
    broker_registry::{BrokerAuthorityV1, BrokerGrantMutationV1},
    control::QuotaPolicyV1,
    human_authority::startup::HumanOwnedStartupBundle,
    provider::{
        AuthMode, ChoiceSource, ClientKind, ClientTransport, ProviderChoiceProvenanceV1,
        ProviderResolutionV1,
    },
    runtime::kubernetes::{KubernetesAuthorityV1, session_profile::*},
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Anchors of the fixture authority, answered by a local peer.
pub(crate) const CLUSTER_NAMESPACE_UID: &str = "11111111-1111-4111-8111-111111111111";
pub(crate) const NAMESPACE_UID: &str = "22222222-2222-4222-8222-222222222222";
pub(crate) const TOKEN: &str = "synthetic-owned-kubernetes-session-broker-0000000000";
const IMAGE_DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(crate) struct Broker {
    pub(crate) broker_id: Uuid,
    pub(crate) incarnation_id: Uuid,
    pub(crate) credential_id: String,
    pub(crate) authority: KubernetesAuthorityV1,
}

/// B1: one Kubernetes authority granted to a new owned broker, then its
/// workload binding, both through the identity-authority entries.
pub(crate) fn enroll(bundle: &HumanOwnedStartupBundle, source: Uuid) -> anyhow::Result<Broker> {
    enroll_with(
        bundle,
        source,
        authority("https://127.0.0.1:6443", &"a".repeat(64))?,
    )
}

/// A Kubernetes authority of the `tenant-a` namespace for `endpoint`.
pub(crate) fn authority(
    endpoint: &str,
    trust_sha256: &str,
) -> anyhow::Result<KubernetesAuthorityV1> {
    Ok(KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        endpoint,
        CLUSTER_NAMESPACE_UID,
        "tenant-a",
        NAMESPACE_UID,
        trust_sha256,
    )?)
}

pub(crate) fn enroll_with(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    authority: KubernetesAuthorityV1,
) -> anyhow::Result<Broker> {
    let token = bundle.owner.source_token(source)?;
    let store = &bundle.stores[&source];
    let broker_id = Uuid::new_v4();
    let incarnation_id = Uuid::new_v4();
    let credential_id = Uuid::new_v4().to_string();
    let grant = BrokerGrantMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        broker_id: broker_id.to_string(),
        expected_revision: None,
        credential_id: credential_id.clone(),
        incarnation_id: incarnation_id.to_string(),
        authorities: vec![BrokerAuthorityV1 {
            authority_id: authority.authority_id().to_string(),
            runtime_kind: BrokerRuntimeKindV1::Kubernetes,
        }],
        lease_seconds: 120,
        not_after: "2100-01-01T00:00:00.000Z".into(),
    };
    let epoch = bundle.owner.try_write_epoch()?;
    store.owned_broker_grant(&epoch, &token, &grant)?;
    store.owned_broker_binding_issue(
        &epoch,
        &token,
        OwnedBrokerBindingStepV1::Issue,
        &WorkloadBindingIssueV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            credential_id: credential_id.clone(),
            expected_revision: 0,
            subject: WorkloadSubjectV1::Broker {
                broker_id: broker_id.to_string(),
                incarnation_id: incarnation_id.to_string(),
            },
            sha256_digest: hex::encode(Sha256::digest(TOKEN.as_bytes())),
            expires_at: "2100-01-01T00:00:00.000Z".into(),
        },
    )?;
    Ok(Broker {
        broker_id,
        incarnation_id,
        credential_id,
        authority,
    })
}

pub(crate) fn intent(
    installation_id: Uuid,
    control_namespace_uuid: Uuid,
    broker: &Broker,
) -> anyhow::Result<(
    KubernetesSessionReservationIntentV2,
    KubernetesSessionReservationPolicyV2,
)> {
    let image = format!("worker@sha256:{IMAGE_DIGEST}");
    let binding = KubernetesSessionBindingV2::new(
        &broker.authority,
        KubernetesSessionIdsV2 {
            installation_id,
            control_namespace_uuid,
            broker_id: broker.broker_id,
            incarnation_id: broker.incarnation_id,
            session_id: Uuid::new_v4(),
            attempt_id: Uuid::new_v4(),
        },
    )?;
    let provider = ProviderResolutionV1 {
        version: 1,
        client: ClientKind::Codex,
        auth_mode: AuthMode::Api,
        transport: ClientTransport::Batch,
        profile_id: "default".into(),
        profile_revision: 1,
        model: None,
        credential_binding_id: Uuid::new_v4(),
        credential_names: vec![crate::provider::BOOTSTRAP_ENV.into()],
        invocation_preset_version: 1,
        provenance: ProviderChoiceProvenanceV1 {
            client: ChoiceSource::Cli,
            auth_mode: ChoiceSource::Cli,
            profile: ChoiceSource::Cli,
            model: ChoiceSource::Cli,
        },
    };
    let args = [
        "exec",
        "--client",
        "codex",
        "--auth-mode",
        "api",
        "--transport",
        "batch",
        "--preset-version",
        "1",
        "--prompt",
        "public owned session fixture",
    ]
    .map(str::to_owned);
    let profile = KubernetesSessionProfileV2::build(
        &broker.authority,
        &binding,
        &image,
        KubernetesSessionResourcesV2 {
            cpu_millis: 500,
            memory_mib: 128,
            temporary_mib: 8,
            home_mib: 8,
            deadline_seconds: 60,
        },
        &provider,
        KubernetesSessionInvocationV2::new(crate::provider::BOOTSTRAP_PROGRAM, &args)?,
        &crate::workspace::Manifest::new(),
    )?;
    let intent = KubernetesSessionReservationIntentV2::new(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &broker.authority,
        &profile,
    )?;
    let policy = KubernetesSessionReservationPolicyV2 {
        version: 2,
        decision_ttl_seconds: 60,
        approvals: vec![KubernetesSessionReservationApprovalV2 {
            authority_id: intent.authority().authority_id().to_string(),
            authority_fingerprint: intent.authority().fingerprint(),
            image,
            client: ClientKind::Codex,
            auth_mode: AuthMode::Api,
            transport: ClientTransport::Batch,
            profile_id: "default".into(),
            profile_revision: 1,
        }],
    };
    Ok((intent, policy))
}

/// One owned job of the tenant source, authenticated as the gateway gate
/// does: real read epoch, discovery window and bearer, then the scope.
fn online<T>(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    work: impl FnOnce(&Store, &OwnedSessionScope<'_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let token = bundle.owner.source_token(source)?;
    let store = &bundle.stores[&source];
    let epoch = bundle.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    let facts = OwnedRetainedSourceFacts::from_token(&token)?;
    let generation = store.modern_discovery_generation(&access)?;
    let window = OwnedBrokerWindow::new(generation, TOKEN);
    let broker = store.owned_window_authenticate(&access, &window, &facts)?;
    let scope = OwnedSessionScope::new(&access, &window, &facts, &broker);
    work(store, &scope)
}

fn head(native: &Native) -> anyhow::Result<(i64, String)> {
    let db = Connection::open_with_flags(
        native.descriptor.storage_binding.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    audit_head(&db)
}

fn failure(error: &anyhow::Error) -> Option<Failure> {
    error.downcast_ref::<Failure>().copied()
}

#[test]
fn owned_native_reservation_replays_its_receipt_and_holds_quota_until_reopen_refuses_activation()
-> anyhow::Result<()> {
    let native = Native::create()?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    assert!(matches!(
        bundle.activate_native_execution_outcomes()?.remove(&source),
        Some(NativeActivationOutcomeV1::Activated { .. })
    ));
    let broker = enroll(&bundle, source)?;
    let (intent, policy) = intent(
        native.descriptor.installation_id,
        native.descriptor.durable_namespace_id,
        &broker,
    )?;
    let quota = QuotaPolicyV1::default();

    // C1: the owned scope reserves on the native store in one transaction.
    let before = head(&native)?;
    let created = online(&bundle, source, |store, scope| {
        store.owned_reserve_kubernetes_session(scope, &intent, &policy, &quota)
    })?;
    assert!(!created.replayed);
    assert!(created.snapshot.state.quota_held);
    let reserved = head(&native)?;
    assert_eq!(reserved.0, before.0 + 1, "one reservation event");

    // The same request replays its exact receipt without a new event.
    let replayed = online(&bundle, source, |store, scope| {
        store.owned_reserve_kubernetes_session(scope, &intent, &policy, &quota)
    })?;
    assert!(replayed.replayed);
    assert_eq!(
        serde_json::to_value(&replayed.receipt)?,
        serde_json::to_value(&created.receipt)?
    );
    assert_eq!(head(&native)?, reserved);

    // Observation and confirmation read the same durable reservation; a
    // divergent input hash is refused without trace.
    let current = online(&bundle, source, |store, scope| {
        store.owned_observe_kubernetes_session(scope, intent.reservation_id())
    })?;
    assert_eq!(current.last_event_seq, reserved.0);
    let (confirmed, view) = online(&bundle, source, |store, scope| {
        store.owned_confirm_kubernetes_session(
            scope,
            intent.reservation_id(),
            &current.snapshot.input_hash,
        )
    })?;
    assert_eq!(confirmed.last_event_hash, reserved.1);
    assert_eq!(view.broker_id, broker.broker_id.to_string());
    let refused = online(&bundle, source, |store, scope| {
        store.owned_confirm_kubernetes_session(scope, intent.reservation_id(), &"c".repeat(64))
    })
    .expect_err("a divergent input hash confirmed the reservation");
    assert_eq!(failure(&refused), Some(Failure::PermissionDenied));
    assert_eq!(head(&native)?, reserved);

    // F: after a restart the held reservation keeps the source refused. The
    // attempt writes nothing; reads still work and no new reservation passes.
    drop(bundle);
    let bundle = native.open()?;
    let reopened = head(&native)?;
    assert_eq!(
        bundle.activate_native_execution_outcomes()?.remove(&source),
        Some(NativeActivationOutcomeV1::NotQuiescent)
    );
    assert_eq!(
        head(&native)?,
        reopened,
        "a refused activation writes nothing"
    );
    online(&bundle, source, |store, scope| {
        store.owned_observe_kubernetes_session(scope, intent.reservation_id())
    })?;
    let (other, _) = self::intent(
        native.descriptor.installation_id,
        native.descriptor.durable_namespace_id,
        &broker,
    )?;
    let refused = online(&bundle, source, |store, scope| {
        store.owned_reserve_kubernetes_session(scope, &other, &policy, &quota)
    })
    .expect_err("an inactive source admitted a new reservation");
    assert_eq!(failure(&refused), Some(Failure::SupervisionInactive));
    assert_eq!(head(&native)?, reopened);
    Ok(())
}
