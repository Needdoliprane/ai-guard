//! G11 B1, C1 and F through the owned Store scope of a fresh native Store15
//! opened by the real owned startup. The owned broker is enrolled by the
//! identity-authority maintenance entries; its bearer is authenticated in its
//! own discovery window, as the gateway gate does. No Legacy store, runner,
//! migration or HTTP layer is involved; Kubernetes is not contacted.
use super::native_gates_tests::{Native, TENANT};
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
    enroll_bearer(bundle, source, authority, TOKEN)
}

/// B1 enrollment of one broker of `source` whose bearer is `bearer`.
pub(crate) fn enroll_bearer(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    authority: KubernetesAuthorityV1,
    bearer: &str,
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
            sha256_digest: hex::encode(Sha256::digest(bearer.as_bytes())),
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

/// Provider arguments committed by the fixture profile. A handoff must carry
/// exactly these: the profile keeps only their digest.
pub(crate) const INVOCATION_ARGS: [&str; 11] = [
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
];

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
    let args = INVOCATION_ARGS.map(str::to_owned);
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
    online_as(bundle, source, TOKEN, work)
}

fn online_as<T>(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    bearer: &str,
    work: impl FnOnce(&Store, &OwnedSessionScope<'_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let token = bundle.owner.source_token(source)?;
    let store = &bundle.stores[&source];
    let epoch = bundle.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    let facts = OwnedRetainedSourceFacts::from_token(&token)?;
    let generation = store.modern_discovery_generation(&access)?;
    let window = OwnedBrokerWindow::new(generation, bearer);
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
        Some(Ok(NativeActivationOutcomeV1::Activated { .. }))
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
        Some(Ok(NativeActivationOutcomeV1::NotQuiescent))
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

fn head_of(
    descriptor: &crate::human_authority::HumanSourceDescriptorV1,
) -> anyhow::Result<(i64, String)> {
    let db = Connection::open_with_flags(
        descriptor.storage_binding.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    audit_head(&db)
}

const CLAIM_UID: &str = "55555555-5555-4555-8555-555555555555";

fn effect_policy(
    intent: &KubernetesSessionReservationIntentV2,
) -> crate::control::kubernetes_session::effects::KubernetesSessionEffectPolicyV2 {
    use crate::control::kubernetes_session::effects::*;
    KubernetesSessionEffectPolicyV2 {
        version: 1,
        claim_window_seconds: 30,
        storage: KubernetesSessionStoragePolicyV2 {
            version: 1,
            allowed_storage_classes: vec!["ai-guard-rwop".into()],
            max_capacity_mib: 4096,
        },
        authorities: vec![intent.authority().clone()],
    }
}

fn effect(
    intent: &KubernetesSessionReservationIntentV2,
    step: u32,
    subject: crate::control::kubernetes_session::effects::KubernetesSessionEffectSubjectV2,
    action: crate::control::kubernetes_session::effects::KubernetesSessionEffectActionV2,
    digest: String,
) -> anyhow::Result<crate::control::kubernetes_session::effects::KubernetesSessionEffectRequestV2> {
    Ok(
        crate::control::kubernetes_session::effects::KubernetesSessionEffectRequestV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(TENANT)?,
            step,
            subject,
            action,
            request_sha256: digest,
            object_uid: None,
            object_resource_version: None,
            storage: None,
            deadline: None,
        },
    )
}

fn applied(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    request: &crate::control::kubernetes_session::effects::KubernetesSessionEffectRequestV2,
    policy: &crate::control::kubernetes_session::effects::KubernetesSessionEffectPolicyV2,
) -> anyhow::Result<()> {
    use crate::control::kubernetes_session::effects::*;
    let ack = online(bundle, source, |store, scope| {
        store.owned_claim_kubernetes_session_effect(scope, request, Some(policy))
    })?;
    anyhow::ensure!(ack.disposition == KubernetesSessionEffectDispositionV2::EmitOnce);
    online(bundle, source, |store, scope| {
        store.owned_record_kubernetes_session_effect_result(
            scope,
            &KubernetesSessionEffectResultV2 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                reservation_id: request.reservation_id.clone(),
                step: request.step,
                claim_operation_id: request.operation_id.clone(),
                request_sha256: request.request_sha256.clone(),
                outcome: KubernetesSessionEffectOutcomeV2::Applied {
                    object_uid: CLAIM_UID.into(),
                    resource_version: Some("45".into()),
                },
                observed_at: "2026-11-21T19:00:00.000Z".into(),
            },
        )
    })?;
    Ok(())
}

/// K1 and the replay rule after a restart: a source left inactive returns
/// the exact receipt of a recorded reservation, refuses every new effect
/// that could start or move a workload, and keeps cleanup and settlement
/// open so that it can return to quiescence and activate again.
#[test]
fn an_inactive_source_refuses_new_effects_and_keeps_replay_cleanup_and_settlement_open()
-> anyhow::Result<()> {
    use crate::control::kubernetes_session::effects::{
        KubernetesSessionEffectActionV2 as Action, KubernetesSessionEffectSubjectV2 as Subject,
        KubernetesSessionSettlementV2,
    };
    use crate::runtime::kubernetes::{
        session_claim::{KubernetesSessionClaimRequestV2, KubernetesSessionStorageRequestV2},
        session_pod::{SessionPodPurposeV2, effectful_request_bytes, session_workspace_claim_name},
        session_requests::delete_claim_request,
    };
    let native = Native::create()?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    bundle.activate_native_execution_outcomes()?;
    let broker = enroll(&bundle, source)?;
    let (intent, policy) = intent(
        native.descriptor.installation_id,
        native.descriptor.durable_namespace_id,
        &broker,
    )?;
    let effects = effect_policy(&intent);
    let quota = QuotaPolicyV1::default();
    let created = online(&bundle, source, |store, scope| {
        store.owned_reserve_kubernetes_session(scope, &intent, &policy, &quota)
    })?;
    let storage = KubernetesSessionStorageRequestV2 {
        version: 1,
        storage_class_name: "ai-guard-rwop".into(),
        capacity_mib: 1024,
    };
    let digest = KubernetesSessionClaimRequestV2::render(&intent, &storage)?
        .target()
        .request_sha256()
        .to_owned();
    let workspace = crate::control::kubernetes_session::effects::KubernetesSessionEffectRequestV2 {
        storage: Some(storage),
        ..effect(&intent, 1, Subject::WorkspaceClaim, Action::Create, digest)?
    };
    applied(&bundle, source, &workspace, &effects)?;

    drop(bundle);
    let bundle = native.open()?;
    assert_eq!(
        bundle.activate_native_execution_outcomes()?.remove(&source),
        Some(Ok(NativeActivationOutcomeV1::NotQuiescent))
    );
    let inactive = head(&native)?;
    // The exact reservation replays its receipt without the authority.
    let replayed = online(&bundle, source, |store, scope| {
        store.owned_reserve_kubernetes_session(scope, &intent, &policy, &quota)
    })?;
    assert!(replayed.replayed);
    assert_eq!(
        serde_json::to_value(&replayed.receipt)?,
        serde_json::to_value(&created.receipt)?
    );
    // A Pod CREATE and a gate release are refused before any record.
    let (_, pod) = effectful_request_bytes(&intent, SessionPodPurposeV2::Session)?;
    for request in [
        effect(&intent, 2, Subject::SessionPod, Action::Create, pod)?,
        crate::control::kubernetes_session::effects::KubernetesSessionEffectRequestV2 {
            object_uid: Some("33333333-3333-4333-8333-333333333333".into()),
            object_resource_version: Some("44".into()),
            // A release is valid only with its armed durable deadline (R3),
            // so that the lease, not the request shape, refuses it.
            deadline: Some(
                crate::control::kubernetes_session::effects::KubernetesSessionDeadlineArmV2 {
                    version: 1,
                    arm_id: Uuid::new_v4().to_string(),
                    deadline_at: "2026-11-21T19:10:00.000Z".into(),
                    enforcer_receipt_sha256: "c".repeat(64),
                },
            ),
            ..effect(
                &intent,
                2,
                Subject::SessionPod,
                Action::ReleaseGate,
                "f".repeat(64),
            )?
        },
    ] {
        let refused = online(&bundle, source, |store, scope| {
            store.owned_claim_kubernetes_session_effect(scope, &request, Some(&effects))
        })
        .expect_err("an inactive source admitted a new effect");
        assert_eq!(failure(&refused), Some(Failure::SupervisionInactive));
    }
    assert_eq!(head(&native)?, inactive, "refusals left no trace");
    // Cleanup of the issued workspace and the settlement stay open.
    let name = session_workspace_claim_name(intent.ids()?.attempt_id);
    let delete = crate::control::kubernetes_session::effects::KubernetesSessionEffectRequestV2 {
        object_uid: Some(CLAIM_UID.into()),
        ..effect(
            &intent,
            2,
            Subject::WorkspaceClaim,
            Action::Delete,
            delete_claim_request(intent.authority(), &name, CLAIM_UID)?.request_sha256,
        )?
    };
    applied(&bundle, source, &delete, &effects)?;
    let settled = online(&bundle, source, |store, scope| {
        store.owned_settle_kubernetes_session(
            scope,
            &KubernetesSessionSettlementV2 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                reservation_id: intent.reservation_id().into(),
                reservation_input_hash: intent.input_hash(TENANT)?,
                expected_last_step: 2,
            },
        )
    })?;
    assert!(settled.settled);
    // Back to quiescence: the next startup activates the source again.
    drop(bundle);
    let bundle = native.open()?;
    assert!(matches!(
        bundle.activate_native_execution_outcomes()?.remove(&source),
        Some(Ok(NativeActivationOutcomeV1::Activated { .. }))
    ));
    Ok(())
}

/// Spec 4 and the tenant and source boundaries of the owned scope, with two
/// tenants of one installation: an intent for another installation, A's
/// broker on B's reservation, a scope whose facts name B's source, and a
/// re-authenticated bearer that is not the gate's broker are all refused
/// without trace.
#[test]
fn the_owned_scope_keeps_its_installation_tenant_source_and_bearer() -> anyhow::Result<()> {
    use crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2 as Code;
    const TOKEN_A2: &str = "synthetic-owned-kubernetes-second-broker-a-000000000";
    const TOKEN_B: &str = "synthetic-owned-kubernetes-session-broker-b-00000000";
    let native = Native::create_many(&[TENANT, "tenant-b"])?;
    let (a, b) = (&native.descriptors[0], &native.descriptors[1]);
    let bundle = native.open()?;
    bundle.activate_native_execution_outcomes()?;
    let broker_a = enroll(&bundle, a.source_id)?;
    enroll_bearer(
        &bundle,
        a.source_id,
        authority("https://127.0.0.1:6443", &"a".repeat(64))?,
        TOKEN_A2,
    )?;
    let broker_b = enroll_bearer(
        &bundle,
        b.source_id,
        authority("https://127.0.0.1:6443", &"a".repeat(64))?,
        TOKEN_B,
    )?;
    let quota = QuotaPolicyV1::default();

    // B reserves in its own Store.
    let (intent_b, policy_b) = intent(b.installation_id, b.durable_namespace_id, &broker_b)?;
    let reservation_b = online_as(&bundle, b.source_id, TOKEN_B, |store, scope| {
        store.owned_reserve_kubernetes_session(scope, &intent_b, &policy_b, &quota)
    })?;
    assert!(!reservation_b.replayed);
    let (head_a, head_b) = (head_of(a)?, head_of(b)?);

    // An intent naming another installation.
    let (other, policy_a) = intent(Uuid::new_v4(), a.durable_namespace_id, &broker_a)?;
    let refused = online(&bundle, a.source_id, |store, scope| {
        store.owned_reserve_kubernetes_session(scope, &other, &policy_a, &quota)
    })
    .expect_err("another installation was admitted");
    assert_eq!(failure(&refused), Some(Failure::PermissionDenied));

    // A's broker names B's reservation: it is not in A's Store.
    let refused = online(&bundle, a.source_id, |store, scope| {
        store.owned_observe_kubernetes_session(scope, intent_b.reservation_id())
    })
    .expect_err("A's broker read B's reservation");
    assert_eq!(failure(&refused), Some(Failure::NotFound));

    // A scope whose retained facts name B's source on A's Store.
    let token_a = bundle.owner.source_token(a.source_id)?;
    let token_b = bundle.owner.source_token(b.source_id)?;
    let store_a = &bundle.stores[&a.source_id];
    {
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token_a)?;
        let generation = store_a.modern_discovery_generation(&access)?;
        let window = OwnedBrokerWindow::new(generation, TOKEN);
        let facts_a = OwnedRetainedSourceFacts::from_token(&token_a)?;
        let facts_b = OwnedRetainedSourceFacts::from_token(&token_b)?;
        let identity = store_a.owned_window_authenticate(&access, &window, &facts_a)?;
        let divergent = OwnedSessionScope::new(&access, &window, &facts_b, &identity);
        let refused = store_a
            .owned_observe_kubernetes_session(&divergent, intent_b.reservation_id())
            .expect_err("a divergent source was admitted");
        assert_eq!(
            refused.downcast_ref::<Code>(),
            Some(&Code::SourceRebuildRequired)
        );
        // The same bearer must still prove the gate's broker.
        let window_a2 = OwnedBrokerWindow::new(generation_of(store_a, &access)?, TOKEN_A2);
        let swapped = OwnedSessionScope::new(&access, &window_a2, &facts_a, &identity);
        let refused = store_a
            .owned_kubernetes_session_protocol(&swapped)
            .expect_err("another broker's bearer passed as the gate's proof");
        assert_eq!(refused.downcast_ref::<Code>(), Some(&Code::Forbidden));
    }
    assert_eq!((head_of(a)?, head_of(b)?), (head_a, head_b));
    Ok(())
}

fn generation_of(
    store: &Store,
    access: &HumanSourceAccess<'_>,
) -> anyhow::Result<crate::audit::HumanDiscoveryGeneration> {
    store.modern_discovery_generation(access)
}
