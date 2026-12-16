//! Lot 3 (`AIFM-032`) verification suite:
//! - Strict Cloud multi-tenant isolation (`1 Pod = 1 tentative d'un seul tenant`)
//! - Qualified kernel-isolation `RuntimeClass` enforcement (`gVisor` / `Kata`)
//! - Per-tenant quota & audit attribution isolation
//! - Optional Virgin Warm-Pool (`< 2–3 s` specialization, virginity invariant,
//!   TTL recycling, capacity bounds, partial-failure destruction)
//! - Closed `BrowserEgressProfileV1` (`unleash-browser` `web_research` +
//!   pinned mTLS `AIFM C12/C14` relay + strict dual-layer anti-SSRF + zero
//!   secret leakage)

use agentsandbox::{
    aifm::warm_pool::{
        AttemptBindingV1, CloudMissionKindV1, IsolationProfileV1, KernelIsolationKindV1,
        PodResourceAllocationV1, PodUidV1, TenantQuotaConfigV1, TerminationReasonV1,
        VirginNetworkModeV1, VirginPodCandidateV1, VirginityViolationV1,
        WARM_POOL_CONFIG_SCHEMA_V1, WarmPodStateV1, WarmPoolAuditKindV1, WarmPoolConfigV1,
        WarmPoolError, WarmPoolManager, verify_kernel_isolation_runtime_class,
        verify_runtime_class_for_profile, verify_virgin_pod,
    },
    control::egress_decision::egress_resolution_digest_v1,
    egress::{
        browser_profile::{
            BROWSER_EGRESS_PROFILE_SCHEMA_V1, BrowserEgressDenyReasonV1, BrowserEgressOutcomeV1,
            BrowserEgressProfileError, BrowserEgressProfileV1, BrowserEgressRouteV1, C12ChannelV1,
            C12RelayRequestV1, DurableConnectPermitV1, EgressMissionKindV1, IpCidrV1,
            PinnedC12EndpointV1, SsrfBlockReasonV1, parse_aifm_sha256_digest,
            validate_resolved_ip_anti_ssrf, verify_worker_zero_llm_secrets,
        },
        ids::{DigestV1, IdV1},
    },
    runtime::kubernetes::RuntimeClassObservation,
};
use std::{collections::BTreeMap, net::IpAddr};
use tempfile::TempDir;
use uuid::Uuid;

const IMMUTABLE_WORKER_IMAGE: &str = "registry.example.internal/unleash/worker@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn enabled_warm_pool_config(max_virgin_pods: usize, ttl_ms: u64) -> WarmPoolConfigV1 {
    WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.to_owned(),
        enabled: true,
        max_virgin_pods,
        virgin_pod_ttl_ms: ttl_ms,
        target_admission_latency_ms: 3_000,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 4,
            max_cpu_millicores: 4_000,
            max_memory_mib: 4_096,
        },
    }
}

fn clean_virgin_candidate(pod_name: &str, handler: &str) -> VirginPodCandidateV1 {
    VirginPodCandidateV1 {
        pod_uid: PodUidV1::random(),
        pod_name: pod_name.to_owned(),
        namespace: "ai-guard-cloud-workers".to_owned(),
        image_ref: IMMUTABLE_WORKER_IMAGE.to_owned(),
        runtime_class_name: if handler.starts_with("kata") {
            "kata-containers".to_owned()
        } else {
            "gvisor".to_owned()
        },
        runtime_class_handler: handler.to_owned(),
        runtime_class_deleting: false,
        read_only_root_filesystem: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        network_mode: VirginNetworkModeV1::None,
        mounted_volumes: vec![],
        env_vars: BTreeMap::new(),
        secret_refs: vec![],
        labels: BTreeMap::from([(
            "app.kubernetes.io/managed-by".to_owned(),
            "ai-guard-warmpool".to_owned(),
        )]),
        annotations: BTreeMap::new(),
        resources: PodResourceAllocationV1 {
            cpu_millicores: 1_000,
            memory_mib: 1_024,
        },
    }
}

fn attempt_binding(tenant_id: Uuid, kind: CloudMissionKindV1) -> AttemptBindingV1 {
    AttemptBindingV1 {
        tenant_id,
        mission_id: Uuid::new_v4(),
        attempt_id: Uuid::new_v4(),
        generation: 1,
        mission_kind: kind,
        data_workspace_id: None,
    }
}

fn sample_browser_profile(
    tenant_id: Uuid,
    mission_id: Uuid,
    attempt_id: Uuid,
    mission_kind: EgressMissionKindV1,
) -> BrowserEgressProfileV1 {
    BrowserEgressProfileV1 {
        schema_version: BROWSER_EGRESS_PROFILE_SCHEMA_V1.to_owned(),
        tenant_id,
        mission_id,
        attempt_id,
        mission_kind,
        c12_control_endpoint: PinnedC12EndpointV1 {
            host: "aifm-c12.aifm-system.svc.cluster.local".to_owned(),
            port: 8443,
            require_mtls: true,
            pinned_ca_sha256: DigestV1::of(b"aifm-c12-root-ca-fixture"),
            allowed_channels: vec![
                C12ChannelV1::Bootstrap,
                C12ChannelV1::LlmRelayC14,
                C12ChannelV1::ArtifactsC07,
                C12ChannelV1::Events,
                C12ChannelV1::Checkpoint,
                C12ChannelV1::ResumeContext,
            ],
            zero_llm_keys_in_worker: true,
            pinned_ips: vec!["10.96.12.10".parse().unwrap()],
        },
        allow_http_port_80: false,
        max_resolution_ips: 8,
        denied_extra_cidrs: vec!["203.0.114.0/24".to_owned()],
    }
}

fn active_permit(
    tenant_id: Uuid,
    mission_id: Uuid,
    attempt_id: Uuid,
    host: &str,
    port: u16,
    now_ms: i64,
    resolution_digest: Option<DigestV1>,
) -> DurableConnectPermitV1 {
    DurableConnectPermitV1 {
        permit_id: IdV1::random(),
        tenant_id,
        mission_id,
        attempt_id,
        mission_kind: EgressMissionKindV1::WebResearch,
        host: host.to_owned(),
        port,
        not_before_ms: now_ms - 1_000,
        expires_at_ms: now_ms + 60_000,
        revoked: false,
        revoked_at_ms: None,
        audit_seq: 42,
        audit_hash: DigestV1::of(b"durable-audit-entry-42").as_str().to_owned(),
        resolution_digest,
    }
}

// ============================================================================
// 1. Kernel Isolation RuntimeClass Verifier (gVisor / Kata vs runc / unknown)
// ============================================================================

#[test]
fn runtime_class_verifier_accepts_gvisor_and_kata_and_refuses_runc_or_empty() {
    for (name, handler, expected_kind) in [
        ("gvisor", "runsc", KernelIsolationKindV1::GVisor),
        ("gvisor-prod", "gvisor", KernelIsolationKindV1::GVisor),
        ("kata", "kata", KernelIsolationKindV1::KataContainers),
        (
            "kata-qemu",
            "kata-qemu",
            KernelIsolationKindV1::KataContainers,
        ),
        (
            "kata-clh",
            "kata-clh",
            KernelIsolationKindV1::KataContainers,
        ),
        ("kata-fc", "kata-fc", KernelIsolationKindV1::KataContainers),
    ] {
        let qualified = verify_kernel_isolation_runtime_class(name, handler, false)
            .expect("qualified gVisor/Kata handler must pass");
        assert_eq!(qualified.name(), name);
        assert_eq!(qualified.handler(), handler);
        assert_eq!(qualified.kind(), expected_kind);
    }

    for (name, handler, deleting) in [
        ("default", "runc", false),
        ("standard", "crun", false),
        ("unconfined", "unconfined", false),
        ("gvisor", "", false),
        ("gvisor", "default", false),
        ("kata", "kata-", false),
        ("kata", "kata-runc", false),
        ("kata", "kata-unconfined", false),
        ("gvisor", "runsc", true),
        ("INVALID_UPPER", "runsc", false),
        ("gvisor", "runsc --flag", false),
    ] {
        let err = verify_kernel_isolation_runtime_class(name, handler, deleting)
            .expect_err("unqualified/runc/deleting handler must fail closed");
        assert!(
            matches!(err, WarmPoolError::RuntimeClassNotQualified(_)),
            "unexpected error for ({name}, {handler}, {deleting}): {err:?}"
        );
    }

    // Both CloudMultiTenant and CodeDiagnosticJ05 refuse missing RuntimeClass.
    for profile in [
        IsolationProfileV1::CloudMultiTenant,
        IsolationProfileV1::CodeDiagnosticJ05,
    ] {
        assert!(matches!(
            verify_runtime_class_for_profile(profile, None),
            Err(WarmPoolError::RuntimeClassNotQualified(_))
        ));
        let runc_obs = RuntimeClassObservation {
            name: "default".to_owned(),
            handler: "runc".to_owned(),
        };
        assert!(matches!(
            verify_runtime_class_for_profile(profile, Some(&runc_obs)),
            Err(WarmPoolError::RuntimeClassNotQualified(_))
        ));
        let gvisor_obs = RuntimeClassObservation {
            name: "gvisor".to_owned(),
            handler: "runsc".to_owned(),
        };
        assert_eq!(
            verify_runtime_class_for_profile(profile, Some(&gvisor_obs))
                .unwrap()
                .kind(),
            KernelIsolationKindV1::GVisor
        );
    }
}

// ============================================================================
// 2. Strict Cloud Multi-Tenant Isolation (1 Pod = 1 attempt of 1 tenant)
// ============================================================================

#[test]
fn strict_single_tenant_pod_binding_refuses_cross_tenant_and_same_tenant_reuse() {
    // Warm-pool disabled (opt-in default), cold Pod enforcement still active!
    let cfg = WarmPoolConfigV1::default();
    assert!(!cfg.enabled);
    let mgr = WarmPoolManager::new(cfg).unwrap();

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let pod_uid = PodUidV1::random();
    let rc = RuntimeClassObservation {
        name: "kata-qemu".to_owned(),
        handler: "kata-qemu".to_owned(),
    };
    let resources = PodResourceAllocationV1 {
        cpu_millicores: 1_000,
        memory_mib: 1_024,
    };
    let binding_a1 = attempt_binding(tenant_a, CloudMissionKindV1::CodeDiagnosticJ05);

    let receipt = mgr
        .register_cold_pod_binding(
            pod_uid.clone(),
            "worker-a-1".to_owned(),
            "ai-guard-cloud".to_owned(),
            Some(&rc),
            resources,
            binding_a1.clone(),
            1_700_000_000_000,
        )
        .unwrap();
    assert!(!receipt.from_warm_pool);
    assert_eq!(
        receipt.runtime_class.kind(),
        KernelIsolationKindV1::KataContainers
    );

    // Owner verification succeeds for exact (tenant_a, mission_1, attempt_1).
    mgr.verify_pod_owner(
        &pod_uid,
        tenant_a,
        binding_a1.mission_id,
        binding_a1.attempt_id,
    )
    .unwrap();

    // Cross-tenant verify_pod_owner -> CrossTenantReuseRefused.
    assert_eq!(
        mgr.verify_pod_owner(&pod_uid, tenant_b, Uuid::new_v4(), Uuid::new_v4()),
        Err(WarmPoolError::CrossTenantReuseRefused {
            pod_uid: pod_uid.clone()
        })
    );

    // Cross-tenant attempt to bind the same Pod UID -> CrossTenantReuseRefused.
    let binding_b1 = attempt_binding(tenant_b, CloudMissionKindV1::WorkflowRun);
    assert_eq!(
        mgr.register_cold_pod_binding(
            pod_uid.clone(),
            "worker-b-hijack".to_owned(),
            "ai-guard-cloud".to_owned(),
            Some(&rc),
            resources,
            binding_b1.clone(),
            1_700_000_000_100,
        ),
        Err(WarmPoolError::CrossTenantReuseRefused {
            pod_uid: pod_uid.clone()
        })
    );

    // Same-tenant attempt to reuse the same Pod UID for a second attempt -> PodAlreadyBound.
    let binding_a2 = attempt_binding(tenant_a, CloudMissionKindV1::WorkflowRun);
    assert_eq!(
        mgr.register_cold_pod_binding(
            pod_uid.clone(),
            "worker-a-reuse".to_owned(),
            "ai-guard-cloud".to_owned(),
            Some(&rc),
            resources,
            binding_a2,
            1_700_000_000_200,
        ),
        Err(WarmPoolError::PodAlreadyBound {
            pod_uid: pod_uid.clone()
        })
    );

    // Same attempt trying to bind a second Pod -> AttemptAlreadyBound.
    assert_eq!(
        mgr.register_cold_pod_binding(
            PodUidV1::random(),
            "worker-a-dup".to_owned(),
            "ai-guard-cloud".to_owned(),
            Some(&rc),
            resources,
            binding_a1.clone(),
            1_700_000_000_300,
        ),
        Err(WarmPoolError::AttemptAlreadyBound)
    );

    // Terminate and confirm destruction, then prove cross-tenant reuse is STILL refused!
    mgr.begin_pod_termination(
        &pod_uid,
        TerminationReasonV1::AttemptCompleted,
        1_700_000_001_000,
    )
    .unwrap();
    mgr.confirm_pod_destroyed(&pod_uid, 1_700_000_002_000)
        .unwrap();

    assert_eq!(
        mgr.register_cold_pod_binding(
            pod_uid.clone(),
            "worker-b-post-term".to_owned(),
            "ai-guard-cloud".to_owned(),
            Some(&rc),
            resources,
            binding_b1,
            1_700_000_003_000,
        ),
        Err(WarmPoolError::CrossTenantReuseRefused {
            pod_uid: pod_uid.clone()
        })
    );
}

#[test]
fn durable_sqlite_registry_enforces_no_pod_reuse_across_process_restart() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("cloud-pod-registry.sqlite");
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let pod_uid = PodUidV1::random();
    let rc = RuntimeClassObservation {
        name: "gvisor".to_owned(),
        handler: "runsc".to_owned(),
    };
    let resources = PodResourceAllocationV1 {
        cpu_millicores: 2_000,
        memory_mib: 2_048,
    };

    {
        let mgr = WarmPoolManager::open_durable(&db_path, WarmPoolConfigV1::default()).unwrap();
        let binding_a = attempt_binding(tenant_a, CloudMissionKindV1::WebResearch);
        mgr.register_cold_pod_binding(
            pod_uid.clone(),
            "worker-durable-1".to_owned(),
            "ai-guard-cloud".to_owned(),
            Some(&rc),
            resources,
            binding_a,
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(mgr.tenant_quota_usage(tenant_a).unwrap().active_workers, 1);
    }

    // Reopen fresh manager from SQLite (simulating control-plane restart).
    let reopened = WarmPoolManager::open_durable(&db_path, WarmPoolConfigV1::default()).unwrap();
    assert_eq!(
        reopened
            .tenant_quota_usage(tenant_a)
            .unwrap()
            .active_workers,
        1
    );
    assert_eq!(
        reopened
            .tenant_quota_usage(tenant_b)
            .unwrap()
            .active_workers,
        0
    );

    // Tenant B trying to reuse Pod UID after restart -> CrossTenantReuseRefused.
    assert_eq!(
        reopened.register_cold_pod_binding(
            pod_uid.clone(),
            "worker-b-after-restart".to_owned(),
            "ai-guard-cloud".to_owned(),
            Some(&rc),
            resources,
            attempt_binding(tenant_b, CloudMissionKindV1::WorkflowRun),
            1_700_000_005_000,
        ),
        Err(WarmPoolError::CrossTenantReuseRefused {
            pod_uid: pod_uid.clone()
        })
    );

    // Confirm destruction persists and releases quota.
    reopened
        .begin_pod_termination(
            &pod_uid,
            TerminationReasonV1::SuspendedForApproval,
            1_700_000_006_000,
        )
        .unwrap();
    assert_eq!(
        reopened
            .tenant_quota_usage(tenant_a)
            .unwrap()
            .active_workers,
        1
    );
    reopened
        .confirm_pod_destroyed(&pod_uid, 1_700_000_007_000)
        .unwrap();
    assert_eq!(
        reopened
            .tenant_quota_usage(tenant_a)
            .unwrap()
            .active_workers,
        0
    );
}

// ============================================================================
// 3. Per-Tenant Quota & Audit Isolation
// ============================================================================

#[test]
fn per_tenant_quotas_and_audit_trails_are_strictly_isolated() {
    let mgr = WarmPoolManager::new(enabled_warm_pool_config(8, 300_000)).unwrap();
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    // Tenant A capped at 1 worker / 1000m CPU / 1024 MiB RAM.
    mgr.set_tenant_quota(
        tenant_a,
        TenantQuotaConfigV1 {
            max_active_workers: 1,
            max_cpu_millicores: 1_000,
            max_memory_mib: 1_024,
        },
    )
    .unwrap();

    for i in 0..3 {
        mgr.admit_virgin_pod(
            clean_virgin_candidate(&format!("virgin-{i}"), "runsc"),
            1_700_000_000_000,
        )
        .unwrap();
    }

    // Tenant A claims 1 pod -> OK.
    let claim_a = mgr
        .claim_virgin_pod(
            attempt_binding(tenant_a, CloudMissionKindV1::WorkflowRun),
            1_700_000_001_000,
            1_700_000_001_450,
        )
        .unwrap();
    assert!(claim_a.within_slo);
    assert_eq!(claim_a.admission_latency_ms, 450);

    // Tenant A second claim -> TenantQuotaExceeded (does NOT consume virgin pod!).
    assert!(matches!(
        mgr.claim_virgin_pod(
            attempt_binding(tenant_a, CloudMissionKindV1::WorkflowRun),
            1_700_000_002_000,
            1_700_000_002_100,
        ),
        Err(WarmPoolError::TenantQuotaExceeded(_))
    ));
    assert_eq!(mgr.virgin_pool_len().unwrap(), 2);

    // Tenant B is unaffected by Tenant A's exhausted quota!
    let claim_b = mgr
        .claim_virgin_pod(
            attempt_binding(tenant_b, CloudMissionKindV1::WebResearch),
            1_700_000_002_200,
            1_700_000_002_500,
        )
        .unwrap();
    assert_eq!(claim_b.binding.tenant_id, tenant_b);
    assert_eq!(mgr.tenant_quota_usage(tenant_b).unwrap().active_workers, 1);

    // Quota for Tenant A stays held during termination until confirmed destroyed.
    mgr.begin_pod_termination(
        &claim_a.pod_uid,
        TerminationReasonV1::AttemptCompleted,
        1_700_000_003_000,
    )
    .unwrap();
    assert_eq!(mgr.tenant_quota_usage(tenant_a).unwrap().active_workers, 1);
    mgr.confirm_pod_destroyed(&claim_a.pod_uid, 1_700_000_003_500)
        .unwrap();
    assert_eq!(mgr.tenant_quota_usage(tenant_a).unwrap().active_workers, 0);

    // Audit separation: Tenant A sees zero Tenant B events, Tenant B sees zero Tenant A events.
    let events_a = mgr.audit_events_for_tenant(tenant_a).unwrap();
    let events_b = mgr.audit_events_for_tenant(tenant_b).unwrap();
    let pool_events = mgr.pool_lifecycle_audit_events().unwrap();
    assert!(!events_a.is_empty());
    assert!(!events_b.is_empty());
    assert_eq!(pool_events.len(), 3);
    assert!(events_a.iter().all(|e| e.tenant_id == Some(tenant_a)));
    assert!(events_b.iter().all(|e| e.tenant_id == Some(tenant_b)));
    assert!(pool_events.iter().all(|e| e.tenant_id.is_none()));
    assert!(
        events_a
            .iter()
            .any(|e| e.kind == WarmPoolAuditKindV1::TenantQuotaExceeded)
    );
}

// ============================================================================
// 4. Optional Virgin Warm-Pool: Opt-In, Virginity Invariants, TTL & Partial Failure
// ============================================================================

#[test]
fn warm_pool_is_opt_in_and_disabled_by_default() {
    let default_cfg = WarmPoolConfigV1::default();
    assert!(!default_cfg.enabled);
    let mgr = WarmPoolManager::new(default_cfg).unwrap();
    assert!(!mgr.is_enabled());

    assert_eq!(
        mgr.admit_virgin_pod(
            clean_virgin_candidate("virgin-disabled", "runsc"),
            1_700_000_000_000
        ),
        Err(WarmPoolError::WarmPoolDisabled)
    );
    assert_eq!(
        mgr.claim_virgin_pod(
            attempt_binding(Uuid::new_v4(), CloudMissionKindV1::WorkflowRun),
            1_700_000_000_000,
            1_700_000_000_100,
        ),
        Err(WarmPoolError::WarmPoolDisabled)
    );
}

#[test]
fn virgin_pod_verifier_enforces_all_virginity_and_hardening_invariants() {
    let base = clean_virgin_candidate("virgin-ok", "runsc");
    assert!(verify_virgin_pod(&base).is_ok());

    // 1. Mounted volume -> rejected.
    let mut with_vol = base.clone();
    with_vol
        .mounted_volumes
        .push("tenant-workspace-pvc".to_owned());
    assert_eq!(
        verify_virgin_pod(&with_vol),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::VolumesMounted
        ))
    );

    // 2. Env var / credential -> rejected.
    let mut with_env = base.clone();
    with_env.env_vars.insert(
        "OPENROUTER_API_KEY".to_owned(),
        "sk-secret-do-not-leak".to_owned(),
    );
    let err = verify_virgin_pod(&with_env).unwrap_err();
    assert_eq!(
        err,
        WarmPoolError::VirginityViolation(VirginityViolationV1::EnvVarsPresent)
    );
    assert!(!err.to_string().contains("sk-secret-do-not-leak"));

    // 3. Secret ref -> rejected.
    let mut with_secret = base.clone();
    with_secret.secret_refs.push("aifm-worker-token".to_owned());
    assert_eq!(
        verify_virgin_pod(&with_secret),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::SecretsAttached
        ))
    );

    // 4. Tenant/mission/attempt identity label -> rejected.
    for (k, v) in [
        ("ai-guard.ovpt.io/tenant-id", "tenant-a"),
        ("ai-guard.ovpt.io/mission-id", "m1"),
        ("ai-guard.ovpt.io/attempt-id", "a1"),
        ("custom-label", "contains-secret-marker"),
    ] {
        let mut with_label = base.clone();
        with_label.labels.insert(k.to_owned(), v.to_owned());
        assert_eq!(
            verify_virgin_pod(&with_label),
            Err(WarmPoolError::VirginityViolation(
                VirginityViolationV1::IdentityLabelPresent
            ))
        );
    }

    // 5. Identity annotation -> rejected.
    let mut with_ann = base.clone();
    with_ann
        .annotations
        .insert("tenant.owner".to_owned(), "tenant-a".to_owned());
    assert_eq!(
        verify_virgin_pod(&with_ann),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::IdentityAnnotationPresent
        ))
    );

    // 6. Writable rootfs -> rejected.
    let mut writable = base.clone();
    writable.read_only_root_filesystem = false;
    assert_eq!(
        verify_virgin_pod(&writable),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::RootFilesystemWritable
        ))
    );

    // 7. Privilege escalation -> rejected.
    let mut priv_esc = base.clone();
    priv_esc.allow_privilege_escalation = true;
    assert_eq!(
        verify_virgin_pod(&priv_esc),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::PrivilegeEscalationAllowed
        ))
    );

    // 8. Root user -> rejected.
    let mut root_user = base.clone();
    root_user.run_as_non_root = false;
    assert_eq!(
        verify_virgin_pod(&root_user),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::RootUserAllowed
        ))
    );

    // 9. Network not None -> rejected.
    for mode in [
        VirginNetworkModeV1::DefaultBridge,
        VirginNetworkModeV1::Host,
        VirginNetworkModeV1::RestrictedProxy,
    ] {
        let mut net_pod = base.clone();
        net_pod.network_mode = mode;
        assert_eq!(
            verify_virgin_pod(&net_pod),
            Err(WarmPoolError::VirginityViolation(
                VirginityViolationV1::NetworkNotIsolated
            ))
        );
    }

    // 10. runc handler -> rejected.
    let mut runc_pod = base.clone();
    runc_pod.runtime_class_handler = "runc".to_owned();
    assert_eq!(
        verify_virgin_pod(&runc_pod),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::RuntimeClassNotQualified
        ))
    );

    // 11. Mutable image tag -> rejected.
    let mut mutable_img = base.clone();
    mutable_img.image_ref = "registry.example.internal/unleash/worker:latest".to_owned();
    assert_eq!(
        verify_virgin_pod(&mutable_img),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::MutableOrInvalidImage
        ))
    );

    // 12. System namespace -> rejected.
    let mut sys_ns = base.clone();
    sys_ns.namespace = "kube-system".to_owned();
    assert_eq!(
        verify_virgin_pod(&sys_ns),
        Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::ForbiddenNamespace
        ))
    );
}

#[test]
fn manager_queue_does_not_imply_observed_pod_readiness() {
    use agentsandbox::aifm::warm_pool_controller::{
        ObservedClusterPodV1, WARM_POOL_CONTROLLER_SCHEMA_V1, WarmPoolControllerConfigV1,
        reconcile_warm_pool_once,
    };
    let manager = WarmPoolManager::new(enabled_warm_pool_config(1, 60_000)).unwrap();
    let config = WarmPoolControllerConfigV1 {
        schema: WARM_POOL_CONTROLLER_SCHEMA_V1.into(),
        namespace: "ai-guard-warm-pool".into(),
        runtime_class_name: "gvisor".into(),
        expected_runtime_handler: "runsc".into(),
        network_policy_name: "ai-guard-default-deny".into(),
        image_ref: IMMUTABLE_WORKER_IMAGE.into(),
        min_ready: 1,
        max_ready: 1,
        virgin_pod_ttl_ms: 60_000,
        reconcile_interval_secs: 10,
    };
    for (time, expected_creations) in [(10_000, 1), (20_000, 0)] {
        let report = reconcile_warm_pool_once(
            &config,
            &manager,
            true,
            true,
            time,
            |name, _| {
                Ok(ObservedClusterPodV1 {
                    pod_uid: PodUidV1::random(),
                    pod_name: name.to_owned(),
                })
            },
            |_| unreachable!("the pod is still within its TTL"),
        )
        .unwrap();
        assert_eq!(report.virgin_created, expected_creations);
        assert_eq!(manager.virgin_pool_len().unwrap(), 1);
        let output = serde_json::to_value(report).unwrap();
        assert_eq!(output["virgin_pods_registered"], 1);
        assert_eq!(
            output.get("virgin_pods_ready"),
            Some(&serde_json::Value::Null)
        );
    }
}

#[test]
fn warm_pool_enforces_bounds_ttl_recycling_and_destruction_on_partial_specialization_failure() {
    let mgr = WarmPoolManager::new(enabled_warm_pool_config(2, 10_000)).unwrap();
    let t0 = 1_700_000_000_000i64;

    let pod1 = clean_virgin_candidate("virgin-1", "runsc");
    let pod2 = clean_virgin_candidate("virgin-2", "kata-clh");
    let pod3 = clean_virgin_candidate("virgin-3", "runsc");

    let uid1 = mgr.admit_virgin_pod(pod1.clone(), t0).unwrap();
    let uid2 = mgr.admit_virgin_pod(pod2, t0 + 100).unwrap();
    // Capacity is 2 -> 3rd virgin Pod refused fail-closed.
    assert_eq!(
        mgr.admit_virgin_pod(pod3, t0 + 200),
        Err(WarmPoolError::PoolCapacityReached)
    );

    // Partial specialization failure on uid1 -> irreversibly Terminated(SpecializationFailed), NEVER returned to Virgin!
    let tenant_a = Uuid::new_v4();
    let fail_err = mgr
        .claim_virgin_pod_with_specializer(
            attempt_binding(tenant_a, CloudMissionKindV1::WorkflowRun),
            t0 + 500,
            t0 + 800,
            |_receipt| Err("simulated_k8s_patch_timeout"),
        )
        .unwrap_err();
    assert_eq!(
        fail_err,
        WarmPoolError::SpecializationFailed {
            pod_uid: uid1.clone()
        }
    );
    assert!(matches!(
        mgr.pod_state(&uid1).unwrap(),
        Some(WarmPodStateV1::Terminated {
            reason: TerminationReasonV1::SpecializationFailed,
            destroyed_confirmed: false,
            ..
        })
    ));
    assert!(mgr.pending_destruction_pods().unwrap().contains(&uid1));
    // Re-admitting terminated pod1 back into Virgin is forbidden!
    assert_eq!(
        mgr.admit_virgin_pod(pod1, t0 + 900),
        Err(WarmPoolError::PodAlreadyTerminated {
            pod_uid: uid1.clone()
        })
    );
    mgr.confirm_pod_destroyed(&uid1, t0 + 1_000).unwrap();
    assert!(!mgr.pending_destruction_pods().unwrap().contains(&uid1));
    assert_eq!(mgr.tenant_quota_usage(tenant_a).unwrap().active_workers, 0);

    // Advance past TTL of uid2 (created at t0 + 100, TTL = 10_000 -> expires at t0 + 10_100).
    let expired = mgr.recycle_expired_virgin_pods(t0 + 10_100).unwrap();
    assert_eq!(expired, vec![uid2.clone()]);
    assert_eq!(mgr.virgin_pool_len().unwrap(), 0);
    assert!(matches!(
        mgr.pod_state(&uid2).unwrap(),
        Some(WarmPodStateV1::Terminated {
            reason: TerminationReasonV1::TtlExpired,
            destroyed_confirmed: false,
            ..
        })
    ));
    assert!(mgr.pending_destruction_pods().unwrap().contains(&uid2));
    // Attempting to claim after TTL expiry returns NoVirginPodAvailable (stale pod never served).
    assert_eq!(
        mgr.claim_virgin_pod(
            attempt_binding(tenant_a, CloudMissionKindV1::WorkflowRun),
            t0 + 10_200,
            t0 + 10_300,
        ),
        Err(WarmPoolError::NoVirginPodAvailable)
    );
}

#[test]
fn warm_pool_config_rejects_unknown_json_fields() {
    let raw = serde_json::json!({
        "schema_version": WARM_POOL_CONFIG_SCHEMA_V1,
        "enabled": true,
        "max_virgin_pods": 4,
        "unexpected_field": true
    });
    assert!(serde_json::from_value::<WarmPoolConfigV1>(raw).is_err());
}

// ============================================================================
// 5. Browser Egress Profile & AIFM C12/C14 Relay + Strict Anti-SSRF
// ============================================================================

#[test]
fn browser_egress_profile_closed_schema_and_mtls_zero_secret_validation() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let mut profile = sample_browser_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WebResearch,
    );
    profile.validate().unwrap();

    // Closed JSON: reject unknown fields.
    let mut raw = serde_json::to_value(&profile).unwrap();
    raw["sneaky_bypass"] = serde_json::json!(true);
    assert!(serde_json::from_value::<BrowserEgressProfileV1>(raw).is_err());

    // require_mtls = false -> refused fail-closed.
    profile.c12_control_endpoint.require_mtls = false;
    assert_eq!(
        profile.validate(),
        Err(BrowserEgressProfileError::C12MtlsRequired)
    );
    profile.c12_control_endpoint.require_mtls = true;

    // zero_llm_keys_in_worker = false -> refused fail-closed.
    profile.c12_control_endpoint.zero_llm_keys_in_worker = false;
    assert_eq!(
        profile.validate(),
        Err(BrowserEgressProfileError::WorkerLlmSecretsForbidden)
    );
}

#[test]
fn c12_c14_relay_enforces_mtls_pin_channel_and_zero_worker_llm_secrets() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let profile = sample_browser_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WorkflowRun,
    );
    let ca_pin = profile.c12_control_endpoint.pinned_ca_sha256.clone();
    let c12_ip: IpAddr = "10.96.12.10".parse().unwrap();

    let valid_req = C12RelayRequestV1 {
        host: "aifm-c12.aifm-system.svc.cluster.local".to_owned(),
        port: 8443,
        channel: C12ChannelV1::LlmRelayC14,
        using_mtls: true,
        presented_ca_sha256: Some(ca_pin.clone()),
    };

    // Clean worker env -> ALLOWED on C12ControlMtls(LlmRelayC14).
    let decision = profile
        .evaluate_c12_request(&valid_req, &[c12_ip], &["PATH", "HOME", "AIFM_MISSION_ID"])
        .unwrap();
    assert!(decision.allowed);
    assert_eq!(
        decision.route,
        Some(BrowserEgressRouteV1::C12ControlMtls {
            channel: C12ChannelV1::LlmRelayC14
        })
    );
    assert_eq!(
        decision.audit_record.outcome,
        BrowserEgressOutcomeV1::Allowed
    );

    // Worker carries ANY LLM provider API key -> DENIED (Worker Zero-Secret invariant).
    for bad_key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "BYOM_API_KEY",
        "CUSTOM_PROVIDER_API_KEY",
    ] {
        assert_eq!(
            verify_worker_zero_llm_secrets(&["PATH", bad_key]),
            Err(BrowserEgressDenyReasonV1::WorkerContainsLlmSecret)
        );
        let denied = profile
            .evaluate_c12_request(&valid_req, &[c12_ip], &["PATH", bad_key])
            .unwrap();
        assert!(!denied.allowed);
        assert_eq!(
            denied.deny_reason,
            Some(BrowserEgressDenyReasonV1::WorkerContainsLlmSecret)
        );
    }

    // Missing mTLS or mismatched CA digest -> DENIED.
    let mut no_mtls = valid_req.clone();
    no_mtls.using_mtls = false;
    let denied_mtls = profile
        .evaluate_c12_request(&no_mtls, &[c12_ip], &[])
        .unwrap();
    assert_eq!(
        denied_mtls.deny_reason,
        Some(BrowserEgressDenyReasonV1::C12MtlsPinMismatch)
    );

    let mut wrong_pin = valid_req.clone();
    wrong_pin.presented_ca_sha256 = Some(DigestV1::of(b"attacker-ca"));
    let denied_pin = profile
        .evaluate_c12_request(&wrong_pin, &[c12_ip], &[])
        .unwrap();
    assert_eq!(
        denied_pin.deny_reason,
        Some(BrowserEgressDenyReasonV1::C12MtlsPinMismatch)
    );

    // Wrong port or host -> DENIED.
    let mut wrong_port = valid_req.clone();
    wrong_port.port = 443;
    assert_eq!(
        profile
            .evaluate_c12_request(&wrong_port, &[c12_ip], &[])
            .unwrap()
            .deny_reason,
        Some(BrowserEgressDenyReasonV1::C12EndpointMismatch)
    );

    // Even for C12, cloud metadata IP is strictly blocked!
    let metadata_ip: IpAddr = "169.254.169.254".parse().unwrap();
    assert_eq!(
        profile
            .evaluate_c12_request(&valid_req, &[metadata_ip], &[])
            .unwrap()
            .deny_reason,
        Some(BrowserEgressDenyReasonV1::SsrfBlocked(
            SsrfBlockReasonV1::CloudMetadata
        ))
    );
}

#[test]
fn web_research_requires_active_durable_connect_permit_and_non_web_missions_are_denied() {
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let now_ms = 1_700_000_000_000i64;
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let resolution_digest = egress_resolution_digest_v1(&[public_ip]).unwrap();

    let web_profile = sample_browser_profile(
        tenant_a,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WebResearch,
    );
    let permit = active_permit(
        tenant_a,
        mission_id,
        attempt_id,
        "docs.example.org",
        443,
        now_ms,
        Some(resolution_digest),
    );

    // Valid web_research request with active durable permit + public IP -> ALLOWED.
    let ok = web_profile
        .evaluate_web_request(
            "https://docs.example.org/guide?page=2",
            &[public_ip],
            std::slice::from_ref(&permit),
            now_ms,
        )
        .unwrap();
    assert!(ok.allowed);
    assert_eq!(
        ok.route,
        Some(BrowserEgressRouteV1::WebResearchPermit {
            permit_id: permit.permit_id.clone(),
            port: 443
        })
    );

    // No permit for unknown host -> DENIED.
    let no_permit = web_profile
        .evaluate_web_request(
            "https://unapproved.example.net/data",
            &[public_ip],
            std::slice::from_ref(&permit),
            now_ms,
        )
        .unwrap();
    assert!(!no_permit.allowed);
    assert_eq!(
        no_permit.deny_reason,
        Some(BrowserEgressDenyReasonV1::NoMatchingConnectPermit)
    );

    // Expired permit -> DENIED.
    let expired = web_profile
        .evaluate_web_request(
            "https://docs.example.org/guide",
            &[public_ip],
            std::slice::from_ref(&permit),
            permit.expires_at_ms,
        )
        .unwrap();
    assert_eq!(
        expired.deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitExpired)
    );

    // Revoked permit -> DENIED.
    let mut revoked_permit = permit.clone();
    revoked_permit.revoked = true;
    revoked_permit.revoked_at_ms = Some(now_ms - 10);
    let revoked = web_profile
        .evaluate_web_request(
            "https://docs.example.org/guide",
            &[public_ip],
            &[revoked_permit],
            now_ms,
        )
        .unwrap();
    assert_eq!(
        revoked.deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitRevoked)
    );

    // Cross-tenant permit -> DENIED (CrossTenantPermitRefused).
    let mut other_tenant_permit = permit.clone();
    other_tenant_permit.tenant_id = tenant_b;
    let cross_tenant = web_profile
        .evaluate_web_request(
            "https://docs.example.org/guide",
            &[public_ip],
            &[other_tenant_permit],
            now_ms,
        )
        .unwrap();
    assert_eq!(
        cross_tenant.deny_reason,
        Some(BrowserEgressDenyReasonV1::CrossTenantPermitRefused)
    );

    // Non-durable permit (audit_seq == 0) -> DENIED.
    let mut non_durable = permit.clone();
    non_durable.audit_seq = 0;
    assert_eq!(
        web_profile
            .evaluate_web_request(
                "https://docs.example.org/guide",
                &[public_ip],
                &[non_durable],
                now_ms,
            )
            .unwrap()
            .deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitAuditNotDurable)
    );

    // Resolution digest mismatch (DNS rebinding after permit issuance) -> DENIED.
    let different_public_ip: IpAddr = "93.184.216.35".parse().unwrap();
    assert_eq!(
        web_profile
            .evaluate_web_request(
                "https://docs.example.org/guide",
                &[different_public_ip],
                std::slice::from_ref(&permit),
                now_ms,
            )
            .unwrap()
            .deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitResolutionDigestMismatch)
    );

    // Non-web_research missions MUST be refused for any external web host, even with a permit!
    for non_web_kind in [
        EgressMissionKindV1::WorkflowRun,
        EgressMissionKindV1::AutomationReplay,
        EgressMissionKindV1::CodeDiagnosticJ05,
        EgressMissionKindV1::CommitReview,
    ] {
        let non_web_profile =
            sample_browser_profile(tenant_a, mission_id, attempt_id, non_web_kind);
        let denied = non_web_profile
            .evaluate_web_request(
                "https://docs.example.org/guide",
                &[public_ip],
                std::slice::from_ref(&permit),
                now_ms,
            )
            .unwrap();
        assert!(!denied.allowed);
        assert_eq!(
            denied.deny_reason,
            Some(BrowserEgressDenyReasonV1::ExternalWebForbiddenForMissionKind),
            "mission kind {non_web_kind:?} must never reach external web hosts"
        );
    }
}

#[test]
fn strict_anti_ssrf_blocks_all_forbidden_hosts_urls_and_resolved_ip_ranges() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let now_ms = 1_700_000_000_000i64;
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();

    let profile = sample_browser_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WebResearch,
    );
    let permit = active_permit(
        tenant_id,
        mission_id,
        attempt_id,
        "docs.example.org",
        443,
        now_ms,
        None,
    );

    // A. Requested URL / Host SSRF & parser confusion vectors.
    let url_vectors: &[(&str, BrowserEgressDenyReasonV1)] = &[
        (
            "https://169.254.169.254/latest/meta-data/",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://127.0.0.1/admin",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://2130706433/decimal-loopback",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://0x7f000001/hex-loopback",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://127.1/shorthand-loopback",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://[::1]/ipv6-loopback",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://[::ffff:169.254.169.254]/ipv6-mapped-imds",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://[fd00:ec2::254]/latest/meta-data/",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DirectIpLiteralForbidden),
        ),
        (
            "https://metadata.google.internal/computeMetadata/v1/",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::ForbiddenMetadataHostname),
        ),
        (
            "https://metadata.google.internal./computeMetadata/v1/",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::ForbiddenMetadataHostname),
        ),
        (
            "https://metadata.goog/computeMetadata/v1/",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::ForbiddenMetadataHostname),
        ),
        (
            "https://localhost/secret",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::ForbiddenInternalHostname),
        ),
        (
            "https://sub.localhost/secret",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::ForbiddenInternalHostname),
        ),
        (
            "https://kubernetes.default.svc.cluster.local/api",
            BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::ForbiddenInternalHostname),
        ),
        (
            "file:///etc/passwd",
            BrowserEgressDenyReasonV1::SchemeNotPermitted,
        ),
        (
            "gopher://docs.example.org:443/_PING",
            BrowserEgressDenyReasonV1::SchemeNotPermitted,
        ),
        (
            "http://docs.example.org/",
            BrowserEgressDenyReasonV1::SchemeNotPermitted,
        ),
        (
            "https://docs.example.org:8443/non-standard-port",
            BrowserEgressDenyReasonV1::PortNotPermitted,
        ),
    ];

    for (url, expected_reason) in url_vectors {
        let decision = profile
            .evaluate_web_request(url, &[public_ip], std::slice::from_ref(&permit), now_ms)
            .unwrap();
        assert!(!decision.allowed, "URL {url} must be denied");
        assert_eq!(
            decision.deny_reason,
            Some(*expected_reason),
            "unexpected deny reason for URL {url}"
        );
    }

    // B. Resolved IP Anti-SSRF matrix (even for a permitted domain `docs.example.org`).
    let ip_vectors: &[(&str, SsrfBlockReasonV1)] = &[
        // RFC1918
        ("10.0.0.1", SsrfBlockReasonV1::PrivateRfc1918),
        ("172.16.0.1", SsrfBlockReasonV1::PrivateRfc1918),
        ("172.31.255.254", SsrfBlockReasonV1::PrivateRfc1918),
        ("192.168.1.1", SsrfBlockReasonV1::PrivateRfc1918),
        // Loopback
        ("127.0.0.1", SsrfBlockReasonV1::Loopback),
        ("127.10.20.30", SsrfBlockReasonV1::Loopback),
        ("::1", SsrfBlockReasonV1::Loopback),
        // Cloud metadata
        ("169.254.169.254", SsrfBlockReasonV1::CloudMetadata),
        ("169.254.170.2", SsrfBlockReasonV1::CloudMetadata),
        ("100.100.100.200", SsrfBlockReasonV1::CloudMetadata),
        ("fd00:ec2::254", SsrfBlockReasonV1::CloudMetadata),
        // Link-local
        ("169.254.10.20", SsrfBlockReasonV1::LinkLocal),
        ("fe80::1", SsrfBlockReasonV1::LinkLocal),
        // CGNAT 100.64.0.0/10
        ("100.64.0.1", SsrfBlockReasonV1::CgnatSharedSpace),
        ("100.127.255.254", SsrfBlockReasonV1::CgnatSharedSpace),
        // Multicast
        ("224.0.0.1", SsrfBlockReasonV1::Multicast),
        ("239.255.255.250", SsrfBlockReasonV1::Multicast),
        ("ff02::1", SsrfBlockReasonV1::Multicast),
        // Unspecified
        ("0.0.0.0", SsrfBlockReasonV1::Unspecified),
        ("::", SsrfBlockReasonV1::Unspecified),
        // IPv6-mapped IPv4
        ("::ffff:127.0.0.1", SsrfBlockReasonV1::Ipv6MappedIpv4),
        ("::ffff:10.0.0.1", SsrfBlockReasonV1::Ipv6MappedIpv4),
        ("::ffff:169.254.169.254", SsrfBlockReasonV1::Ipv6MappedIpv4),
        ("::ffff:93.184.216.34", SsrfBlockReasonV1::Ipv6MappedIpv4),
        // IPv6 ULA fc00::/7
        ("fc00::1", SsrfBlockReasonV1::Ipv6UniqueLocal),
        ("fd12:3456:789a::1", SsrfBlockReasonV1::Ipv6UniqueLocal),
        // Operator-denied extra CIDR (`203.0.114.0/24`)
        ("203.0.114.42", SsrfBlockReasonV1::DeniedByOperatorCidr),
    ];

    let extra_cidrs = vec![IpCidrV1::parse("203.0.114.0/24").unwrap()];
    for (ip_str, expected_reason) in ip_vectors {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            validate_resolved_ip_anti_ssrf(ip, &extra_cidrs),
            Err(*expected_reason),
            "direct IP validator mismatch for {ip_str}"
        );

        // Even when paired with a legitimate public IP (DNS split/poisoning), MUST fail closed!
        let decision = profile
            .evaluate_web_request(
                "https://docs.example.org/research",
                &[public_ip, ip],
                std::slice::from_ref(&permit),
                now_ms,
            )
            .unwrap();
        assert!(!decision.allowed, "resolved IP {ip_str} must be blocked");
        assert_eq!(
            decision.deny_reason,
            Some(BrowserEgressDenyReasonV1::SsrfBlocked(*expected_reason)),
            "unexpected SSRF block reason for resolved IP {ip_str}"
        );
    }

    // Legitimate global IPv6 unicast address passes anti-SSRF.
    let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
    assert!(validate_resolved_ip_anti_ssrf(public_v6, &extra_cidrs).is_ok());
    let ok_v6 = profile
        .evaluate_web_request(
            "https://docs.example.org/v6",
            &[public_v6],
            std::slice::from_ref(&permit),
            now_ms,
        )
        .unwrap();
    assert!(ok_v6.allowed);
}

#[test]
fn browser_egress_errors_and_audit_records_never_leak_secrets_or_query_tokens() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let now_ms = 1_700_000_000_000i64;
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();

    let profile = sample_browser_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WebResearch,
    );

    let secret_pass = "super-secret-password-987654";
    let secret_token = "sk-live-secret-bearer-xyz999";

    // 1. Userinfo credential URL -> denied & redacted, secret NEVER appears in decision/audit JSON.
    let userinfo_url =
        format!("https://alice:{secret_pass}@docs.example.org/page?token={secret_token}");
    let d1 = profile
        .evaluate_web_request(&userinfo_url, &[public_ip], &[], now_ms)
        .unwrap();
    assert_eq!(
        d1.deny_reason,
        Some(BrowserEgressDenyReasonV1::UserinfoForbidden)
    );
    let serialized_1 = serde_json::to_string(&d1).unwrap();
    assert!(!serialized_1.contains(secret_pass));
    assert!(!serialized_1.contains(secret_token));
    assert_eq!(
        d1.audit_record.target_host_redacted,
        "[redacted_invalid_target]"
    );

    // 2. Denied valid host with sensitive query parameters -> only canonical host kept, query never stored.
    let query_url =
        format!("https://docs.example.org/search?api_key={secret_token}&q=confidential");
    let d2 = profile
        .evaluate_web_request(&query_url, &[public_ip], &[], now_ms)
        .unwrap();
    assert!(!d2.allowed);
    let serialized_2 = serde_json::to_string(&d2).unwrap();
    assert!(!serialized_2.contains(secret_token));
    assert!(!serialized_2.contains("confidential"));
    assert_eq!(d2.audit_record.target_host_redacted, "docs.example.org");
}

#[test]
fn c12_channels_cover_tool_proxy_and_adr0012_routes_with_strict_path_bounds() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let mut profile = sample_browser_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::AutomationReplay,
    );
    profile.c12_control_endpoint.allowed_channels = vec![
        C12ChannelV1::Bootstrap,
        C12ChannelV1::LlmRelayC14,
        C12ChannelV1::ArtifactsC07,
        C12ChannelV1::Events,
        C12ChannelV1::Checkpoint,
        C12ChannelV1::ResumeContext,
        C12ChannelV1::ToolProxyExecute,
        C12ChannelV1::ShardContext,
        C12ChannelV1::ItemCommit,
        C12ChannelV1::BatchReport,
    ];
    profile.validate().expect("all 10 C12 channels valid");
    let ca_pin = profile.c12_control_endpoint.pinned_ca_sha256.clone();
    let c12_ip: IpAddr = "10.96.12.10".parse().unwrap();

    for (channel, wire_name, expected_path) in [
        (
            C12ChannelV1::ToolProxyExecute,
            "\"tool_proxy_execute\"",
            "/internal/v1/worker-missions/tool-proxy/execute",
        ),
        (
            C12ChannelV1::ShardContext,
            "\"shard_context\"",
            "/internal/v1/worker-missions/shard-context",
        ),
        (
            C12ChannelV1::ItemCommit,
            "\"item_commit\"",
            "/internal/v1/worker-missions/item-commit",
        ),
        (
            C12ChannelV1::BatchReport,
            "\"batch_report\"",
            "/internal/v1/worker-missions/batch-report",
        ),
    ] {
        assert_eq!(serde_json::to_string(&channel).unwrap(), wire_name);
        assert_eq!(
            serde_json::from_str::<C12ChannelV1>(wire_name).unwrap(),
            channel
        );
        assert_eq!(channel.path_prefix(), expected_path);

        let req = C12RelayRequestV1 {
            host: "aifm-c12.aifm-system.svc.cluster.local".into(),
            port: 8443,
            channel,
            using_mtls: true,
            presented_ca_sha256: Some(ca_pin.clone()),
        };

        let ok = profile
            .evaluate_c12_request_with_path(&req, expected_path, &[c12_ip], &[])
            .unwrap();
        assert!(ok.allowed, "exact canonical path {expected_path} must pass");
        assert_eq!(
            ok.route,
            Some(BrowserEgressRouteV1::C12ControlMtls { channel })
        );

        // Traversal, percent-encoded / double-encoded traversal, path params, empty segments,
        // whitespace, sibling prefix, and query/fragment must fail closed.
        for bad_path in [
            format!("{expected_path}/../admin"),
            format!("{expected_path}/./secret"),
            format!("{expected_path}/..;/admin"),
            format!("{expected_path}/%2e%2e/admin"),
            format!("{expected_path}/%252e%252e/admin"),
            format!("{expected_path}/%00"),
            format!("{expected_path}/%2Fadmin"),
            format!("{expected_path}/%5Cadmin"),
            format!("{expected_path}//admin"),
            format!("{expected_path};param=1"),
            format!("{expected_path}/foo bar"),
            format!("{expected_path}/"),
            format!("{expected_path}2"),
            format!("{expected_path}?token=abc"),
            format!("{expected_path}#frag"),
            "/internal/v1/worker-missions/fetch".to_owned(),
        ] {
            let denied = profile
                .evaluate_c12_request_with_path(&req, &bad_path, &[c12_ip], &[])
                .unwrap();
            assert!(!denied.allowed, "bad path {bad_path} must be denied");
            assert_eq!(
                denied.deny_reason,
                Some(BrowserEgressDenyReasonV1::C12ChannelNotAllowed)
            );
        }
    }
}

#[test]
fn browser_and_c12_egress_normalize_sha256_prefixed_and_raw_digests_strictly() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let now_ms = 1_700_000_000_000i64;
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let c12_ip: IpAddr = "10.96.12.10".parse().unwrap();

    let raw_ca = DigestV1::of(b"aifm-c12-root-ca-fixture");
    let prefixed_ca = format!("sha256:{}", raw_ca.as_str());
    assert_eq!(parse_aifm_sha256_digest(&prefixed_ca).unwrap(), raw_ca);
    assert_eq!(parse_aifm_sha256_digest(raw_ca.as_str()).unwrap(), raw_ca);

    for invalid in [
        "",
        "sha256:",
        &format!("SHA256:{}", raw_ca.as_str()),
        &format!("sha256:{}", raw_ca.as_str().to_uppercase()),
        &format!("sha256:sha256:{}", raw_ca.as_str()),
        &format!("md5:{}", raw_ca.as_str()),
        &format!(" sha256:{}", raw_ca.as_str()),
        &format!("sha256:{} ", raw_ca.as_str()),
        &format!("sha256:{}", &raw_ca.as_str()[..63]),
    ] {
        assert!(
            parse_aifm_sha256_digest(invalid).is_err(),
            "malformed digest '{invalid}' must fail closed"
        );
    }

    // Wire deserialization: profile carries `sha256:<64hex>` CA pin, C12 request carries raw `<64hex>`
    // (and vice versa), and permit carries `sha256:<64hex>` resolution_digest matching
    // `egress_resolution_digest_v1`.
    let raw_res = egress_resolution_digest_v1(&[public_ip]).unwrap();
    let prefixed_res = format!("sha256:{}", raw_res.as_str());

    let profile_json = serde_json::json!({
        "schema_version": BROWSER_EGRESS_PROFILE_SCHEMA_V1,
        "tenant_id": tenant_id,
        "mission_id": mission_id,
        "attempt_id": attempt_id,
        "mission_kind": "web_research",
        "c12_control_endpoint": {
            "host": "aifm-c12.aifm-system.svc.cluster.local",
            "port": 8443,
            "require_mtls": true,
            "pinned_ca_sha256": prefixed_ca,
            "allowed_channels": ["llm_relay_c14", "tool_proxy_execute"],
            "zero_llm_keys_in_worker": true,
            "pinned_ips": ["10.96.12.10"]
        },
        "allow_http_port_80": false,
        "max_resolution_ips": 8,
        "denied_extra_cidrs": []
    });
    let profile: BrowserEgressProfileV1 = serde_json::from_value(profile_json).unwrap();
    assert_eq!(profile.c12_control_endpoint.pinned_ca_sha256, raw_ca);

    let c12_req_raw: C12RelayRequestV1 = serde_json::from_value(serde_json::json!({
        "host": "aifm-c12.aifm-system.svc.cluster.local",
        "port": 8443,
        "channel": "tool_proxy_execute",
        "using_mtls": true,
        "presented_ca_sha256": raw_ca.as_str()
    }))
    .unwrap();
    let c12_dec = profile
        .evaluate_c12_request_with_path(
            &c12_req_raw,
            "/internal/v1/worker-missions/tool-proxy/execute",
            &[c12_ip],
            &[],
        )
        .unwrap();
    assert!(c12_dec.allowed);

    let c12_req_prefixed: C12RelayRequestV1 = serde_json::from_value(serde_json::json!({
        "host": "aifm-c12.aifm-system.svc.cluster.local",
        "port": 8443,
        "channel": "llm_relay_c14",
        "using_mtls": true,
        "presented_ca_sha256": format!("sha256:{}", raw_ca.as_str())
    }))
    .unwrap();
    assert!(
        profile
            .evaluate_c12_request_with_path(
                &c12_req_prefixed,
                "/internal/v1/worker-missions/llm-relay",
                &[c12_ip],
                &[],
            )
            .unwrap()
            .allowed
    );

    let permit: DurableConnectPermitV1 = serde_json::from_value(serde_json::json!({
        "permit_id": IdV1::random(),
        "tenant_id": tenant_id,
        "mission_id": mission_id,
        "attempt_id": attempt_id,
        "host": "docs.example.org",
        "port": 443,
        "not_before_ms": now_ms - 1_000,
        "expires_at_ms": now_ms + 60_000,
        "revoked": false,
        "audit_seq": 7,
        "audit_hash": format!("sha256:{}", "e".repeat(64)),
        "resolution_digest": prefixed_res
    }))
    .unwrap();
    assert_eq!(permit.resolution_digest, Some(raw_res));
    let web_dec = profile
        .evaluate_web_request(
            "https://docs.example.org/spec",
            &[public_ip],
            &[permit],
            now_ms,
        )
        .unwrap();
    assert!(web_dec.allowed);
}
