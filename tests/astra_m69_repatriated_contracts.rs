//! Non-regression contracts for the 15 Mandat 69 (Astra 6.3) commits repatriated
//! in Mandat 75 (`ASTRA-123`, `ASTRA-124`, `ASTRA-126`, `ASTRA-128`, `ASTRA-129`,
//! `ASTRA-130`, `ASTRA-177`).
//! (`ASTRA-074`, `ASTRA-122`, `ASTRA-127` also have lib unit tests; `ASTRA-075`,
//! `ASTRA-117..119`, `ASTRA-179` have their own dedicated test crates.)

use agentsandbox::{
    aifm::{
        AifmStore, AttemptBindingV1, CloudMissionKindV1, PERSISTENT_WORKSPACE_SCHEMA_V1,
        PersistentWorkspaceC14RelayConfigV1, PersistentWorkspaceRecordV1,
        PersistentWorkspaceResourcesV1, PersistentWorkspaceRuntimeKindV1,
        PersistentWorkspaceStateV1, PodResourceAllocationV1, PodUidV1, TerminationReasonV1,
        VirginNetworkModeV1, VirginPodCandidateV1, WarmPodStateV1, WarmPoolConfigV1,
        WarmPoolManager,
        warm_pool_controller::{
            ObservedClusterPodV1, WARM_POOL_CONTROLLER_SCHEMA_V1, WarmPoolControllerConfigV1,
            reconcile_warm_pool_once,
        },
    },
    guard_v1::wire::GuardErrorCodeV1,
    redaction::Redactor,
};
use rusqlite::Connection;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use uuid::Uuid;

fn repo_file(rel: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

#[test]
fn astra_177_guard_v1_error_schema_matches_all_rust_error_codes_exactly() {
    let raw = repo_file("schemas/guard-v1-error.schema.json");
    let schema: Value = serde_json::from_str(&raw).expect("valid JSON schema");
    let schema_codes: BTreeSet<String> = schema
        .pointer("/properties/error/properties/code/enum")
        .and_then(Value::as_array)
        .expect("closed error.code enum array")
        .iter()
        .map(|v| v.as_str().expect("string enum member").to_owned())
        .collect();

    assert!(
        schema_codes.contains("REQUEST_TIMEOUT"),
        "ASTRA-177: REQUEST_TIMEOUT must be declared in closed error schema"
    );

    let all_rust_variants = [
        GuardErrorCodeV1::InvalidRequest,
        GuardErrorCodeV1::DuplicateJsonKey,
        GuardErrorCodeV1::UnknownField,
        GuardErrorCodeV1::UnsupportedContractVersion,
        GuardErrorCodeV1::SecretRejected,
        GuardErrorCodeV1::InvalidDeadline,
        GuardErrorCodeV1::Unauthorized,
        GuardErrorCodeV1::ForbiddenRole,
        GuardErrorCodeV1::TenantMismatch,
        GuardErrorCodeV1::MtlsIdentityMismatch,
        GuardErrorCodeV1::NotFound,
        GuardErrorCodeV1::IdempotencyConflict,
        GuardErrorCodeV1::RevisionConflict,
        GuardErrorCodeV1::ApprovalStateConflict,
        GuardErrorCodeV1::PayloadTooLarge,
        GuardErrorCodeV1::RequestTimeout,
        GuardErrorCodeV1::UnsupportedMediaType,
        GuardErrorCodeV1::RateLimited,
        GuardErrorCodeV1::InternalError,
        GuardErrorCodeV1::AuditIntegrityError,
        GuardErrorCodeV1::UpstreamJevUnavailable,
        GuardErrorCodeV1::ServiceUnavailable,
        GuardErrorCodeV1::BudgetExhausted,
    ];
    let rust_codes: BTreeSet<String> = all_rust_variants
        .iter()
        .map(|variant| {
            serde_json::to_value(variant)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();

    assert_eq!(
        rust_codes, schema_codes,
        "GuardErrorCodeV1 variants and schemas/guard-v1-error.schema.json enum must match 1:1"
    );
}

#[test]
fn astra_124_unconfirmed_deletion_keeps_quota_held_until_404_is_observed() {
    let cfg = WarmPoolControllerConfigV1 {
        schema: WARM_POOL_CONTROLLER_SCHEMA_V1.into(),
        namespace: "ai-guard-warm-pool".into(),
        runtime_class_name: "gvisor".into(),
        expected_runtime_handler: "runsc".into(),
        network_policy_name: "ai-guard-default-deny".into(),
        image_ref: format!(
            "docker.io/dolicorp/ai-guard-worker@sha256:{}",
            "b".repeat(64)
        ),
        min_ready: 0,
        max_ready: 4,
        virgin_pod_ttl_ms: 60_000,
        reconcile_interval_secs: 10,
    };
    let manager = WarmPoolManager::new(WarmPoolConfigV1 {
        enabled: true,
        max_virgin_pods: 4,
        virgin_pod_ttl_ms: 60_000,
        ..Default::default()
    })
    .unwrap();

    let pod_uid = PodUidV1::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").unwrap();
    manager
        .admit_virgin_pod(
            VirginPodCandidateV1 {
                pod_uid: pod_uid.clone(),
                pod_name: "ai-guard-wp-124test".into(),
                namespace: cfg.namespace.clone(),
                image_ref: cfg.image_ref.clone(),
                runtime_class_name: "gvisor".into(),
                runtime_class_handler: "runsc".into(),
                runtime_class_deleting: false,
                read_only_root_filesystem: true,
                allow_privilege_escalation: false,
                run_as_non_root: true,
                network_mode: VirginNetworkModeV1::None,
                mounted_volumes: Vec::new(),
                env_vars: BTreeMap::new(),
                secret_refs: Vec::new(),
                labels: BTreeMap::new(),
                annotations: BTreeMap::new(),
                resources: PodResourceAllocationV1 {
                    cpu_millicores: 1_000,
                    memory_mib: 512,
                },
            },
            1_000,
        )
        .unwrap();

    let tenant_id = Uuid::new_v4();
    let binding = AttemptBindingV1 {
        tenant_id,
        mission_id: Uuid::new_v4(),
        attempt_id: Uuid::new_v4(),
        generation: 1,
        mission_kind: CloudMissionKindV1::WorkflowRun,
        data_workspace_id: None,
    };
    manager.claim_virgin_pod(binding, 2_000, 2_000).unwrap();
    manager
        .begin_pod_termination(&pod_uid, TerminationReasonV1::RevokedKillSwitch, 3_000)
        .unwrap();
    assert_eq!(
        manager
            .tenant_quota_usage(tenant_id)
            .unwrap()
            .active_workers,
        1
    );

    // First pass: delete returns Ok(false) (Pod accepted HTTP 202 and still terminating).
    let pass1 = reconcile_warm_pool_once(
        &cfg,
        &manager,
        true,
        true,
        4_000,
        |_, _| {
            Ok(ObservedClusterPodV1 {
                pod_uid: PodUidV1::parse("11111111-2222-4333-8444-555555555555").unwrap(),
                pod_name: "unused".into(),
            })
        },
        |_| Ok(false),
    )
    .unwrap();
    assert_eq!(pass1.pending_destroyed, 0);
    assert_eq!(
        manager
            .tenant_quota_usage(tenant_id)
            .unwrap()
            .active_workers,
        1,
        "ASTRA-124: quota MUST remain held while deletion is still in progress (Ok(false))"
    );
    assert!(matches!(
        manager.pod_state(&pod_uid).unwrap(),
        Some(WarmPodStateV1::Terminated {
            destroyed_confirmed: false,
            ..
        })
    ));

    // Second pass: delete returns Ok(true) (post-DELETE GET returned 404 NotFound).
    let pass2 = reconcile_warm_pool_once(
        &cfg,
        &manager,
        true,
        true,
        5_000,
        |_, _| unreachable!(),
        |_| Ok(true),
    )
    .unwrap();
    assert_eq!(pass2.pending_destroyed, 1);
    assert_eq!(
        manager
            .tenant_quota_usage(tenant_id)
            .unwrap()
            .active_workers,
        0,
        "ASTRA-124: quota releases only once Pod absence is confirmed (Ok(true))"
    );
    assert!(matches!(
        manager.pod_state(&pod_uid).unwrap(),
        Some(WarmPodStateV1::Terminated {
            destroyed_confirmed: true,
            ..
        })
    ));
}

#[test]
fn astra_130_persistent_workspace_lifecycle_audits_preserve_data_workspace_id() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let inst_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let dws_id = Uuid::new_v4();
    let ws_id = Uuid::new_v4();
    let policy_json = r#"{"allowed_argv":[["/usr/local/bin/unleash-worker"]],"denied_executables":["sh","bash","curl","wget","rm","dd","mkfs","mount","umount","sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"]}"#;
    let policy_sha = format!("sha256:{:x}", Sha256::digest(policy_json.as_bytes()));
    let store = AifmStore::open(
        dir.path(),
        inst_id,
        tenant_id,
        policy_json,
        &policy_sha,
        "file",
        1_893_500_000,
        Redactor::new(Vec::new()),
    )
    .unwrap();

    let rec = PersistentWorkspaceRecordV1 {
        schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
        workspace_id: ws_id,
        installation_id: inst_id,
        tenant_id,
        owner_principal_id: "alice".into(),
        owner_display_name: "Alice".into(),
        label: "Atelier RH".into(),
        state: PersistentWorkspaceStateV1::Provisioning,
        generation: 1,
        runtime_kind: PersistentWorkspaceRuntimeKindV1::Docker,
        image_digest: format!("sha256:{}", "a".repeat(64)),
        image_ref: format!("docker.io/dolicorp/unleash@sha256:{}", "a".repeat(64)),
        volume_name: "aig-ws-vol-test".into(),
        workload_name: "aig-ws-test".into(),
        internal_ui_endpoint: None,
        ui_base_path: format!("/ui-proxy/workspaces/{ws_id}"),
        resources: PersistentWorkspaceResourcesV1::default(),
        idle_sleep_secs: 600,
        ttl_secs: 3600,
        c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
            relay_url: "https://relay.example.invalid".into(),
            model_profile_id: "default".into(),
            guardport_url: "https://guard.example.invalid".into(),
            mtls_secret_name: None,
            return_url: None,
            internal_ui_port: 8787,
        },
        latest_checkpoint_sha256: None,
        latest_checkpoint_bytes: None,
        storage_bytes_used: 0,
        created_at: 1_893_500_000,
        updated_at: 1_893_500_000,
        last_active_at: 1_893_500_000,
        expires_at: 1_893_503_600,
        killed_at: None,
        kill_reason: None,
        data_workspace_id: Some(dws_id),
        data_workspace_slug: Some("ws-rh".into()),
    };
    store
        .create_persistent_workspace(&rec, &[0x11; 32], "op", None, 1_893_500_000)
        .unwrap();
    store
        .record_persistent_workspace_start_intent(inst_id, tenant_id, ws_id, "op", 1_893_500_001)
        .unwrap();
    store
        .mark_persistent_workspace_running(
            inst_id,
            tenant_id,
            ws_id,
            "http://127.0.0.1:8787",
            "op",
            || 1_893_500_002,
        )
        .unwrap();
    store
        .record_persistent_workspace_checkpoint(
            inst_id,
            tenant_id,
            ws_id,
            Uuid::new_v4(),
            &"c".repeat(64),
            128,
            "op",
            1_893_500_003,
        )
        .unwrap();
    store
        .mark_persistent_workspace_paused(inst_id, tenant_id, ws_id, "op", "idle", 1_893_500_004)
        .unwrap();
    store
        .revoke_persistent_workspace_ui_access(
            inst_id,
            tenant_id,
            ws_id,
            "op",
            "test_kill",
            1_893_500_005,
        )
        .unwrap();
    store
        .kill_persistent_workspace(
            inst_id,
            tenant_id,
            ws_id,
            "op",
            "test_kill",
            false,
            1_893_500_006,
        )
        .unwrap();
    drop(store);

    let conn = Connection::open(dir.path().join("aifm_control.sqlite")).unwrap();
    let mut stmt = conn
        .prepare("SELECT kind, data_workspace_id, payload_json FROM aifm_audit_events")
        .unwrap();
    let rows: Vec<(String, Option<String>, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();

    let expected_dws = dws_id.to_string();
    for required_kind in [
        "persistent_workspace.created",
        "persistent_workspace.start_requested",
        "persistent_workspace.started",
        "persistent_workspace.checkpointed",
        "persistent_workspace.paused",
        "persistent_workspace.kill_requested",
        "persistent_workspace.killed",
    ] {
        let found = rows
            .iter()
            .find(|(kind, _, _)| kind == required_kind)
            .unwrap_or_else(|| panic!("missing audit event {required_kind}"));
        assert_eq!(
            found.1.as_deref(),
            Some(expected_dws.as_str()),
            "ASTRA-130: {required_kind} must populate indexed aifm_audit_events.data_workspace_id"
        );
        let payload: Value = serde_json::from_str(&found.2).unwrap();
        assert_eq!(
            payload["data_workspace_id"].as_str(),
            Some(expected_dws.as_str()),
            "ASTRA-130: {required_kind} payload must carry data_workspace_id"
        );
    }
}

#[test]
fn astra_123_126_128_129_static_contracts_stay_locked() {
    // ASTRA-123 / M299-B2: warm-pool-controller Deployment checks marker age <= 120s
    // via native zero-shell `agentsandbox container-init probe-ready-file`.
    let deploy =
        repo_file("deploy/kubernetes/homelab/components/warm-pool-controller/deployment.yaml");
    assert!(
        deploy.contains("\"probe-ready-file\"")
            && deploy.contains("\"/tmp/warm-pool-controller.ready\"")
            && deploy.contains("\"--max-age-secs\"")
            && deploy.contains("\"120\""),
        "ASTRA-123 / M299-B2: warm-pool-controller probes must enforce 120s marker freshness natively"
    );

    // ASTRA-126: gateway_server emits structured service.drain_timeout, never raw eprintln!
    let gw = repo_file("src/gateway_server.rs");
    assert!(
        gw.contains("\"service.drain_timeout\"") && !gw.contains("eprintln!"),
        "ASTRA-126: gateway_server drain timeout must use structured NDJSON logging"
    );

    // ASTRA-128: Mode 2 documentation consistently states 35 endpoints / 29 path templates.
    for doc in [
        "README.md",
        "README.fr.md",
        "docs/aifm-integration.md",
        "docs/aifm-integration.fr.md",
    ] {
        let content = repo_file(doc);
        assert!(
            content.contains("35") && content.contains("29"),
            "ASTRA-128: {doc} must document 35 Mode 2 routes / 29 path templates"
        );
    }
    let arch = repo_file("docs/engineering/ARCHITECTURE_CONTRACT.md");
    assert!(
        arch.contains("**35**") && arch.contains("**29**"),
        "ASTRA-128: ARCHITECTURE_CONTRACT.md must document 35 operations / 29 path templates"
    );

    // ASTRA-129: USAGE_METERING.md documents native admin usage route, not retired /api/v1/usage.
    let metering = repo_file("docs/engineering/USAGE_METERING.md");
    assert!(
        metering.contains("GET /api/v1/human/admin/usage")
            && metering.contains("HumanUsagePageV1")
            && !metering.contains("`GET /api/v1/usage`"),
        "ASTRA-129: USAGE_METERING.md must document GET /api/v1/human/admin/usage"
    );
}
