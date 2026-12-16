//! Mandat 53 — Deep Protocol, Redaction, Concurrency, Tenancy & Store Lifecycle Matrix Tests.
//!
//! Zero-mock, high-signal adversarial & boundary test coverage extending the permanent CI suite:
//! 1. `IpCidrV1` parse & containment boundary matrix (IPv4/IPv6 prefixes, malformed inputs, zone IDs).
//! 2. `BrowserEgressProfileV1` adversarial web redirect chain, HTTPS->HTTP downgrade, DNS rebinding, and `workflow_run` denial.
//! 3. `BrowserEgressProfileV1` C12 mTLS relay path traversal (`/../`, `%2e%2e`, double slash, query injection, non-mTLS, wrong CA pin, worker LLM secret).
//! 4. `Redactor` exhaustive secret scrubbing (text + nested JSON + clip + idempotence + union/covers invariants).
//! 5. `validate_tenant_id` & `parse_aifm_sha256_digest` strict boundary & injection rejection matrix.
//! 6. `WarmPoolManager` 16-thread concurrent claim stress (strictly 0 double-binding of any `pod_uid`, tenant quota enforced).
//! 7. `GuardPort v1.1` closed-world `serde(deny_unknown_fields)` & strict `audit` field validation matrix.
//! 8. `PersistentSessionStore` real per-tenant SQLite cold-restart, cross-tenant uniform `None`, audit chain verification & Zero-Secret env allowlist/denylist.

use agentsandbox::{
    aifm::warm_pool::{
        AttemptBindingV1, CloudMissionKindV1, IsolationProfileV1, PodResourceAllocationV1,
        PodUidV1, TenantQuotaConfigV1, TerminationReasonV1, VirginNetworkModeV1,
        VirginPodCandidateV1, WARM_POOL_CONFIG_SCHEMA_V1, WarmPoolConfigV1, WarmPoolManager,
    },
    control::egress_decision::egress_resolution_digest_v1,
    egress::{
        browser_profile::{
            BROWSER_EGRESS_PROFILE_SCHEMA_V1, BrowserEgressDenyReasonV1, BrowserEgressOutcomeV1,
            BrowserEgressProfileV1, C12ChannelV1, C12RelayRequestV1, DurableConnectPermitV1,
            EgressMissionKindV1, IpCidrV1, PinnedC12EndpointV1, parse_aifm_sha256_digest,
        },
        ids::{DigestV1, IdV1},
    },
    guard_v1::wire::{
        GuardEvaluateRequestV1_1, GuardRevocationRequestV1, GuardRevocationResponseV1,
    },
    persistent_session::{
        PERSISTENT_SESSION_SCHEMA_V1, PersistentContainerHardeningV1, PersistentEgressModeV1,
        PersistentSessionCreateRequestV1, PersistentSessionQuotaV1, PersistentSessionRecordV1,
        PersistentSessionStateV1, PersistentSessionStore,
    },
    redaction::{Redactor, clip},
    tenancy::validate_tenant_id,
};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, Barrier},
    thread,
};
use tempfile::TempDir;
use uuid::Uuid;

const IMMUTABLE_IMAGE: &str = "registry.example.internal/unleash/worker@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn pinned_ca_digest() -> DigestV1 {
    DigestV1::parse(&"a".repeat(64)).expect("valid ca sha256")
}

fn build_profile(
    tenant_id: Uuid,
    mission_id: Uuid,
    attempt_id: Uuid,
    kind: EgressMissionKindV1,
) -> BrowserEgressProfileV1 {
    BrowserEgressProfileV1 {
        schema_version: BROWSER_EGRESS_PROFILE_SCHEMA_V1.to_owned(),
        tenant_id,
        mission_id,
        attempt_id,
        mission_kind: kind,
        c12_control_endpoint: PinnedC12EndpointV1 {
            host: "engine-v1.ovpt-aifm.svc.cluster.local".to_owned(),
            port: 8447,
            require_mtls: true,
            pinned_ca_sha256: pinned_ca_digest(),
            allowed_channels: vec![C12ChannelV1::LlmRelayC14, C12ChannelV1::Events],
            zero_llm_keys_in_worker: true,
            pinned_ips: vec![],
        },
        allow_http_port_80: false,
        max_resolution_ips: 8,
        denied_extra_cidrs: vec!["198.51.100.0/24".to_owned()],
    }
}

#[test]
fn m53_ip_cidr_parse_and_containment_boundary_matrix() {
    let v4 = IpCidrV1::parse("198.51.100.0/24").expect("valid IPv4 CIDR");
    assert!(v4.contains("198.51.100.1".parse().unwrap()));
    assert!(v4.contains("198.51.100.254".parse().unwrap()));
    assert!(!v4.contains("198.51.101.1".parse().unwrap()));
    assert!(!v4.contains("::1".parse().unwrap()));

    let v4_exact = IpCidrV1::parse("93.184.216.34/32").expect("valid /32 CIDR");
    assert!(v4_exact.contains("93.184.216.34".parse().unwrap()));
    assert!(!v4_exact.contains("93.184.216.35".parse().unwrap()));

    let v6 = IpCidrV1::parse("2001:db8::/32").expect("valid IPv6 CIDR");
    assert!(v6.contains("2001:db8::1".parse().unwrap()));
    assert!(!v6.contains("2001:db9::1".parse().unwrap()));
    assert!(!v6.contains("93.184.216.34".parse().unwrap()));

    for invalid in [
        "",
        "198.51.100.0",
        "198.51.100.0/33",
        "198.51.100.0/-1",
        "198.51.100.0/08",
        "999.0.0.1/24",
        "2001:db8::/129",
        "fe80::1%eth0/64",
        "not-an-ip/24",
        "10.0.0.1/24/extra",
    ] {
        assert!(
            IpCidrV1::parse(invalid).is_err(),
            "Malformed CIDR `{invalid}` MUST be rejected fail-closed"
        );
    }
}

#[test]
fn m53_browser_egress_redirect_downgrade_rebinding_and_workflow_denial_matrix() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let profile = build_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WebResearch,
    );
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let digest = egress_resolution_digest_v1(&[public_ip]).expect("resolution digest");

    let permit = DurableConnectPermitV1 {
        permit_id: IdV1::new(Uuid::new_v4()).unwrap(),
        tenant_id,
        mission_id,
        attempt_id,
        mission_kind: EgressMissionKindV1::WebResearch,
        host: "docs.example.com".to_owned(),
        port: 443,
        not_before_ms: 1_800_000_000_000,
        expires_at_ms: 2_000_000_000_000,
        revoked: false,
        revoked_at_ms: None,
        audit_seq: 1,
        audit_hash: "c".repeat(64),
        resolution_digest: Some(digest),
    };

    // 1. Nominal HTTPS web_research succeeds
    let ok = profile
        .evaluate_web_request(
            "https://docs.example.com/guide",
            &[public_ip],
            std::slice::from_ref(&permit),
            1_900_000_000_000,
        )
        .expect("nominal web request");
    assert!(ok.allowed);
    assert_eq!(ok.audit_record.outcome, BrowserEgressOutcomeV1::Allowed);

    // 2. DNS rebinding: resolved IP changed after permit issuance -> MUST deny
    let rebound_ip: IpAddr = "140.82.121.6".parse().unwrap();
    let rebind = profile
        .evaluate_web_request(
            "https://docs.example.com/guide",
            &[rebound_ip],
            std::slice::from_ref(&permit),
            1_900_000_000_000,
        )
        .expect("rebinding evaluation");
    assert!(!rebind.allowed);
    assert_eq!(rebind.audit_record.outcome, BrowserEgressOutcomeV1::Denied);
    assert_eq!(
        rebind.deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitResolutionDigestMismatch)
    );

    // 3. Expired permit -> MUST deny
    let expired = profile
        .evaluate_web_request(
            "https://docs.example.com/guide",
            &[public_ip],
            std::slice::from_ref(&permit),
            2_500_000_000_000,
        )
        .expect("expired permit evaluation");
    assert!(!expired.allowed);
    assert_eq!(expired.audit_record.outcome, BrowserEgressOutcomeV1::Denied);
    assert_eq!(
        expired.deny_reason,
        Some(BrowserEgressDenyReasonV1::PermitExpired)
    );

    // 4. Cross-tenant permit -> MUST deny without leaking permit_id
    let mut other_tenant_permit = permit.clone();
    other_tenant_permit.tenant_id = Uuid::new_v4();
    let cross_tenant = profile
        .evaluate_web_request(
            "https://docs.example.com/guide",
            &[public_ip],
            &[other_tenant_permit],
            1_900_000_000_000,
        )
        .expect("cross-tenant permit eval");
    assert!(!cross_tenant.allowed);
    assert_eq!(
        cross_tenant.deny_reason,
        Some(BrowserEgressDenyReasonV1::CrossTenantPermitRefused)
    );
    assert!(cross_tenant.audit_record.permit_id.is_none());

    // 5. Redirect downgrade HTTPS -> HTTP -> MUST deny
    let downgrade = profile
        .evaluate_redirect_hop(
            "https://docs.example.com/start",
            "http://docs.example.com/downgraded",
            0,
            3,
            &[public_ip],
            std::slice::from_ref(&permit),
            1_900_000_000_000,
        )
        .expect("downgrade redirect eval");
    assert!(!downgrade.allowed);
    assert_eq!(
        downgrade.deny_reason,
        Some(BrowserEgressDenyReasonV1::SchemeNotPermitted)
    );

    // 6. Redirect hop ceiling exceeded -> MUST deny
    let hop_limit = profile
        .evaluate_redirect_hop(
            "https://docs.example.com/start",
            "https://docs.example.com/loop",
            3,
            3,
            &[public_ip],
            std::slice::from_ref(&permit),
            1_900_000_000_000,
        )
        .expect("hop limit eval");
    assert!(!hop_limit.allowed);
    assert_eq!(
        hop_limit.deny_reason,
        Some(BrowserEgressDenyReasonV1::RedirectHopLimitExceeded)
    );

    // 7. Redirect into Cloud IMDS SSRF IP -> MUST deny
    let ssrf_hop = profile
        .evaluate_redirect_hop(
            "https://docs.example.com/start",
            "https://evil-redirect.example.com/imds",
            0,
            3,
            &["169.254.169.254".parse().unwrap()],
            &[],
            1_900_000_000_000,
        )
        .expect("ssrf hop eval");
    assert!(!ssrf_hop.allowed);

    // 8. Operator extra denied CIDR (198.51.100.42) -> MUST deny
    let extra_cidr = profile
        .evaluate_web_request(
            "https://docs.example.com/guide",
            &["198.51.100.42".parse().unwrap()],
            std::slice::from_ref(&permit),
            1_900_000_000_000,
        )
        .expect("extra cidr eval");
    assert!(!extra_cidr.allowed);

    // 9. `workflow_run` mission kind strictly refuses external web egress
    let wf_profile = build_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WorkflowRun,
    );
    let wf_denied = wf_profile
        .evaluate_web_request(
            "https://docs.example.com/guide",
            &[public_ip],
            std::slice::from_ref(&permit),
            1_900_000_000_000,
        )
        .expect("workflow_run eval");
    assert!(!wf_denied.allowed);
    assert_eq!(
        wf_denied.deny_reason,
        Some(BrowserEgressDenyReasonV1::ExternalWebForbiddenForMissionKind)
    );
}

#[test]
fn m53_c12_mtls_relay_path_traversal_pin_and_secret_denial_matrix() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let profile = build_profile(
        tenant_id,
        mission_id,
        attempt_id,
        EgressMissionKindV1::WorkflowRun,
    );
    let relay_ip: IpAddr = "10.240.20.15".parse().unwrap();

    let valid_req = C12RelayRequestV1 {
        channel: C12ChannelV1::LlmRelayC14,
        host: "engine-v1.ovpt-aifm.svc.cluster.local".to_owned(),
        port: 8447,
        using_mtls: true,
        presented_ca_sha256: Some(pinned_ca_digest()),
    };

    // Nominal pinned mTLS relay with canonical C14 prefix -> Allowed
    let allow = profile
        .evaluate_c12_request_with_path(
            &valid_req,
            "/internal/v1/worker-missions/llm-relay/completions",
            &[relay_ip],
            &["PATH", "HOME"],
        )
        .expect("nominal c12 request");
    assert!(allow.allowed);
    assert_eq!(allow.audit_record.outcome, BrowserEgressOutcomeV1::Allowed);

    // Path traversal, sibling prefix, and query/fragment smuggling vectors -> ALL denied
    for evil_path in [
        "/internal/v1/worker-missions/llm-relay/../../admin/secrets",
        "/internal/v1/worker-missions/llm-relay/%2e%2e/admin",
        "/internal/v1/worker-missions/llm-relay/%2E%2E/admin",
        "/internal/v1/worker-missions/llm-relay/..\\admin",
        "/internal/v1/worker-missions/llm-relay//double",
        "/internal/v1/worker-missions/llm-relay-sibling/exec",
        "/internal/v1/worker-missions/events/wrong-channel",
        "/internal/v1/worker-missions/llm-relay/completions?redirect=http://169.254.169.254",
        "/internal/v1/worker-missions/llm-relay/completions#frag",
        "",
    ] {
        let res = profile
            .evaluate_c12_request_with_path(&valid_req, evil_path, &[relay_ip], &["PATH"])
            .expect("traversal eval");
        assert!(
            !res.allowed,
            "Evil C12 path `{evil_path}` MUST be denied fail-closed"
        );
    }

    // Non-mTLS -> denied
    let mut no_mtls = valid_req.clone();
    no_mtls.using_mtls = false;
    assert_eq!(
        profile
            .evaluate_c12_request_with_path(
                &no_mtls,
                "/internal/v1/worker-missions/llm-relay/completions",
                &[relay_ip],
                &["PATH"]
            )
            .unwrap()
            .deny_reason,
        Some(BrowserEgressDenyReasonV1::C12MtlsPinMismatch)
    );

    // Wrong CA pin -> denied
    let mut bad_pin = valid_req.clone();
    bad_pin.presented_ca_sha256 = Some(DigestV1::parse(&"b".repeat(64)).unwrap());
    assert_eq!(
        profile
            .evaluate_c12_request_with_path(
                &bad_pin,
                "/internal/v1/worker-missions/llm-relay/completions",
                &[relay_ip],
                &["PATH"]
            )
            .unwrap()
            .deny_reason,
        Some(BrowserEgressDenyReasonV1::C12MtlsPinMismatch)
    );

    // Worker holding an LLM secret env key -> denied fail-closed
    assert_eq!(
        profile
            .evaluate_c12_request_with_path(
                &valid_req,
                "/internal/v1/worker-missions/llm-relay/completions",
                &[relay_ip],
                &["PATH", "OPENAI_API_KEY"]
            )
            .unwrap()
            .deny_reason,
        Some(BrowserEgressDenyReasonV1::WorkerContainsLlmSecret)
    );
}

#[test]
fn m53_redactor_scrubs_all_secret_families_is_idempotent_and_preserves_safe_metadata() {
    let runtime_secret = "m53-custom-runtime-secret-99887766".to_owned();
    let redactor = Redactor::new(vec![runtime_secret.clone()]);

    let samples = [
        (
            "bearer",
            "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.payload_data_12345.sig_xyz",
        ),
        ("openai", "key=sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
        (
            "anthropic",
            "key=sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456",
        ),
        ("github", "token=ghp_1234567890abcdefghijklmnopqrstuv"),
        (
            "pem",
            "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----",
        ),
        ("custom", "leak=m53-custom-runtime-secret-99887766 end"),
    ];

    for (label, raw) in samples {
        let scrubbed = redactor.text(raw);
        assert_ne!(scrubbed, raw, "Redactor MUST scrub secret family `{label}`");
        assert_eq!(
            redactor.text(&scrubbed),
            scrubbed,
            "Redactor must be idempotent on `{label}`"
        );
        assert!(
            !scrubbed.contains(&runtime_secret),
            "Runtime secret must never survive redaction"
        );
    }

    // Nested JSON scrubbing preserves structure and safe fields while removing secrets
    let payload = json!({
        "service": "ai-guard-gateway",
        "nested": {
            "note": format!("leak {runtime_secret} and sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
            "safe_count": 42
        }
    });
    let redacted_json = redactor.value(&payload);
    let dumped = redacted_json.to_string();
    assert!(dumped.contains("ai-guard-gateway"));
    assert!(dumped.contains("42"));
    assert!(!dumped.contains(&runtime_secret));
    assert!(!dumped.contains("sk-proj-abcdefghijklmnopqrstuvwxyz123456"));

    // Union & covers algebraic properties
    let other = Redactor::new(vec!["second-secret-value-12345678".to_owned()]);
    let combined = redactor.union(&other);
    assert!(combined.covers(&redactor));
    assert!(combined.covers(&other));
    assert!(
        !combined
            .text("second-secret-value-12345678")
            .contains("second-secret-value-12345678")
    );

    // Clip respects UTF-8 char boundaries cleanly on multibyte input and appends `…[truncated]`
    let clipped = clip("Élodie Préférences — contrôle nominatif", 12);
    let prefix = clipped
        .strip_suffix("…[truncated]")
        .expect("clipped output must end with truncation marker");
    assert!(prefix.len() <= 12);
    assert!(prefix.starts_with("Élodie"));
}

#[test]
fn m53_tenancy_and_aifm_sha256_digest_strict_boundary_matrix() {
    for valid in [
        "tenant-a",
        "entreprise-a",
        "00000001-0000-4000-8000-000000000001",
        "a",
        "org_123_prod",
    ] {
        assert!(
            validate_tenant_id(valid).is_ok(),
            "Valid tenant ID `{valid}` should pass"
        );
    }

    let long_tenant = "a".repeat(129);
    for invalid in [
        "",
        "   ",
        "org_123.prod",
        "../etc/passwd",
        "tenant/slash",
        "tenant\\back",
        "tenant' OR 1=1 --",
        "tenant\0null",
        "tenant\nnewline",
        "tenant\u{202e}bidi",
        long_tenant.as_str(),
    ] {
        assert!(
            validate_tenant_id(invalid).is_err(),
            "Unsafe tenant ID `{invalid:?}` MUST be rejected fail-closed"
        );
    }

    // AIFM SHA-256 digest accepts both `sha256:<64hex>` and canonical `<64hex>` identically
    let hex_only = "a".repeat(64);
    let prefixed = format!("sha256:{hex_only}");
    assert_eq!(
        parse_aifm_sha256_digest(&prefixed).expect("prefixed"),
        parse_aifm_sha256_digest(&hex_only).expect("hex-only")
    );

    for bad in [
        "",
        "sha256:",
        &format!("sha256:{}", "a".repeat(63)),
        &format!("sha256:{}", "a".repeat(65)),
        &format!("sha256:{}", "A".repeat(64)),
        &format!("SHA256:{}", "a".repeat(64)),
        &format!("sha256:sha256:{}", "a".repeat(64)),
        &format!("sha256:{}", "g".repeat(64)),
        &format!("md5:{}", "a".repeat(64)),
        &format!("sha256:{}\n", "a".repeat(64)),
    ] {
        assert!(
            parse_aifm_sha256_digest(bad).is_err(),
            "Invalid digest `{bad:?}` MUST fail closed"
        );
    }
}

#[test]
fn m53_warm_pool_16_thread_concurrent_claim_never_double_binds_any_pod_uid() {
    let config = WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.to_owned(),
        enabled: true,
        max_virgin_pods: 4,
        virgin_pod_ttl_ms: 600_000,
        target_admission_latency_ms: 3_000,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 2,
            max_cpu_millicores: 2_000,
            max_memory_mib: 2_048,
        },
    };
    let manager = Arc::new(WarmPoolManager::new(config).expect("valid warm pool config"));

    // Admit 4 virgin gVisor pods
    for i in 0..4 {
        let candidate = VirginPodCandidateV1 {
            pod_uid: PodUidV1::random(),
            pod_name: format!("warm-m53-{i}"),
            namespace: "ai-guard-cloud-workers".to_owned(),
            image_ref: IMMUTABLE_IMAGE.to_owned(),
            runtime_class_name: "gvisor".to_owned(),
            runtime_class_handler: "runsc".to_owned(),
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
        };
        manager
            .admit_virgin_pod(candidate, 1_000)
            .expect("admit virgin pod");
    }

    // 16 concurrent threads across 4 tenants racing simultaneously
    let tenants: Vec<Uuid> = (0..4).map(|_| Uuid::new_v4()).collect();
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();
    for idx in 0..16 {
        let mgr = Arc::clone(&manager);
        let b = Arc::clone(&barrier);
        let tid = tenants[idx % 4];
        handles.push(thread::spawn(move || {
            b.wait();
            let binding = AttemptBindingV1 {
                tenant_id: tid,
                mission_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                generation: 1,
                mission_kind: CloudMissionKindV1::WorkflowRun,
                data_workspace_id: None,
            };
            mgr.claim_virgin_pod(binding, 1_990, 2_000)
                .ok()
                .map(|r| (tid, r.pod_uid))
        }));
    }

    let mut claimed_uids = BTreeSet::new();
    let mut per_tenant_claims: BTreeMap<Uuid, usize> = BTreeMap::new();
    for h in handles {
        if let Some((tid, uid)) = h.join().unwrap() {
            assert!(
                claimed_uids.insert(uid.clone()),
                "CRITICAL: pod_uid {uid:?} was double-bound across concurrent claims!"
            );
            *per_tenant_claims.entry(tid).or_insert(0) += 1;
        }
    }

    assert_eq!(
        claimed_uids.len(),
        4,
        "Exactly 4 virgin pods must be claimed"
    );
    for (tid, count) in &per_tenant_claims {
        assert!(
            *count <= 2,
            "Tenant {tid} exceeded max_active_workers=2 quota (got {count})"
        );
    }

    // Clean termination of all 4 claimed pods
    for uid in claimed_uids {
        manager
            .begin_pod_termination(&uid, TerminationReasonV1::AttemptCompleted, 3_000)
            .expect("begin pod termination");
    }
}

#[test]
fn m53_guard_v1_closed_world_deny_unknown_fields_and_audit_field_matrix() {
    // Unknown field on GuardRevocationRequestV1 MUST fail deserialization
    let rev_extra = json!({
        "schema_version": "unleash.guard.v1.1",
        "request_id": "req-1",
        "subject_kind": "agent",
        "subject_key": "agent:abc",
        "scope": "global",
        "reason": "test",
        "rogue_field": true
    });
    assert!(serde_json::from_value::<GuardRevocationRequestV1>(rev_extra).is_err());

    // GuardRevocationResponseV1 `audit` field accepts ONLY omitted or "unavailable"
    let base_resp = json!({
        "schema_version": "unleash.guard.v1.1",
        "request_id": "req-1",
        "revocation_id": "rev-1",
        "remote_ref": "rem-1",
        "status": "active",
        "subject_kind": "agent",
        "subject_key": "agent:abc",
        "scope": "global",
        "project_id": null,
        "reason": "test",
        "revision": 1,
        "revoked_at_ms": 1_765_660_000_000_i64,
        "audit_ref": "aud-1"
    });
    assert!(serde_json::from_value::<GuardRevocationResponseV1>(base_resp.clone()).is_ok());

    let mut ok_unavail = base_resp.clone();
    ok_unavail["audit"] = json!("unavailable");
    assert_eq!(
        serde_json::from_value::<GuardRevocationResponseV1>(ok_unavail)
            .unwrap()
            .audit
            .as_deref(),
        Some("unavailable")
    );

    for bad_audit in [
        json!("recorded"),
        json!(""),
        json!("ok"),
        json!(null),
        json!(123),
    ] {
        let mut bad = base_resp.clone();
        bad["audit"] = bad_audit.clone();
        assert!(
            serde_json::from_value::<GuardRevocationResponseV1>(bad).is_err(),
            "GuardRevocationResponseV1 must reject audit={bad_audit}"
        );
    }

    // Unknown field on GuardEvaluateRequestV1_1 MUST fail deserialization
    let eval_extra = json!({
        "schema_version": "unleash.guard.v1.1",
        "request_id": "req-1",
        "authorization_evaluation_id": "eval-1",
        "unexpected_extra": "boom"
    });
    assert!(serde_json::from_value::<GuardEvaluateRequestV1_1>(eval_extra).is_err());
}

#[test]
fn m53_persistent_session_store_cold_restart_cross_tenant_isolation_and_audit_chain() {
    let tmp = TempDir::new().expect("temp dir");
    let store_dir = tmp.path().join("ps-store");

    let req_a = PersistentSessionCreateRequestV1 {
        tenant_id: "entreprise-a".to_owned(),
        owner_principal_id: "alice@asterive".to_owned(),
        mission_id: None,
        image_ref: "docker.io/library/alpine:3.21".to_owned(),
        hardening: PersistentContainerHardeningV1::default(),
        egress: PersistentEgressModeV1::None,
        absolute_ttl_secs: 3600,
        idle_timeout_secs: 600,
        env: BTreeMap::from([("LANG".to_owned(), "C.UTF-8".to_owned())]),
        guard_creds_volume: None,
    };
    assert!(req_a.validate().is_ok());

    // Negative Zero-Secret env tests on PersistentSessionCreateRequestV1::validate()
    for (bad_k, bad_v, label) in [
        (
            "OPENAI_API_KEY",
            "sk-proj-1234567890abcdef",
            "llm-secret-key",
        ),
        ("LD_PRELOAD", "/tmp/evil.so", "dynamic-loader-hijack"),
        ("BASH_ENV", "/tmp/pwn.sh", "shell-startup-hijack"),
        (
            "LANG",
            "sk-proj-1234567890abcdef",
            "secret-smuggled-in-safe-key",
        ),
        (
            "AIGUARD_NOTE",
            "-----BEGIN PRIVATE KEY-----",
            "pem-smuggled-in-prefix-key",
        ),
        ("UNLISTED_CUSTOM_KEY", "hello", "non-allowlisted-key"),
    ] {
        let mut bad_req = req_a.clone();
        bad_req.env.insert(bad_k.to_owned(), bad_v.to_owned());
        assert!(
            bad_req.validate().is_err(),
            "PersistentSessionCreateRequestV1 MUST reject env `{bad_k}={bad_v}` ({label})"
        );
    }

    // Open store, insert session under entreprise-a, check cross-tenant isolation & audit chain
    let session_id = Uuid::new_v4();
    let short = &session_id.to_string()[..8];
    {
        let store = PersistentSessionStore::open(&store_dir).expect("open store");
        let now_ms = 1_765_660_000_000_i64;
        let record = PersistentSessionRecordV1 {
            schema_version: PERSISTENT_SESSION_SCHEMA_V1.to_owned(),
            session_id,
            tenant_id: "entreprise-a".to_owned(),
            owner_principal_id: "alice@asterive".to_owned(),
            mission_id: None,
            image_ref: req_a.image_ref.clone(),
            container_name: format!("ag-ps-m53-{short}"),
            workspace_volume: format!("aig-ps-vol-m53-{short}"),
            state: PersistentSessionStateV1::Running,
            hardening: PersistentContainerHardeningV1::default(),
            egress: PersistentEgressModeV1::None,
            created_at_ms: now_ms,
            last_activity_at_ms: now_ms,
            expires_at_ms: now_ms + 3_600_000,
            idle_timeout_secs: 600,
            exec_count: 0,
            checkpoint_count: 0,
            termination_reason: None,
            terminated_at_ms: None,
        };
        store
            .reserve_and_insert(&record, PersistentSessionQuotaV1::default())
            .expect("insert session");
        assert!(
            store
                .get_session_for_tenant("entreprise-a", session_id)
                .unwrap()
                .is_some()
        );
        // Cross-tenant lookup MUST return None uniformly without creating victim DB leakage
        assert!(
            store
                .get_session_for_tenant("entreprise-b", session_id)
                .unwrap()
                .is_none()
        );
        let events = store
            .verify_audit_chain_for_tenant("entreprise-a")
            .expect("audit chain valid");
        assert!(events >= 1);
    }

    // Cold-reopen from disk: session + audit chain MUST survive intact
    {
        let reopened = PersistentSessionStore::open(&store_dir).expect("reopen store");
        let loaded = reopened
            .get_session_for_tenant("entreprise-a", session_id)
            .expect("read reopened")
            .expect("session must survive cold restart");
        assert_eq!(loaded.state, PersistentSessionStateV1::Running);
        assert!(
            reopened
                .verify_audit_chain_for_tenant("entreprise-a")
                .expect("reopened audit chain valid")
                >= 1
        );
    }
}

#[test]
fn m53_persistent_session_quota_ceiling_and_sqlite_audit_tamper_detection() {
    let tmp = TempDir::new().expect("temp dir");
    let store_dir = tmp.path().join("ps-quota-tamper");
    let store = PersistentSessionStore::open(&store_dir).expect("open store");
    let now_ms = 1_765_660_000_000_i64;
    let tight_quota = PersistentSessionQuotaV1 {
        max_active_sessions: 2,
        max_total_memory_mb: 1_024,
        max_total_cpus_millicores: 2_000,
    };

    let make_record = |idx: usize| {
        let sid = Uuid::new_v4();
        let short = &sid.to_string()[..8];
        PersistentSessionRecordV1 {
            schema_version: PERSISTENT_SESSION_SCHEMA_V1.to_owned(),
            session_id: sid,
            tenant_id: "entreprise-q".to_owned(),
            owner_principal_id: "alice@asterive".to_owned(),
            mission_id: None,
            image_ref: "docker.io/library/alpine:3.21".to_owned(),
            container_name: format!("ag-ps-q{idx}-{short}"),
            workspace_volume: format!("aig-ps-vol-q{idx}-{short}"),
            state: PersistentSessionStateV1::Running,
            hardening: PersistentContainerHardeningV1::default(),
            egress: PersistentEgressModeV1::None,
            created_at_ms: now_ms,
            last_activity_at_ms: now_ms,
            expires_at_ms: now_ms + 3_600_000,
            idle_timeout_secs: 600,
            exec_count: 0,
            checkpoint_count: 0,
            termination_reason: None,
            terminated_at_ms: None,
        }
    };

    // Sessions 1 and 2 succeed within max_active_sessions=2
    store
        .reserve_and_insert(&make_record(1), tight_quota)
        .expect("session 1");
    store
        .reserve_and_insert(&make_record(2), tight_quota)
        .expect("session 2");
    // Session 3 MUST fail closed on tenant quota ceiling
    assert!(
        store
            .reserve_and_insert(&make_record(3), tight_quota)
            .is_err(),
        "3rd active session MUST be refused by max_active_sessions=2"
    );

    // Baseline chain is intact
    assert!(
        store
            .verify_audit_chain_for_tenant("entreprise-q")
            .expect("valid chain before tamper")
            >= 2
    );

    // Tamper directly with the persisted per-tenant SQLite audit row on disk and prove fail-closed detection
    let db_path = store.tenant_db_path("entreprise-q");
    let conn = rusqlite::Connection::open(&db_path).expect("open tenant sqlite");
    let updated = conn
        .execute(
            "UPDATE persistent_session_audit SET detail = 'tampered-by-red-team' WHERE seq = 1",
            [],
        )
        .expect("tamper audit row");
    assert_eq!(updated, 1);
    drop(conn);

    assert!(
        store.verify_audit_chain_for_tenant("entreprise-q").is_err(),
        "Hash-chained audit verification MUST reject tampered audit row fail-closed"
    );
}

#[test]
fn m53_warm_pool_durable_sqlite_cold_restart_forbids_pod_uid_reuse() {
    let tmp = TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("warm_pool_m53.sqlite");
    let config = WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.to_owned(),
        enabled: true,
        max_virgin_pods: 2,
        virgin_pod_ttl_ms: 600_000,
        target_admission_latency_ms: 3_000,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 2,
            max_cpu_millicores: 2_000,
            max_memory_mib: 2_048,
        },
    };

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let pod_uid = PodUidV1::random();
    let candidate = VirginPodCandidateV1 {
        pod_uid: pod_uid.clone(),
        pod_name: "warm-durable-m53".to_owned(),
        namespace: "ai-guard-cloud-workers".to_owned(),
        image_ref: IMMUTABLE_IMAGE.to_owned(),
        runtime_class_name: "gvisor".to_owned(),
        runtime_class_handler: "runsc".to_owned(),
        runtime_class_deleting: false,
        read_only_root_filesystem: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        network_mode: VirginNetworkModeV1::None,
        mounted_volumes: vec![],
        env_vars: BTreeMap::new(),
        secret_refs: vec![],
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
        resources: PodResourceAllocationV1 {
            cpu_millicores: 1_000,
            memory_mib: 1_024,
        },
    };

    // Phase 1: admit + claim under Tenant A, then drop manager (simulate process restart)
    {
        let mgr = WarmPoolManager::open_durable(&db_path, config.clone()).expect("open durable");
        mgr.admit_virgin_pod(candidate.clone(), 1_000)
            .expect("admit virgin pod");
        let receipt = mgr
            .claim_virgin_pod(
                AttemptBindingV1 {
                    tenant_id: tenant_a,
                    mission_id: Uuid::new_v4(),
                    attempt_id: Uuid::new_v4(),
                    generation: 1,
                    mission_kind: CloudMissionKindV1::WorkflowRun,
                    data_workspace_id: None,
                },
                1_990,
                2_000,
            )
            .expect("claim pod for tenant A");
        assert_eq!(receipt.pod_uid, pod_uid);
    }

    // Phase 2: cold restart from SQLite -> re-admitting same pod_uid or verifying ownership for Tenant B MUST fail closed
    {
        let reopened = WarmPoolManager::open_durable(&db_path, config).expect("reopen durable");
        assert!(
            reopened.admit_virgin_pod(candidate, 3_000).is_err(),
            "Previously bound pod_uid MUST NEVER be re-admitted as virgin after cold restart"
        );
        assert!(
            reopened
                .verify_pod_owner(&pod_uid, tenant_b, Uuid::new_v4(), Uuid::new_v4())
                .is_err(),
            "Cross-tenant ownership verification MUST fail closed after cold restart"
        );
        assert_eq!(
            reopened
                .tenant_quota_usage(tenant_a)
                .unwrap()
                .active_workers,
            1
        );
    }
}
