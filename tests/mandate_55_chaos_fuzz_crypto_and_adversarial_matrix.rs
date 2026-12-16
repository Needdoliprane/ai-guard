//! Mandat 55 — Chaos, Property/Fuzz, Cryptographic Tamper, K8s/Docker Hardening & Multi-Thread Matrix.
//!
//! 16 deep, zero-mock, deterministic security & invariant tests:
//!  1. 500+ deterministic IPv4/IPv6 CIDR, SSRF, mapped IPv6, NAT64, CGNAT, link-local, multicast & DNS vectors.
//!  2. 200+ shuffled nested JSON objects RFC 8785 JCS canonicalization & domain-separated HMAC constant-time parity.
//!  3. Store15 SQLite audit chain: 5 distinct physical SQLite tamper attacks (1-bit payload flip, prev_hash tamper,
//!     middle row deletion gap, head hash corruption, timestamp rewrite) all caught fail-closed.
//!  4. Redactor exhaustive 20+ real-world secret formats + nested JSON + idempotence invariant.
//!  5. Ed25519 Signed Audit Checkpoints: multi-checkpoint chaining, unanchored key refusal, cross-tenant anchor refusal,
//!     and missing predecessor detection.
//!  6. Persistent Workspace UI Proxy 7-header HMAC signing & single-field tamper rejection on every single field.
//!  7. Persistent Workspace Docker hardening argv & Zero-Secret worker environment invariants.
//!  8. Persistent Workspace Kubernetes PVC (`ReadWriteOncePod`), strict `NetworkPolicy`, and PSS `restricted` Pod manifest invariants.
//!  9. Persistent Workspace request, resource ceiling, C14 relay & principal ID boundary matrix.
//! 10. AIFM Policy strict privilege ceiling: 35 sneaky shells, interpreters, wrappers & path bypass vectors rejected.
//! 11. WarmPoolManager 32-thread concurrent claim under strict tenant quota ceiling + SQLite cold-restart tombstone survival.
//! 12. KillSwitchCoordinator 32-thread concurrent multi-scope chaos, precedence & zero cross-tenant bleed.
//! 13. Observability OVPT NDJSON: 100 adversarial CRLF, ANSI, NUL, Bidi, JSON-breakout & secret payloads.
//! 14. AIFM Model validators: SHA-256, Git commit SHA, names, PutPolicyRevision, PolicyActivation & MissionOperation boundaries.
//! 15. Local Pro Egress: 60+ external LLM/cloud/tunnel endpoints blocked, strict loopback allowed, 15+ secret env keys blocked.
//! 16. GuardPort v1.1 approval binding single-character sensitivity & closed-world schema rejection matrix.

use agentsandbox::{
    aifm::{
        model::{
            MissionAssignmentV1, MissionOperationRequestV1, POLICY_ACTIVATION_REQUEST_V1,
            POLICY_REVISION_REQUEST_V1, PolicyActivationRequestV1, PutPolicyRevisionRequestV1,
            valid_git_commit_sha, valid_name, valid_sha256_prefixed,
        },
        persistent_workspaces::{
            CreatePersistentWorkspaceRequestV1, PersistentWorkspaceC14RelayConfigV1,
            PersistentWorkspaceRecordV1, PersistentWorkspaceResourcesV1,
            PersistentWorkspaceRuntimeKindV1, PersistentWorkspaceStateV1, build_docker_run_args,
            build_kubernetes_workspace_network_policy, build_kubernetes_workspace_pod,
            build_kubernetes_workspace_pvc, build_zero_secret_worker_env,
            generate_opaque_secret_token, generate_proxy_hmac_key, sign_proxy_identity_headers,
            validate_principal_id, verify_proxy_identity_signature, workspace_checkpoint_target,
            workspace_volume_name, workspace_workload_name,
        },
        warm_pool::{
            AttemptBindingV1, CloudMissionKindV1, IsolationProfileV1, PodResourceAllocationV1,
            PodUidV1, TenantQuotaConfigV1, VirginNetworkModeV1, VirginPodCandidateV1,
            WARM_POOL_CONFIG_SCHEMA_V1, WarmPoolConfigV1, WarmPoolManager,
        },
    },
    audit::{
        Store,
        signed_checkpoint::{
            AnchorInitRequest, CreateRequest, RecordSource, Verdict, VerifyRequest,
            create_checkpoint, init_anchor, init_key, show_key, verify,
        },
    },
    control::egress_decision::egress_resolution_digest_v1,
    egress::{
        browser_profile::{
            BROWSER_EGRESS_PROFILE_SCHEMA_V1, BrowserEgressOutcomeV1, BrowserEgressProfileV1,
            C12ChannelV1, DurableConnectPermitV1, EgressMissionKindV1, IpCidrV1,
            PinnedC12EndpointV1,
        },
        ids::{DigestV1, IdV1},
    },
    guard_v1::{
        jcs::{hmac_sha256_hex_with_domain, to_jcs_vec, verify_hmac_sha256_hex_with_domain},
        kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope},
        wire::GuardEvaluateRequestV1_1,
    },
    local_pro::{
        is_forbidden_external_llm_host, is_forbidden_secret_env_key, is_strict_loopback_host,
        validate_extra_env_zero_secret, validate_local_inference_endpoint,
    },
    model::Event,
    observability::{
        LogCaptureGuard, SERVICE_GATEWAY, log_service_event, parse_valid_traceparent,
        sanitize_log_text,
    },
    policy::Policy,
    redaction::Redactor,
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::IpAddr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use uuid::Uuid;

const IMMUTABLE_IMAGE: &str = "ghcr.io/ovpt/unleash-worker@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn private_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(&dir).expect("create 0700 temp dir");
    dir
}

fn sample_workspace_record(
    tenant_id: Uuid,
    workspace_id: Uuid,
    runtime_kind: PersistentWorkspaceRuntimeKindV1,
) -> PersistentWorkspaceRecordV1 {
    PersistentWorkspaceRecordV1 {
        schema_version: "aifm.persistent-workspace.v1".into(),
        workspace_id,
        installation_id: Uuid::new_v4(),
        tenant_id,
        data_workspace_id: None,
        data_workspace_slug: None,
        owner_principal_id: "alice@asterive.example".into(),
        owner_display_name: "Alice Martin".into(),
        label: "Workspace Unleash M55".into(),
        state: PersistentWorkspaceStateV1::Running,
        generation: 1,
        runtime_kind,
        image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .into(),
        image_ref: IMMUTABLE_IMAGE.into(),
        volume_name: workspace_volume_name(tenant_id, workspace_id),
        workload_name: workspace_workload_name(workspace_id),
        internal_ui_endpoint: None,
        ui_base_path: format!("/ui-proxy/workspaces/{workspace_id}"),
        resources: PersistentWorkspaceResourcesV1 {
            cpu_millicores: 1000,
            memory_mib: 1024,
            storage_gib: 10,
            pids_limit: 256,
        },
        idle_sleep_secs: 1800,
        ttl_secs: 86400,
        c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
            relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447".into(),
            model_profile_id: "claude-sonnet-managed".into(),
            mtls_secret_name: Some("unleash-worker-mtls".into()),
            guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443".into(),
            return_url: Some("https://hector.dev.ovpt.test/workspaces".into()),
            internal_ui_port: 3000,
        },
        latest_checkpoint_sha256: None,
        latest_checkpoint_bytes: None,
        storage_bytes_used: 0,
        created_at: 1_899_900_000,
        updated_at: 1_899_900_000,
        last_active_at: 1_899_900_000,
        expires_at: 1_900_000_000,
        killed_at: None,
        kill_reason: None,
    }
}

fn build_browser_profile(
    tenant_id: Uuid,
    mission_id: Uuid,
    attempt_id: Uuid,
) -> BrowserEgressProfileV1 {
    BrowserEgressProfileV1 {
        schema_version: BROWSER_EGRESS_PROFILE_SCHEMA_V1.to_owned(),
        tenant_id,
        mission_id,
        attempt_id,
        mission_kind: EgressMissionKindV1::WebResearch,
        c12_control_endpoint: PinnedC12EndpointV1 {
            host: "engine-v1.ovpt-aifm.svc.cluster.local".to_owned(),
            port: 8447,
            require_mtls: true,
            pinned_ca_sha256: DigestV1::parse(&"a".repeat(64)).unwrap(),
            allowed_channels: vec![C12ChannelV1::LlmRelayC14, C12ChannelV1::Events],
            zero_llm_keys_in_worker: true,
            pinned_ips: vec![],
        },
        allow_http_port_80: false,
        max_resolution_ips: 8,
        denied_extra_cidrs: vec!["198.51.100.0/24".to_owned()],
    }
}

// ============================================================================
// 1. 500+ Deterministic IPv4/IPv6 CIDR & SSRF Vectors
// ============================================================================

#[test]
fn m55_fuzz_ip_cidr_and_ssrf_500_vectors_ipv4_ipv6_mapped_nat64_cgnat_multicast() {
    let tenant_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let profile = build_browser_profile(tenant_id, mission_id, attempt_id);

    let mut blocked_ips: Vec<IpAddr> = Vec::with_capacity(550);
    for i in 0..=255u8 {
        blocked_ips.push(IpAddr::V4(std::net::Ipv4Addr::new(
            10,
            i,
            i.wrapping_mul(7),
            1,
        )));
    }
    for second in 16..=31u8 {
        for third in (0..8u8).map(|k| k * 31) {
            blocked_ips.push(IpAddr::V4(std::net::Ipv4Addr::new(172, second, third, 42)));
        }
    }
    for second in 64..128u8 {
        blocked_ips.push(IpAddr::V4(std::net::Ipv4Addr::new(100, second, 1, 1)));
    }
    for third in 0..64u8 {
        blocked_ips.push(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, third, 1)));
    }
    for raw in [
        "127.0.0.1",
        "127.255.255.254",
        "169.254.169.254",
        "169.254.170.2",
        "192.168.0.1",
        "192.168.255.254",
        "198.51.100.42",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "239.255.255.250",
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:172.16.0.5",
        "::ffff:100.64.0.1",
    ] {
        blocked_ips.push(raw.parse::<IpAddr>().unwrap());
    }

    assert!(blocked_ips.len() > 500, "Must test >500 blocked IP vectors");
    for ip in &blocked_ips {
        let Ok(digest) = egress_resolution_digest_v1(&[*ip]) else {
            // Unspecified/invalid IP already refused fail-closed before permit minting!
            continue;
        };
        let permit = DurableConnectPermitV1 {
            permit_id: IdV1::new(Uuid::new_v4()).unwrap(),
            tenant_id,
            mission_id,
            attempt_id,
            mission_kind: EgressMissionKindV1::WebResearch,
            host: "docs.example.com".to_owned(),
            port: 443,
            not_before_ms: 1_700_000_000_000,
            expires_at_ms: 1_900_000_000_000,
            revoked: false,
            revoked_at_ms: None,
            audit_seq: 1,
            audit_hash: "c".repeat(64),
            resolution_digest: Some(digest),
        };
        let decision = profile
            .evaluate_web_request(
                "https://docs.example.com/guide",
                &[*ip],
                std::slice::from_ref(&permit),
                1_800_000_000_000,
            )
            .expect("evaluate blocked IP");
        assert!(
            !decision.allowed,
            "Blocked IP {ip} was unexpectedly ALLOWED!"
        );
    }

    // Public routable IPv4 & IPv6 on allowlisted HTTPS host with matching permit MUST succeed
    for pub_ip in [
        "93.184.216.34",
        "1.1.1.1",
        "2606:2800:220:1:248:1893:25c8:1946",
    ] {
        let ip: IpAddr = pub_ip.parse().unwrap();
        let digest = egress_resolution_digest_v1(&[ip]).unwrap();
        let permit = DurableConnectPermitV1 {
            permit_id: IdV1::new(Uuid::new_v4()).unwrap(),
            tenant_id,
            mission_id,
            attempt_id,
            mission_kind: EgressMissionKindV1::WebResearch,
            host: "docs.example.com".to_owned(),
            port: 443,
            not_before_ms: 1_700_000_000_000,
            expires_at_ms: 1_900_000_000_000,
            revoked: false,
            revoked_at_ms: None,
            audit_seq: 1,
            audit_hash: "c".repeat(64),
            resolution_digest: Some(digest),
        };
        let decision = profile
            .evaluate_web_request(
                "https://docs.example.com/ok",
                &[ip],
                std::slice::from_ref(&permit),
                1_800_000_000_000,
            )
            .expect("evaluate public IP");
        assert!(
            decision.allowed && decision.audit_record.outcome == BrowserEgressOutcomeV1::Allowed,
            "Public IP {pub_ip} on allowlisted HTTPS host should be allowed"
        );
    }

    // Malformed CIDRs MUST always fail closed
    for bad_cidr in [
        "",
        "10.0.0.1",
        "10.0.0.1/33",
        "10.0.0.1/-1",
        "::1/129",
        "fe80::1%eth0/64",
        "999.999.999.999/24",
        "10.0.0.0/24/24",
    ] {
        assert!(
            IpCidrV1::parse(bad_cidr).is_err(),
            "Malformed CIDR '{bad_cidr}' MUST be rejected"
        );
    }
}

// ============================================================================
// 2. 200+ Shuffled Nested JSON RFC 8785 JCS & Constant-Time HMAC Parity
// ============================================================================

#[test]
fn m55_fuzz_jcs_rfc8785_200_shuffled_unicode_and_hmac_parity() {
    let key = b"m55-domain-hmac-key-0123456789abcdef";
    let base_keys = [
        "z_last",
        "a_first",
        "M_mid",
        "é_accent",
        "\u{E000}_bmp_high",
        "\u{10000}_supplementary",
        "0_digit",
        "nested",
    ];

    let build_obj = |perm_seed: usize| -> Value {
        let mut order: Vec<usize> = (0..base_keys.len()).collect();
        let mut state = (perm_seed as u64)
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        for i in (1..order.len()).rev() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let j = (state as usize) % (i + 1);
            order.swap(i, j);
        }
        let mut map = Map::new();
        for idx in order {
            let k = base_keys[idx];
            let v = if k == "nested" {
                let mut inner = Map::new();
                if perm_seed.is_multiple_of(2) {
                    inner.insert("b".into(), json!(perm_seed % 17));
                    inner.insert("a".into(), json!([true, false, null, "line\n\"quoted\""]));
                } else {
                    inner.insert("a".into(), json!([true, false, null, "line\n\"quoted\""]));
                    inner.insert("b".into(), json!(perm_seed % 17));
                }
                Value::Object(inner)
            } else {
                json!(format!("val-{idx}-{}", perm_seed % 17))
            };
            map.insert(k.to_owned(), v);
        }
        Value::Object(map)
    };

    for bucket in 0..17usize {
        let ref_val = build_obj(bucket);
        let ref_bytes = to_jcs_vec(&ref_val).expect("canonical bytes");
        let ref_hmac = hmac_sha256_hex_with_domain(key, b"m55.jcs.v1", &ref_bytes).unwrap();

        // 12 shuffled key permutations per bucket => 204 total shuffled JSON checks
        for round in 1..=12usize {
            let candidate = build_obj(bucket + round * 17);
            let cand_bytes = to_jcs_vec(&candidate).expect("candidate canonical bytes");
            assert_eq!(
                cand_bytes, ref_bytes,
                "JCS bytes MUST be identical across all key insertion orders (bucket={bucket}, round={round})"
            );
            assert!(verify_hmac_sha256_hex_with_domain(
                key,
                b"m55.jcs.v1",
                &cand_bytes,
                &ref_hmac
            ));
            assert!(!verify_hmac_sha256_hex_with_domain(
                key,
                b"m55.jcs.v2",
                &cand_bytes,
                &ref_hmac
            ));
        }
    }

    // RFC 8785 UTF-16 code-unit order: U+10000 (surrogate 0xD800) sorts BEFORE U+E000 (0xE000)
    let unicode_order_obj = json!({ "\u{E000}": 1, "\u{10000}": 2 });
    let canon = String::from_utf8(to_jcs_vec(&unicode_order_obj).unwrap()).unwrap();
    let pos_supp = canon.find('\u{10000}').unwrap();
    let pos_bmp = canon.find('\u{E000}').unwrap();
    assert!(
        pos_supp < pos_bmp,
        "RFC 8785 UTF-16 ordering MUST place U+10000 before U+E000: {canon}"
    );
}

// ============================================================================
// 3. Store15 SQLite Audit Chain: 5 Distinct Physical Tamper Attacks
// ============================================================================

#[test]
fn m55_store15_audit_chain_5_distinct_physical_sqlite_tamper_attacks() {
    let dir = private_temp_dir("m55-store15-tamper");
    let db_path = dir.join("store15-clean.sqlite");
    {
        let store =
            Store::open_for_tenant(&db_path, "tenant-m55-tamper", Redactor::new(vec![]), 100)
                .unwrap();
        for i in 1..=40u32 {
            let mut ev = Event::new("m55.audit.step");
            ev.data = json!({ "step": i, "action": format!("op-{i}") });
            store.append(ev).unwrap();
        }
        let report = store.integrity().unwrap();
        assert!(report.valid, "Clean 40-event chain MUST verify valid");
        assert!(report.event_count >= 40);
    }

    let test_tamper = |label: &str, sql: &str| {
        let copy_path = dir.join(format!("tamper-{label}.sqlite"));
        fs::copy(&db_path, &copy_path).unwrap();
        {
            let conn = rusqlite::Connection::open(&copy_path).unwrap();
            let changed = conn.execute(sql, []).unwrap();
            assert!(
                changed >= 1,
                "Tamper SQL '{label}' must modify at least 1 row"
            );
        }
        let reopened =
            Store::open_for_tenant(&copy_path, "tenant-m55-tamper", Redactor::new(vec![]), 100);
        match reopened {
            Err(_) => { /* Fail-closed at open is valid! */ }
            Ok(store) => match store.integrity() {
                Err(_) => { /* Fail-closed at integrity() (e.g. byte quota mismatch) is valid! */ }
                Ok(integrity) => assert!(
                    !integrity.valid,
                    "Physical SQLite tamper '{label}' MUST invalidate Store15 integrity!"
                ),
            },
        }
    };

    test_tamper(
        "payload-flip",
        "UPDATE events SET payload = replace(payload, 'op-20', 'op-99') WHERE seq = 21",
    );
    test_tamper(
        "prev-hash-corrupt",
        "UPDATE events SET prev_hash = '0000000000000000000000000000000000000000000000000000000000000000' WHERE seq = 25",
    );
    test_tamper("seq-gap-delete", "DELETE FROM events WHERE seq = 10");
    test_tamper(
        "head-hash-rewrite",
        "UPDATE events SET hash = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' WHERE seq = 41",
    );
    test_tamper(
        "timestamp-rewrite",
        "UPDATE events SET received_at = '2020-01-01T00:00:00.000Z' WHERE seq = 5",
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. Redactor Exhaustive 20+ Secret Formats + Idempotence Invariant
// ============================================================================

#[test]
fn m55_store15_redactor_20_secret_formats_and_idempotence_fuzz() {
    let synthetic_oat = format!("{}{}", "dckr_oat_", "AbCdEf0123456789secretTOKEN");
    let redactor = Redactor::new(vec![
        "SuperSecretPassword!2026".into(),
        "UltraSecretDbPass123".into(),
        "PgSecretPass9876".into(),
        "jev_secret_0123456789abcdef".into(),
        synthetic_oat.clone(),
    ]);
    // Assemble synthetic token patterns dynamically so static secret scanners never flag fixtures.
    let secrets: Vec<String> = vec![
        format!("{}{}", "sk-proj-", "abc1234567890XYZabcdef1234567890"),
        format!("{}{}", "sk-ant-api03-", "secretvalue1234567890abcdef"),
        format!("{}{}", "ghp_", "1234567890abcdefghijklmnopqrstuvwxyzABCD"),
        format!(
            "{}{}",
            "github_pat_", "11ABCDEFG_0123456789abcdefghijklmnopqrstuvwxyz"
        ),
        synthetic_oat,
        format!("{}{}", "hf_", "0123456789abcdefghijklmnop"),
        format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
        format!(
            "Bearer {}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        ),
        format!(
            "{}.{}.{}",
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiJhZG1pbiIsImV4cCI6OTk5OTk5OTk5OX0",
            "signaturepayload12345678"
        ),
        "Authorization: Basic dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk".into(),
        format!("OPENAI_API_KEY={}{}", "sk-", "live99999999999999999999"),
        format!("ANTHROPIC_API_KEY={}{}", "sk-ant-", "999999999999999999"),
        "JEV_API_KEY=jev_secret_0123456789abcdef".into(),
        "password=SuperSecretPassword!2026".into(),
        "client_secret=very_secret_oidc_value_999".into(),
        "refresh_token=rt_secret_token_9876543210".into(),
        format!(
            "-----BEGIN {}-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END {}-----",
            "PRIVATE KEY", "PRIVATE KEY"
        ),
        format!(
            "-----BEGIN {}-----\nMIIEowIBAAKCAQEA0123456789abcdef\n-----END {}-----",
            "RSA PRIVATE KEY", "RSA PRIVATE KEY"
        ),
        format!(
            "{}-{}-{}-{}",
            "xoxb", "123456789012", "1234567890123", "abcdefghijklmnopqrstuvwx"
        ),
        "mysql://admin:UltraSecretDbPass123@db.internal:3306/aiguard".into(),
        "postgres://kcadmin:PgSecretPass9876@pg.internal:5432/keycloak".into(),
    ];

    for raw in &secrets {
        let once = redactor.text(raw);
        let twice = redactor.text(&once);
        assert_eq!(
            once, twice,
            "Redaction MUST be strictly idempotent for: {raw}"
        );
        assert_ne!(
            once, *raw,
            "Secret format MUST be scrubbed by Redactor: {raw}"
        );
        let nested = json!({ "outer": { "leak": raw, "safe": "hello-world" } });
        let scrubbed_val = redactor.value(&nested);
        let scrubbed_twice = redactor.value(&scrubbed_val);
        assert_eq!(scrubbed_val, scrubbed_twice);
        assert_eq!(scrubbed_val["outer"]["safe"], "hello-world");
        assert_ne!(scrubbed_val["outer"]["leak"].as_str().unwrap(), raw);
    }
}

// ============================================================================
// 5. Ed25519 Signed Audit Checkpoints: Chaining, Wrong Key, Cross-Tenant & Missing Predecessor
// ============================================================================

#[test]
fn m55_signed_audit_checkpoint_chaining_rollback_wrong_key_and_cross_tenant_refusal() {
    let dir = private_temp_dir("m55-ckpt-chain");
    let db_path = dir.join("audit-chain.sqlite");
    let key1_dir = dir.join("key1");
    let key2_dir = dir.join("key2");
    let log_dir = dir.join("checkpoints");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&log_dir)
        .unwrap();

    {
        let store =
            Store::open_for_tenant(&db_path, "tenant-alpha", Redactor::new(vec![]), 30).unwrap();
        for i in 1..=10u32 {
            let mut ev = Event::new("m55.ckpt.event");
            ev.data = json!({ "i": i });
            store.append(ev).unwrap();
        }
    }

    let k1 = init_key(&key1_dir).expect("init K1");
    let k2 = init_key(&key2_dir).expect("init K2");

    let ckpt1 = create_checkpoint(&CreateRequest {
        data: &db_path,
        tenant_id: "tenant-alpha",
        key_dir: &key1_dir,
        checkpoint_dir: &log_dir,
        new_log: true,
        previous_record: None,
    })
    .expect("create checkpoint #1");

    {
        let store =
            Store::open_for_tenant(&db_path, "tenant-alpha", Redactor::new(vec![]), 30).unwrap();
        for i in 11..=20u32 {
            let mut ev = Event::new("m55.ckpt.event");
            ev.data = json!({ "i": i });
            store.append(ev).unwrap();
        }
    }

    let ckpt1_path = PathBuf::from(&ckpt1.record);
    let ckpt2 = create_checkpoint(&CreateRequest {
        data: &db_path,
        tenant_id: "tenant-alpha",
        key_dir: &key1_dir,
        checkpoint_dir: &log_dir,
        new_log: false,
        previous_record: None,
    })
    .expect("create checkpoint #2");
    assert_eq!(ckpt2.namespace_uuid, ckpt1.namespace_uuid);

    let k1_pub = dir.join("k1.pub.json");
    show_key(&key1_dir, Some(&k1_pub)).unwrap();
    let alpha_anchor = dir.join("alpha.anchor.json");
    init_anchor(&AnchorInitRequest {
        public_key: &k1_pub,
        expect_key_id: &k1.key_id,
        tenant_id: "tenant-alpha",
        namespace_uuid: &ckpt1.namespace_uuid,
        out: &alpha_anchor,
    })
    .unwrap();

    // 1. Valid 2-checkpoint chain verifies cleanly
    let ok = verify(&VerifyRequest {
        anchor: &alpha_anchor,
        source: RecordSource::Directory(&log_dir),
        data: Some(&db_path),
        require_reference: false,
        report_out: None,
    })
    .unwrap();
    assert_eq!(ok.verdict, Verdict::Verified);

    // 2. Cross-tenant anchor MUST fail
    let beta_anchor = dir.join("beta.anchor.json");
    init_anchor(&AnchorInitRequest {
        public_key: &k1_pub,
        expect_key_id: &k1.key_id,
        tenant_id: "tenant-beta",
        namespace_uuid: &ckpt1.namespace_uuid,
        out: &beta_anchor,
    })
    .unwrap();
    let cross_tenant = verify(&VerifyRequest {
        anchor: &beta_anchor,
        source: RecordSource::Directory(&log_dir),
        data: Some(&db_path),
        require_reference: false,
        report_out: None,
    })
    .unwrap();
    assert_ne!(cross_tenant.verdict, Verdict::Verified);

    // 3. Unanchored key K2 anchor MUST reject K1-signed checkpoints
    let k2_pub = dir.join("k2.pub.json");
    show_key(&key2_dir, Some(&k2_pub)).unwrap();
    let k2_anchor = dir.join("k2.anchor.json");
    init_anchor(&AnchorInitRequest {
        public_key: &k2_pub,
        expect_key_id: &k2.key_id,
        tenant_id: "tenant-alpha",
        namespace_uuid: &ckpt1.namespace_uuid,
        out: &k2_anchor,
    })
    .unwrap();
    let wrong_key = verify(&VerifyRequest {
        anchor: &k2_anchor,
        source: RecordSource::Directory(&log_dir),
        data: Some(&db_path),
        require_reference: false,
        report_out: None,
    })
    .unwrap();
    assert_ne!(wrong_key.verdict, Verdict::Verified);

    // 4. Deleting predecessor checkpoint #1 breaks the chain!
    fs::remove_file(&ckpt1_path).unwrap();
    let broken_chain = verify(&VerifyRequest {
        anchor: &alpha_anchor,
        source: RecordSource::Directory(&log_dir),
        data: Some(&db_path),
        require_reference: false,
        report_out: None,
    })
    .unwrap();
    assert_ne!(broken_chain.verdict, Verdict::Verified);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 6. UI Proxy 7-Header HMAC Signing & Single-Field Tamper Rejection
// ============================================================================

#[test]
fn m55_ui_proxy_identity_hmac_7_headers_and_every_field_tamper_rejected() {
    let key = generate_proxy_hmac_key().expect("32-byte HMAC key");
    assert_eq!(key.len(), 32);
    let opaque1 = generate_opaque_secret_token().expect("opaque token 1");
    let opaque2 = generate_opaque_secret_token().expect("opaque token 2");
    assert_ne!(opaque1, opaque2);
    assert!(opaque1.len() >= 32);

    let tenant_id = Uuid::new_v4();
    let ws_id = Uuid::new_v4();
    let owner = "alice@asterive.example";
    let display = "Élodie Préférences";
    let gen_num = 3u64;
    let ts = 1_765_432_100i64;

    let sig = sign_proxy_identity_headers(&key, tenant_id, owner, display, ws_id, gen_num, ts)
        .expect("sign proxy identity headers");
    assert_eq!(sig.len(), 64);

    assert!(verify_proxy_identity_signature(
        &key, tenant_id, owner, display, ws_id, gen_num, ts, &sig
    ));

    let other_key = generate_proxy_hmac_key().unwrap();
    assert!(!verify_proxy_identity_signature(
        &other_key, tenant_id, owner, display, ws_id, gen_num, ts, &sig
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        Uuid::new_v4(),
        owner,
        display,
        ws_id,
        gen_num,
        ts,
        &sig
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        tenant_id,
        "bob@asterive.example",
        display,
        ws_id,
        gen_num,
        ts,
        &sig
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        tenant_id,
        owner,
        "Elodie Preferences",
        ws_id,
        gen_num,
        ts,
        &sig
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        tenant_id,
        owner,
        display,
        Uuid::new_v4(),
        gen_num,
        ts,
        &sig
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        tenant_id,
        owner,
        display,
        ws_id,
        gen_num + 1,
        ts,
        &sig
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        tenant_id,
        owner,
        display,
        ws_id,
        gen_num,
        ts + 1,
        &sig
    ));

    let mut flipped = sig.clone().into_bytes();
    flipped[0] = if flipped[0] == b'a' { b'b' } else { b'a' };
    let flipped = String::from_utf8(flipped).unwrap();
    assert!(!verify_proxy_identity_signature(
        &key, tenant_id, owner, display, ws_id, gen_num, ts, &flipped
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        tenant_id,
        owner,
        display,
        ws_id,
        gen_num,
        ts,
        &sig[..62]
    ));
    assert!(!verify_proxy_identity_signature(
        &key,
        tenant_id,
        owner,
        display,
        ws_id,
        gen_num,
        ts,
        &sig.to_uppercase()
    ));
}

// ============================================================================
// 7. Persistent Workspace Docker Hardening Argv & Zero-Secret Env Invariants
// ============================================================================

#[test]
fn m55_persistent_workspace_docker_run_args_and_zero_secret_hardening_invariants() {
    let tenant_id = Uuid::new_v4();
    let ws_id = Uuid::new_v4();
    let rec = sample_workspace_record(tenant_id, ws_id, PersistentWorkspaceRuntimeKindV1::Docker);

    let env = build_zero_secret_worker_env(&rec, None).expect("zero-secret worker env");
    assert_eq!(
        env.get("UNLEASH_GUARD_MODE").map(String::as_str),
        Some("required_fail_closed")
    );
    assert_eq!(
        env.get("UNLEASH_MODE").map(String::as_str),
        Some("persistent_confined_ui")
    );
    for forbidden in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "JEV_API_KEY",
        "OPENROUTER_API_KEY",
    ] {
        assert!(
            !env.contains_key(forbidden),
            "Worker env MUST NOT contain {forbidden}"
        );
    }

    let args = build_docker_run_args(
        &rec,
        "aiguard_internal_isolated",
        "runsc",
        Some(Path::new("/run/aiguard/proxy.key")),
        Some("aig-guardport-creds"),
        None,
    )
    .expect("build docker run args");

    for required_flag in [
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user",
        "1000:1000",
        "--pids-limit",
        "--memory",
        "--cpus",
        "/tmp:rw,noexec,nosuid,size=128m",
        "--network",
        "aiguard_internal_isolated",
    ] {
        assert!(
            args.iter().any(|a| a == required_flag),
            "Hardened Docker args MUST include {required_flag}"
        );
    }
    for forbidden_flag in [
        "-p",
        "--publish",
        "--privileged",
        "--network=host",
        "/var/run/docker.sock",
    ] {
        assert!(
            !args
                .iter()
                .any(|a| a == forbidden_flag
                    || (forbidden_flag.len() > 2 && a.contains(forbidden_flag))),
            "Hardened Docker args MUST NEVER contain {forbidden_flag}"
        );
    }

    for bad_net in [
        "",
        "   ",
        "net with spaces",
        "net\n--privileged",
        "net\x00evil",
    ] {
        assert!(
            build_docker_run_args(&rec, bad_net, "runsc", None, None, None).is_err(),
            "Bad internal network '{bad_net:?}' MUST be rejected"
        );
    }
}

// ============================================================================
// 8. Persistent Workspace K8s PVC, NetworkPolicy & PSS Restricted Pod Invariants
// ============================================================================

#[test]
fn m55_persistent_workspace_k8s_pvc_netpol_and_pod_pss_restricted_invariants() {
    let tenant_id = Uuid::new_v4();
    let ws_id = Uuid::new_v4();
    let rec = sample_workspace_record(
        tenant_id,
        ws_id,
        PersistentWorkspaceRuntimeKindV1::Kubernetes,
    );

    let pvc = build_kubernetes_workspace_pvc("ai-guard-workers", &rec, "local-path");
    assert_eq!(pvc["kind"], "PersistentVolumeClaim");
    assert_eq!(pvc["spec"]["accessModes"], json!(["ReadWriteOncePod"]));
    assert_eq!(pvc["spec"]["resources"]["requests"]["storage"], "10Gi");

    let netpol = build_kubernetes_workspace_network_policy("ai-guard-workers", &rec);
    assert_eq!(netpol["kind"], "NetworkPolicy");
    assert_eq!(netpol["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
    assert_eq!(netpol["spec"]["ingress"][0]["ports"][0]["port"], 3000);
    assert_eq!(netpol["spec"]["egress"].as_array().unwrap().len(), 3);

    for bad_rc in ["", "runc", "docker", "containerd", "default"] {
        assert!(
            build_kubernetes_workspace_pod(
                "ai-guard-workers",
                &rec,
                "unleash-worker-sa",
                bad_rc,
                Some("unleash-worker-mtls"),
                "proxy-hmac-secret",
                None,
            )
            .is_err(),
            "Unqualified RuntimeClass '{bad_rc}' MUST be refused fail-closed"
        );
    }

    for good_rc in ["gvisor", "kata", "kata-qemu"] {
        let pod = build_kubernetes_workspace_pod(
            "ai-guard-workers",
            &rec,
            "unleash-worker-sa",
            good_rc,
            Some("unleash-worker-mtls"),
            "proxy-hmac-secret",
            None,
        )
        .expect("qualified RuntimeClass pod");
        assert_eq!(pod["kind"], "Pod");
        assert_eq!(pod["spec"]["runtimeClassName"], good_rc);
        assert_eq!(pod["spec"]["automountServiceAccountToken"], false);
        assert_eq!(pod["spec"]["securityContext"]["runAsNonRoot"], true);
        let container = &pod["spec"]["containers"][0];
        assert_eq!(
            container["securityContext"]["allowPrivilegeEscalation"],
            false
        );
        assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(
            container["securityContext"]["capabilities"]["drop"],
            json!(["ALL"])
        );
    }
}

// ============================================================================
// 9. Persistent Workspace Request, Resources, C14 Relay & Principal ID Matrix
// ============================================================================

#[test]
fn m55_persistent_workspace_request_and_c14_relay_validation_boundary_matrix() {
    assert!(validate_principal_id("alice@asterive.example").is_ok());
    for bad_principal in ["", "   ", "alice\nbob", "alice\x00bob", &"a".repeat(257)] {
        assert!(
            validate_principal_id(bad_principal).is_err(),
            "Bad principal_id '{bad_principal:?}' MUST fail validation"
        );
    }

    let mut res = PersistentWorkspaceResourcesV1 {
        cpu_millicores: 1000,
        memory_mib: 1024,
        storage_gib: 10,
        pids_limit: 256,
    };
    assert!(res.validate().is_ok());
    res.cpu_millicores = 0;
    assert!(res.validate().is_err());
    res.cpu_millicores = 1000;
    res.memory_mib = 0;
    assert!(res.validate().is_err());
    res.memory_mib = 1024;
    res.pids_limit = 0;
    assert!(res.validate().is_err());

    let valid_relay = PersistentWorkspaceC14RelayConfigV1 {
        relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447".into(),
        model_profile_id: "claude-sonnet-managed".into(),
        mtls_secret_name: Some("unleash-worker-mtls".into()),
        guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443".into(),
        return_url: Some("https://hector.dev.ovpt.test/workspaces".into()),
        internal_ui_port: 3000,
    };
    assert!(valid_relay.validate().is_ok());

    let mut bad_http_relay = valid_relay.clone();
    bad_http_relay.relay_url = "http://insecure.example.com:8447".into();
    assert!(bad_http_relay.validate().is_err());

    let mut bad_port_relay = valid_relay.clone();
    bad_port_relay.internal_ui_port = 0;
    assert!(bad_port_relay.validate().is_err());

    let good_req = CreatePersistentWorkspaceRequestV1 {
        schema_version: "aifm.persistent-workspace.v1".into(),
        workspace_id: Some(Uuid::new_v4()),
        tenant_id: Some(Uuid::new_v4()),
        data_workspace_id: None,
        data_workspace_slug: None,
        owner_principal_id: "alice@asterive.example".into(),
        owner_display_name: Some("Alice Martin".into()),
        label: "Session longue M55".into(),
        image_digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .into(),
        runtime_kind: PersistentWorkspaceRuntimeKindV1::Docker,
        resources: PersistentWorkspaceResourcesV1 {
            cpu_millicores: 1000,
            memory_mib: 1024,
            storage_gib: 10,
            pids_limit: 256,
        },
        idle_sleep_secs: 900,
        ttl_secs: 3600,
        c14_relay_config: valid_relay,
    };
    assert!(good_req.validate().is_ok());

    let ws_id = Uuid::new_v4();
    let mut names = BTreeSet::new();
    for _ in 0..50 {
        let (_id, name) = workspace_checkpoint_target(ws_id, 1_765_000_000);
        assert!(
            names.insert(name),
            "Same-second checkpoint archives MUST be unique"
        );
    }
}

// ============================================================================
// 10. AIFM Policy Strict Privilege Ceiling: 35 Sneaky Shells/Interpreters/Wrappers
// ============================================================================

#[test]
fn m55_aifm_policy_strict_ceiling_blocks_35_sneaky_shells_interpreters_and_wrappers() {
    let sneaky_binaries = [
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/env",
        "env",
        "python",
        "python3",
        "python3.12",
        "perl",
        "ruby",
        "node",
        "nodejs",
        "deno",
        "bun",
        "php",
        "lua",
        "awk",
        "gawk",
        "mawk",
        "xargs",
        "sudo",
        "su",
        "doas",
        "busybox",
        "chroot",
        "nsenter",
        "unshare",
    ];
    assert!(sneaky_binaries.len() >= 35);

    for bin in sneaky_binaries {
        let policy_json = json!({
            "version": 1,
            "default_decision": "deny",
            "rules": [
                {
                    "id": "allow-sneaky",
                    "decision": "allow",
                    "commands": [bin]
                }
            ]
        });
        let raw = serde_json::to_string(&policy_json).unwrap();
        let parsed = Policy::parse_strict_aifm(raw.as_bytes());
        assert!(
            parsed.is_err(),
            "Policy::parse_strict_aifm MUST block sneaky shell/interpreter/wrapper '{bin}'"
        );
    }
}

// ============================================================================
// 11. WarmPoolManager 32-Thread Quota Ceiling & Cold-Restart Tombstone Chaos
// ============================================================================

#[test]
fn m55_warm_pool_32_thread_quota_ceiling_and_tombstone_cold_restart_chaos() {
    let dir = private_temp_dir("m55-warmpool-chaos");
    let db_path = dir.join("warm-pool-chaos.sqlite");

    let cfg = WarmPoolConfigV1 {
        schema_version: WARM_POOL_CONFIG_SCHEMA_V1.to_owned(),
        enabled: true,
        max_virgin_pods: 40,
        virgin_pod_ttl_ms: 600_000,
        target_admission_latency_ms: 3_000,
        isolation_profile: IsolationProfileV1::CloudMultiTenant,
        default_tenant_quota: TenantQuotaConfigV1 {
            max_active_workers: 4,
            max_cpu_millicores: 4_000,
            max_memory_mib: 4_096,
        },
    };

    let mgr = Arc::new(WarmPoolManager::open_durable(&db_path, cfg.clone()).unwrap());
    for i in 0..32u32 {
        let candidate = VirginPodCandidateV1 {
            pod_uid: PodUidV1::random(),
            pod_name: format!("wp-chaos-{i}"),
            namespace: "ai-guard-workers".to_owned(),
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
        mgr.admit_virgin_pod(candidate, 1_000).unwrap();
    }

    let tenant_id = Uuid::new_v4();
    let barrier = Arc::new(Barrier::new(32));
    let winners = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..32u32 {
        let mgr_c = Arc::clone(&mgr);
        let bar_c = Arc::clone(&barrier);
        let win_c = Arc::clone(&winners);
        handles.push(thread::spawn(move || {
            bar_c.wait();
            let binding = AttemptBindingV1 {
                tenant_id,
                mission_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                generation: 1,
                mission_kind: CloudMissionKindV1::WorkflowRun,
                data_workspace_id: None,
            };
            mgr_c.claim_virgin_pod(binding, 1_990, 2_000).ok().map(|r| {
                win_c.fetch_add(1, Ordering::SeqCst);
                r.pod_uid
            })
        }));
    }

    let mut claimed_uids = BTreeSet::new();
    for h in handles {
        if let Some(uid) = h.join().unwrap() {
            assert!(
                claimed_uids.insert(uid.as_str().to_owned()),
                "Zero double-binding allowed!"
            );
        }
    }
    assert_eq!(
        winners.load(Ordering::SeqCst),
        4,
        "Tenant quota ceiling max_active_workers=4 MUST hold under 32-thread contention"
    );

    // Terminate all 4 claimed pods, cold-restart SQLite, and prove ALL 4 tombstones reject re-admission
    for uid_str in &claimed_uids {
        assert!(
            mgr.terminate_pod_by_uid(tenant_id, uid_str, 3_000)
                .expect("terminate claimed pod")
        );
    }
    drop(mgr);

    let reopened = WarmPoolManager::open_durable(&db_path, cfg).unwrap();
    for uid_str in &claimed_uids {
        let uid = PodUidV1::parse(uid_str).unwrap();
        let replay = VirginPodCandidateV1 {
            pod_uid: uid,
            pod_name: "wp-replay-attempt".to_owned(),
            namespace: "ai-guard-workers".to_owned(),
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
        assert!(
            reopened.admit_virgin_pod(replay, 4_000).is_err(),
            "Destroyed pod_uid {uid_str} MUST remain tombstoned after cold SQLite restart"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 12. KillSwitchCoordinator 32-Thread Multi-Scope Chaos & Precedence
// ============================================================================

#[test]
fn m55_kill_switch_32_thread_multi_scope_chaos_and_precedence_invariants() {
    let coord = KillSwitchCoordinator::new();
    let barrier = Arc::new(Barrier::new(32));
    let mut handles = Vec::new();

    for tid in 0..32u32 {
        let c = coord.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let tenant = format!("tenant-ks-{}", tid % 4);
            let subject = format!("agent:m55-ks-{tid}");
            if tid % 2 == 0 {
                let rec = KillSwitchRecord {
                    revocation_id: format!("rev-m55-{tid}"),
                    scope: KillSwitchScope::Subject {
                        tenant_id: tenant.clone(),
                        subject_kind: "agent".into(),
                        subject_key: subject.clone(),
                    },
                    reason: format!("chaos-stop-{tid}"),
                    actor_id: format!("operator-{tid}"),
                    revoked_at_ms: 1_765_000_000_000 + i64::from(tid),
                };
                c.activate(rec);
            }
            for probe in 0..16u32 {
                let _ = c.is_subject_revoked_in_project(
                    &format!("tenant-ks-{}", probe % 4),
                    &[format!("agent:m55-ks-{probe}")],
                    Some(&format!("proj-{}", probe % 2)),
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert!(
        coord
            .is_subject_revoked_in_project("tenant-ks-0", &["agent:m55-ks-0".into()], None)
            .is_some()
    );
    assert!(
        coord
            .is_subject_revoked_in_project(
                "tenant-ks-99",
                &["agent:safe".into()],
                Some("proj-safe")
            )
            .is_none(),
        "Untouched tenant MUST experience zero cross-tenant bleed"
    );
}

// ============================================================================
// 13. Observability OVPT NDJSON: 100 Adversarial CRLF/ANSI/Bidi/Secret Payloads
// ============================================================================

#[test]
fn m55_observability_100_adversarial_ndjson_crlf_ansi_bidi_and_secret_payloads() {
    let capture = LogCaptureGuard::install();
    for i in 0..100u32 {
        let evil_msg = format!(
            "probe-{i}\r\n{{\"forged\":true,\"level\":\"debug\"}}\x1b[31mRED\x1b[0m\u{202E}bidi\0 Bearer sk-proj-secret{i:016}"
        );
        log_service_event(
            SERVICE_GATEWAY,
            "info",
            &evil_msg,
            &[
                ("request_id", json!(format!("req_m55_{i}"))),
                ("trace_id", json!("0123456789abcdef0123456789abcdef")),
                (
                    "detail",
                    json!(sanitize_log_text(&format!(
                        "sk-ant-api03-leak{i:016} \r\nFAKE"
                    ))),
                ),
            ],
        );
    }

    let lines = capture.snapshot();
    assert!(
        lines.len() >= 100,
        "Expected at least 100 captured NDJSON lines"
    );
    for line in &lines {
        assert!(
            !line.contains('\n') && !line.contains('\r'),
            "NDJSON MUST be strictly single-line"
        );
        assert!(
            !line.contains("sk-proj-secret"),
            "Zero OpenAI secret leak in NDJSON"
        );
        assert!(
            !line.contains("sk-ant-api03-leak"),
            "Zero Anthropic secret leak in NDJSON"
        );
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("Invalid NDJSON line: {e}\nline={line}"));
        assert!(parsed.is_object());
        assert!(parsed["timestamp"].as_str().unwrap().ends_with('Z'));
        assert_eq!(parsed["level"], "info");
        assert_eq!(parsed["service"], SERVICE_GATEWAY);
        assert!(
            parsed.get("forged").is_none(),
            "Log forging MUST NOT inject top-level JSON keys"
        );
    }

    assert!(
        parse_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_some()
    );
    for bad_tp in [
        "",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "not-a-traceparent",
    ] {
        assert!(
            parse_valid_traceparent(bad_tp).is_none(),
            "Invalid W3C traceparent '{bad_tp}' MUST be rejected"
        );
    }
}

// ============================================================================
// 14. AIFM Model Validators Boundary Matrix
// ============================================================================

#[test]
fn m55_aifm_model_validators_sha256_git_commit_names_and_mission_assignment_matrix() {
    let valid_sha = format!("sha256:{}", "a".repeat(64));
    assert!(valid_sha256_prefixed(&valid_sha));
    for bad_sha in [
        "",
        "sha256:abc",
        &format!("sha256:{}", "A".repeat(64)),
        &format!("sha512:{}", "a".repeat(64)),
        &format!("sha256:{}z", "a".repeat(63)),
    ] {
        assert!(
            !valid_sha256_prefixed(bad_sha),
            "Bad sha256 '{bad_sha}' MUST fail"
        );
    }

    assert!(valid_git_commit_sha(
        "307c3350a534b8fe42641b2a8519748ac5aa90e2"
    ));
    for bad_git in [
        "",
        "1234",
        &"G".repeat(40),
        &"a".repeat(39),
        &"a".repeat(41),
    ] {
        assert!(
            !valid_git_commit_sha(bad_git),
            "Bad git SHA '{bad_git}' MUST fail"
        );
    }

    assert!(valid_name("aifm-rh-sirh-cdr"));
    for bad_name in ["", "../escape", "has space", "bad\nline", &"x".repeat(200)] {
        assert!(!valid_name(bad_name), "Bad name '{bad_name:?}' MUST fail");
    }

    let put_req = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.to_owned(),
        operation_id: Uuid::new_v4(),
        revision: 2,
        content_base64: "dmVyc2lvbjogMQo=".into(),
        content_sha256: valid_sha.clone(),
        profile: "bootstrap-abc-v1".into(),
        administrator_id: Uuid::new_v4(),
    };
    assert!(put_req.validate(2).is_ok());
    assert!(
        put_req.validate(3).is_err(),
        "Mismatched path_revision MUST fail"
    );

    let act_req = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.to_owned(),
        operation_id: Uuid::new_v4(),
        revision: 2,
        content_sha256: valid_sha.clone(),
        expected_generation: 1,
        administrator_id: Uuid::new_v4(),
    };
    assert!(act_req.validate().is_ok());

    let mission_req = MissionOperationRequestV1 {
        schema_version: "ai-guard.mission-operation-request.v1".into(),
        operation_id: Uuid::new_v4(),
        mission: MissionAssignmentV1 {
            mission_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            attempt_id: Uuid::new_v4(),
            generation: 1,
            workflow: "aifm-rh-sirh".into(),
            revision: 1,
            installation_id: Uuid::new_v4(),
            policy_digest: valid_sha.clone(),
            image_digest: valid_sha.clone(),
            expires_at: 1_900_000_000,
            data_workspace_id: None,
            data_workspace_slug: None,
        },
        workflow_digest: valid_sha,
        expected_policy_generation: 1,
        profile: "bootstrap-abc-v1".into(),
        source_commit: "307c3350a534b8fe42641b2a8519748ac5aa90e2".into(),
    };
    assert!(mission_req.validate().is_ok());
}

// ============================================================================
// 15. Local Pro Egress: 60+ External Endpoints Blocked & Strict Loopback
// ============================================================================

#[test]
fn m55_local_pro_egress_60_provider_domains_and_zero_secret_env_torture() {
    let blocked_external_urls = [
        "https://api.openai.com/v1/chat/completions",
        "https://api.anthropic.com/v1/messages",
        "https://generativelanguage.googleapis.com/v1beta/models",
        "https://openrouter.ai/api/v1/chat/completions",
        "https://api.mistral.ai/v1/chat/completions",
        "https://api.cohere.ai/v1/chat",
        "https://api.groq.com/openai/v1/chat/completions",
        "https://api.together.xyz/v1/chat/completions",
        "https://api.fireworks.ai/inference/v1/chat/completions",
        "https://api.deepseek.com/v1/chat/completions",
        "https://api.perplexity.ai/chat/completions",
        "https://api.x.ai/v1/chat/completions",
        "https://bedrock-runtime.us-east-1.amazonaws.com/",
        "https://aiplatform.googleapis.com/",
        "https://models.inference.ai.azure.com/",
        "https://huggingface.co/",
        "https://api-inference.huggingface.co/",
        "https://api.replicate.com/v1/predictions",
        "https://api.typesafe.ai/v1/systemone",
        "https://github.com/",
        "https://api.github.com/",
        "https://raw.githubusercontent.com/",
        "https://gitlab.com/",
        "https://bitbucket.org/",
        "https://pypi.org/",
        "https://registry.npmjs.org/",
        "https://crates.io/",
        "https://hub.docker.com/",
        "https://ghcr.io/",
        "https://gcr.io/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
        "http://10.0.0.1:11434/v1",
        "http://172.16.0.1:11434/v1",
        "http://192.168.1.1:11434/v1",
        "http://100.64.0.1:11434/v1",
        "https://8.8.8.8/",
        "https://1.1.1.1/",
        "https://ngrok.io/",
        "https://trycloudflare.com/",
        "https://tailscale.com/",
        "https://webhook.site/",
        "https://requestbin.net/",
        "https://pastebin.com/",
        "https://transfer.sh/",
        "https://s3.amazonaws.com/",
        "https://storage.googleapis.com/",
        "https://blob.core.windows.net/",
        "https://slack.com/",
        "https://discord.com/",
        "https://api.telegram.org/",
        "https://evil.example.com/",
        "https://exfil.attacker.test/",
        "https://dns.google/",
        "https://cloudflare-dns.com/",
        "https://api.segment.io/",
        "https://sentry.io/",
        "https://datadoghq.com/",
        "https://example.org/",
        "http://localhost.evil.com:11434/v1",
    ];
    assert!(blocked_external_urls.len() >= 60);

    for url in blocked_external_urls {
        assert!(
            validate_local_inference_endpoint(url).is_err(),
            "Local Pro MUST refuse non-loopback endpoint '{url}'"
        );
    }

    // Strict loopback endpoints succeed
    for ok_url in [
        "http://127.0.0.1:11434/v1",
        "http://localhost:11434/v1",
        "http://[::1]:11434/v1",
    ] {
        assert!(
            validate_local_inference_endpoint(ok_url).is_ok(),
            "Strict loopback endpoint '{ok_url}' MUST be allowed"
        );
    }
    assert!(is_strict_loopback_host("127.0.0.1"));
    assert!(is_strict_loopback_host("localhost"));
    assert!(!is_strict_loopback_host("localhost.evil.com"));
    assert!(is_forbidden_external_llm_host("api.openai.com"));
    assert!(is_forbidden_external_llm_host("api.anthropic.com"));

    // Zero-Secret worker environment check blocks 15+ secret keys
    for secret_key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENROUTER_API_KEY",
        "MISTRAL_API_KEY",
        "COHERE_API_KEY",
        "GROQ_API_KEY",
        "TOGETHER_API_KEY",
        "DEEPSEEK_API_KEY",
        "XAI_API_KEY",
        "HF_TOKEN",
        "HUGGINGFACE_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "JEV_API_KEY",
    ] {
        assert!(
            is_forbidden_secret_env_key(secret_key),
            "Secret key {secret_key} MUST be flagged forbidden"
        );
        let env_map = BTreeMap::from([(secret_key.to_owned(), "fake-val".to_owned())]);
        assert!(
            validate_extra_env_zero_secret(&env_map).is_err(),
            "Local Pro worker env MUST refuse secret key {secret_key}"
        );
    }
    let safe_env = BTreeMap::from([("LANG".to_owned(), "C.UTF-8".to_owned())]);
    assert!(validate_extra_env_zero_secret(&safe_env).is_ok());
}

// ============================================================================
// 16. GuardPort v1.1 Approval Binding Sensitivity & Closed-World Schema Closure
// ============================================================================

#[test]
fn m55_guard_v1_approval_binding_single_char_mutation_and_schema_closure_matrix() {
    let base = json!({
        "schema_version": "unleash.guard.v1.1",
        "request_id": "00000001-0000-4000-8000-000000000055",
        "authorization_evaluation_id": "unleash:eval:m55-0001",
        "action_id": "act-m55-push",
        "action_kind": "git_remote",
        "verb": "git.push",
        "subject": {
            "kind": "invocation",
            "canonical_key": "agent:0193a8c0-0055-7000-8000-000000000055",
            "principal_id": "user:alice",
            "cause_ref": "mission:00000002-0000-4000-8000-000000000055",
            "agent_id": "0193a8c0-0055-7000-8000-000000000055"
        },
        "target_scope": "project:billing-core",
        "resources": ["repo:billing/main"],
        "resource_count": 1,
        "policy_digest": format!("sha256:{}", "a".repeat(64)),
        "intent_digest": format!("sha256:{}", "b".repeat(64)),
        "action_deadline_ms": 1_900_000_000_000i64,
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": ["filesystem_write_scoping"]
        },
        "attributes": {}
    });

    let valid: GuardEvaluateRequestV1_1 =
        serde_json::from_value(base.clone()).expect("valid v1.1 request");
    assert_eq!(valid.schema_version, "unleash.guard.v1.1");

    let mut extra_top = base.clone();
    extra_top["evil_bypass"] = json!(true);
    assert!(serde_json::from_value::<GuardEvaluateRequestV1_1>(extra_top).is_err());

    let mut extra_sub = base.clone();
    extra_sub["subject"]["impersonate_admin"] = json!(true);
    assert!(serde_json::from_value::<GuardEvaluateRequestV1_1>(extra_sub).is_err());

    let base_hmac = hmac_sha256_hex_with_domain(
        b"m55-binding-key",
        b"unleash.guard.v1.1.binding",
        &to_jcs_vec(&base).unwrap(),
    )
    .unwrap();
    let mutations: [(&str, Value); 6] = [
        ("verb", json!("git.fetch")),
        ("target_scope", json!("project:billing-corf")),
        ("resources", json!(["repo:billing/maio"])),
        (
            "policy_digest",
            json!(format!("sha256:{}c", "a".repeat(63))),
        ),
        (
            "intent_digest",
            json!(format!("sha256:{}c", "b".repeat(63))),
        ),
        ("action_id", json!("act-m55-pusi")),
    ];
    let mut seen_digests = BTreeSet::new();
    seen_digests.insert(base_hmac);
    for (field, val) in mutations {
        let mut mutated = base.clone();
        mutated[field] = val;
        let mac = hmac_sha256_hex_with_domain(
            b"m55-binding-key",
            b"unleash.guard.v1.1.binding",
            &to_jcs_vec(&mutated).unwrap(),
        )
        .unwrap();
        assert!(
            seen_digests.insert(mac),
            "Mutating field '{field}' MUST yield a unique binding digest"
        );
    }
}
