//! Mandat 54 — Deep Crypto, Audit Checkpoints, Policy CAS, Kill-Switch, Observability & Local Pro Matrix.
//!
//! Zero-mock, high-signal adversarial & concurrency test suite extending the permanent CI coverage:
//!  1. `Policy::parse_strict_aifm` privilege-ceiling matrix (duplicate JSON keys, unknown fields, shells,
//!     versioned interpreters, relative paths, wildcards, wrapper arg smuggling, NUL/control bytes).
//!  2. `LivePolicyHandle` 16-thread concurrent `swap_active` CAS stress (strict generation monotonicity,
//!     freshness window boundaries, and fail-closed `load_checked` under replica divergence).
//!  3. `policy::evaluate` adversarial command matrix (safe exact allowlist vs denied executables,
//!     workspace boundary escape, unknown profile, forged approval hash, NUL byte in argv).
//!  4. `KillSwitchCoordinator` multi-scope precedence (`ProjectSubject` vs `Subject` vs `Mission` vs
//!     `Tenant`), late `bind_mission_egress` propagation, cross-tenant zero-interference, callback &
//!     broadcast push, and permit-vs-revocation race detection.
//!  5. `KillSwitchCoordinator` 16-thread concurrent activation & lookup stress across 4 tenants.
//!  6. `observability` OVPT NDJSON logging, W3C `traceparent` & `X-Request-ID` validation, anti-log-forging,
//!     query/secret stripping (`sanitize_http_path` / `sanitize_log_text`), and `LogCaptureGuard`.
//!  7. `local_pro::egress` strict loopback vs external LLM cloud provider refusal & Zero-Secret env matrix.
//!  8. `control_fs::absolute_path` parent traversal rejection & canonical path normalization boundaries.
//!  9. `guard_v1::jcs` RFC 8785 canonical key-order invariance, unsafe IEEE 754 integer refusal, and
//!     domain-separated constant-time HMAC-SHA256 verification.
//! 10. `audit::signed_checkpoint` real Ed25519 signing, anchor verification, 1-byte signature tamper refusal,
//!     and underlying SQLite audit tamper detection.
//! 11. `audit::Store` Store15 secret redaction before persistence, cold-restart integrity verification,
//!     and cross-tenant database open refusal.
//! 12. `ContractVersion` strict negotiation & `PersistentSessionStore` legacy fused DB fail-closed refusal.

use agentsandbox::{
    audit::{
        Store,
        signed_checkpoint::{
            AnchorInitRequest, CreateRequest, RecordSource, Verdict, VerifyRequest,
            create_checkpoint, init_anchor, init_key, show_key, verify,
        },
    },
    control::egress_decision::EgressBindingV1,
    control_fs::absolute_path,
    egress::ids::{DigestV1, IdV1},
    guard_v1::{
        CONTRACT_V1, CONTRACT_V1_1, ContractVersion, DOMAIN_CANONICAL_REQUEST_V1,
        DOMAIN_EVALUATE_RESPONSE_V1, DOMAIN_REVOCATION_RESPONSE_V1,
        jcs::{
            domain_jcs_sha256_prefixed, hmac_sha256_hex_with_domain, to_jcs_vec,
            verify_hmac_sha256_hex_with_domain,
        },
        kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope},
    },
    local_pro::{
        FORBIDDEN_EXTERNAL_LLM_HOSTS, is_forbidden_external_llm_host, is_forbidden_secret_env_key,
        is_strict_loopback_host, validate_extra_env_zero_secret, validate_local_inference_endpoint,
    },
    model::{CommandSpec, DecisionRequest, Event, Outcome},
    observability::{
        HEADER_REQUEST_ID, HEADER_TRACEPARENT, LogCaptureGuard, RequestCorrelation,
        SERVICE_GATEWAY, log_service_event, parse_valid_request_id, parse_valid_traceparent,
        sanitize_http_path, sanitize_log_text,
    },
    persistent_session::PersistentSessionStore,
    policy::{LivePolicyHandle, Policy, canonical_policy_sha256, evaluate, request_hash},
    redaction::Redactor,
};
use axum::http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use uuid::Uuid;

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("private tempdir")
}

fn private_subdir(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("private subdir");
    dir
}

fn valid_aifm_policy_json(extra_allowed: &[&[&str]]) -> Vec<u8> {
    let mut allowed: Vec<Vec<String>> = vec![
        vec!["/usr/bin/id".into()],
        vec!["/bin/pwd".into()],
        vec!["/usr/bin/git".into(), "status".into()],
    ];
    for entry in extra_allowed {
        allowed.push(entry.iter().map(|s| (*s).to_owned()).collect());
    }
    let denied: Vec<&str> = vec![
        "sh", "bash", "sudo", "su", "rm", "dd", "mkfs", "curl", "wget", "docker", "podman",
        "nsenter", "unshare", "mount", "umount",
    ];
    serde_json::to_vec(&json!({
        "allowed_argv": allowed,
        "denied_executables": denied,
    }))
    .unwrap()
}

#[test]
fn m54_aifm_policy_strict_privilege_ceiling_blocks_all_shells_interpreters_wrappers_and_dups() {
    let baseline = valid_aifm_policy_json(&[]);
    let parsed = Policy::parse_strict_aifm(&baseline).expect("baseline AIFM policy must pass");
    assert_eq!(parsed.allowed_argv.len(), 3);

    // 1. Empty / unknown fields / duplicate keys MUST fail closed
    assert!(Policy::parse_strict_aifm(b"").is_err());
    assert!(
        Policy::parse_strict_aifm(
            br#"{"allowed_argv":[],"denied_executables":["sh","bash","sudo","su","rm","dd","mkfs","curl","wget","docker","podman","nsenter","unshare","mount","umount"],"rogue":true}"#
        )
        .is_err()
    );
    let dup_keys = br#"{"allowed_argv":[["/bin/pwd"]],"allowed_argv":[["/bin/sh"]],"denied_executables":["sh","bash","sudo","su","rm","dd","mkfs","curl","wget","docker","podman","nsenter","unshare","mount","umount"]}"#;
    assert!(Policy::parse_strict_aifm(dup_keys).is_err());

    // 2. Missing any required denied executable MUST fail closed
    let missing_denied = serde_json::to_vec(&json!({
        "allowed_argv": [["/bin/pwd"]],
        "denied_executables": ["sh", "bash"],
    }))
    .unwrap();
    assert!(Policy::parse_strict_aifm(&missing_denied).is_err());

    // 3. Shells, versioned interpreters, wrappers, relative paths, wildcards, traversals & arg smuggling MUST fail
    let forbidden_commands: &[&[&str]] = &[
        &["/bin/sh", "-c", "id"],
        &["/usr/bin/bash"],
        &["/usr/bin/python3.12", "-c", "print(1)"],
        &["/usr/bin/node22", "-e", "1"],
        &["/usr/bin/env", "id"],
        &["/usr/bin/xargs", "echo"],
        &["/usr/bin/awk", "{print}"],
        &["/usr/local/bin/kubectl", "get", "pods"],
        &["/usr/bin/mkfs.ext4", "/dev/null"],
        &["git", "status"],                            // relative path
        &["/tmp/evil-binary"],                         // outside allowed dirs
        &["/usr/bin/git*", "status"],                  // wildcard in executable
        &["/usr/bin/../bin/id"],                       // path traversal
        &["/usr/bin/git", "--exec=/bin/sh"],           // forbidden shell smuggled in arg
        &["/usr/bin/git", "diff", "*.rs"],             // wildcard in arg
        &["/usr/bin/git", "show", "../../etc/passwd"], // traversal in arg
        &["/usr/bin/git", "status\0--evil"],           // NUL byte
    ];
    for cmd in forbidden_commands {
        let raw = valid_aifm_policy_json(&[cmd]);
        assert!(
            Policy::parse_strict_aifm(&raw).is_err(),
            "Policy ceiling MUST reject forbidden command `{cmd:?}`"
        );
    }
}

#[test]
fn m54_live_policy_handle_16_thread_cas_monotonic_generation_and_replica_divergence() {
    let base_bytes = valid_aifm_policy_json(&[]);
    let base_policy = Policy::parse_strict_aifm(&base_bytes).unwrap();
    let handle = LivePolicyHandle::static_from(base_policy.clone(), Some(&base_bytes));
    assert_eq!(handle.load().generation, 1);
    assert!(handle.load_checked().is_ok());

    let barrier = Arc::new(Barrier::new(16));
    let mut threads = Vec::new();
    for tid in 0..16_u64 {
        let h = Arc::clone(&handle);
        let b = Arc::clone(&barrier);
        let pol = base_policy.clone();
        threads.push(thread::spawn(move || {
            b.wait();
            let mut last_seen_gen = 0_u64;
            for step in 1..=25_u64 {
                let target_gen = (step * 16) + tid;
                let rev = format!("rev-{target_gen}");
                let sha = canonical_policy_sha256(rev.as_bytes());
                let snap = h.swap_active(
                    pol.clone(),
                    rev,
                    target_gen,
                    sha,
                    1_700_000_000,
                    1_700_000_000,
                    None,
                );
                assert!(
                    snap.generation >= last_seen_gen,
                    "LivePolicyHandle generation must NEVER move backwards!"
                );
                last_seen_gen = snap.generation;
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }

    let final_gen = handle.load().generation;
    assert_eq!(final_gen, 25 * 16 + 15);

    // Attempting to roll back to an older generation MUST be a no-op
    let stale_res = handle.swap_active(
        base_policy,
        "stale-rev".into(),
        2,
        canonical_policy_sha256(b"stale"),
        1_700_000_000,
        1_700_000_000,
        None,
    );
    assert_eq!(stale_res.generation, final_gen);

    // Freshness window check & replica divergence fail-closed behavior
    let observed = handle.observe(1_700_000_100);
    assert!(handle.is_fresh_at(observed.observed_at));
    assert!(handle.is_fresh_at(observed.observed_at + 30));
    assert!(!handle.is_fresh_at(observed.observed_at + 31));
    assert!(!handle.is_fresh_at(observed.observed_at - 1));

    handle.set_replica_divergent(true);
    assert!(handle.is_replica_divergent());
    assert!(handle.load_checked().is_err());
    handle.set_replica_divergent(false);
    assert!(handle.load_checked().is_ok());
}

#[test]
fn m54_policy_evaluate_adversarial_command_workspace_and_approval_matrix() {
    let policy = Policy::default();
    let make_req = |argv: Vec<&str>, cwd: &str, profile: &str| DecisionRequest {
        request_id: Uuid::new_v4().to_string(),
        session_id: Some(Uuid::new_v4().to_string()),
        agent_id: Some(Uuid::new_v4().to_string()),
        project_id: None,
        sandbox_id: None,
        correlation_id: None,
        trace_id: None,
        execution_mode: None,
        profile: profile.to_owned(),
        command: CommandSpec {
            argv: argv.into_iter().map(str::to_owned).collect(),
            cwd: cwd.to_owned(),
        },
        human_approved: false,
        approval_hash: None,
        provider_resolution: None,
    };

    // 1. Safe exact allowlist succeeds
    let allow = evaluate(
        &policy,
        &make_req(vec!["/usr/bin/id"], "/workspace", "strict"),
    );
    assert_eq!(allow.outcome, Outcome::Allow);
    assert_eq!(allow.rule, "exact_allowlist");

    // 2. Denied executables MUST be rejected regardless of path or case
    for bad_exe in [
        "/bin/rm",
        "RM",
        "/usr/bin/sudo",
        "/usr/bin/docker",
        "/usr/bin/podman",
        "/usr/bin/nsenter",
        "/usr/bin/unshare",
    ] {
        let dec = evaluate(
            &policy,
            &make_req(vec![bad_exe, "-rf", "/"], "/workspace", "strict"),
        );
        assert_eq!(dec.outcome, Outcome::Deny);
        assert_eq!(dec.rule, "denied_executable");
    }

    // 3. Workspace boundary escape MUST be denied
    let escape = evaluate(&policy, &make_req(vec!["/usr/bin/id"], "/etc", "strict"));
    assert_eq!(escape.outcome, Outcome::Deny);
    assert_eq!(escape.rule, "workspace_boundary");

    // 4. Unknown profile MUST be denied
    let bad_profile = evaluate(
        &policy,
        &make_req(vec!["/usr/bin/id"], "/workspace", "permissive"),
    );
    assert_eq!(bad_profile.outcome, Outcome::Deny);
    assert_eq!(bad_profile.rule, "unknown_profile");

    // 5. NUL byte in argv MUST be denied
    let nul_req = evaluate(
        &policy,
        &make_req(vec!["/usr/bin/id", "a\0b"], "/workspace", "strict"),
    );
    assert_eq!(nul_req.outcome, Outcome::Deny);
    assert_eq!(nul_req.rule, "invalid_argv");

    // 6. Forged human approval hash MUST be denied; exact matching hash succeeds validation step
    let mut forged = make_req(vec!["/usr/bin/id"], "/workspace", "strict");
    forged.human_approved = true;
    forged.approval_hash = Some("0".repeat(64));
    let forged_dec = evaluate(&policy, &forged);
    assert_eq!(forged_dec.outcome, Outcome::Deny);
    assert_eq!(forged_dec.rule, "invalid_approval");

    forged.approval_hash = Some(request_hash(&forged));
    assert_eq!(evaluate(&policy, &forged).outcome, Outcome::Allow);
}

#[test]
fn m54_kill_switch_multi_scope_precedence_project_isolation_and_permit_race_matrix() {
    let ks = KillSwitchCoordinator::new();
    let callback_hits = Arc::new(AtomicUsize::new(0));
    let cb_counter = Arc::clone(&callback_hits);
    ks.register_callback(Arc::new(move |_rec, permits| {
        cb_counter.fetch_add(permits.len().max(1), Ordering::SeqCst);
    }));
    let mut rx = ks.subscribe();

    // 1. Project-scoped subject revocation MUST isolate strictly to (tenant, project_id)
    ks.activate(KillSwitchRecord {
        revocation_id: "rev-proj-1".into(),
        scope: KillSwitchScope::ProjectSubject {
            tenant_id: "tenant-a".into(),
            project_id: "proj-alpha".into(),
            subject_kind: "agent".into(),
            subject_key: "agent:shared-bot".into(),
        },
        reason: "project breach".into(),
        actor_id: "admin-a".into(),
        revoked_at_ms: 1_765_660_000_000,
    });
    assert!(
        ks.is_subject_revoked_in_project(
            "tenant-a",
            &["agent:shared-bot".into()],
            Some("proj-alpha")
        )
        .is_some()
    );
    assert!(
        ks.is_subject_revoked_in_project(
            "tenant-a",
            &["agent:shared-bot".into()],
            Some("proj-beta")
        )
        .is_none(),
        "ProjectSubject revocation must NOT bleed into sibling project"
    );
    assert!(
        ks.is_subject_revoked_in_project(
            "tenant-b",
            &["agent:shared-bot".into()],
            Some("proj-alpha")
        )
        .is_none(),
        "ProjectSubject revocation must NOT bleed cross-tenant"
    );

    // 2. Mission revocation BEFORE late binding MUST propagate to late-bound session/worker
    let mission_id = Uuid::new_v4();
    ks.activate(KillSwitchRecord {
        revocation_id: "rev-mission-1".into(),
        scope: KillSwitchScope::Mission {
            tenant_id: "tenant-a".into(),
            mission_id,
        },
        reason: "emergency stop".into(),
        actor_id: "admin-a".into(),
        revoked_at_ms: 1_765_660_001_000,
    });
    ks.bind_mission_egress(
        "tenant-a",
        mission_id,
        Some("sess-late-1"),
        Some("worker-late-1"),
        Some("attempt-late-1"),
    );
    assert!(ks.is_egress_revoked("tenant-a", "sess-late-1", "worker-other", None));
    assert!(!ks.is_egress_revoked("tenant-b", "sess-late-1", "worker-late-1", None));

    // 3. Permit racing an already-revoked session MUST be caught immediately by track_active_egress_permit_checked
    let raced_binding = EgressBindingV1 {
        session_id: "sess-late-1".into(),
        worker_id: "worker-late-1".into(),
        attempt_id: "attempt-late-1".into(),
        channel_id: IdV1::new(Uuid::new_v4()).unwrap(),
        epoch: 1,
        context_digest: DigestV1::parse(&"c".repeat(64)).unwrap(),
    };
    let raced = ks.track_active_egress_permit_checked(
        "tenant-a",
        &raced_binding,
        "permit-raced-1",
        "dec-1",
    );
    assert!(
        raced,
        "Permit racing an active revocation MUST return true (fail-closed)"
    );
    assert!(ks.is_permit_revoked("tenant-a", "permit-raced-1"));

    // 4. Broadcast subscriber & callback received activations
    assert!(callback_hits.load(Ordering::SeqCst) >= 2);
    assert!(rx.try_recv().is_ok());
}

#[test]
fn m54_kill_switch_16_thread_concurrent_activation_and_lookup_stress() {
    let ks = KillSwitchCoordinator::new();
    let tenants = ["tenant-0", "tenant-1", "tenant-2", "tenant-3"];
    let missions: Vec<Uuid> = (0..16).map(|_| Uuid::new_v4()).collect();
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();

    for idx in 0..16 {
        let coord = ks.clone();
        let b = Arc::clone(&barrier);
        let tid = tenants[idx % 4].to_owned();
        let mid = missions[idx];
        handles.push(thread::spawn(move || {
            b.wait();
            coord.bind_mission_egress(
                &tid,
                mid,
                Some(&format!("s-{idx}")),
                Some(&format!("w-{idx}")),
                None,
            );
            coord.activate(KillSwitchRecord {
                revocation_id: format!("rev-conc-{idx}"),
                scope: KillSwitchScope::Mission {
                    tenant_id: tid.clone(),
                    mission_id: mid,
                },
                reason: "concurrent stress".into(),
                actor_id: "stress-op".into(),
                revoked_at_ms: 1_765_660_000_000 + idx as i64,
            });
            assert!(coord.is_mission_revoked(&tid, mid).is_some());
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    for (idx, mid) in missions.iter().enumerate() {
        let owner = tenants[idx % 4];
        let other = tenants[(idx + 1) % 4];
        assert!(ks.is_mission_revoked(owner, *mid).is_some());
        assert!(
            ks.is_mission_revoked(other, *mid).is_none(),
            "Concurrent revocations must NEVER cross tenant boundaries"
        );
    }
    assert_eq!(ks.active_records(Some("tenant-0")).len(), 4);
}

#[test]
fn m54_observability_w3c_traceparent_request_id_log_forging_and_zero_secret_ndjson() {
    // 1. Request ID validation against log forging / CRLF / length bounds
    assert_eq!(parse_valid_request_id("req_12345678"), Some("req_12345678"));
    for bad_req_id in [
        "short",
        "req\nforged=true",
        "req\r\ninjected",
        "req with spaces",
        "req/slash/123",
        &"a".repeat(65),
    ] {
        assert!(
            parse_valid_request_id(bad_req_id).is_none(),
            "Unsafe X-Request-ID `{bad_req_id:?}` MUST be rejected"
        );
    }

    // 2. W3C traceparent validation (all-zero trace/span, uppercase, wrong version rejected)
    let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let (tid, psid, flags) = parse_valid_traceparent(valid_tp).expect("valid traceparent");
    assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(psid, "00f067aa0ba902b7");
    assert_eq!(flags, "01");

    for bad_tp in [
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-short-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
    ] {
        assert!(parse_valid_traceparent(bad_tp).is_none());
    }

    // 3. RequestCorrelation preserves valid incoming IDs and replaces forged ones
    let mut headers = HeaderMap::new();
    headers.insert(
        HEADER_REQUEST_ID,
        HeaderValue::from_static("req_valid_123456"),
    );
    headers.insert(HEADER_TRACEPARENT, HeaderValue::from_static(valid_tp));
    let corr = RequestCorrelation::from_headers(&headers);
    assert_eq!(corr.request_id, "req_valid_123456");
    assert!(corr.explicit_request_id);
    assert_eq!(corr.trace_id, tid);
    assert_eq!(corr.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_ne!(corr.span_id, "00f067aa0ba902b7");

    // 4. Path & text sanitization strip OAuth codes/tokens/PEMs/CRLF
    assert_eq!(
        sanitize_http_path("/auth/oidc/callback?code=SECRET_CODE&state=xyz#frag"),
        "/auth/oidc/callback"
    );
    let scrubbed = sanitize_log_text(
        "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.secret.sig sk-proj-abcdefghijklmnopqrstuvwxyz123456\nforged",
    );
    assert!(!scrubbed.contains("eyJhbGci"));
    assert!(!scrubbed.contains("sk-proj-"));
    assert!(!scrubbed.contains('\n'));
    assert_eq!(
        sanitize_log_text("-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----"),
        "[REDACTED_PEM]"
    );

    // 5. Emitted OVPT NDJSON line conforms strictly to canonical schema with 0 secrets
    let guard = LogCaptureGuard::install();
    log_service_event(
        SERVICE_GATEWAY,
        "WARN", // non-canonical case must be normalized
        "m54.probe Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig",
        &[("detail", json!("sk-ant-api03-secretvalue1234567890"))],
    );
    let lines = guard.snapshot();
    assert!(!lines.is_empty());
    let line = lines.last().unwrap();
    assert!(!line.contains('\n'));
    assert!(!line.contains("eyJhbGci"));
    assert!(!line.contains("sk-ant-api03-"));
    let doc: Value = serde_json::from_str(line).expect("valid single-line JSON");
    assert!(doc["timestamp"].as_str().unwrap().ends_with('Z'));
    assert!(matches!(
        doc["level"].as_str().unwrap(),
        "debug" | "info" | "warn" | "error"
    ));
    assert_eq!(doc["service"].as_str(), Some(SERVICE_GATEWAY));
}

#[test]
fn m54_local_pro_egress_strict_loopback_external_llm_block_and_zero_secret_env_matrix() {
    // Every declared external LLM provider (including subdomains & trailing dots) MUST be blocked
    for host in FORBIDDEN_EXTERNAL_LLM_HOSTS {
        assert!(is_forbidden_external_llm_host(host));
        assert!(is_forbidden_external_llm_host(&format!("sub.{host}.")));
    }
    assert!(is_forbidden_external_llm_host(
        "bedrock-runtime.eu-west-3.amazonaws.com"
    ));
    assert!(!is_forbidden_external_llm_host("127.0.0.1"));

    // Strict loopback allows ONLY 127.0.0.1, ::1, localhost
    for ok in ["127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST"] {
        assert!(is_strict_loopback_host(ok), "{ok} must be loopback");
    }
    for non_loopback in [
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "10.0.0.1",
        "192.168.1.10",
        "127.0.0.1.evil.test",
        "api.openai.com",
    ] {
        assert!(
            !is_strict_loopback_host(non_loopback),
            "{non_loopback} must NOT be classified as loopback"
        );
    }

    // Local inference endpoint validator accepts loopback Ollama/llama.cpp, rejects Cloud & LAN
    assert!(validate_local_inference_endpoint("http://127.0.0.1:11434").is_ok());
    assert!(validate_local_inference_endpoint("http://[::1]:8080").is_ok());
    assert!(validate_local_inference_endpoint("https://api.openai.com/v1").is_err());
    assert!(validate_local_inference_endpoint("https://api.anthropic.com/v1").is_err());
    assert!(validate_local_inference_endpoint("http://10.0.0.5:11434").is_err());
    assert!(validate_local_inference_endpoint("http://169.254.169.254:80").is_err());

    // Zero-Secret environment checks block every LLM/cloud/proxy key
    for secret_key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "HTTP_PROXY",
        "CUSTOM_PRIVATE_KEY",
    ] {
        assert!(is_forbidden_secret_env_key(secret_key));
    }
    let clean_env = BTreeMap::from([("LANG".to_owned(), "C.UTF-8".to_owned())]);
    assert!(validate_extra_env_zero_secret(&clean_env).is_ok());
    let poisoned_env = BTreeMap::from([("OPENAI_API_KEY".to_owned(), "sk-proj-123".to_owned())]);
    assert!(validate_extra_env_zero_secret(&poisoned_env).is_err());
}

#[test]
fn m54_control_fs_absolute_path_rejects_parent_traversal_and_normalizes_cleanly() {
    for evil in [
        "/tmp/../etc/passwd",
        "/var/lib/ai-guard/../../root/.ssh",
        "../relative/escape",
        "a/b/../../c",
    ] {
        assert!(
            absolute_path(Path::new(evil)).is_err(),
            "control_fs::absolute_path MUST refuse parent traversal `{evil}`"
        );
    }
    let clean = absolute_path(Path::new("/tmp/./ai-guard-m54-check")).expect("valid absolute path");
    assert!(clean.is_absolute());
    assert!(!clean.to_string_lossy().contains(".."));
    assert!(clean.ends_with("ai-guard-m54-check"));
}

#[test]
fn m54_guard_v1_jcs_canonical_equivalence_and_domain_separated_hmac_constant_time() {
    // 1. RFC 8785 JCS produces byte-identical output regardless of JSON object key order
    let doc_a = json!({"z": 1, "a": {"y": true, "b": "Élodie"}, "m": [3, 2, 1]});
    let doc_b = json!({"m": [3, 2, 1], "a": {"b": "Élodie", "y": true}, "z": 1});
    assert_eq!(to_jcs_vec(&doc_a).unwrap(), to_jcs_vec(&doc_b).unwrap());
    assert_eq!(
        domain_jcs_sha256_prefixed(DOMAIN_CANONICAL_REQUEST_V1, &doc_a).unwrap(),
        domain_jcs_sha256_prefixed(DOMAIN_CANONICAL_REQUEST_V1, &doc_b).unwrap(),
    );

    // 2. IEEE 754 unsafe integers (> 2^53 - 1) MUST be refused fail-closed
    let unsafe_int = json!({"seq": (1_u64 << 53) + 5});
    assert!(domain_jcs_sha256_prefixed(DOMAIN_CANONICAL_REQUEST_V1, &unsafe_int).is_err());

    // 3. Domain-separated constant-time HMAC-SHA256 verification
    let key = b"0123456789abcdef0123456789abcdef";
    let msg = b"canonical-payload-v1.1";
    let tag = hmac_sha256_hex_with_domain(key, DOMAIN_EVALUATE_RESPONSE_V1, msg).unwrap();
    assert_eq!(tag.len(), 64);
    assert!(verify_hmac_sha256_hex_with_domain(
        key,
        DOMAIN_EVALUATE_RESPONSE_V1,
        msg,
        &tag
    ));

    // Cross-domain reuse MUST fail
    assert!(!verify_hmac_sha256_hex_with_domain(
        key,
        DOMAIN_REVOCATION_RESPONSE_V1,
        msg,
        &tag
    ));
    // Wrong key MUST fail
    assert!(!verify_hmac_sha256_hex_with_domain(
        b"fedcba9876543210fedcba9876543210",
        DOMAIN_EVALUATE_RESPONSE_V1,
        msg,
        &tag
    ));
    // Single-nibble flip MUST fail
    let mut flipped = tag.clone();
    let replacement = if flipped.starts_with('a') { "b" } else { "a" };
    flipped.replace_range(0..1, replacement);
    assert!(!verify_hmac_sha256_hex_with_domain(
        key,
        DOMAIN_EVALUATE_RESPONSE_V1,
        msg,
        &flipped
    ));
    // Uppercase hex & truncated tag & empty key MUST fail
    assert!(!verify_hmac_sha256_hex_with_domain(
        key,
        DOMAIN_EVALUATE_RESPONSE_V1,
        msg,
        &tag.to_ascii_uppercase()
    ));
    assert!(!verify_hmac_sha256_hex_with_domain(
        key,
        DOMAIN_EVALUATE_RESPONSE_V1,
        msg,
        &tag[..62]
    ));
    assert!(hmac_sha256_hex_with_domain(b"", DOMAIN_EVALUATE_RESPONSE_V1, msg).is_err());
}

#[test]
fn m54_signed_audit_checkpoint_ed25519_verify_and_signature_tamper_detection() {
    let root = private_tempdir();
    let control = private_subdir(root.path(), "control");
    let db_path = control.join("audit.sqlite");
    let key_dir = root.path().join("keys").join("k1");
    let log_dir = root.path().join("checkpoints");
    let holder = private_subdir(root.path(), "holder");

    // Seed real Store15 SQLite audit chain
    {
        let store = Store::open_for_tenant(&db_path, "tenant-m54", Redactor::new(vec![]), 10_000)
            .expect("open store15");
        let mut ev1 = Event::new("m54.checkpoint.seed");
        ev1.data = json!({"step": 1, "note": "first durable event"});
        store.append(ev1).expect("append ev1");
        let mut ev2 = Event::new("m54.checkpoint.seed");
        ev2.data = json!({"step": 2, "note": "second durable event"});
        store.append(ev2).expect("append ev2");
    }

    // Generate Ed25519 signing key & create signed checkpoint #1
    let key_info = init_key(&key_dir).expect("init ed25519 key");
    let created = create_checkpoint(&CreateRequest {
        data: &db_path,
        tenant_id: "tenant-m54",
        key_dir: &key_dir,
        checkpoint_dir: &log_dir,
        new_log: true,
        previous_record: None,
    })
    .expect("create signed checkpoint");

    // Export public key & initialize independent trust anchor
    let pub_key_path = holder.join("k1.public-key.json");
    show_key(&key_dir, Some(&pub_key_path)).expect("show public key");
    let anchor_path = holder.join("k1.anchor.json");
    init_anchor(&AnchorInitRequest {
        public_key: &pub_key_path,
        expect_key_id: &key_info.key_id,
        tenant_id: "tenant-m54",
        namespace_uuid: &created.namespace_uuid,
        out: &anchor_path,
    })
    .expect("init anchor");

    // 1. Clean verification MUST return Verdict::Verified
    let ok_report = verify(&VerifyRequest {
        anchor: &anchor_path,
        source: RecordSource::Directory(&log_dir),
        data: Some(&db_path),
        require_reference: false,
        report_out: None,
    })
    .expect("verify valid checkpoint");
    assert_eq!(ok_report.verdict, Verdict::Verified);

    // 2. Tamper with 1 byte of the persisted Ed25519 signature -> MUST fail closed!
    let mut record_path = None;
    for entry in fs::read_dir(&log_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            record_path = Some(p);
            break;
        }
    }
    let rec_file = record_path.expect("checkpoint json file");
    let mut rec_json: Value = serde_json::from_slice(&fs::read(&rec_file).unwrap()).unwrap();
    let orig_sig = rec_json["signatures"][0]["signature"]
        .as_str()
        .expect("signatures[0].signature string")
        .to_owned();
    let mut chars: Vec<char> = orig_sig.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    rec_json["signatures"][0]["signature"] = Value::String(chars.into_iter().collect());
    fs::write(&rec_file, serde_json::to_vec_pretty(&rec_json).unwrap()).unwrap();

    let tampered_report = verify(&VerifyRequest {
        anchor: &anchor_path,
        source: RecordSource::Directory(&log_dir),
        data: Some(&db_path),
        require_reference: false,
        report_out: None,
    })
    .expect("verify tampered checkpoint");
    assert_ne!(
        tampered_report.verdict,
        Verdict::Verified,
        "Tampered Ed25519 checkpoint signature MUST fail verification"
    );
    assert!(!tampered_report.error_codes().is_empty());
}

#[test]
fn m54_store15_audit_redacts_secrets_survives_cold_restart_and_refuses_cross_tenant_open() {
    let root = private_tempdir();
    let db_path = root.path().join("tenant-a-store15.sqlite");
    let secret = "m54-ultra-secret-bearer-token-999999".to_owned();

    // 1. Append event containing raw secret -> Redactor scrubs BEFORE SQLite write
    {
        let store = Store::open_for_tenant(
            &db_path,
            "tenant-alpha",
            Redactor::new(vec![secret.clone()]),
            10_000,
        )
        .expect("open store15");
        let mut ev = Event::new("m54.secret.test");
        ev.data = json!({
            "message": format!("operator note with {secret} and sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
            "safe_label": "audit-check"
        });
        store.append(ev).expect("append redacted event");
        let integrity = store.integrity().expect("verify integrity");
        assert!(integrity.valid);
        assert!(integrity.event_count >= 1);
    }

    // 2. Raw SQLite database bytes MUST NOT contain the raw secret
    let raw_bytes = fs::read(&db_path).expect("read raw sqlite file");
    assert!(
        !raw_bytes
            .windows(secret.len())
            .any(|w| w == secret.as_bytes()),
        "Raw secret MUST NEVER be persisted to Store15 SQLite bytes!"
    );

    // 3. Cold reopen with matching tenant succeeds; opening as wrong tenant MUST fail closed
    {
        let reopened =
            Store::open_for_tenant(&db_path, "tenant-alpha", Redactor::new(vec![]), 10_000)
                .expect("reopen matching tenant");
        assert!(reopened.integrity().expect("reopened integrity").valid);
    }
    assert!(
        Store::open_for_tenant(&db_path, "tenant-beta", Redactor::new(vec![]), 10_000).is_err(),
        "Opening tenant-alpha Store15 as tenant-beta MUST fail closed"
    );
}

#[test]
fn m54_guard_v1_contract_negotiation_and_legacy_fused_persistent_store_refusal() {
    assert_eq!(
        ContractVersion::parse(CONTRACT_V1),
        Some(ContractVersion::V1)
    );
    assert_eq!(
        ContractVersion::parse(CONTRACT_V1_1),
        Some(ContractVersion::V1_1)
    );
    for invalid in [
        "",
        "unleash.guard.v0",
        "unleash.guard.v2",
        "UNLEASH.GUARD.V1",
        "unleash.guard.v1 ",
        "unleash.guard.v1\0",
    ] {
        assert!(
            ContractVersion::parse(invalid).is_none(),
            "Unknown GuardPort contract `{invalid:?}` MUST be refused"
        );
    }

    // V1 invariant: legacy fused `persistent_sessions.sqlite` MUST be refused fail-closed on open
    let root = private_tempdir();
    let store_dir = private_subdir(root.path(), "ps-legacy-check");
    let legacy_file = store_dir.join("persistent_sessions.sqlite");
    fs::write(&legacy_file, b"legacy fused sqlite").unwrap();
    fs::set_permissions(&legacy_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        PersistentSessionStore::open(&store_dir).is_err(),
        "Legacy fused persistent_sessions.sqlite MUST be refused fail-closed in V1"
    );
}
