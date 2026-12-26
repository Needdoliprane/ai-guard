//! M296 Phase 1 CI/CD CVE-Shield — Hermetic Rust Security & Library Surface Branch Suite.
//!
//! Exercises CVE-sensitive decision branches across the 5 backend library surfaces:
//! 1. `serialization_parsing`: RFC 8785 JCS safe-integer & HMAC domain separation, build identity.
//! 2. `auth_oidc_tls`: OIDC config validation, AIFM machine auth bounds, ESO/K8s secret policies.
//! 3. `http_routing_middleware`: Egress CONNECT parser/state machine, egress policy intersection
//!    & SSRF IP validation, HTTP listener bounds, W3C traceparent / request-id validation, Jev rules.
//! 4. `persistence_transactions`: SQLite tenant store health/bounds & private control_fs checks.
//! 5. `security_hostile_inputs`: Secret redaction, clipping, traversal/BiDi/control-char rejection.
//!
//! 100% hermetic: zero Docker/Podman/Kubernetes/Keycloak/OpenBao/external network.

use agentsandbox::{
    aifm::auth::{AifmAuthenticator, AifmMachineCredentialConfig, AifmMachineRole},
    build_identity::{BuildIdentityError, Component, DeploymentMode},
    egress::{
        Authority, DenyReason, EgressPolicyV1, EgressTransport, PolicyDecision, PolicyError,
        PolicyLimits, ResolutionError, ValidatedResolution,
        frontend::{ConnectState, FrontendError, parse_connect_head},
        ids::{DigestV1, IdError, IdV1},
        protocol::{EgressCapabilityV1, EgressLimitsV1, EgressProtocolError},
        proxy_env::{parse_marker, proxy_environment},
    },
    guard_v1::jcs::{
        domain_jcs_sha256_prefixed, hmac_sha256_hex_with_domain, to_jcs_vec, value_to_jcs_vec,
        verify_hmac_sha256_hex_with_domain,
    },
    http_listener_bounds::ListenerBounds,
    jev::{JevBackend, RuleCatalog, SelectionSource},
    observability::{
        HEADER_REQUEST_ID, HEADER_TRACEPARENT, RequestCorrelation, parse_valid_request_id,
        parse_valid_traceparent,
    },
    redaction::{Redactor, clip},
    secret_reload::{
        SecretFilePolicy, ensure_zero_secret_worker_bindings, probe_secret_file_stamp,
        read_secret_file,
    },
};
use axum::http::{HeaderMap, HeaderValue};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::Duration,
};
use uuid::Uuid;

#[test]
fn cve_shield_jcs_and_hmac_domain_separation_fail_closed() {
    let payload = json!({"b": 2, "a": 1, "nested": {"z": 9, "k": 0}});
    let canonical = value_to_jcs_vec(&payload).expect("valid JCS object");
    assert_eq!(canonical, br#"{"a":1,"b":2,"nested":{"k":0,"z":9}}"#);
    assert_eq!(to_jcs_vec(&payload).expect("to_jcs_vec"), canonical);

    // Safe integer boundary: 2^53 - 1 succeeds; 2^53 and floating-point values fail closed.
    let ok_digest = domain_jcs_sha256_prefixed(
        b"ai-guard:test:v1\0",
        &json!({"rev": (1_i64 << 53) - 1, "neg": -((1_i64 << 53) - 1), "arr": [0, 1]}),
    )
    .expect("safe integers accepted");
    assert!(ok_digest.starts_with("sha256:"));
    assert_eq!(ok_digest.len(), 7 + 64);

    assert!(
        domain_jcs_sha256_prefixed(b"ai-guard:test:v1\0", &json!({"rev": 1_i64 << 53})).is_err(),
        "unsafe integer 2^53 must be rejected"
    );
    assert!(
        domain_jcs_sha256_prefixed(b"ai-guard:test:v1\0", &json!({"ratio": 1.5})).is_err(),
        "floating-point number must be rejected"
    );

    // Empty HMAC key rejected; valid key produces domain-separated 64-hex lowercase tag.
    assert!(hmac_sha256_hex_with_domain(b"", b"dom", b"msg").is_err());
    let key = b"cve-shield-deterministic-test-key-32b!";
    let tag = hmac_sha256_hex_with_domain(key, b"dom-a", b"msg").expect("hmac tag");
    assert!(verify_hmac_sha256_hex_with_domain(
        key, b"dom-a", b"msg", &tag
    ));
    // Wrong domain, wrong key, wrong message, uppercase hex, truncated hex all fail closed.
    assert!(!verify_hmac_sha256_hex_with_domain(
        key, b"dom-b", b"msg", &tag
    ));
    assert!(!verify_hmac_sha256_hex_with_domain(
        b"", b"dom-a", b"msg", &tag
    ));
    assert!(!verify_hmac_sha256_hex_with_domain(
        key, b"dom-a", b"msg2", &tag
    ));
    assert!(!verify_hmac_sha256_hex_with_domain(
        key,
        b"dom-a",
        b"msg",
        &tag.to_ascii_uppercase()
    ));
    assert!(!verify_hmac_sha256_hex_with_domain(
        key,
        b"dom-a",
        b"msg",
        &tag[..63]
    ));
}

#[test]
fn cve_shield_build_identity_closed_enums_and_errors() {
    for (component, expected) in [
        (Component::Gateway, "gateway"),
        (Component::Dashboard, "dashboard"),
        (Component::Agentsandbox, "agentsandbox"),
        (Component::Diagnose, "ai-guard-diagnose"),
        (Component::Provider, "ai-guard-provider"),
        (Component::DemoPki, "ai-guard-demo-pki"),
        (Component::Relay, "ai-guard-relay"),
        (Component::AuditCheckpoint, "ai-guard-audit-checkpoint"),
        (Component::Activity, "ai-guard-activity"),
    ] {
        assert_eq!(component.as_str(), expected);
    }
    for (raw, mode) in [
        ("local_compose", DeploymentMode::LocalCompose),
        ("enterprise", DeploymentMode::Enterprise),
        ("kubernetes", DeploymentMode::Kubernetes),
    ] {
        assert_eq!(DeploymentMode::from_str_checked(raw), Some(mode));
        assert_eq!(mode.as_str(), raw);
    }
    assert_eq!(DeploymentMode::from_str_checked("unknown"), None);
    assert_eq!(
        BuildIdentityError::InvalidStatus.to_string(),
        "build_identity_invalid_status"
    );
    assert_eq!(
        BuildIdentityError::InvalidArguments.to_string(),
        "build_identity_invalid_arguments"
    );
    assert_eq!(
        BuildIdentityError::Encoding.to_string(),
        "build_identity_encoding_failed"
    );
}

#[test]
fn cve_shield_egress_policy_intersection_and_ssrf_resolution_guards() {
    let api_gh = Authority::new("api.github.com", 443, EgressTransport::ConnectTcpOpaque)
        .expect("valid authority");
    let crates_io = Authority::new("crates.io", 443, EgressTransport::ConnectTcpOpaque)
        .expect("valid authority");
    let limits = PolicyLimits::default();

    // Policy construction invariants
    assert_eq!(
        EgressPolicyV1::new(0, 100, 200, std::slice::from_ref(&api_gh), limits).unwrap_err(),
        PolicyError::InvalidRevision
    );
    assert_eq!(
        EgressPolicyV1::new(1, 200, 200, std::slice::from_ref(&api_gh), limits).unwrap_err(),
        PolicyError::InvalidValidity
    );
    assert_eq!(
        EgressPolicyV1::new(1, 100, 200, &[api_gh.clone(), api_gh.clone()], limits).unwrap_err(),
        PolicyError::DuplicateDestination
    );

    let tenant = EgressPolicyV1::new(
        1,
        1_000,
        5_000,
        &[api_gh.clone(), crates_io.clone()],
        limits,
    )
    .expect("tenant policy");
    let session = EgressPolicyV1::new(2, 1_500, 4_000, std::slice::from_ref(&api_gh), limits)
        .expect("session policy");

    assert_eq!(tenant.revision(), 1);
    assert_eq!(tenant.not_before_ms(), 1_000);
    assert_eq!(tenant.expires_at_ms(), 5_000);
    assert_eq!(tenant.destinations().len(), 2);
    assert_ne!(tenant.digest(), session.digest());

    // Time windows + intersection checks
    assert!(matches!(
        tenant.evaluate(&session, &api_gh, 500),
        PolicyDecision::Denied(DenyReason::TenantInactive)
    ));
    assert!(matches!(
        tenant.evaluate(&session, &api_gh, 1_200),
        PolicyDecision::Denied(DenyReason::SessionInactive)
    ));
    assert!(matches!(
        tenant.evaluate(&session, &crates_io, 2_000),
        PolicyDecision::Denied(DenyReason::DestinationNotAllowedBySession)
    ));
    let foreign = Authority::new("evil.example", 443, EgressTransport::ConnectTcpOpaque).unwrap();
    assert!(matches!(
        tenant.evaluate(&session, &foreign, 2_000),
        PolicyDecision::Denied(DenyReason::DestinationNotAllowedByTenant)
    ));
    match tenant.evaluate(&session, &api_gh, 2_000) {
        PolicyDecision::PolicyAllowed(allowed) => {
            assert_eq!(allowed.valid_until_ms(), 4_000);
            assert_eq!(allowed.tenant_revision(), 1);
            assert_eq!(allowed.session_revision(), 2);
        }
        other => panic!("expected PolicyAllowed, got {other:?}"),
    }

    // ValidatedResolution rejects empty, loopback, private, link-local/metadata, IPv4-mapped IPv6
    assert_eq!(
        ValidatedResolution::new(&api_gh, &[], limits).unwrap_err(),
        ResolutionError::Empty
    );
    for forbidden_ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
    ] {
        assert!(
            ValidatedResolution::new(&api_gh, &[forbidden_ip], limits).is_err(),
            "SSRF address {forbidden_ip} must be rejected"
        );
    }
    let ok_res = ValidatedResolution::new(
        &api_gh,
        &[IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6))],
        limits,
    )
    .expect("public IPv4 allowed");
    assert_eq!(ok_res.addresses().len(), 1);
}

#[test]
fn cve_shield_egress_connect_frontend_and_protocol_bounds() {
    // Reject bare LF, oversized head, non-CONNECT, HTTP/1.0, missing/mismatched Host, forbidden headers, premature data
    assert_eq!(
        parse_connect_head(
            b"CONNECT api.github.com:443 HTTP/1.1\nHost: api.github.com:443\r\n\r\n"
        )
        .err(),
        Some(FrontendError::Syntax)
    );
    assert_eq!(
        parse_connect_head(b"GET api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
            .err(),
        Some(FrontendError::Method)
    );
    assert_eq!(
        parse_connect_head(
            b"CONNECT api.github.com:443 HTTP/1.0\r\nHost: api.github.com:443\r\n\r\n"
        )
        .err(),
        Some(FrontendError::Version)
    );
    assert_eq!(
        parse_connect_head(b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n")
            .err(),
        Some(FrontendError::Header)
    );
    assert_eq!(
        parse_connect_head(
            b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic abc\r\n\r\n"
        )
        .err(),
        Some(FrontendError::Header)
    );
    assert_eq!(
        parse_connect_head(
            b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\nEARLY"
        )
        .err(),
        Some(FrontendError::PrematureData)
    );
    assert_eq!(
        parse_connect_head(b"CONNECT no-port HTTP/1.1\r\nHost: no-port\r\n\r\n").err(),
        Some(FrontendError::Authority)
    );

    // State machine lifecycle: Reading -> Pending -> Tunnel -> Closed, plus clock regression & timeout
    let valid_head = b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n";
    let mut state = ConnectState::new(1_000);
    assert!(
        state
            .receive_head(b"CONNECT api.github.com:443", 1_010)
            .expect("partial")
            .is_none()
    );
    let parsed = state
        .receive_head(valid_head, 1_020)
        .expect("complete")
        .expect("head");
    assert_eq!(parsed.raw_authority(), "api.github.com:443");
    let accepted = state.broker_accepted(1_030).expect("accepted");
    assert!(accepted.starts_with(b"HTTP/1.1 200"));
    assert!(state.is_tunnel());
    assert!(state.tunnel_data(b"tls-client-hello", 1_040).is_ok());
    assert_eq!(state.tunnel_data(b"", 1_050), Err(FrontendError::Size));
    assert!(state.is_closed());
    assert_eq!(
        state.tunnel_data(b"after-close", 1_060),
        Err(FrontendError::State)
    );

    // Reject path + clock rollback
    let mut s2 = ConnectState::new(500);
    assert_eq!(
        s2.receive_head(valid_head, 400).err(),
        Some(FrontendError::Clock)
    );
    assert!(s2.is_closed());

    let mut s3 = ConnectState::new(500);
    s3.receive_head(valid_head, 510).unwrap();
    assert!(
        s3.broker_rejected(520)
            .unwrap()
            .starts_with(b"HTTP/1.1 403")
    );
    assert!(s3.is_closed());

    // Capability validation + IDs + proxy_env
    let mut cap = EgressCapabilityV1::default();
    assert!(cap.validate().is_ok());
    cap.version = 2;
    assert_eq!(cap.validate(), Err(EgressProtocolError::Capability));
    let cap_bad_limits = EgressCapabilityV1 {
        limits: EgressLimitsV1 {
            live_flows: 999,
            ..EgressLimitsV1::default()
        },
        ..EgressCapabilityV1::default()
    };
    assert_eq!(
        cap_bad_limits.validate(),
        Err(EgressProtocolError::Capability)
    );

    let id = IdV1::random();
    assert_eq!(IdV1::parse(id.as_str()).unwrap(), id);
    assert_eq!(IdV1::new(Uuid::nil()), Err(IdError));
    assert_eq!(DigestV1::of(b"ok").as_str().len(), 64);
    assert_eq!(parse_marker("http://127.0.0.1:8080"), Some(8080));
    assert_eq!(parse_marker("http://127.0.0.1:80"), None);
    assert_eq!(proxy_environment(8080).len(), 7);
}

#[test]
fn cve_shield_listener_bounds_observability_and_redaction() {
    assert!(ListenerBounds::new(0, Duration::from_secs(1)).is_err());
    assert!(ListenerBounds::new(8, Duration::ZERO).is_err());
    let bounds = ListenerBounds::new(8, Duration::from_secs(5)).expect("valid bounds");
    assert!(bounds.with_max_pending_headers(0).is_err());
    assert!(bounds.with_max_pending_headers(9).is_err());
    let bounds = bounds.with_max_pending_headers(4).expect("valid pending");
    assert!(
        bounds
            .with_keep_alive_bounds(Duration::ZERO, Duration::from_secs(10), 4)
            .is_err()
    );
    assert!(
        bounds
            .with_keep_alive_bounds(Duration::from_secs(5), Duration::from_secs(10), 0)
            .is_err()
    );
    assert!(
        bounds
            .with_keep_alive_bounds(Duration::from_secs(5), Duration::from_secs(10), 16)
            .is_ok()
    );

    // Observability header sanitization against CRLF / log forging
    assert_eq!(parse_valid_request_id("short"), None);
    assert_eq!(parse_valid_request_id("bad\r\nid-123456"), None);
    assert_eq!(
        parse_valid_request_id("req_0123456789abcdef"),
        Some("req_0123456789abcdef")
    );
    assert_eq!(
        parse_valid_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
        None
    );
    assert_eq!(
        parse_valid_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        None
    );
    assert!(
        parse_valid_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_some()
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        HEADER_REQUEST_ID,
        HeaderValue::from_static("req_valid_correlation_01"),
    );
    headers.insert(
        HEADER_TRACEPARENT,
        HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
    );
    let corr = RequestCorrelation::from_headers(&headers);
    assert!(corr.explicit_request_id);
    assert_eq!(corr.request_id, "req_valid_correlation_01");
    assert_eq!(corr.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    let mut out_headers = HeaderMap::new();
    corr.apply_to_header_map(&mut out_headers);
    assert_eq!(
        out_headers.get(HEADER_REQUEST_ID).unwrap(),
        "req_valid_correlation_01"
    );

    // Redactor & clip boundaries
    let redactor = Redactor::new(vec!["super-secret-value-9999".to_owned()]);
    let cleaned =
        redactor.text("Authorization: Bearer tok_1234567890abcdef and super-secret-value-9999");
    assert!(!cleaned.contains("super-secret-value-9999"));
    assert!(!cleaned.contains("tok_1234567890abcdef"));
    assert_eq!(clip("abcdef", 10), "abcdef");
    assert!(clip("abcdefghijkl", 5).len() <= 20);
}

#[test]
fn cve_shield_secret_reload_aifm_auth_and_jev_catalog_boundaries() {
    // Zero-secret worker bindings
    assert!(ensure_zero_secret_worker_bindings("worker-sa", &["tenant-mtls"]).is_ok());
    assert!(ensure_zero_secret_worker_bindings("openbao-agent", &[]).is_err());
    assert!(ensure_zero_secret_worker_bindings("external-secrets-sa", &[]).is_err());
    assert!(ensure_zero_secret_worker_bindings("ovtp-secrets-reader", &[]).is_err());
    assert!(ensure_zero_secret_worker_bindings("worker-sa", &["ovtp-secrets-db"]).is_err());

    // Invalid size bound + missing file fail closed
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).expect("canonical temp"))
        .expect("tempdir");
    let missing = tmp.path().join("does-not-exist.secret");
    assert!(probe_secret_file_stamp(&missing).is_none());
    assert!(read_secret_file(&missing, 0, SecretFilePolicy::PrivateOrK8sAtomicData).is_err());
    assert!(read_secret_file(&missing, 4096, SecretFilePolicy::PrivateOrK8sAtomicData).is_err());

    // Container projected secret mode 0444 accepted, mode 0644 rejected
    let proj = tmp.path().join("proj.key");
    std::fs::write(&proj, b"projected-secret-material-0123456789").unwrap();
    std::fs::set_permissions(&proj, std::fs::Permissions::from_mode(0o444)).unwrap();
    let verified = read_secret_file(
        &proj,
        4096,
        SecretFilePolicy::ContainerProjectedSecretOrK8sAtomicData,
    )
    .expect("0444 accepted under container projected policy");
    assert_eq!(verified.bytes().len(), 36);
    assert!(format!("{verified:?}").contains("<redacted>"));
    std::fs::set_permissions(&proj, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        read_secret_file(
            &proj,
            4096,
            SecretFilePolicy::ContainerProjectedSecretOrK8sAtomicData
        )
        .is_err()
    );

    // AIFM authenticator rejects empty config, nil UUIDs, invalid credential_id, duplicate ids
    assert!(AifmMachineRole::Read.can_observe_policy());
    assert!(AifmMachineRole::Read.can_read_policy_admin());
    assert!(!AifmMachineRole::Read.can_write_policy());
    assert!(AifmMachineRole::PolicyAdmin.can_write_policy());
    assert!(AifmMachineRole::MissionOperator.can_read_mission());
    assert!(!AifmMachineRole::EgressMediator.can_write_policy());
    assert!(AifmAuthenticator::from_configs(&[]).is_err());
    let bad_cfg = AifmMachineCredentialConfig {
        credential_id: "bad/id!".into(),
        principal_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        installation_id: Uuid::new_v4(),
        role: AifmMachineRole::MissionOperator,
        token_file: PathBuf::from("/nonexistent"),
        mtls_allowed_identities: vec![],
    };
    assert!(AifmAuthenticator::from_configs(&[bad_cfg]).is_err());

    // Jev RuleCatalog + JevBackend construction & credential validation
    let backend = JevBackend::rust_rules(RuleCatalog::default(), SelectionSource::Programmatic);
    assert_eq!(backend.id(), "rust_rules");
    assert!(backend.validate_control_credentials(["secret-1"]).is_ok());
    let bad_catalog = tmp.path().join("bad-catalog.json");
    std::fs::write(&bad_catalog, b"{\"version\":99,\"allow_argv\":[]}").unwrap();
    std::fs::set_permissions(&bad_catalog, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(RuleCatalog::from_private_file(&bad_catalog).is_err());
}
