//! Mandat 52 — Extended Security & Adversarial Matrix Tests.
//!
//! Deterministic, zero-mock, property/matrix-driven coverage across:
//! 1. Exhaustive SSRF IPv4 & IPv6 reserved ranges + IPv4-mapped IPv6 + mixed DNS poisoning + operator CIDRs.
//! 2. Exhaustive external hostname anti-SSRF bypasses (IP literals, hex/octal/decimal IPs, metadata, internal TLDs, bidi/controls).
//! 3. Exhaustive Zero-LLM-Secret worker environment filtering (provider keys, tokens, suffixes, case variants).
//! 4. Exhaustive GuardPort v1.1 wire validation (Unicode Bidi, forbidden attribute keys, sensitive text, JCS/HMAC byte-level tamper invariance).

use agentsandbox::{
    egress::browser_profile::{
        BrowserEgressDenyReasonV1, IpCidrV1, SsrfBlockReasonV1,
        validate_external_hostname_anti_ssrf, validate_resolved_ip_anti_ssrf,
        validate_resolved_ips_anti_ssrf, verify_worker_zero_llm_secrets,
    },
    guard_v1::wire::{
        GuardRevocationResponseV1, check_no_sensitive_text, is_forbidden_attribute_key,
        is_forbidden_bidi_char, validate_non_empty_wire_field, validate_revocation_subject,
    },
    redaction::Redactor,
};
use std::net::IpAddr;

#[test]
fn m52_ssrf_ip_matrix_blocks_all_reserved_ipv4_ipv6_mapped_and_poisoned_sets() {
    let blocked_ips: &[(&str, &str)] = &[
        // IPv4 unspecified & loopback
        ("0.0.0.0", "unspecified"),
        ("0.1.2.3", "unspecified-slash8"),
        ("127.0.0.1", "loopback"),
        ("127.255.255.254", "loopback-high"),
        // IPv4 RFC 1918 private
        ("10.0.0.1", "rfc1918-10"),
        ("10.240.10.130", "rfc1918-ovtp"),
        ("172.16.0.1", "rfc1918-172-low"),
        ("172.31.255.254", "rfc1918-172-high"),
        ("192.168.0.1", "rfc1918-192"),
        ("192.168.100.42", "rfc1918-homelab"),
        // IPv4 CGNAT / Link-local / Cloud IMDS / Multicast / Broadcast
        ("100.64.0.1", "cgnat-low"),
        ("100.127.255.254", "cgnat-high"),
        ("169.254.169.254", "cloud-imds"),
        ("169.254.0.1", "link-local"),
        ("224.0.0.1", "multicast"),
        ("255.255.255.255", "broadcast"),
        // IPv6 unspecified, loopback, ULA, link-local, multicast
        ("::", "ipv6-unspecified"),
        ("::1", "ipv6-loopback"),
        ("fc00::1", "ipv6-ula-fc"),
        ("fd12:3456:789a::1", "ipv6-ula-fd"),
        ("fe80::1", "ipv6-link-local"),
        ("ff02::1", "ipv6-multicast"),
        // IPv4-mapped IPv6 bypass attempts
        ("::ffff:127.0.0.1", "ipv4-mapped-loopback"),
        ("::ffff:169.254.169.254", "ipv4-mapped-imds"),
        ("::ffff:10.0.0.1", "ipv4-mapped-rfc1918-10"),
        ("::ffff:172.16.0.5", "ipv4-mapped-rfc1918-172"),
        ("::ffff:192.168.1.1", "ipv4-mapped-rfc1918-192"),
        ("::ffff:100.64.0.1", "ipv4-mapped-cgnat"),
    ];

    for (raw, label) in blocked_ips {
        let ip: IpAddr = raw.parse().expect("valid IP fixture");
        assert!(
            validate_resolved_ip_anti_ssrf(ip, &[]).is_err(),
            "SSRF IP vector `{raw}` ({label}) MUST be denied fail-closed"
        );
    }

    // Legitimate public unicast IPs pass cleanly when not in operator deny-list
    let public_ips: &[IpAddr] = &[
        "93.184.216.34".parse().unwrap(),
        "140.82.121.6".parse().unwrap(),
        "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
    ];
    for ip in public_ips {
        assert!(
            validate_resolved_ip_anti_ssrf(*ip, &[]).is_ok(),
            "Public unicast IP `{ip}` must be accepted"
        );
    }

    // Operator extra deny CIDR blocks an otherwise public IP
    let denied_cidr = IpCidrV1::parse("93.184.216.0/24").expect("valid CIDR");
    assert_eq!(
        validate_resolved_ip_anti_ssrf("93.184.216.34".parse().unwrap(), &[denied_cidr]),
        Err(SsrfBlockReasonV1::DeniedByOperatorCidr)
    );

    // Mixed DNS multi-answer poisoning: ONE bad IP in a multi-IP answer rejects the entire resolution
    let poisoned_set: Vec<IpAddr> = vec![
        "140.82.121.6".parse().unwrap(),
        "169.254.169.254".parse().unwrap(),
    ];
    assert!(
        validate_resolved_ips_anti_ssrf("api.github.com", 443, &poisoned_set, 8, &[]).is_err(),
        "Poisoned multi-answer DNS resolution MUST be rejected fail-closed"
    );

    // Empty resolution and over-limit resolution fail closed
    assert_eq!(
        validate_resolved_ips_anti_ssrf("api.github.com", 443, &[], 8, &[]),
        Err(SsrfBlockReasonV1::EmptyResolution)
    );
    let oversized: Vec<IpAddr> = vec!["140.82.121.6".parse().unwrap(); 5];
    assert_eq!(
        validate_resolved_ips_anti_ssrf("api.github.com", 443, &oversized, 4, &[]),
        Err(SsrfBlockReasonV1::TooManyResolvedAddresses)
    );
}

#[test]
fn m52_ssrf_hostname_matrix_blocks_obfuscated_literals_metadata_and_internal_suffixes() {
    let blocked_hosts: &[(&str, &str)] = &[
        ("", "empty"),
        ("   ", "whitespace"),
        ("api.github.com.", "trailing-dot"),
        ("api.github.com\n", "newline-injection"),
        ("api.\u{202e}github.com", "bidi-non-ascii"),
        ("169.254.169.254", "ipv4-literal"),
        ("127.0.0.1", "ipv4-loopback-literal"),
        ("0x7f000001", "hex-ip-literal"),
        ("2130706433", "decimal-ip-literal"),
        ("0177.0.0.1", "octal-ip-literal"),
        ("127.1", "shorthand-ipv4-literal"),
        ("[::1]", "bracketed-ipv6-literal"),
        ("::1", "bare-ipv6-literal"),
        ("localhost", "localhost"),
        ("sub.localhost", "sub-localhost"),
        ("metadata.google.internal", "gcp-metadata"),
        ("metadata.goog", "gcp-metadata-short"),
        ("instance-data", "aws-instance-data"),
        ("gateway.ai-guard.svc.cluster.local", "k8s-cluster-local"),
        ("postgres.internal", "internal-tld"),
        ("printer.local", "mdns-local"),
        ("router.home.arpa", "homelab-home-arpa"),
    ];

    for (host, label) in blocked_hosts {
        assert!(
            validate_external_hostname_anti_ssrf(host).is_err(),
            "Host vector `{host}` ({label}) MUST be rejected by anti-SSRF validator"
        );
    }

    for valid in [
        "api.github.com",
        "api.openai.com",
        "api.anthropic.com",
        "crates.io",
        "registry.npmjs.org",
    ] {
        assert!(
            validate_external_hostname_anti_ssrf(valid).is_ok(),
            "Legitimate external host `{valid}` must pass anti-SSRF validation"
        );
    }
}

#[test]
fn m52_worker_zero_llm_secret_matrix_blocks_all_provider_and_generic_secret_env_keys() {
    let forbidden_keys = [
        "OPENAI_API_KEY",
        "openai_api_key",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENROUTER_BASE_SECRET",
        "JEV_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "AZURE_OPENAI_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "HF_TOKEN",
        "CUSTOM_PROVIDER_API_KEY",
        "INTERNAL_SERVICE_SECRET_KEY",
        "AGENT_AUTH_TOKEN",
        "TENANT_ACCESS_TOKEN",
        "VENDOR_API_TOKEN",
    ];

    for key in forbidden_keys {
        assert_eq!(
            verify_worker_zero_llm_secrets(&["PATH", "HOME", key]),
            Err(BrowserEgressDenyReasonV1::WorkerContainsLlmSecret),
            "Forbidden worker env key `{key}` MUST trigger WorkerContainsLlmSecret"
        );
    }

    assert!(
        verify_worker_zero_llm_secrets(&[
            "PATH",
            "HOME",
            "LANG",
            "LC_ALL",
            "TZ",
            "TERM",
            "UNLEASH_WORKSPACE",
            "AI_GUARD_SESSION_LABEL",
        ])
        .is_ok()
    );
}

#[test]
fn m52_guard_v1_wire_bidi_attributes_sensitive_text_and_hmac_tamper_matrix() {
    // 1. All Unicode Bidirectional control characters MUST be rejected
    let bidi_chars = [
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    for ch in bidi_chars {
        assert!(
            is_forbidden_bidi_char(ch),
            "Bidi codepoint U+{:04X} must be flagged as forbidden",
            ch as u32
        );
        let tainted = format!("safe{ch}text");
        assert!(
            validate_non_empty_wire_field(&tainted, 128).is_err(),
            "Wire field containing U+{:04X} must be rejected",
            ch as u32
        );
    }

    // 2. Forbidden secret-carrying attribute keys
    for key in [
        "authorization",
        "cookie",
        "set-cookie",
        "api_key",
        "password",
        "client_secret",
        "access_token",
        "private_key",
    ] {
        assert!(
            is_forbidden_attribute_key(key),
            "Attribute key `{key}` must be forbidden on GuardPort wire"
        );
    }

    // 3. Sensitive text leak patterns caught before audit persistence
    let redactor = Redactor::new(Vec::new());
    let leaks = [
        "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig",
        "token sk-proj-abcdefghijklmnopqrstuvwxyz123456",
        "anthropic sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456",
        "-----BEGIN PRIVATE KEY-----",
    ];
    for leak in leaks {
        assert!(
            check_no_sensitive_text(leak, &redactor).is_err(),
            "Sensitive pattern `{leak}` must be refused by check_no_sensitive_text"
        );
    }

    // 4. Revocation subject validation fails closed on empty/mismatched/bidi
    assert!(validate_revocation_subject("agent", "").is_err());
    assert!(validate_revocation_subject("agent", "mission:wrong-prefix").is_err());
    assert!(validate_revocation_subject("agent", "agent:bad\u{202e}01").is_err());
    assert!(validate_revocation_subject("unknown_kind", "agent:valid-01").is_err());
    assert!(validate_revocation_subject("agent", "agent:valid-01").is_ok());

    // 5. HMAC canonical signing byte-level tamper invariance on GuardRevocationResponseV1
    let key = b"m52-test-hmac-key-32-bytes-minimum!!";
    let mut signed = GuardRevocationResponseV1 {
        schema_version: "unleash.guard.v1.1".to_owned(),
        request_id: "req_m52_0001".to_owned(),
        revocation_id: "rev_m52_0001".to_owned(),
        remote_ref: "rem_m52_0001".to_owned(),
        status: "active".to_owned(),
        subject_kind: "agent".to_owned(),
        subject_key: "agent:m52-001".to_owned(),
        scope: "global".to_owned(),
        project_id: None,
        reason: "m52 tamper check".to_owned(),
        revision: 1,
        revoked_at_ms: 1_765_660_000_000,
        audit_ref: "audit_m52_001".to_owned(),
        audit: Some("unavailable".to_owned()),
        signature_sha256: None,
    };
    signed.sign_hmac(key).expect("HMAC signing must succeed");
    let canonical_a = signed.canonical_signing_bytes().expect("canonical bytes A");
    let sig_a = signed
        .signature_sha256
        .clone()
        .expect("signature populated");

    // Mutating ANY single field MUST change canonical bytes and produce a distinct HMAC
    let mut tampered = signed.clone();
    tampered.subject_key = "agent:m52-002".to_owned();
    let canonical_b = tampered
        .canonical_signing_bytes()
        .expect("canonical bytes B");
    assert_ne!(canonical_a, canonical_b);
    tampered.sign_hmac(key).expect("re-sign tampered");
    let sig_b = tampered.signature_sha256.clone().unwrap();
    assert_ne!(
        sig_a, sig_b,
        "Mutating subject_key MUST invalidate the previous HMAC signature"
    );

    // Removing `audit: unavailable` MUST also change the HMAC signature
    let mut stripped = signed.clone();
    stripped.audit = None;
    stripped.sign_hmac(key).expect("re-sign stripped");
    assert_ne!(
        sig_a,
        stripped.signature_sha256.clone().unwrap(),
        "Stripping audit=unavailable MUST invalidate the HMAC signature"
    );
}
