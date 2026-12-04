//! RFC 8785 JSON canonicalization and domain-separated HMAC-SHA256 for GuardPort.

use anyhow::{Result, ensure};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Largest JSON integer uniquely represented alongside its neighbors in IEEE 754 binary64.
pub(crate) const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

/// Serialize a value to RFC 8785 JCS UTF-8 bytes with the same encoder as the GuardPort client.
pub fn to_jcs_vec<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_jcs::to_vec(value)?)
}

/// Serialize a parsed JSON document to RFC 8785 JCS UTF-8 bytes.
pub fn value_to_jcs_vec(value: &Value) -> Result<Vec<u8>> {
    to_jcs_vec(value)
}

/// GuardPort numeric fields represent exact integers, including revisions, counts and timestamps.
pub(crate) fn has_only_safe_integers(value: &Value) -> bool {
    match value {
        Value::Number(number) => number
            .as_i64()
            .is_some_and(|integer| integer.unsigned_abs() <= MAX_SAFE_INTEGER),
        Value::Array(values) => values.iter().all(has_only_safe_integers),
        Value::Object(fields) => fields.values().all(has_only_safe_integers),
        _ => true,
    }
}

/// Preserve integer identity before computing a GuardPort signature or idempotency digest.
pub(super) fn guard_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let document = serde_json::to_value(value)?;
    ensure!(
        has_only_safe_integers(&document),
        "GuardPort numeric fields must be exactly representable safe integers"
    );
    value_to_jcs_vec(&document)
}

/// Compute `HMAC-SHA256(key, domain || message)` encoded as 64 lowercase hex characters.
pub fn hmac_sha256_hex_with_domain(key: &[u8], domain: &[u8], message: &[u8]) -> Result<String> {
    ensure!(!key.is_empty(), "HMAC key must not be empty");
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid HMAC-SHA256 key"))?;
    mac.update(domain);
    mac.update(message);
    let tag = mac.finalize().into_bytes();
    Ok(hex::encode(tag))
}

/// Constant-time verification of a 64-lowercase-hex HMAC-SHA256 tag over `domain || message`.
pub fn verify_hmac_sha256_hex_with_domain(
    key: &[u8],
    domain: &[u8],
    message: &[u8],
    expected_hex: &str,
) -> bool {
    if expected_hex.len() != 64
        || !expected_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let Ok(actual) = hmac_sha256_hex_with_domain(key, domain, message) else {
        return false;
    };
    crate::audit::constant_time_eq(actual.as_bytes(), expected_hex.as_bytes())
}

/// Compute `"sha256:<64hex>"` over `domain || jcs(value)`.
pub fn domain_jcs_sha256_prefixed<T: Serialize>(domain: &[u8], value: &T) -> Result<String> {
    let canonical = guard_canonical_bytes(value)?;
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(&canonical);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonicalizes_binary64_using_rfc_8785_decimal_boundaries() {
        // IEEE 754 bit patterns and their ECMAScript decimal forms (RFC 8785, Appendix B).
        for (bits, expected) in [
            (0x8000_0000_0000_0000, "0"),
            (0x0000_0000_0000_0001, "5e-324"),
            (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
            (0x4430_0000_0000_0000, "295147905179352830000"),
            (0x444b_1ae4_d6e2_ef50, "1e+21"),
            (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
        ] {
            let val = json!(f64::from_bits(bits));
            let actual = String::from_utf8(value_to_jcs_vec(&val).unwrap()).unwrap();
            assert_eq!(actual, expected, "IEEE 754 bits {bits:016x}");
        }
        assert_eq!(
            to_jcs_vec(&9_007_199_254_740_993_u64).unwrap(),
            b"9007199254740992"
        );
    }

    #[test]
    fn guard_digests_and_signatures_require_exact_integer_fields() {
        use crate::guard_v1::wire::{GuardHealthResponseV1, WireHealthStatus};

        let last_safe = 9_007_199_254_740_991_i64;
        let mut health = GuardHealthResponseV1 {
            schema_version: crate::guard_v1::CONTRACT_V1.to_owned(),
            status: WireHealthStatus::Healthy,
            contract_version: crate::guard_v1::CONTRACT_V1.to_owned(),
            policy_version: "1".to_owned(),
            checked_at_ms: last_safe,
            signature_sha256: None,
        };
        assert!(health.canonical_signing_bytes().is_ok());
        health.checked_at_ms += 1;
        assert!(health.canonical_signing_bytes().is_err());
        let record = json!({"revisions": [1, last_safe + 2]});
        assert!(domain_jcs_sha256_prefixed(b"fixture\0", &record).is_err());
    }

    #[test]
    fn jcs_uses_short_control_escapes_and_preserves_unicode() {
        let text = "\0\u{0007}\u{0008}\t\n\u{000b}\u{000c}\r\u{001f}/\\\"😀";
        assert_eq!(
            String::from_utf8(to_jcs_vec(&text).unwrap()).unwrap(),
            r#""\u0000\u0007\b\t\n\u000b\f\r\u001f/\\\"😀""#
        );
    }

    #[test]
    fn jcs_sorts_keys_by_utf16_and_omits_whitespace() {
        let val = json!({
            "z": 1,
            "a": "hello\n\"world\"\\",
            "m": [true, false, null, 0, -42]
        });
        let bytes = value_to_jcs_vec(&val).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            r#"{"a":"hello\n\"world\"\\","m":[true,false,null,0,-42],"z":1}"#
        );
    }

    #[test]
    fn jcs_sorts_supplementary_unicode_in_utf16_order() {
        // U+E000 (0xE000 in UTF-16) sorts AFTER U+1F600 (0xD83D 0xDE00 in UTF-16).
        let val = json!({
            "\u{E000}": 1,
            "\u{1F600}": 2
        });
        let bytes = value_to_jcs_vec(&val).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "{\"\u{1F600}\":2,\"\u{E000}\":1}"
        );
    }

    #[test]
    fn hmac_roundtrip_and_tamper_detection() {
        let key = b"test-hmac-key-at-least-16-bytes";
        let domain = crate::guard_v1::DOMAIN_HEALTH_RESPONSE_V1;
        let payload = br#"{"checked_at_ms":1764860400123,"contract_version":"unleash.guard.v1","policy_version":"12","schema_version":"unleash.guard.v1","status":"healthy"}"#;
        let tag = hmac_sha256_hex_with_domain(key, domain, payload).unwrap();
        assert_eq!(tag.len(), 64);
        assert!(verify_hmac_sha256_hex_with_domain(
            key, domain, payload, &tag
        ));
        let mut tampered = payload.to_vec();
        tampered[0] ^= 1;
        assert!(!verify_hmac_sha256_hex_with_domain(
            key, domain, &tampered, &tag
        ));
    }
}
