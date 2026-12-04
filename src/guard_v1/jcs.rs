//! RFC 8785 JSON Canonicalization Scheme (JCS) and domain-separated HMAC-SHA256.
//!
//! Pure Rust implementation using existing workspace crates (`serde_json`, `hmac`,
//! `sha2`, `hex`) for byte-for-byte parity with `serde_jcs` and
//! `unleash-guard-adapter::wire`.

use anyhow::{Result, ensure};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Serialize any `Serialize` value to RFC 8785 JCS UTF-8 bytes.
pub fn to_jcs_vec<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let json_val = serde_json::to_value(value)?;
    let mut out = Vec::with_capacity(256);
    write_jcs_value(&json_val, &mut out)?;
    Ok(out)
}

/// Serialize a `serde_json::Value` to RFC 8785 JCS UTF-8 bytes.
pub fn value_to_jcs_vec(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

fn write_jcs_value(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => write_jcs_number(num, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_number(num: &serde_json::Number, out: &mut Vec<u8>) -> Result<()> {
    if let Some(i) = num.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    let f = num
        .as_f64()
        .ok_or_else(|| anyhow::anyhow!("non-representable JSON number"))?;
    ensure!(f.is_finite(), "non-finite JSON number is forbidden in JCS");
    if f == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    // Exact integer float formatting matching ES6/RFC 8785 when within safe integer range.
    if f.fract() == 0.0 && f.abs() < 1e21 {
        let formatted = format!("{f:.0}");
        out.extend_from_slice(formatted.as_bytes());
    } else {
        out.extend_from_slice(num.to_string().as_bytes());
    }
    Ok(())
}

/// RFC 8785 §3.2.2.2 string serialization: only `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`,
/// and `\u00xx` (lowercase hex) for other control characters `U+0000..=U+001F`.
fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.extend_from_slice(format!("\\u{code:04x}").as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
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
    let canonical = to_jcs_vec(value)?;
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
