//! Bounded private inputs shared by the native installers, the gateway
//! configuration and the operator commands: the private token-file rule, the
//! closed bounded JSON decoder, the absolute-path rule and the binding of an
//! already retained private file. Moved unchanged from the historical source
//! adoption operator port, which V1 removes; error identifiers are kept.
use crate::control_fs::{PrivateFile, absolute_path};
use crate::human_authority::SourceStorageBindingV1;
use anyhow::{Result, ensure};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::{fmt, path::Path};
use uuid::Uuid;

pub const MAX_INPUT_REFERENCES: usize = 515;

/// Shared file-token rule. HTTP's independent bounded bearer parser retains its
/// wider limit; preparing a credential never relaxes the operator file rule.
pub fn parse_private_token_file(bytes: &[u8]) -> Result<String> {
    ensure!(bytes.len() <= 1024, "human_sources_token_file_bound");
    let token = std::str::from_utf8(bytes)?.trim();
    ensure!(
        (32..=512).contains(&token.len()) && !token.chars().any(char::is_whitespace),
        "human_sources_token_file_invalid"
    );
    Ok(token.to_owned())
}

/// Decode after a caller's bounded read. The visitor refuses the next item
/// before decoding/allocating it and rejects duplicate object keys before
/// insertion. serde_ignored also closes nested legacy policy DTOs.
pub fn decode_closed<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
    max_sequence: usize,
) -> Result<T> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= max_bytes,
        "human_sources_document_bound"
    );
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = JsonSeed {
        depth: 0,
        max_sequence,
        max_map: MAX_INPUT_REFERENCES,
        uuid_keys: false,
    }
    .deserialize(&mut decoder)?;
    decoder.end()?;
    let mut ignored = false;
    let parsed = serde_ignored::deserialize(value, |_| ignored = true)?;
    ensure!(!ignored, "human_sources_unknown_field");
    Ok(parsed)
}

struct JsonSeed {
    depth: usize,
    max_sequence: usize,
    max_map: usize,
    uuid_keys: bool,
}
struct RejectExtraElement;
impl<'de> DeserializeSeed<'de> for RejectExtraElement {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, _: D) -> std::result::Result<(), D::Error> {
        Err(de::Error::custom("human_sources_sequence_bound"))
    }
}
impl JsonSeed {
    fn child(&self) -> Self {
        Self {
            depth: self.depth + 1,
            max_sequence: self.max_sequence,
            max_map: self.max_map,
            uuid_keys: false,
        }
    }
}
impl<'de> DeserializeSeed<'de> for JsonSeed {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        decoder: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.depth > 32 {
            return Err(de::Error::custom("human_sources_json_depth"));
        }
        decoder.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for JsonSeed {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded private JSON")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("human_sources_number"))
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Value, E> {
        if v.len() > 4096 {
            return Err(de::Error::custom("human_sources_scalar_bound"));
        }
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Value, E> {
        if v.len() > 4096 {
            return Err(de::Error::custom("human_sources_scalar_bound"));
        }
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        loop {
            if values.len() == self.max_sequence {
                let _ = seq.next_element_seed(RejectExtraElement)?;
                break;
            }
            let Some(value) = seq.next_element_seed(self.child())? else {
                break;
            };
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> std::result::Result<Value, A::Error> {
        let mut values = Map::new();
        let mut uuid_keys = std::collections::BTreeSet::new();
        while let Some(key) = fields.next_key::<String>()? {
            if values.len() >= self.max_map || key.len() > 4096 || values.contains_key(&key) {
                return Err(de::Error::custom("human_sources_duplicate_or_map_bound"));
            }
            if self.uuid_keys {
                let id = Uuid::parse_str(&key)
                    .map_err(|_| de::Error::custom("human_sources_uuid_key_invalid"))?;
                if id.is_nil() || !uuid_keys.insert(id) {
                    return Err(de::Error::custom("human_sources_duplicate_uuid_key"));
                }
            }
            let mut child = self.child();
            child.max_sequence = match key.as_str() {
                "prior_sources" | "target_sources" | "sources" | "tenants" => {
                    child.max_sequence.min(256)
                }
                "entries" | "technical_identities" => child.max_sequence.min(512),
                "input_bindings" => child.max_sequence.min(515),
                _ => child.max_sequence,
            };
            if matches!(key.as_str(), "source_profiles" | "backup_paths") {
                child.max_map = 256;
                child.uuid_keys = true;
            }
            values.insert(key, fields.next_value_seed(child)?);
        }
        Ok(Value::Object(values))
    }
}

pub fn validate_absolute_path(path: &Path) -> Result<()> {
    let value = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("human_sources_path_invalid"))?;
    ensure!(
        !value.is_empty()
            && value.len() <= 4096
            && path.is_absolute()
            && absolute_path(path)? == path,
        "human_sources_path_invalid"
    );
    Ok(())
}

pub fn observe_private_file_binding(file: &PrivateFile) -> Result<SourceStorageBindingV1> {
    file.persistent_revalidate()?;
    super::startup::observe_human_storage_binding(file.path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Closed {
        version: u32,
        values: Vec<String>,
    }

    #[test]
    fn closed_documents_reject_duplicates_and_bound_before_insertion() {
        let valid: Closed = decode_closed(br#"{"version":1,"values":["a"]}"#, 128, 2).unwrap();
        assert_eq!((valid.version, valid.values.len()), (1, 1));
        for bytes in [
            br#"{"version":1,"version":1,"values":[]}"#.as_slice(),
            br#"{"version":1,"values":["a","b","c"]}"#,
            br#"{"version":1,"values":[],"ignored":1}"#,
        ] {
            assert!(decode_closed::<Closed>(bytes, 128, 2).is_err());
        }
        assert!(decode_closed::<Closed>(&vec![b' '; 129], 128, 2).is_err());
        let aliases=br#"{"source_profiles":{"abcdef00-0000-4000-8000-000000000001":{},"ABCDEF00-0000-4000-8000-000000000001":{}}}"#;
        assert!(decode_closed::<serde_json::Value>(aliases, 1024, 515).is_err());
    }
}
