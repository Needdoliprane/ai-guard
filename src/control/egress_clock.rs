//! Per-exchange native-clock delivery, explicitly reported by an authenticated
//! trusted Broker. A decoded header is data, never an OS clock or authority.
use super::{
    HostClockSampleV1,
    egress_flow::{DigestV1, EgressFlowErrorV1, IdV1},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
pub(crate) const NATIVE_HEADER: &str = "x-ai-guard-egress-native";
pub(crate) const NATIVE_JSON_BYTES: usize = 1024;
pub(crate) const NATIVE_HEADER_BYTES: usize = 1368;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrokerNativeDeliveryV1 {
    pub(crate) version: u32,
    pub(crate) arm_id: IdV1,
    pub(crate) exchange_id: IdV1,
    pub(crate) context_digest: DigestV1,
    pub(crate) sample: HostClockSampleV1,
}
impl BrokerNativeDeliveryV1 {
    pub(crate) fn validate(&self) -> Result<(), EgressFlowErrorV1> {
        self.sample
            .validate()
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        if self.version != 1 || self.sample.observed_utc.is_some() {
            return Err(EgressFlowErrorV1::InvalidRequest);
        }
        Ok(())
    }
    pub(crate) fn canonical_bytes(&self) -> Result<Vec<u8>, EgressFlowErrorV1> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        if bytes.len() > NATIVE_JSON_BYTES {
            return Err(EgressFlowErrorV1::InvalidRequest);
        }
        Ok(bytes)
    }
    pub(crate) fn header_value(&self) -> Result<String, EgressFlowErrorV1> {
        Ok(STANDARD.encode(self.canonical_bytes()?))
    }
    pub(crate) fn from_header(value: &str) -> Result<Self, EgressFlowErrorV1> {
        if value.is_empty() || value.len() > NATIVE_HEADER_BYTES {
            return Err(EgressFlowErrorV1::InvalidRequest);
        }
        let mut scratch = [0u8; NATIVE_JSON_BYTES];
        let count = STANDARD
            .decode_slice(value, &mut scratch)
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        if STANDARD.encode(&scratch[..count]) != value {
            return Err(EgressFlowErrorV1::InvalidRequest);
        }
        let unique = crate::json::decode_unique(&scratch[..count], 8)
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        let result: Self =
            serde_json::from_value(unique).map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        if result.canonical_bytes()?.as_slice() != &scratch[..count] {
            return Err(EgressFlowErrorV1::InvalidRequest);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn delivery() -> BrokerNativeDeliveryV1 {
        BrokerNativeDeliveryV1 {
            version: 1,
            arm_id: IdV1::parse("00000000-0000-0000-0000-000000000001").unwrap(),
            exchange_id: IdV1::parse("00000000-0000-0000-0000-000000000002").unwrap(),
            context_digest: DigestV1::of(b"context"),
            sample: HostClockSampleV1 {
                version: 1,
                method: crate::control::HostClockMethodV1::LinuxBoottimeV1,
                boot_id: "00000000-0000-0000-0000-000000000003".into(),
                continuous_ns_decimal: "10".into(),
                observed_utc: None,
            },
        }
    }
    #[test]
    fn canonical_native_delivery_is_bounded_and_rejects_duplicates_and_utc() {
        let value = delivery();
        let header = value.header_value().unwrap();
        assert_eq!(
            BrokerNativeDeliveryV1::from_header(&header)
                .unwrap()
                .canonical_bytes()
                .unwrap(),
            value.canonical_bytes().unwrap()
        );
        let bytes = String::from_utf8(value.canonical_bytes().unwrap()).unwrap();
        let duplicate = bytes.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
        assert!(BrokerNativeDeliveryV1::from_header(&STANDARD.encode(duplicate)).is_err());
        assert!(BrokerNativeDeliveryV1::from_header(&format!("{header}\n")).is_err());
        let mut with_utc = value;
        with_utc.sample.observed_utc = Some("2026-11-14T00:00:00Z".into());
        assert!(with_utc.header_value().is_err());
    }
}
