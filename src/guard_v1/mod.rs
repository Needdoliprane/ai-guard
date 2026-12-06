//! Unleash GuardPort v1 / v1.1 (`EXT-GUARD`) protocol, canonical JCS/HMAC,
//! multi-effect policy evaluation, and tenant configuration.
//!
//! Coexists cleanly alongside existing `/healthz`, `/api/v1/decide`, `/api/decide`,
//! supervision, owned human, and AIFM-023 routes without breaking any invariant.

pub mod approval;
pub mod jcs;
pub mod kill_switch;
pub mod policy;
pub mod wire;

/// Canonical `unleash.guard.v1` contract identifier (strict closed DTOs).
pub const CONTRACT_V1: &str = "unleash.guard.v1";

/// Extended `unleash.guard.v1.1` contract identifier (explicitly negotiated).
pub const CONTRACT_V1_1: &str = "unleash.guard.v1.1";

/// GuardPort protocol version advertised in `/v1/capabilities`.
pub const GUARD_PORT_PROTOCOL_VERSION: &str = "unleash.guard_port.v1";

/// Default mapping profile requiring empty `constraints` on `allow`.
pub const NONE_ACCEPTED_PROFILE_ID: &str = "unleash.guard_mapping.none_accepted.v1";

/// Two-phase approval mapping profile (`require_approval` -> human resolution -> phase 2).
pub const APPROVAL_V1_PROFILE_ID: &str = "unleash.guard_mapping.approval_v1";

/// Minimum HMAC key size in bytes (matching `unleash-guard-adapter`).
pub const MIN_HMAC_KEY_BYTES: usize = 16;

/// Target maximum HTTP response size in bytes (`DEFAULT_MAX_RESPONSE_BYTES` in Unleash).
pub const MAX_GUARD_RESPONSE_BYTES: usize = 65_536;

/// Maximum incoming POST body size in bytes (`256 KiB`).
pub const MAX_GUARD_REQUEST_BYTES: usize = 262_144;

/// HMAC-SHA256 domain separators (including trailing NUL byte).
pub const DOMAIN_EVALUATE_RESPONSE_V1: &[u8] = b"unleash.guard.evaluate_response.v1\0";
pub const DOMAIN_HEALTH_RESPONSE_V1: &[u8] = b"unleash.guard.health_response.v1\0";
pub const DOMAIN_CAPABILITIES_RESPONSE_V1: &[u8] = b"unleash.guard.capabilities_response.v1\0";
pub const DOMAIN_REVOCATION_RESPONSE_V1: &[u8] = b"unleash.guard.revocation_response.v1\0";
pub const DOMAIN_POLICY_SUMMARY_RESPONSE_V1: &[u8] = b"unleash.guard.policy_summary_response.v1\0";
pub const DOMAIN_AUDIT_RESPONSE_V1: &[u8] = b"unleash.guard.audit_response.v1\0";
pub const DOMAIN_EVALUATE_RESPONSE_V1_1: &[u8] = b"unleash.guard.evaluate_response.v1_1\0";
pub const DOMAIN_HEALTH_RESPONSE_V1_1: &[u8] = b"unleash.guard.health_response.v1_1\0";
pub const DOMAIN_CANONICAL_REQUEST_V1: &[u8] = b"unleash.guard.request.v1\0";
pub const DOMAIN_CANONICAL_REVOCATION_V1: &[u8] = b"unleash.guard.revocation_request.v1\0";
pub const DOMAIN_POLICY_DIGEST_V1: &[u8] = b"unleash.guard.policy.v1\0";

/// Negotiated contract version on `/v1/*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractVersion {
    V1,
    V1_1,
}

impl ContractVersion {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            CONTRACT_V1 => Some(Self::V1),
            CONTRACT_V1_1 => Some(Self::V1_1),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => CONTRACT_V1,
            Self::V1_1 => CONTRACT_V1_1,
        }
    }
}
