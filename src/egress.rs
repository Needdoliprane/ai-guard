//! Egress policy validation and the untrusted worker side of the broker-owned
//! egress channel. The worker helper never resolves names or opens an
//! upstream socket; the trusted broker owns those effects.
//!
//! A policy allowance and a validated candidate list are descriptive values.
//! Neither is an execution capability, durable audit receipt or DNS witness.

pub(crate) mod bootstrap_release;
pub mod browser_profile;
pub mod channel_helper;
pub mod channel_protocol;
pub mod direct_sensor;
pub mod frontend;
pub mod ids;
pub(crate) mod policy;
pub mod protocol;
pub mod proxy_env;
mod types;
pub mod web_mediator;
pub mod web_mediator_cli;

pub use browser_profile::{
    BROWSER_EGRESS_PROFILE_SCHEMA_V1, BrowserEgressAuditRecordV1, BrowserEgressDecisionV1,
    BrowserEgressDenyReasonV1, BrowserEgressOutcomeV1, BrowserEgressProfileError,
    BrowserEgressProfileV1, BrowserEgressRouteV1, C12ChannelV1, C12RelayRequestV1,
    DurableConnectPermitV1, EgressMissionKindV1, IpCidrV1, PinnedC12EndpointV1, SsrfBlockReasonV1,
    parse_aifm_sha256_digest, validate_external_hostname_anti_ssrf, validate_resolved_ip_anti_ssrf,
    validate_resolved_ips_anti_ssrf, verify_worker_zero_llm_secrets,
};
pub use policy::{EgressPolicyV1, ValidatedResolution};
pub use protocol::Admission;
pub use types::{
    Authority, AuthorityError, DenyReason, EgressTransport, PolicyAllowed, PolicyDecision,
    PolicyError, PolicyLimits, ResolutionError,
};

#[cfg(test)]
mod frontend_tests;
#[cfg(test)]
#[path = "egress/policy_tests.rs"]
mod policy_tests;
#[cfg(test)]
mod protocol_tests;
