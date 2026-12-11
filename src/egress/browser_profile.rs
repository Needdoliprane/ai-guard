//! Closed egress control profile for `unleash-browser` (`web_research`) and
//! pinned mTLS `AIFM C12/C14` control relay (`AIFM-032`,
//! `worker-execution-v2.md §2, §4`, `worker-missions-v2.md §2, §6`).
//!
//! # Security Invariants
//! - **Closed allowlist by construction**: a confined worker may connect ONLY to:
//!   1. The pinned mTLS `AIFM C12` control endpoint (exact host + port + mTLS +
//!      CA/SPKI SHA-256 pin + allowed C12 channel + zero LLM API keys in worker).
//!   2. For `mission_kind == web_research` ONLY, external web destinations backed
//!      by an active, non-revoked, non-expired, durably audited `connect-permit`
//!      bound to the exact `(tenant_id, mission_id, attempt_id, host, port)`.
//! - **Dual-layer Anti-SSRF**: validates BOTH the requested URL/host AND every
//!   resolved IP address (rejecting RFC1918, loopback, link-local, cloud
//!   metadata `169.254.169.254` / `169.254.170.2` / `fd00:ec2::254` /
//!   `metadata.google.internal` / `metadata.goog`, CGNAT `100.64.0.0/10`,
//!   multicast, IPv6-mapped IPv4 `::ffff:0:0/96`, IPv6 ULA `fc00::/7`,
//!   unspecified `0.0.0.0`/`::`, and operator-denied CIDRs).
//! - **Zero secret leakage**: errors and audit records contain only closed
//!   reason codes and validated canonical hostnames — never raw URLs, query
//!   strings, userinfo, tokens, or secret values.

use crate::{
    control::egress_decision::egress_resolution_digest_v1,
    egress::{
        Authority, EgressTransport, PolicyLimits, ValidatedResolution,
        ids::{DigestV1, IdError, IdV1},
    },
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use uuid::Uuid;

pub const BROWSER_EGRESS_PROFILE_SCHEMA_V1: &str = "ai-guard.browser-egress-profile.v1";
pub const MAX_BROWSER_RESOLUTION_IPS: u8 = 16;
pub const MAX_EXTRA_DENIED_CIDRS: usize = 64;

const FORBIDDEN_EXTERNAL_EXACT_HOSTS: [&str; 9] = [
    "localhost",
    "localhost.localdomain",
    "localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
    "instance-data.ec2.internal",
];

const FORBIDDEN_EXTERNAL_SUFFIXES: [&str; 8] = [
    ".localhost",
    ".localdomain",
    ".local",
    ".internal",
    ".home.arpa",
    ".svc.cluster.local",
    ".cluster.local",
    ".metadata.google.internal",
];

const FORBIDDEN_WORKER_LLM_ENV_KEYS: [&str; 15] = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GROQ_API_KEY",
    "TOGETHER_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "BYOM_API_KEY",
    "LLM_API_KEY",
];

/// Mission kinds defined by `worker-missions.v2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMissionKindV1 {
    WorkflowRun,
    AutomationReplay,
    CodeDiagnosticJ05,
    WebResearch,
    CommitReview,
}

impl EgressMissionKindV1 {
    pub fn allows_external_web_research(self) -> bool {
        matches!(self, Self::WebResearch)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkflowRun => "workflow_run",
            Self::AutomationReplay => "automation_replay",
            Self::CodeDiagnosticJ05 => "code_diagnostic_j05",
            Self::WebResearch => "web_research",
            Self::CommitReview => "commit_review",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "workflow_run" => Some(Self::WorkflowRun),
            "automation_replay" => Some(Self::AutomationReplay),
            "code_diagnostic_j05" => Some(Self::CodeDiagnosticJ05),
            "web_research" => Some(Self::WebResearch),
            "commit_review" => Some(Self::CommitReview),
            _ => None,
        }
    }
}

pub(crate) fn default_web_research_mission_kind() -> EgressMissionKindV1 {
    EgressMissionKindV1::WebResearch
}

/// Parse a canonical SHA-256 digest accepted on Mode 2 AIFM egress endpoints
/// (`POST /egress/browser-evaluate` and `POST /egress/c12-evaluate`):
/// - Accepts `sha256:<64 lowercase hex>` (canonical `ovpt-aifm` `Sha256Digest` /
///   `worker-missions-v2.openapi.yaml` / `egress_control.py` format).
/// - Accepts `<64 lowercase hex>` (canonical `ai-guard` `DigestV1` format).
/// - Normalizes both to the exact same byte-identical `DigestV1`.
/// - Fails closed on uppercase hex, uppercase prefix, double prefix, unknown
///   prefix, wrong length, or whitespace.
pub fn parse_aifm_sha256_digest(raw: &str) -> Result<DigestV1, IdError> {
    let hex_part = raw.strip_prefix("sha256:").unwrap_or(raw);
    DigestV1::parse(hex_part)
}

fn deserialize_aifm_sha256_digest<'de, D>(deserializer: D) -> Result<DigestV1, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    parse_aifm_sha256_digest(&raw).map_err(de::Error::custom)
}

fn deserialize_opt_aifm_sha256_digest<'de, D>(deserializer: D) -> Result<Option<DigestV1>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    raw.map(|s| parse_aifm_sha256_digest(&s).map_err(de::Error::custom))
        .transpose()
}

/// Closed set of bounded `AIFM C12` control channels exposed over mTLS
/// (`worker-missions-v2.openapi.yaml` + `ADR 0012`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum C12ChannelV1 {
    Bootstrap,
    Acknowledge,
    Acknowledgement,
    ClaimStart,
    ReviewContext,
    ReviewReport,
    ReviewReportRead,
    LlmRelayC14,
    ArtifactsC07,
    Events,
    Checkpoint,
    ResumeContext,
    ToolProxyExecute,
    ShardContext,
    ItemCommit,
    BatchReport,
}

impl C12ChannelV1 {
    pub fn path_prefix(self) -> &'static str {
        match self {
            Self::Bootstrap => "/internal/v1/worker-missions/fetch",
            Self::Acknowledge => "/internal/v1/worker-missions/acknowledge",
            Self::Acknowledgement => "/internal/v1/worker-missions/acknowledgement",
            Self::ClaimStart => "/internal/v1/worker-missions/claim-start",
            Self::ReviewContext => "/internal/v1/worker-missions/review-context",
            Self::ReviewReport => "/internal/v1/worker-missions/review-report",
            Self::ReviewReportRead => "/internal/v1/worker-missions/review-report/read",
            Self::LlmRelayC14 => "/internal/v1/worker-missions/llm-relay",
            Self::ArtifactsC07 => "/internal/v1/worker-missions/artifacts",
            Self::Events => "/internal/v1/worker-missions/events",
            Self::Checkpoint => "/internal/v1/worker-missions/checkpoint",
            Self::ResumeContext => "/internal/v1/worker-missions/resume-context",
            Self::ToolProxyExecute => "/internal/v1/worker-missions/tool-proxy/execute",
            Self::ShardContext => "/internal/v1/worker-missions/shard-context",
            Self::ItemCommit => "/internal/v1/worker-missions/item-commit",
            Self::BatchReport => "/internal/v1/worker-missions/batch-report",
        }
    }
}

/// Pinned mTLS `AIFM C12` control endpoint (serving bootstrap, `C14` LLM relay,
/// `C07` artifacts, events, checkpoints, resume-context, tool-proxy, and
/// `ADR 0012` shard/batch channels with zero LLM secrets in worker).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedC12EndpointV1 {
    pub host: String,
    pub port: u16,
    pub require_mtls: bool,
    #[serde(deserialize_with = "deserialize_aifm_sha256_digest")]
    pub pinned_ca_sha256: DigestV1,
    pub allowed_channels: Vec<C12ChannelV1>,
    pub zero_llm_keys_in_worker: bool,
    #[serde(default)]
    pub pinned_ips: Vec<IpAddr>,
}

impl PinnedC12EndpointV1 {
    pub fn validate(&self) -> Result<(), BrowserEgressProfileError> {
        if !self.require_mtls {
            return Err(BrowserEgressProfileError::C12MtlsRequired);
        }
        if !self.zero_llm_keys_in_worker {
            return Err(BrowserEgressProfileError::WorkerLlmSecretsForbidden);
        }
        if self.port == 0 {
            return Err(BrowserEgressProfileError::InvalidC12Endpoint(
                "C12 port must be nonzero",
            ));
        }
        if !valid_dns_hostname_strict(&self.host) {
            return Err(BrowserEgressProfileError::InvalidC12Endpoint(
                "C12 host must be a canonical lowercase ASCII DNS hostname",
            ));
        }
        if is_cloud_metadata_hostname(&self.host) {
            return Err(BrowserEgressProfileError::InvalidC12Endpoint(
                "C12 host cannot target cloud metadata",
            ));
        }
        if self.allowed_channels.is_empty() {
            return Err(BrowserEgressProfileError::InvalidC12Endpoint(
                "C12 endpoint must declare at least one allowed channel",
            ));
        }
        let mut seen = HashSet::with_capacity(self.allowed_channels.len());
        for channel in &self.allowed_channels {
            if !seen.insert(*channel) {
                return Err(BrowserEgressProfileError::InvalidC12Endpoint(
                    "duplicate C12 channel in allowed_channels",
                ));
            }
        }
        if self.pinned_ips.len() > usize::from(MAX_BROWSER_RESOLUTION_IPS) {
            return Err(BrowserEgressProfileError::InvalidC12Endpoint(
                "C12 pinned_ips exceeds ceiling",
            ));
        }
        for ip in &self.pinned_ips {
            if is_forbidden_even_for_c12(*ip) {
                return Err(BrowserEgressProfileError::InvalidC12Endpoint(
                    "C12 pinned_ip targets forbidden metadata, unspecified, multicast, or mapped space",
                ));
            }
        }
        Ok(())
    }
}

/// Validated IPv4 or IPv6 CIDR block for operator-supplied deny rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpCidrV1 {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidrV1 {
    pub fn parse(raw: &str) -> Result<Self, BrowserEgressProfileError> {
        let Some((addr_str, prefix_str)) = raw.split_once('/') else {
            return Err(BrowserEgressProfileError::InvalidCidr);
        };
        if prefix_str.is_empty()
            || !prefix_str.bytes().all(|b| b.is_ascii_digit())
            || (prefix_str.len() > 1 && prefix_str.starts_with('0'))
        {
            return Err(BrowserEgressProfileError::InvalidCidr);
        }
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| BrowserEgressProfileError::InvalidCidr)?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| BrowserEgressProfileError::InvalidCidr)?;
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(BrowserEgressProfileError::InvalidCidr);
        }
        Ok(Self {
            network: addr,
            prefix_len,
        })
    }

    pub fn contains(&self, candidate: IpAddr) -> bool {
        match (self.network, candidate) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX
                    .checked_shl(u32::from(32 - self.prefix_len))
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(u32::from(128 - self.prefix_len))
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// Closed egress control profile for `unleash-browser` (`web_research`) and
/// `AIFM C12/C14` relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserEgressProfileV1 {
    pub schema_version: String,
    pub tenant_id: Uuid,
    pub mission_id: Uuid,
    pub attempt_id: Uuid,
    pub mission_kind: EgressMissionKindV1,
    pub c12_control_endpoint: PinnedC12EndpointV1,
    #[serde(default)]
    pub allow_http_port_80: bool,
    #[serde(default = "default_max_resolution_ips")]
    pub max_resolution_ips: u8,
    #[serde(default)]
    pub denied_extra_cidrs: Vec<String>,
}

fn default_max_resolution_ips() -> u8 {
    MAX_BROWSER_RESOLUTION_IPS
}

impl BrowserEgressProfileV1 {
    pub fn validate(&self) -> Result<(), BrowserEgressProfileError> {
        if self.schema_version != BROWSER_EGRESS_PROFILE_SCHEMA_V1 {
            return Err(BrowserEgressProfileError::InvalidSchemaVersion);
        }
        if self.tenant_id.is_nil() || self.mission_id.is_nil() || self.attempt_id.is_nil() {
            return Err(BrowserEgressProfileError::NilIdentityUuid);
        }
        if self.max_resolution_ips == 0 || self.max_resolution_ips > MAX_BROWSER_RESOLUTION_IPS {
            return Err(BrowserEgressProfileError::InvalidMaxResolutionIps);
        }
        if self.denied_extra_cidrs.len() > MAX_EXTRA_DENIED_CIDRS {
            return Err(BrowserEgressProfileError::InvalidCidr);
        }
        for cidr in &self.denied_extra_cidrs {
            IpCidrV1::parse(cidr)?;
        }
        self.c12_control_endpoint.validate()?;
        Ok(())
    }

    fn parsed_extra_cidrs(&self) -> Result<Vec<IpCidrV1>, BrowserEgressProfileError> {
        self.denied_extra_cidrs
            .iter()
            .map(|c| IpCidrV1::parse(c))
            .collect()
    }

    /// Evaluate a worker request targeting the pinned mTLS `AIFM C12` control endpoint.
    pub fn evaluate_c12_request(
        &self,
        request: &C12RelayRequestV1,
        resolved_ips: &[IpAddr],
        worker_env_keys: &[&str],
    ) -> Result<BrowserEgressDecisionV1, BrowserEgressProfileError> {
        self.validate()?;
        let canonical_host = request.host.to_ascii_lowercase();
        let audit_host = if valid_dns_hostname_strict(&canonical_host) {
            canonical_host.clone()
        } else {
            "[redacted_invalid_target]".to_owned()
        };

        if verify_worker_zero_llm_secrets(worker_env_keys).is_err() {
            return Ok(self.deny(
                audit_host,
                Some(request.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::WorkerContainsLlmSecret,
            ));
        }

        if !request.using_mtls
            || request.presented_ca_sha256.as_ref()
                != Some(&self.c12_control_endpoint.pinned_ca_sha256)
        {
            return Ok(self.deny(
                audit_host,
                Some(request.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::C12MtlsPinMismatch,
            ));
        }

        if canonical_host != self.c12_control_endpoint.host
            || request.port != self.c12_control_endpoint.port
        {
            return Ok(self.deny(
                audit_host,
                Some(request.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::C12EndpointMismatch,
            ));
        }

        if !self
            .c12_control_endpoint
            .allowed_channels
            .contains(&request.channel)
        {
            return Ok(self.deny(
                audit_host,
                Some(request.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::C12ChannelNotAllowed,
            ));
        }

        if resolved_ips.is_empty() {
            return Ok(self.deny(
                audit_host,
                Some(request.port),
                0,
                None,
                BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::EmptyResolution),
            ));
        }
        if resolved_ips.len() > usize::from(self.max_resolution_ips) {
            return Ok(self.deny(
                audit_host,
                Some(request.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::TooManyResolvedAddresses),
            ));
        }

        let extra_cidrs = self.parsed_extra_cidrs()?;
        for ip in resolved_ips {
            if let Some(reason) = c12_ip_block_reason(*ip) {
                return Ok(self.deny(
                    audit_host,
                    Some(request.port),
                    resolved_ips.len(),
                    None,
                    BrowserEgressDenyReasonV1::SsrfBlocked(reason),
                ));
            }
            if extra_cidrs.iter().any(|cidr| cidr.contains(*ip)) {
                return Ok(self.deny(
                    audit_host,
                    Some(request.port),
                    resolved_ips.len(),
                    None,
                    BrowserEgressDenyReasonV1::SsrfBlocked(SsrfBlockReasonV1::DeniedByOperatorCidr),
                ));
            }
            if !self.c12_control_endpoint.pinned_ips.is_empty()
                && !self.c12_control_endpoint.pinned_ips.contains(ip)
            {
                return Ok(self.deny(
                    audit_host,
                    Some(request.port),
                    resolved_ips.len(),
                    None,
                    BrowserEgressDenyReasonV1::C12EndpointMismatch,
                ));
            }
        }

        Ok(BrowserEgressDecisionV1 {
            allowed: true,
            route: Some(BrowserEgressRouteV1::C12ControlMtls {
                channel: request.channel,
            }),
            deny_reason: None,
            pinned_resolved_ips: resolved_ips.to_vec(),
            audit_record: BrowserEgressAuditRecordV1 {
                tenant_id: self.tenant_id,
                mission_id: self.mission_id,
                attempt_id: self.attempt_id,
                mission_kind: self.mission_kind,
                target_host_redacted: canonical_host,
                target_port: Some(request.port),
                outcome: BrowserEgressOutcomeV1::Allowed,
                reason_code: "allowed_c12_control_mtls".to_owned(),
                permit_id: None,
                resolved_ip_count: resolved_ips.len(),
            },
        })
    }

    /// Evaluate a worker C12 request AND verify that `request_path` strictly stays
    /// within the declared channel's canonical path prefix (no traversal or sibling
    /// prefix bypass).
    pub fn evaluate_c12_request_with_path(
        &self,
        request: &C12RelayRequestV1,
        request_path: &str,
        resolved_ips: &[IpAddr],
        worker_env_keys: &[&str],
    ) -> Result<BrowserEgressDecisionV1, BrowserEgressProfileError> {
        let decision = self.evaluate_c12_request(request, resolved_ips, worker_env_keys)?;
        if !decision.allowed {
            return Ok(decision);
        }
        let prefix = request.channel.path_prefix();
        let review_read_overlap = request.channel == C12ChannelV1::ReviewReport
            && (request_path == C12ChannelV1::ReviewReportRead.path_prefix()
                || request_path
                    .strip_prefix(C12ChannelV1::ReviewReportRead.path_prefix())
                    .is_some_and(|rest| rest.starts_with('/')));
        let path_ok = !review_read_overlap
            && !request_path.is_empty()
            && request_path.len() <= 512
            && request_path.is_ascii()
            && !request_path
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            && !request_path.contains('\\')
            && !request_path.contains('?')
            && !request_path.contains('#')
            && !request_path.contains('%')
            && !request_path.contains(';')
            && !request_path.contains("//")
            && !request_path.split('/').any(|seg| seg == ".." || seg == ".")
            && (request_path == prefix
                || request_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1));
        if !path_ok {
            return Ok(self.deny(
                decision.audit_record.target_host_redacted,
                Some(request.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::C12ChannelNotAllowed,
            ));
        }
        Ok(decision)
    }

    /// Evaluate an HTTP 30x redirect hop (`from_url` -> `location_url`), enforcing
    /// a strict hop limit, forbidding `https -> http` scheme downgrade, and
    /// re-running full anti-SSRF and durable `connect-permit` validation on the
    /// redirect destination.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_redirect_hop(
        &self,
        from_url: &str,
        location_url: &str,
        hop_index: u8,
        max_hops: u8,
        resolved_ips: &[IpAddr],
        permits: &[DurableConnectPermitV1],
        now_ms: i64,
    ) -> Result<BrowserEgressDecisionV1, BrowserEgressProfileError> {
        self.validate()?;
        if hop_index >= max_hops {
            return Ok(self.deny(
                "[redacted_invalid_target]".to_owned(),
                None,
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::RedirectHopLimitExceeded,
            ));
        }
        let from_scheme = from_url
            .split_once("://")
            .map(|(s, _)| s.to_ascii_lowercase());
        let to_scheme = location_url
            .split_once("://")
            .map(|(s, _)| s.to_ascii_lowercase());
        if from_scheme.as_deref() == Some("https") && to_scheme.as_deref() != Some("https") {
            return Ok(self.deny(
                "[redacted_invalid_target]".to_owned(),
                None,
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::SchemeNotPermitted,
            ));
        }
        self.evaluate_web_request(location_url, resolved_ips, permits, now_ms)
    }

    /// Evaluate an external web request from `unleash-browser` (URL or authority)
    /// against mission kind, active durable `connect-permits`, and dual-layer
    /// anti-SSRF validation on both requested host and every resolved IP.
    pub fn evaluate_web_request(
        &self,
        raw_url: &str,
        resolved_ips: &[IpAddr],
        permits: &[DurableConnectPermitV1],
        now_ms: i64,
    ) -> Result<BrowserEgressDecisionV1, BrowserEgressProfileError> {
        self.validate()?;
        let extra_cidrs = self.parsed_extra_cidrs()?;

        // 1. Parse and validate the untrusted URL without ever echoing it in errors/audit.
        let target = match parse_untrusted_browser_url(raw_url, self.allow_http_port_80) {
            Ok(parsed) => parsed,
            Err(deny_reason) => {
                return Ok(self.deny(
                    "[redacted_invalid_target]".to_owned(),
                    None,
                    resolved_ips.len(),
                    None,
                    deny_reason,
                ));
            }
        };

        let audit_host = if valid_dns_hostname_strict(&target.host) {
            target.host.clone()
        } else {
            "[redacted_invalid_target]".to_owned()
        };

        // 2. External web hosts are strictly forbidden for non-web_research missions.
        if !self.mission_kind.allows_external_web_research() {
            return Ok(self.deny(
                audit_host,
                Some(target.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::ExternalWebForbiddenForMissionKind,
            ));
        }

        // 3. Validate host against anti-SSRF hostname rules (localhost, metadata, internal).
        if let Err(ssrf_reason) = validate_external_hostname_anti_ssrf(&target.host) {
            return Ok(self.deny(
                audit_host,
                Some(target.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::SsrfBlocked(ssrf_reason),
            ));
        }

        // 4. Validate EVERY resolved IP address against anti-SSRF rules & core ValidatedResolution.
        let validated_ips = match validate_resolved_ips_anti_ssrf(
            &target.host,
            target.port,
            resolved_ips,
            self.max_resolution_ips,
            &extra_cidrs,
        ) {
            Ok(ips) => ips,
            Err(ssrf_reason) => {
                return Ok(self.deny(
                    audit_host,
                    Some(target.port),
                    resolved_ips.len(),
                    None,
                    BrowserEgressDenyReasonV1::SsrfBlocked(ssrf_reason),
                ));
            }
        };

        // 5. Require an active, durable, non-revoked, non-expired connect-permit matching
        //    (tenant_id, mission_id, attempt_id, host, port) and any pinned resolution digest.
        let matching_host_port: Vec<&DurableConnectPermitV1> = permits
            .iter()
            .filter(|permit| {
                permit.host.eq_ignore_ascii_case(&target.host) && permit.port == target.port
            })
            .collect();

        if matching_host_port.is_empty() {
            return Ok(self.deny(
                audit_host,
                Some(target.port),
                resolved_ips.len(),
                None,
                BrowserEgressDenyReasonV1::NoMatchingConnectPermit,
            ));
        }

        let mut last_rejection = BrowserEgressDenyReasonV1::NoMatchingConnectPermit;
        let mut last_permit_id: Option<IdV1> = None;

        for permit in matching_host_port {
            match self.verify_permit_for_request(
                permit,
                &target.host,
                target.port,
                &validated_ips,
                now_ms,
            ) {
                Ok(()) => {
                    return Ok(BrowserEgressDecisionV1 {
                        allowed: true,
                        route: Some(BrowserEgressRouteV1::WebResearchPermit {
                            permit_id: permit.permit_id.clone(),
                            port: target.port,
                        }),
                        deny_reason: None,
                        pinned_resolved_ips: validated_ips,
                        audit_record: BrowserEgressAuditRecordV1 {
                            tenant_id: self.tenant_id,
                            mission_id: self.mission_id,
                            attempt_id: self.attempt_id,
                            mission_kind: self.mission_kind,
                            target_host_redacted: target.host,
                            target_port: Some(target.port),
                            outcome: BrowserEgressOutcomeV1::Allowed,
                            reason_code: "allowed_web_research_permit".to_owned(),
                            permit_id: Some(permit.permit_id.clone()),
                            resolved_ip_count: resolved_ips.len(),
                        },
                    });
                }
                Err(reason) => {
                    last_rejection = reason;
                    // Never leak another tenant's permit_id UUID into this tenant's audit record.
                    if permit.tenant_id == self.tenant_id {
                        last_permit_id = Some(permit.permit_id.clone());
                    }
                }
            }
        }

        Ok(self.deny(
            audit_host,
            Some(target.port),
            resolved_ips.len(),
            last_permit_id,
            last_rejection,
        ))
    }

    fn verify_permit_for_request(
        &self,
        permit: &DurableConnectPermitV1,
        host: &str,
        port: u16,
        resolved_ips: &[IpAddr],
        now_ms: i64,
    ) -> Result<(), BrowserEgressDenyReasonV1> {
        if permit.tenant_id != self.tenant_id {
            return Err(BrowserEgressDenyReasonV1::CrossTenantPermitRefused);
        }
        if !permit.mission_kind.allows_external_web_research()
            || permit.mission_kind != self.mission_kind
        {
            return Err(BrowserEgressDenyReasonV1::ExternalWebForbiddenForMissionKind);
        }
        if permit.mission_id != self.mission_id || permit.attempt_id != self.attempt_id {
            return Err(BrowserEgressDenyReasonV1::PermitBindingMismatch);
        }
        if !matches!(port, 443 | 80) || (port == 80 && !self.allow_http_port_80) {
            return Err(BrowserEgressDenyReasonV1::PortNotPermitted);
        }
        if !permit.host.eq_ignore_ascii_case(host) || permit.port != port {
            return Err(BrowserEgressDenyReasonV1::NoMatchingConnectPermit);
        }
        if permit.audit_seq <= 0 || permit.audit_hash.trim().is_empty() {
            return Err(BrowserEgressDenyReasonV1::PermitAuditNotDurable);
        }
        if permit.revoked || permit.revoked_at_ms.is_some() {
            return Err(BrowserEgressDenyReasonV1::PermitRevoked);
        }
        if now_ms <= 0
            || permit.not_before_ms >= permit.expires_at_ms
            || now_ms < permit.not_before_ms
            || now_ms >= permit.expires_at_ms
        {
            return Err(BrowserEgressDenyReasonV1::PermitExpired);
        }
        if let Some(expected_digest) = &permit.resolution_digest {
            let actual_digest = egress_resolution_digest_v1(resolved_ips)
                .map_err(|_| BrowserEgressDenyReasonV1::PermitResolutionDigestMismatch)?;
            if actual_digest != *expected_digest {
                return Err(BrowserEgressDenyReasonV1::PermitResolutionDigestMismatch);
            }
        }
        Ok(())
    }

    fn deny(
        &self,
        target_host_redacted: String,
        target_port: Option<u16>,
        resolved_ip_count: usize,
        permit_id: Option<IdV1>,
        reason: BrowserEgressDenyReasonV1,
    ) -> BrowserEgressDecisionV1 {
        BrowserEgressDecisionV1 {
            allowed: false,
            route: None,
            deny_reason: Some(reason),
            pinned_resolved_ips: Vec::new(),
            audit_record: BrowserEgressAuditRecordV1 {
                tenant_id: self.tenant_id,
                mission_id: self.mission_id,
                attempt_id: self.attempt_id,
                mission_kind: self.mission_kind,
                target_host_redacted,
                target_port,
                outcome: BrowserEgressOutcomeV1::Denied,
                reason_code: reason.code().to_owned(),
                permit_id,
                resolved_ip_count,
            },
        }
    }
}

/// Request targeting the pinned mTLS `AIFM C12` control endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C12RelayRequestV1 {
    pub host: String,
    pub port: u16,
    pub channel: C12ChannelV1,
    pub using_mtls: bool,
    #[serde(default, deserialize_with = "deserialize_opt_aifm_sha256_digest")]
    pub presented_ca_sha256: Option<DigestV1>,
}

/// Durable, auditable `connect-permit` authorizing one exact destination for a
/// `web_research` mission attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableConnectPermitV1 {
    pub permit_id: IdV1,
    pub tenant_id: Uuid,
    pub mission_id: Uuid,
    pub attempt_id: Uuid,
    #[serde(default = "default_web_research_mission_kind")]
    pub mission_kind: EgressMissionKindV1,
    pub host: String,
    pub port: u16,
    pub not_before_ms: i64,
    pub expires_at_ms: i64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<i64>,
    pub audit_seq: i64,
    pub audit_hash: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_aifm_sha256_digest"
    )]
    pub resolution_digest: Option<DigestV1>,
}

/// Authorized route returned when a browser/worker egress request is allowed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserEgressRouteV1 {
    C12ControlMtls { channel: C12ChannelV1 },
    WebResearchPermit { permit_id: IdV1, port: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserEgressOutcomeV1 {
    Allowed,
    Denied,
}

/// Closed anti-SSRF block reason (never contains raw untrusted strings or secrets).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsrfBlockReasonV1 {
    EmptyResolution,
    TooManyResolvedAddresses,
    DirectIpLiteralForbidden,
    ForbiddenMetadataHostname,
    ForbiddenInternalHostname,
    PrivateRfc1918,
    Loopback,
    LinkLocal,
    CloudMetadata,
    CgnatSharedSpace,
    Multicast,
    Unspecified,
    Ipv6MappedIpv4,
    Ipv6UniqueLocal,
    ReservedOrSpecial,
    DeniedByOperatorCidr,
}

impl SsrfBlockReasonV1 {
    pub fn code(self) -> &'static str {
        match self {
            Self::EmptyResolution => "ssrf_empty_resolution",
            Self::TooManyResolvedAddresses => "ssrf_too_many_resolved_addresses",
            Self::DirectIpLiteralForbidden => "ssrf_direct_ip_literal_forbidden",
            Self::ForbiddenMetadataHostname => "ssrf_forbidden_metadata_hostname",
            Self::ForbiddenInternalHostname => "ssrf_forbidden_internal_hostname",
            Self::PrivateRfc1918 => "ssrf_private_rfc1918",
            Self::Loopback => "ssrf_loopback",
            Self::LinkLocal => "ssrf_link_local",
            Self::CloudMetadata => "ssrf_cloud_metadata",
            Self::CgnatSharedSpace => "ssrf_cgnat_shared_space",
            Self::Multicast => "ssrf_multicast",
            Self::Unspecified => "ssrf_unspecified",
            Self::Ipv6MappedIpv4 => "ssrf_ipv6_mapped_ipv4",
            Self::Ipv6UniqueLocal => "ssrf_ipv6_unique_local",
            Self::ReservedOrSpecial => "ssrf_reserved_or_special",
            Self::DeniedByOperatorCidr => "ssrf_denied_by_operator_cidr",
        }
    }
}

/// Closed denial reason for browser/C12 egress decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum BrowserEgressDenyReasonV1 {
    InvalidUrl,
    SchemeNotPermitted,
    UserinfoForbidden,
    PortNotPermitted,
    ExternalWebForbiddenForMissionKind,
    NoMatchingConnectPermit,
    CrossTenantPermitRefused,
    PermitBindingMismatch,
    PermitAuditNotDurable,
    PermitRevoked,
    PermitExpired,
    PermitResolutionDigestMismatch,
    C12MtlsPinMismatch,
    C12EndpointMismatch,
    C12ChannelNotAllowed,
    WorkerContainsLlmSecret,
    RedirectHopLimitExceeded,
    SsrfBlocked(SsrfBlockReasonV1),
}

impl BrowserEgressDenyReasonV1 {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidUrl => "invalid_url",
            Self::SchemeNotPermitted => "scheme_not_permitted",
            Self::UserinfoForbidden => "userinfo_forbidden",
            Self::PortNotPermitted => "port_not_permitted",
            Self::ExternalWebForbiddenForMissionKind => "external_web_forbidden_for_mission_kind",
            Self::NoMatchingConnectPermit => "no_matching_connect_permit",
            Self::CrossTenantPermitRefused => "cross_tenant_permit_refused",
            Self::PermitBindingMismatch => "permit_binding_mismatch",
            Self::PermitAuditNotDurable => "permit_audit_not_durable",
            Self::PermitRevoked => "permit_revoked",
            Self::PermitExpired => "permit_expired",
            Self::PermitResolutionDigestMismatch => "permit_resolution_digest_mismatch",
            Self::C12MtlsPinMismatch => "c12_mtls_pin_mismatch",
            Self::C12EndpointMismatch => "c12_endpoint_mismatch",
            Self::C12ChannelNotAllowed => "c12_channel_not_allowed",
            Self::WorkerContainsLlmSecret => "worker_contains_llm_secret",
            Self::RedirectHopLimitExceeded => "redirect_hop_limit_exceeded",
            Self::SsrfBlocked(ssrf) => ssrf.code(),
        }
    }
}

/// Secret-free audit record emitted for every evaluated browser/C12 egress attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserEgressAuditRecordV1 {
    pub tenant_id: Uuid,
    pub mission_id: Uuid,
    pub attempt_id: Uuid,
    pub mission_kind: EgressMissionKindV1,
    pub target_host_redacted: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
    pub outcome: BrowserEgressOutcomeV1,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_id: Option<IdV1>,
    pub resolved_ip_count: usize,
}

/// Complete decision + redacted audit record + connect-time pinned IPs for an
/// evaluated browser/C12 request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserEgressDecisionV1 {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<BrowserEgressRouteV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<BrowserEgressDenyReasonV1>,
    /// Connect-time validated IP addresses the dialer MUST pin (never re-resolve DNS).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_resolved_ips: Vec<IpAddr>,
    pub audit_record: BrowserEgressAuditRecordV1,
}

/// Closed configuration/validation errors for `BrowserEgressProfileV1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserEgressProfileError {
    InvalidSchemaVersion,
    NilIdentityUuid,
    C12MtlsRequired,
    WorkerLlmSecretsForbidden,
    InvalidC12Endpoint(&'static str),
    InvalidMaxResolutionIps,
    InvalidCidr,
}

impl fmt::Display for BrowserEgressProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchemaVersion => {
                f.write_str("unsupported browser egress profile schema_version")
            }
            Self::NilIdentityUuid => f.write_str(
                "browser egress profile requires non-nil tenant, mission, and attempt UUIDs",
            ),
            Self::C12MtlsRequired => {
                f.write_str("AIFM C12 control endpoint must enforce mutual TLS (require_mtls=true)")
            }
            Self::WorkerLlmSecretsForbidden => f.write_str(
                "worker must enforce zero_llm_keys_in_worker=true when using C14 LLM relay",
            ),
            Self::InvalidC12Endpoint(msg) => write!(f, "invalid C12 control endpoint: {msg}"),
            Self::InvalidMaxResolutionIps => {
                f.write_str("max_resolution_ips must be between 1 and 16")
            }
            Self::InvalidCidr => f.write_str("invalid CIDR entry in denied_extra_cidrs"),
        }
    }
}

impl std::error::Error for BrowserEgressProfileError {}

/// Verify the Worker Zero-Secret invariant: a confined worker must NEVER carry
/// LLM provider API keys or cloud secret keys in its environment.
pub fn verify_worker_zero_llm_secrets(env_keys: &[&str]) -> Result<(), BrowserEgressDenyReasonV1> {
    const EXTRA_FORBIDDEN_KEYS: &[&str] = &[
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_AUTH_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "HF_TOKEN",
        "HUGGINGFACE_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "REPLICATE_API_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "OAUTH_TOKEN",
        "ACCESS_TOKEN",
        "REFRESH_TOKEN",
        "BEARER_TOKEN",
        "AZURE_OPENAI_KEY",
    ];
    for key in env_keys {
        let upper = key.trim().to_ascii_uppercase();
        if FORBIDDEN_WORKER_LLM_ENV_KEYS.contains(&upper.as_str())
            || EXTRA_FORBIDDEN_KEYS.contains(&upper.as_str())
            || upper.ends_with("_API_KEY")
            || upper.ends_with("_SECRET_KEY")
            || upper.ends_with("_AUTH_TOKEN")
            || upper.ends_with("_OAUTH_TOKEN")
            || upper.ends_with("_ACCESS_TOKEN")
            || upper.ends_with("_API_TOKEN")
            || upper.contains("OPENROUTER")
            || upper.contains("ANTHROPIC_API")
            || upper.contains("OPENAI_API")
        {
            return Err(BrowserEgressDenyReasonV1::WorkerContainsLlmSecret);
        }
    }
    Ok(())
}

/// Validate a single resolved IP address against strict anti-SSRF rules.
pub fn validate_resolved_ip_anti_ssrf(
    ip: IpAddr,
    extra_denied_cidrs: &[IpCidrV1],
) -> Result<(), SsrfBlockReasonV1> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4_anti_ssrf(v4)?,
        IpAddr::V6(v6) => validate_ipv6_anti_ssrf(v6)?,
    }
    if extra_denied_cidrs.iter().any(|cidr| cidr.contains(ip)) {
        return Err(SsrfBlockReasonV1::DeniedByOperatorCidr);
    }
    Ok(())
}

/// Validate an entire DNS resolution set against anti-SSRF rules AND `ai-guard`'s
/// core [`ValidatedResolution`] public-candidate check.
pub fn validate_resolved_ips_anti_ssrf(
    host: &str,
    port: u16,
    resolved_ips: &[IpAddr],
    max_resolution_ips: u8,
    extra_denied_cidrs: &[IpCidrV1],
) -> Result<Vec<IpAddr>, SsrfBlockReasonV1> {
    if resolved_ips.is_empty() {
        return Err(SsrfBlockReasonV1::EmptyResolution);
    }
    if resolved_ips.len() > usize::from(max_resolution_ips) {
        return Err(SsrfBlockReasonV1::TooManyResolvedAddresses);
    }
    for ip in resolved_ips {
        validate_resolved_ip_anti_ssrf(*ip, extra_denied_cidrs)?;
    }

    // Defense-in-depth: also verify against core `egress::ValidatedResolution`.
    let authority = Authority::new(host, port, EgressTransport::ConnectTcpOpaque)
        .map_err(|_| SsrfBlockReasonV1::ForbiddenInternalHostname)?;
    let limits = PolicyLimits::new(1, usize::from(max_resolution_ips))
        .map_err(|_| SsrfBlockReasonV1::TooManyResolvedAddresses)?;
    let validated = ValidatedResolution::new(&authority, resolved_ips, limits)
        .map_err(|_| SsrfBlockReasonV1::ReservedOrSpecial)?;
    Ok(validated.addresses().to_vec())
}

/// Validate an external web hostname against SSRF hostname bypass vectors.
pub fn validate_external_hostname_anti_ssrf(host: &str) -> Result<(), SsrfBlockReasonV1> {
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
        || host.ends_with('.')
    {
        return Err(SsrfBlockReasonV1::ForbiddenInternalHostname);
    }
    let lower = host.to_ascii_lowercase();

    // Direct IPv4 / IPv6 / bracketed / integer / hex / octal / shorthand IP literals.
    if looks_like_ip_literal(&lower) {
        return Err(SsrfBlockReasonV1::DirectIpLiteralForbidden);
    }

    if is_cloud_metadata_hostname(&lower) {
        return Err(SsrfBlockReasonV1::ForbiddenMetadataHostname);
    }

    if FORBIDDEN_EXTERNAL_EXACT_HOSTS.contains(&lower.as_str())
        || FORBIDDEN_EXTERNAL_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
    {
        return Err(SsrfBlockReasonV1::ForbiddenInternalHostname);
    }

    if !valid_dns_hostname_strict(&lower) {
        return Err(SsrfBlockReasonV1::ForbiddenInternalHostname);
    }

    Ok(())
}

fn validate_ipv4_anti_ssrf(v4: Ipv4Addr) -> Result<(), SsrfBlockReasonV1> {
    let [a, b, c, d] = v4.octets();
    // Unspecified 0.0.0.0/8.
    if a == 0 {
        return Err(SsrfBlockReasonV1::Unspecified);
    }
    // Loopback 127.0.0.0/8.
    if a == 127 {
        return Err(SsrfBlockReasonV1::Loopback);
    }
    // Explicit cloud metadata endpoints checked before general link-local/CGNAT.
    if (a == 169 && b == 254 && c == 169 && d == 254)
        || (a == 169 && b == 254 && c == 170 && d == 2)
        || (a == 100 && b == 100 && c == 100 && d == 200)
    {
        return Err(SsrfBlockReasonV1::CloudMetadata);
    }
    // Link-local 169.254.0.0/16.
    if a == 169 && b == 254 {
        return Err(SsrfBlockReasonV1::LinkLocal);
    }
    // RFC1918 private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return Err(SsrfBlockReasonV1::PrivateRfc1918);
    }
    // CGNAT / Shared Address Space 100.64.0.0/10.
    if a == 100 && (64..=127).contains(&b) {
        return Err(SsrfBlockReasonV1::CgnatSharedSpace);
    }
    // Multicast 224.0.0.0/4.
    if (224..=239).contains(&a) {
        return Err(SsrfBlockReasonV1::Multicast);
    }
    // Reserved / Broadcast 240.0.0.0/4.
    if a >= 240 {
        return Err(SsrfBlockReasonV1::ReservedOrSpecial);
    }
    // IETF special, documentation, benchmarking, 6to4 relay.
    if (a == 192
        && ((b == 0 && (c == 0 || c == 2))
            || (b == 31 && c == 196)
            || (b == 52 && c == 193)
            || (b == 88 && c == 99)
            || (b == 175 && c == 48)))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113)
    {
        return Err(SsrfBlockReasonV1::ReservedOrSpecial);
    }
    Ok(())
}

fn validate_ipv6_anti_ssrf(v6: Ipv6Addr) -> Result<(), SsrfBlockReasonV1> {
    let segs = v6.segments();

    // Unspecified ::.
    if v6.is_unspecified() {
        return Err(SsrfBlockReasonV1::Unspecified);
    }
    // Loopback ::1.
    if v6.is_loopback() {
        return Err(SsrfBlockReasonV1::Loopback);
    }
    // IPv6-mapped IPv4 ::ffff:0:0/96 (e.g., ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    // and deprecated IPv4-compatible ::/96.
    if v6.to_ipv4_mapped().is_some()
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0)
    {
        return Err(SsrfBlockReasonV1::Ipv6MappedIpv4);
    }
    // AWS EC2 IPv6 IMDS endpoint fd00:ec2::254 (checked before general ULA fc00::/7).
    if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Err(SsrfBlockReasonV1::CloudMetadata);
    }
    // Link-local fe80::/10.
    if segs[0] & 0xffc0 == 0xfe80 {
        return Err(SsrfBlockReasonV1::LinkLocal);
    }
    // Unique Local Address (ULA) fc00::/7.
    if segs[0] & 0xfe00 == 0xfc00 {
        return Err(SsrfBlockReasonV1::Ipv6UniqueLocal);
    }
    // Multicast ff00::/8.
    if segs[0] & 0xff00 == 0xff00 {
        return Err(SsrfBlockReasonV1::Multicast);
    }
    // Admit only current global unicast envelope 2000::/3 excluding IETF special blocks.
    if segs[0] & 0xe000 != 0x2000
        || (segs[0] == 0x2001 && (segs[1] < 0x0200 || segs[1] == 0x0db8))
        || segs[0] == 0x2002
        || (segs[0] == 0x2620 && segs[1] == 0x004f && segs[2] == 0x8000)
        || (segs[0] == 0x3fff && segs[1] < 0x1000)
    {
        return Err(SsrfBlockReasonV1::ReservedOrSpecial);
    }
    Ok(())
}

fn c12_ip_block_reason(ip: IpAddr) -> Option<SsrfBlockReasonV1> {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            if a == 0 {
                Some(SsrfBlockReasonV1::Unspecified)
            } else if a == 127 {
                Some(SsrfBlockReasonV1::Loopback)
            } else if (a == 169 && b == 254 && c == 169 && d == 254)
                || (a == 169 && b == 254 && c == 170 && d == 2)
                || (a == 100 && b == 100 && c == 100 && d == 200)
            {
                Some(SsrfBlockReasonV1::CloudMetadata)
            } else if a == 169 && b == 254 {
                Some(SsrfBlockReasonV1::LinkLocal)
            } else if (224..=239).contains(&a) {
                Some(SsrfBlockReasonV1::Multicast)
            } else if a >= 240 {
                Some(SsrfBlockReasonV1::ReservedOrSpecial)
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_unspecified() {
                Some(SsrfBlockReasonV1::Unspecified)
            } else if v6.is_loopback() {
                Some(SsrfBlockReasonV1::Loopback)
            } else if v6.to_ipv4_mapped().is_some()
                || (segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0)
                || (segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0xffff
                    && segs[5] == 0)
            {
                Some(SsrfBlockReasonV1::Ipv6MappedIpv4)
            } else if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                Some(SsrfBlockReasonV1::CloudMetadata)
            } else if segs[0] & 0xffc0 == 0xfe80 {
                Some(SsrfBlockReasonV1::LinkLocal)
            } else if segs[0] & 0xff00 == 0xff00 {
                Some(SsrfBlockReasonV1::Multicast)
            } else if (segs[0] == 0x0064 && segs[1] == 0xff9b)
                || segs[0] == 0x2002
                || (segs[0] == 0x2001 && segs[1] == 0x0000)
            {
                // NAT64 (64:ff9b::/96, 64:ff9b:1::/48), 6to4 (2002::/16), Teredo (2001::/32).
                Some(SsrfBlockReasonV1::ReservedOrSpecial)
            } else {
                None
            }
        }
    }
}

fn is_forbidden_even_for_c12(ip: IpAddr) -> bool {
    c12_ip_block_reason(ip).is_some()
}

struct ParsedBrowserTarget {
    host: String,
    port: u16,
}

fn parse_untrusted_browser_url(
    raw_url: &str,
    allow_http_port_80: bool,
) -> Result<ParsedBrowserTarget, BrowserEgressDenyReasonV1> {
    if raw_url.is_empty()
        || raw_url.len() > 4096
        || raw_url.chars().any(char::is_control)
        || raw_url.contains('\\')
    {
        return Err(BrowserEgressDenyReasonV1::InvalidUrl);
    }

    let (scheme, after_scheme) = raw_url
        .split_once("://")
        .ok_or(BrowserEgressDenyReasonV1::InvalidUrl)?;
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "https" => 443u16,
        "http" => {
            if !allow_http_port_80 {
                return Err(BrowserEgressDenyReasonV1::SchemeNotPermitted);
            }
            80u16
        }
        _ => return Err(BrowserEgressDenyReasonV1::SchemeNotPermitted),
    };

    // Extract authority slice before '/', '?', or '#'.
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return Err(BrowserEgressDenyReasonV1::InvalidUrl);
    }
    // Reject userinfo (`user:pass@host`) explicitly to prevent parser confusion and credential leaks.
    if authority.contains('@') {
        return Err(BrowserEgressDenyReasonV1::UserinfoForbidden);
    }

    // Reject bracketed IPv6 literals directly in authority.
    if authority.starts_with('[') || authority.contains(']') {
        return Err(BrowserEgressDenyReasonV1::SsrfBlocked(
            SsrfBlockReasonV1::DirectIpLiteralForbidden,
        ));
    }

    let (raw_host, port) = if let Some((host_part, port_part)) = authority.rsplit_once(':') {
        // Multiple colons without brackets (e.g. unbracketed IPv6) -> reject.
        if host_part.contains(':') {
            return Err(BrowserEgressDenyReasonV1::SsrfBlocked(
                SsrfBlockReasonV1::DirectIpLiteralForbidden,
            ));
        }
        if port_part.is_empty()
            || port_part.len() > 5
            || port_part.starts_with('0')
            || !port_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BrowserEgressDenyReasonV1::PortNotPermitted);
        }
        let parsed_port = port_part
            .parse::<u16>()
            .map_err(|_| BrowserEgressDenyReasonV1::PortNotPermitted)?;
        (host_part, parsed_port)
    } else {
        (authority, default_port)
    };

    // Enforce exact scheme/port pairing: https -> 443, http -> 80 (only when enabled).
    // Prevents plaintext HTTP downgrade onto port-443 HTTPS permits (`http://host:443/`).
    if port != default_port {
        return Err(BrowserEgressDenyReasonV1::PortNotPermitted);
    }

    let lower_host = raw_host.to_ascii_lowercase();
    if looks_like_ip_literal(&lower_host) {
        return Err(BrowserEgressDenyReasonV1::SsrfBlocked(
            SsrfBlockReasonV1::DirectIpLiteralForbidden,
        ));
    }
    if lower_host.ends_with('.') {
        let stripped = lower_host.trim_end_matches('.');
        if is_cloud_metadata_hostname(stripped) {
            return Err(BrowserEgressDenyReasonV1::SsrfBlocked(
                SsrfBlockReasonV1::ForbiddenMetadataHostname,
            ));
        }
        return Err(BrowserEgressDenyReasonV1::SsrfBlocked(
            SsrfBlockReasonV1::ForbiddenInternalHostname,
        ));
    }
    if !lower_host.is_ascii() || lower_host.is_empty() || lower_host.len() > 253 {
        return Err(BrowserEgressDenyReasonV1::InvalidUrl);
    }

    Ok(ParsedBrowserTarget {
        host: lower_host,
        port,
    })
}

fn is_cloud_metadata_hostname(host: &str) -> bool {
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || clean.ends_with(".metadata.google.internal")
        || clean.ends_with(".metadata.goog")
}

fn looks_like_ip_literal(host: &str) -> bool {
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if clean.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Single-integer IPv4 (e.g. `2130706433` or `0x7f000001` or `017700000001`).
    if !clean.is_empty() && is_numeric_or_hex_label(clean) {
        return true;
    }
    // Dotted shorthand / octal / hex IPv4 (e.g. `127.1`, `0177.0.0.1`, `0x7f.0.0.1`).
    let labels: Vec<&str> = clean.split('.').collect();
    if (2..=4).contains(&labels.len()) && labels.iter().all(|label| is_numeric_or_hex_label(label))
    {
        return true;
    }
    false
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_dns_hostname_strict(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label_numeric = false;
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !(label.as_bytes()[0].is_ascii_lowercase() || label.as_bytes()[0].is_ascii_digit())
            || !(label.as_bytes()[label.len() - 1].is_ascii_lowercase()
                || label.as_bytes()[label.len() - 1].is_ascii_digit())
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        last_label_numeric = label.bytes().all(|b| b.is_ascii_digit());
        label_count += 1;
    }
    label_count >= 2 && !last_label_numeric
}
