//! Closed E2 flow data and commitments for retained audit.
//! Descriptive records cannot open a route or authorize execution.
pub use crate::egress::ids::{DigestV1, IdV1};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

pub const CONTROL_FORMAT: u32 = 16;
pub const FEATURE_CONTRACT: &str = "owned_egress_flow_v1";
pub const WIRE_BYTES: usize = 4_096;
pub const EVENT_BYTES: usize = 16_384;
pub const FUTURE_EVENT_SLOTS: u64 = 5;
pub const FUTURE_RESERVED_BYTES: u64 = 81_920;
pub const MAX_CANDIDATES: usize = 16;
pub const MAX_RESOLUTION_MS: u64 = 2_000;
pub const MAX_CONNECTION_MS: u64 = 10_000;
pub type Result<T> = std::result::Result<T, EgressFlowErrorV1>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressFlowErrorV1 {
    InvalidRequest,
    InvalidResponse,
    Unauthenticated,
    Forbidden,
    ScopeConflict,
    Conflict,
    Capacity,
    Busy,
    Clock,
    Unavailable,
    TransportUnresolved,
}
impl EgressFlowErrorV1 {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "egress_flow_invalid_request",
            Self::InvalidResponse => "egress_flow_invalid_response",
            Self::Unauthenticated => "egress_flow_unauthenticated",
            Self::Forbidden => "egress_flow_forbidden",
            Self::ScopeConflict => "egress_flow_scope_conflict",
            Self::Conflict => "egress_flow_conflict",
            Self::Capacity => "egress_flow_capacity_exhausted",
            Self::Busy => "egress_flow_busy",
            Self::Clock => "egress_flow_clock_unavailable",
            Self::Unavailable => "egress_flow_unavailable",
            Self::TransportUnresolved => "egress_flow_transport_unresolved",
        }
    }
}
impl fmt::Display for EgressFlowErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for EgressFlowErrorV1 {}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(EgressFlowErrorV1::InvalidRequest)
    }
}
fn counter(n: u64, zero: bool) -> Result<()> {
    require((zero || n > 0) && n <= i64::MAX as u64)
}
fn label(s: &str, max: usize) -> Result<()> {
    require(
        !s.is_empty() && s.len() <= max && s.is_ascii() && !s.bytes().any(|b| b.is_ascii_control()),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UtcTimeV1(String);
impl UtcTimeV1 {
    pub fn new(at: DateTime<Utc>) -> Result<Self> {
        require(at.timestamp_millis() >= 0)?;
        Ok(Self(at.to_rfc3339_opts(SecondsFormat::Millis, true)))
    }
    pub fn parse(raw: &str) -> Result<Self> {
        let at = DateTime::parse_from_rfc3339(raw)
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)?
            .with_timezone(&Utc);
        require(Self::new(at)?.0 == raw)?;
        Ok(Self(raw.into()))
    }
    pub fn datetime(&self) -> Result<DateTime<Utc>> {
        DateTime::parse_from_rfc3339(&self.0)
            .map(|at| at.with_timezone(&Utc))
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for UtcTimeV1 {
    type Error = EgressFlowErrorV1;
    fn try_from(s: String) -> Result<Self> {
        Self::parse(&s)
    }
}
impl From<UtcTimeV1> for String {
    fn from(s: UtcTimeV1) -> Self {
        s.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DecimalNsV1(String);
impl DecimalNsV1 {
    pub fn new(n: u128) -> Self {
        Self(n.to_string())
    }
    pub fn parse(raw: &str) -> Result<Self> {
        let n = raw
            .parse::<u128>()
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        require(n.to_string() == raw)?;
        Ok(Self(raw.into()))
    }
    pub fn value(&self) -> Result<u128> {
        self.0
            .parse()
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for DecimalNsV1 {
    type Error = EgressFlowErrorV1;
    fn try_from(s: String) -> Result<Self> {
        Self::parse(&s)
    }
}
impl From<DecimalNsV1> for String {
    fn from(s: DecimalNsV1) -> Self {
        s.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NumericEndpointV1(String);
impl NumericEndpointV1 {
    pub fn parse(raw: &str) -> Result<Self> {
        let address: SocketAddr = raw.parse().map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        require(address.port() > 0 && address.to_string() == raw)?;
        if let SocketAddr::V6(v6) = address {
            require(v6.scope_id() == 0 && v6.flowinfo() == 0)?;
        }
        Ok(Self(raw.into()))
    }
    pub fn address(&self) -> Result<SocketAddr> {
        self.0
            .parse()
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for NumericEndpointV1 {
    type Error = EgressFlowErrorV1;
    fn try_from(s: String) -> Result<Self> {
        Self::parse(&s)
    }
}
impl From<NumericEndpointV1> for String {
    fn from(s: NumericEndpointV1) -> Self {
        s.0
    }
}

pub trait ValidateV1 {
    fn validate(&self) -> Result<()>;
}
fn encode<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
    require(bytes.len() <= max)?;
    Ok(bytes)
}
/// Deterministic field order of closed Rust structs, no maps or floating point.
pub fn commitment<T: Serialize>(domain: &str, value: &T) -> Result<DigestV1> {
    let bytes = encode(value, EVENT_BYTES)?;
    let mut hash = Sha256::new();
    hash.update((domain.len() as u64).to_be_bytes());
    hash.update(domain.as_bytes());
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    DigestV1::parse(&hex::encode(hash.finalize())).map_err(|_| EgressFlowErrorV1::InvalidRequest)
}
macro_rules! wire {
    ($($t:ty),+ $(,)?) => {
        $(impl $t {
            pub fn from_json(bytes: &[u8]) -> Result<Self> {
                require(!bytes.is_empty() && bytes.len() <= WIRE_BYTES)?;
                let value: Self = serde_json::from_slice(bytes)
                    .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
                value.validate()?;
                Ok(value)
            }

            pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
                let value = Self::from_json(bytes)?;
                require(value.canonical_bytes()? == bytes)?;
                Ok(value)
            }

            pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
                self.validate()?;
                encode(self, WIRE_BYTES)
            }
        })+
    };
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityV1 {
    pub name: String,
    pub port: u16,
}
impl AuthorityV1 {
    pub fn new(name: &str, port: u16) -> Result<Self> {
        let result = Self {
            name: name.into(),
            port,
        };
        result.validate()?;
        Ok(result)
    }
    pub fn core(&self) -> Result<crate::egress::Authority> {
        self.validate()?;
        crate::egress::Authority::new(
            &self.name,
            self.port,
            crate::egress::EgressTransport::ConnectTcpOpaque,
        )
        .map_err(|_| EgressFlowErrorV1::InvalidRequest)
    }
}
impl ValidateV1 for AuthorityV1 {
    fn validate(&self) -> Result<()> {
        let value = crate::egress::Authority::new(
            &self.name,
            self.port,
            crate::egress::EgressTransport::ConnectTcpOpaque,
        )
        .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        require(value.name() == self.name)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportV1 {
    ConnectTcpOpaque,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverTransportV1 {
    DnsTcp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceFactsV1 {
    pub source_id: IdV1,
    pub selected_storage_profile_id: String,
    pub feature_contract_version: String,
    pub tenant_id: String,
    pub control_namespace_uuid: IdV1,
    pub configuration_digest: DigestV1,
}
impl ValidateV1 for SourceFactsV1 {
    fn validate(&self) -> Result<()> {
        crate::tenancy::validate_tenant_id(&self.tenant_id)
            .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        label(&self.selected_storage_profile_id, 128)?;
        require(self.feature_contract_version == FEATURE_CONTRACT)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerFactsV1 {
    pub broker_id: IdV1,
    pub incarnation_id: IdV1,
    pub credential_id: IdV1,
    pub credential_binding_revision: u64,
    pub grant_revision: u64,
    pub authority_id: String,
    pub authority_binding_digest: DigestV1,
}
impl ValidateV1 for BrokerFactsV1 {
    fn validate(&self) -> Result<()> {
        counter(self.credential_binding_revision, false)?;
        counter(self.grant_revision, false)?;
        label(&self.authority_id, 256)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingFactsV1 {
    pub binding_id: IdV1,
    pub binding_revision: u64,
    pub transport_epoch: u64,
    pub session_id: IdV1,
    pub worker_id: IdV1,
    pub attempt_id: IdV1,
    pub execution_generation: u64,
    pub runtime_handle_digest: DigestV1,
    pub channel_claim_digest: DigestV1,
}
impl ValidateV1 for BindingFactsV1 {
    fn validate(&self) -> Result<()> {
        counter(self.binding_revision, false)?;
        counter(self.transport_epoch, false)?;
        counter(self.execution_generation, false)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyHeadV1 {
    pub revision: u64,
    pub epoch: u64,
    pub digest: DigestV1,
}
impl ValidateV1 for PolicyHeadV1 {
    fn validate(&self) -> Result<()> {
        counter(self.revision, false)?;
        counter(self.epoch, false)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPairV1 {
    pub tenant: PolicyHeadV1,
    pub session: PolicyHeadV1,
}
impl ValidateV1 for PolicyPairV1 {
    fn validate(&self) -> Result<()> {
        self.tenant.validate()?;
        self.session.validate()
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverProfileV1 {
    pub resolver_id: IdV1,
    pub revision: u64,
    pub configuration_digest: DigestV1,
    pub numeric_endpoint: NumericEndpointV1,
    pub transport: ResolverTransportV1,
}
impl ValidateV1 for ResolverProfileV1 {
    fn validate(&self) -> Result<()> {
        counter(self.revision, false)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressContextV1 {
    pub version: u32,
    pub source: SourceFactsV1,
    pub broker: BrokerFactsV1,
    pub binding: BindingFactsV1,
    pub policy: PolicyPairV1,
    pub resolver: ResolverProfileV1,
}
impl ValidateV1 for EgressContextV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        self.source.validate()?;
        self.broker.validate()?;
        self.binding.validate()?;
        self.policy.validate()?;
        self.resolver.validate()
    }
}
impl EgressContextV1 {
    pub fn digest(&self) -> Result<DigestV1> {
        self.validate()?;
        commitment("ai-guard/e2/context/v1", self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRefV1 {
    pub flow_operation_id: IdV1,
    pub flow_id: u64,
}
impl ValidateV1 for FlowRefV1 {
    fn validate(&self) -> Result<()> {
        counter(self.flow_id, false)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowKeyV1 {
    pub context: EgressContextV1,
    pub flow: FlowRefV1,
}
impl ValidateV1 for FlowKeyV1 {
    fn validate(&self) -> Result<()> {
        self.context.validate()?;
        self.flow.validate()
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRefV1 {
    pub event_id: IdV1,
    pub seq: u64,
    pub hash: DigestV1,
}
impl ValidateV1 for EventRefV1 {
    fn validate(&self) -> Result<()> {
        counter(self.seq, false)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeClockMethodV1 {
    LinuxBoottimeV1,
    DarwinMachContinuousV1,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClockPointV1 {
    pub method: NativeClockMethodV1,
    pub boot_id: String,
    pub continuous_ns: DecimalNsV1,
}
impl ValidateV1 for NativeClockPointV1 {
    fn validate(&self) -> Result<()> {
        label(&self.boot_id, 256)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsTtlOriginV1 {
    pub response_digest: DigestV1,
    pub received: NativeClockPointV1,
    pub minimum_ttl_seconds: u32,
    pub expires_ns: DecimalNsV1,
}
impl ValidateV1 for DnsTtlOriginV1 {
    fn validate(&self) -> Result<()> {
        self.received.validate()?;
        let ttl = u128::from(self.minimum_ttl_seconds)
            .checked_mul(1_000_000_000)
            .ok_or(EgressFlowErrorV1::InvalidRequest)?;
        let expected = self
            .received
            .continuous_ns
            .value()?
            .checked_add(ttl)
            .ok_or(EgressFlowErrorV1::InvalidRequest)?;
        require(self.expires_ns.value()? == expected)
    }
}

/// Complete canonical public candidate set. Contextual host/control/tenant
/// exclusions are additionally enforced by the real resolver and Store port.
pub fn candidate_set_digest(candidates: &[String]) -> Result<DigestV1> {
    require(!candidates.is_empty() && candidates.len() <= MAX_CANDIDATES)?;
    let mut ips = Vec::<IpAddr>::with_capacity(candidates.len());
    for raw in candidates {
        let ip: IpAddr = raw.parse().map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
        require(ip.to_string() == *raw)?;
        ips.push(ip);
    }
    require(ips.windows(2).all(|w| w[0] < w[1]))?;
    let authority = crate::egress::Authority::new(
        "validation.invalid",
        443,
        crate::egress::EgressTransport::ConnectTcpOpaque,
    )
    .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
    let limits = crate::egress::PolicyLimits::new(1, MAX_CANDIDATES)
        .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
    crate::egress::ValidatedResolution::new(&authority, &ips, limits)
        .map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
    commitment("ai-guard/e2/complete-candidate-set/v1", &candidates)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionReportV1 {
    pub resolver: ResolverProfileV1,
    pub authority: AuthorityV1,
    pub queries: u8,
    pub cname_hops: u8,
    pub response_bytes: u32,
    pub candidates: Vec<String>,
    pub complete_candidate_set_digest: DigestV1,
    pub selected: NumericEndpointV1,
    pub transport: TransportV1,
    pub ttl_origins: Vec<DnsTtlOriginV1>,
    pub transcript_digest: DigestV1,
}
impl ValidateV1 for ResolutionReportV1 {
    fn validate(&self) -> Result<()> {
        self.resolver.validate()?;
        self.authority.validate()?;
        require(
            self.queries > 0
                && self.queries <= 8
                && self.cname_hops <= 4
                && self.response_bytes > 0
                && self.response_bytes <= 8_192,
        )?;
        require(candidate_set_digest(&self.candidates)? == self.complete_candidate_set_digest)?;
        let selected = self.selected.address()?;
        require(
            selected.port() == self.authority.port
                && selected.ip().to_string() == self.candidates[0],
        )?;
        require(!self.ttl_origins.is_empty() && self.ttl_origins.len() <= 8)?;
        for origin in &self.ttl_origins {
            origin.validate()?;
        }
        let first = &self.ttl_origins[0].received;
        require(
            self.ttl_origins
                .iter()
                .all(|o| o.received.method == first.method && o.received.boot_id == first.boot_id),
        )?;
        encode(self, WIRE_BYTES)?;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionFailureV1 {
    Timeout,
    Protocol,
    ForbiddenCandidate,
    NoCandidate,
    TransportUnresolved,
    ClockUnavailable,
    Cancelled,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolutionOutcomeV1 {
    Complete { report: ResolutionReportV1 },
    Failed { reason: ResolutionFailureV1 },
    Unknown { reason: ResolutionFailureV1 },
}
impl ValidateV1 for ResolutionOutcomeV1 {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Complete { report } => report.validate(),
            Self::Failed { .. } | Self::Unknown { .. } => Ok(()),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionOutcomeV1 {
    Connected,
    Failed,
    NotEmitted,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowSlotV1 {
    ResolutionResult,
    ConnectionDecision,
    ConnectClaim,
    ConnectionObservation,
    Close,
}
impl FlowSlotV1 {
    pub fn number(self) -> u8 {
        match self {
            Self::ResolutionResult => 1,
            Self::ConnectionDecision => 2,
            Self::ConnectClaim => 3,
            Self::ConnectionObservation => 4,
            Self::Close => 5,
        }
    }
    pub fn all() -> [Self; 5] {
        [
            Self::ResolutionResult,
            Self::ConnectionDecision,
            Self::ConnectClaim,
            Self::ConnectionObservation,
            Self::Close,
        ]
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReductionTargetV1 {
    ResolutionAdmitted {
        admission: EventRefV1,
    },
    ResolutionResult {
        admission: EventRefV1,
        resolution_result: EventRefV1,
    },
    ConnectionDecision {
        decision: EventRefV1,
    },
    ConnectClaim {
        claim: EventRefV1,
    },
}
impl ValidateV1 for ReductionTargetV1 {
    fn validate(&self) -> Result<()> {
        match self {
            Self::ResolutionAdmitted { admission } => admission.validate(),
            Self::ResolutionResult {
                admission,
                resolution_result,
            } => {
                admission.validate()?;
                resolution_result.validate()
            }
            Self::ConnectionDecision { decision } => decision.validate(),
            Self::ConnectClaim { claim } => claim.validate(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseOutcomeV1 {
    ClosedNoEffect,
    ClosedObserved,
    ClosedUnknown,
}
/// A descriptive commitment to retained evidence. It is not the opaque proof
/// of sealed gates/drained tasks/queues/requests required by the Store port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuiescenceDescriptionV1 {
    NoEmission {
        owner_digest: DigestV1,
    },
    Drained {
        owner_digest: DigestV1,
    },
    RecoveredQuiescence {
        ticket_id: IdV1,
        owner_digest: DigestV1,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum PhaseInputV1 {
    Admit {
        authority: AuthorityV1,
        requested_duration_ms: u64,
    },
    ResolutionResult {
        admission: EventRefV1,
        result: ResolutionOutcomeV1,
    },
    Decide {
        resolution_result: EventRefV1,
        requested_duration_ms: u64,
    },
    Claim {
        decision: EventRefV1,
    },
    ConnectionObservation {
        claim: EventRefV1,
        result: ConnectionOutcomeV1,
    },
    Close {
        target: ReductionTargetV1,
        outcome: CloseOutcomeV1,
        evidence: QuiescenceDescriptionV1,
    },
}
impl PhaseInputV1 {
    pub fn slot(&self) -> Option<FlowSlotV1> {
        Some(match self {
            Self::Admit { .. } => return None,
            Self::ResolutionResult { .. } => FlowSlotV1::ResolutionResult,
            Self::Decide { .. } => FlowSlotV1::ConnectionDecision,
            Self::Claim { .. } => FlowSlotV1::ConnectClaim,
            Self::ConnectionObservation { .. } => FlowSlotV1::ConnectionObservation,
            Self::Close { .. } => FlowSlotV1::Close,
        })
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Admit { .. } => "control.egress_flow.admitted",
            Self::ResolutionResult { .. } => "control.egress_flow.resolution_result",
            Self::Decide { .. } => "control.egress_flow.connection_decision",
            Self::Claim { .. } => "control.egress_flow.connect_claimed",
            Self::ConnectionObservation { .. } => "control.egress_flow.connection_observed",
            Self::Close { .. } => "control.egress_flow.closed",
        }
    }
}
impl ValidateV1 for PhaseInputV1 {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Admit {
                authority,
                requested_duration_ms,
            } => {
                authority.validate()?;
                require(*requested_duration_ms > 0 && *requested_duration_ms <= MAX_RESOLUTION_MS)
            }
            Self::ResolutionResult { admission, result } => {
                admission.validate()?;
                result.validate()
            }
            Self::Decide {
                resolution_result,
                requested_duration_ms,
            } => {
                resolution_result.validate()?;
                require(*requested_duration_ms > 0 && *requested_duration_ms <= MAX_CONNECTION_MS)
            }
            Self::Claim { decision } => decision.validate(),
            Self::ConnectionObservation { claim, .. } => claim.validate(),
            Self::Close { target, .. } => target.validate(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhaseRequestV1 {
    pub version: u32,
    pub flow: FlowRefV1,
    pub phase_operation_id: IdV1,
    pub expected_phase_revision: u64,
    pub context_digest: DigestV1,
    pub exchange_id: IdV1,
    pub input: PhaseInputV1,
}
impl ValidateV1 for PhaseRequestV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        self.flow.validate()?;
        counter(self.expected_phase_revision, true)?;
        self.input.validate()?;
        encode(self, WIRE_BYTES)?;
        Ok(())
    }
}
impl PhaseRequestV1 {
    pub fn input_hash(&self) -> Result<DigestV1> {
        #[derive(Serialize)]
        struct Business<'a> {
            version: u32,
            flow: &'a FlowRefV1,
            phase_operation_id: &'a IdV1,
            expected_phase_revision: u64,
            context_digest: &'a DigestV1,
            input: &'a PhaseInputV1,
        }
        self.validate()?;
        commitment(
            "ai-guard/e2/phase-input/v1",
            &Business {
                version: self.version,
                flow: &self.flow,
                phase_operation_id: &self.phase_operation_id,
                expected_phase_revision: self.expected_phase_revision,
                context_digest: &self.context_digest,
                input: &self.input,
            },
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowStateV1 {
    ResolutionAdmitted,
    ResolutionComplete,
    ResolutionFailed,
    ResolutionUnknown,
    ConnectionAllowed,
    ConnectionDenied,
    ConnectIssued,
    ConnectionObserved,
    ClosedNoEffect,
    ClosedObserved,
    ClosedUnknown,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowReceiptV1 {
    pub version: u32,
    pub flow: FlowRefV1,
    pub phase_operation_id: IdV1,
    pub phase_revision: u64,
    pub input_hash: DigestV1,
    pub context_digest: DigestV1,
    pub event: EventRefV1,
    pub observed_at: UtcTimeV1,
    pub not_after: UtcTimeV1,
    pub granted_duration_ms: u64,
    pub state: FlowStateV1,
}
impl ValidateV1 for FlowReceiptV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        self.flow.validate()?;
        counter(self.phase_revision, false)?;
        self.event.validate()?;
        require(self.not_after >= self.observed_at && self.granted_duration_ms <= MAX_CONNECTION_MS)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowSnapshotV1 {
    pub key: FlowKeyV1,
    pub phase_revision: u64,
    pub state: FlowStateV1,
    pub latest_event: EventRefV1,
    pub remaining_slots: Vec<FlowSlotV1>,
    pub admission: EventRefV1,
    pub resolution_result: Option<EventRefV1>,
    pub decision: Option<EventRefV1>,
    pub claim: Option<EventRefV1>,
}
impl ValidateV1 for FlowSnapshotV1 {
    fn validate(&self) -> Result<()> {
        self.key.validate()?;
        counter(self.phase_revision, false)?;
        self.latest_event.validate()?;
        self.admission.validate()?;
        require(
            self.remaining_slots.len() <= 5 && self.remaining_slots.windows(2).all(|w| w[0] < w[1]),
        )?;
        for value in [&self.resolution_result, &self.decision, &self.claim]
            .into_iter()
            .flatten()
        {
            value.validate()?;
        }
        Ok(())
    }
}

wire!(EgressContextV1, PhaseRequestV1, ResolutionReportV1);

/// Explicit limits from the private configuration of one tenant Store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Source16EgressLimitsV1 {
    pub(crate) max_open_flows: u32,
    pub(crate) max_retained_flows: u32,
}

impl Source16EgressLimitsV1 {
    pub(crate) fn validate(self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=4_096).contains(&self.max_open_flows),
            "max_open_flows must be between 1 and 4096"
        );
        anyhow::ensure!(
            (self.max_open_flows..=100_000).contains(&self.max_retained_flows),
            "max_retained_flows must be between max_open_flows and 100000"
        );
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Source16EgressLimitsV1 {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            max_open_flows: u32,
            max_retained_flows: u32,
        }
        let fields: Fields = super::egress_decision::deserialize_object(input)?;
        let limits = Self {
            max_open_flows: fields.max_open_flows,
            max_retained_flows: fields.max_retained_flows,
        };
        limits.validate().map_err(serde::de::Error::custom)?;
        Ok(limits)
    }
}

#[cfg(test)]
mod tests;
