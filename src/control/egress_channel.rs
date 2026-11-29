//! Closed central bootstrap data. A channel claim precedes helper exec;
//! Attached is a separate durable observation, never inferred from a receipt.
//! None of these descriptive values constructs an IO or quiescence authority.
pub use super::egress_flow::{
    BindingFactsV1, BrokerFactsV1, CloseOutcomeV1, DigestV1, EgressContextV1, EgressFlowErrorV1,
    EventRefV1, FEATURE_CONTRACT, IdV1, PolicyPairV1, QuiescenceDescriptionV1, ResolverProfileV1,
    SourceFactsV1, UtcTimeV1, ValidateV1, commitment,
};
pub use crate::egress::protocol::EgressCapabilityV1;
use serde::{Deserialize, Serialize};
pub const CHANNEL_WIRE_BYTES: usize = 4_096;
pub const CHANNEL_EVENT_BYTES: usize = 16_384;
pub const CHANNEL_FUTURE_SLOTS: u64 = 2;
pub const CHANNEL_RESERVED_BYTES: u64 = 32_768;
pub const CHANNEL_MAX_GRANT_MS: u64 = 5_000;
pub type Result<T> = std::result::Result<T, EgressFlowErrorV1>;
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
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| EgressFlowErrorV1::InvalidRequest)?;
    require(bytes.len() <= CHANNEL_WIRE_BYTES)?;
    Ok(bytes)
}
macro_rules! wire {
    ($($t:ty),+ $(,)?) => {
        $(impl $t {
            pub fn from_json(bytes: &[u8]) -> Result<Self> {
                require(!bytes.is_empty() && bytes.len() <= CHANNEL_WIRE_BYTES)?;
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
                encode(self)
            }
        })+
    };
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressBootstrapContextV1 {
    pub version: u32,
    pub source: SourceFactsV1,
    pub broker: BrokerFactsV1,
    pub session_id: IdV1,
    pub worker_id: IdV1,
    pub attempt_id: IdV1,
    pub execution_generation: u64,
    pub arm_id: IdV1,
    pub intent_hash: DigestV1,
    pub runtime_handle_digest: DigestV1,
    pub policy: PolicyPairV1,
    pub resolver: ResolverProfileV1,
}
impl ValidateV1 for EgressBootstrapContextV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        self.source.validate()?;
        self.broker.validate()?;
        counter(self.execution_generation, false)?;
        self.policy.validate()?;
        self.resolver.validate()?;
        encode(self)?;
        Ok(())
    }
}
impl EgressBootstrapContextV1 {
    pub fn digest(&self) -> Result<DigestV1> {
        self.validate()?;
        commitment("ai-guard/e2/channel-context/v1", self)
    }
    pub fn attached_context(&self, binding: &BindingFactsV1) -> Result<EgressContextV1> {
        self.validate()?;
        binding.validate()?;
        require(
            binding.session_id == self.session_id
                && binding.worker_id == self.worker_id
                && binding.attempt_id == self.attempt_id
                && binding.execution_generation == self.execution_generation
                && binding.runtime_handle_digest == self.runtime_handle_digest,
        )?;
        Ok(EgressContextV1 {
            version: 1,
            source: self.source.clone(),
            broker: self.broker.clone(),
            binding: binding.clone(),
            policy: self.policy.clone(),
            resolver: self.resolver.clone(),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelClaimRequestV1 {
    pub version: u32,
    pub operation_id: IdV1,
    pub exchange_id: IdV1,
    pub expected_transport_epoch: u64,
    pub context: EgressBootstrapContextV1,
}
impl ValidateV1 for ChannelClaimRequestV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        counter(self.expected_transport_epoch, true)?;
        require(self.expected_transport_epoch < i64::MAX as u64)?;
        self.context.validate()?;
        encode(self)?;
        Ok(())
    }
}
impl ChannelClaimRequestV1 {
    pub fn input_hash(&self) -> Result<DigestV1> {
        #[derive(Serialize)]
        struct Business<'a> {
            version: u32,
            operation_id: &'a IdV1,
            expected_transport_epoch: u64,
            context: &'a EgressBootstrapContextV1,
        }
        self.validate()?;
        commitment(
            "ai-guard/e2/channel-claim-input/v1",
            &Business {
                version: self.version,
                operation_id: &self.operation_id,
                expected_transport_epoch: self.expected_transport_epoch,
                context: &self.context,
            },
        )
    }
    /// Descriptive deterministic Stage1. Only the committed central claim and
    /// current private pending/runtime producer can admit one helper exec.
    pub fn binding(&self) -> Result<BindingFactsV1> {
        self.validate()?;
        Ok(BindingFactsV1 {
            binding_id: self.operation_id.clone(),
            binding_revision: 1,
            transport_epoch: self
                .expected_transport_epoch
                .checked_add(1)
                .ok_or(EgressFlowErrorV1::InvalidRequest)?,
            session_id: self.context.session_id.clone(),
            worker_id: self.context.worker_id.clone(),
            attempt_id: self.context.attempt_id.clone(),
            execution_generation: self.context.execution_generation,
            runtime_handle_digest: self.context.runtime_handle_digest.clone(),
            channel_claim_digest: self.input_hash()?,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelObservationV1 {
    Attached {
        helper_version: u32,
        capability: EgressCapabilityV1,
        negotiation_digest: DigestV1,
    },
    Failed {},
    Unknown {},
}
impl ValidateV1 for ChannelObservationV1 {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Attached {
                helper_version,
                capability,
                ..
            } => {
                require(*helper_version == 1)?;
                capability
                    .validate()
                    .map_err(|_| EgressFlowErrorV1::InvalidRequest)
            }
            Self::Failed {} | Self::Unknown {} => Ok(()),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelObservationRequestV1 {
    pub version: u32,
    pub operation_id: IdV1,
    pub exchange_id: IdV1,
    pub claim_operation_id: IdV1,
    pub context_digest: DigestV1,
    pub claim: EventRefV1,
    pub expected_phase_revision: u64,
    pub observation: ChannelObservationV1,
}
impl ValidateV1 for ChannelObservationRequestV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        self.claim.validate()?;
        counter(self.expected_phase_revision, false)?;
        self.observation.validate()?;
        encode(self)?;
        Ok(())
    }
}
impl ChannelObservationRequestV1 {
    pub fn input_hash(&self) -> Result<DigestV1> {
        #[derive(Serialize)]
        struct Business<'a> {
            version: u32,
            operation_id: &'a IdV1,
            claim_operation_id: &'a IdV1,
            context_digest: &'a DigestV1,
            claim: &'a EventRefV1,
            expected_phase_revision: u64,
            observation: &'a ChannelObservationV1,
        }
        self.validate()?;
        commitment(
            "ai-guard/e2/channel-observation-input/v1",
            &Business {
                version: self.version,
                operation_id: &self.operation_id,
                claim_operation_id: &self.claim_operation_id,
                context_digest: &self.context_digest,
                claim: &self.claim,
                expected_phase_revision: self.expected_phase_revision,
                observation: &self.observation,
            },
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelCloseRequestV1 {
    pub version: u32,
    pub operation_id: IdV1,
    pub exchange_id: IdV1,
    pub claim_operation_id: IdV1,
    pub context_digest: DigestV1,
    pub claim: EventRefV1,
    pub expected_phase_revision: u64,
    pub outcome: CloseOutcomeV1,
    pub evidence: QuiescenceDescriptionV1,
}
impl ValidateV1 for ChannelCloseRequestV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        self.claim.validate()?;
        counter(self.expected_phase_revision, false)?;
        encode(self)?;
        Ok(())
    }
}
impl ChannelCloseRequestV1 {
    pub fn input_hash(&self) -> Result<DigestV1> {
        #[derive(Serialize)]
        struct Business<'a> {
            version: u32,
            operation_id: &'a IdV1,
            claim_operation_id: &'a IdV1,
            context_digest: &'a DigestV1,
            claim: &'a EventRefV1,
            expected_phase_revision: u64,
            outcome: CloseOutcomeV1,
            evidence: &'a QuiescenceDescriptionV1,
        }
        self.validate()?;
        commitment(
            "ai-guard/e2/channel-close-input/v1",
            &Business {
                version: self.version,
                operation_id: &self.operation_id,
                claim_operation_id: &self.claim_operation_id,
                context_digest: &self.context_digest,
                claim: &self.claim,
                expected_phase_revision: self.expected_phase_revision,
                outcome: self.outcome,
                evidence: &self.evidence,
            },
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelSlotV1 {
    Observation,
    Close,
}
impl ChannelSlotV1 {
    pub fn number(self) -> u8 {
        match self {
            Self::Observation => 1,
            Self::Close => 2,
        }
    }
    pub fn all() -> [Self; 2] {
        [Self::Observation, Self::Close]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelStateV1 {
    Claimed,
    Attached,
    Failed,
    Unknown,
    ClosedNoExec,
    ClosedObserved,
    ClosedUnknown,
}
impl ChannelStateV1 {
    pub fn closed(self) -> bool {
        matches!(
            self,
            Self::ClosedNoExec | Self::ClosedObserved | Self::ClosedUnknown
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelReceiptV1 {
    pub version: u32,
    pub operation_id: IdV1,
    pub input_hash: DigestV1,
    pub context_digest: DigestV1,
    pub event: EventRefV1,
    pub observed_at: UtcTimeV1,
    pub not_after: UtcTimeV1,
    pub granted_duration_ms: u64,
    pub binding: BindingFactsV1,
    pub phase_revision: u64,
    pub state: ChannelStateV1,
}
impl ValidateV1 for ChannelReceiptV1 {
    fn validate(&self) -> Result<()> {
        require(self.version == 1)?;
        self.event.validate()?;
        self.binding.validate()?;
        counter(self.phase_revision, false)?;
        require(
            self.observed_at <= self.not_after && self.granted_duration_ms <= CHANNEL_MAX_GRANT_MS,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelSnapshotV1 {
    pub claim_operation_id: IdV1,
    pub context_digest: DigestV1,
    pub binding: BindingFactsV1,
    pub phase_revision: u64,
    pub state: ChannelStateV1,
    pub latest_event: EventRefV1,
    pub claim: EventRefV1,
    pub observation: Option<EventRefV1>,
    pub remaining_slots: Vec<ChannelSlotV1>,
}
impl ValidateV1 for ChannelSnapshotV1 {
    fn validate(&self) -> Result<()> {
        self.binding.validate()?;
        self.latest_event.validate()?;
        self.claim.validate()?;
        counter(self.phase_revision, false)?;
        if let Some(reference) = &self.observation {
            reference.validate()?;
        }
        require(
            self.binding.binding_id == self.claim_operation_id
                && self.remaining_slots.len() <= 2
                && self.remaining_slots.windows(2).all(|p| p[0] < p[1]),
        )
    }
}

wire!(
    EgressBootstrapContextV1,
    ChannelClaimRequestV1,
    ChannelObservationRequestV1,
    ChannelCloseRequestV1
);
#[cfg(test)]
mod tests;
