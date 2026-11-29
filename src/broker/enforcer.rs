//! Private stop-only helper of the broker binary. No start or deletion authority.
//!
//! Slots are deliberately retained: an ordinary transport return does not prove
//! that an earlier runtime start can no longer take effect (D5).

mod client;
mod diagnostics;
mod execution;
pub(crate) mod ledger;
mod legacy_named_stop;
mod legacy_named_stop_auth;
mod legacy_named_stop_ipc;
pub(in crate::broker) use legacy_named_stop::NamedImportArmBirthV1;
use legacy_named_stop::NamedImportVerificationProspectiveFactsV2;
pub(in crate::broker) use legacy_named_stop_ipc::deliver_named_import_stop_from_legacy_root;
mod native_stop_failure;
mod recovery;
pub(crate) mod retirement;
mod server;

#[cfg(test)]
mod auth_bootstrap_tests;

use crate::{
    control::{
        ArmReceiptV1, ArmSubjectV1, ArmV1, HelperPermissionV1, HelperPurposeV1, HostClockSampleV1,
        MutationReceiptV1, RuntimeKindV1, session_control::LegacyNamedImportClaimRequestV1,
    },
    runtime::{ContainerObservation, OwnedContainerSnapshot, RuntimeAuthority, RuntimeKind},
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use uuid::Uuid;

pub(in crate::broker) use client::LegacyNamedImportPrepared;
#[cfg(test)]
pub(in crate::broker) use client::connect_named_legacy_fixture;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) use client::released_connect_fixture;
pub use client::{EnforcedSlot, EnforcerClient};
pub(crate) use client::{EnforcerFullClientV3, FreshEnforcerOwner, ProspectiveArmExchange};
#[allow(
    unused_imports,
    reason = "the named Legacy service caller is composed separately"
)]
pub(crate) use client::{
    LegacyNamedProspectiveBind, LegacyNamedProspectiveBindAck, LegacyNamedProspectiveFailure,
};
pub(crate) use diagnostics::EnforcerStageFailure;
pub(crate) use execution::ExecutionEnforcerV1;
pub(crate) use recovery::RestoreLiveness;
pub use recovery::{
    EnforcerStopClient, EnforcerStopClientV3, EnforcerStopStatusV2, EnforcerStopStatusV3,
    StopPhaseV1, StopSlotV1, run_internal_recovery_enforcer,
    run_internal_recovery_enforcer_with_budget,
};
pub use retirement::{
    run_internal_full3_existing, run_internal_full3_existing_with_budget, run_internal_full3_fresh,
    run_internal_full3_fresh_with_budget,
};
#[cfg(test)]
pub(crate) use server::test_support::LegacyIpcFixture;
pub use server::{
    run_internal_enforcer, run_internal_enforcer_with_budget, run_internal_legacy_fresh,
};

const MAX_SLOTS: u32 = 1024;
const MAX_FRAME: u32 = 512 * 1024;
const MAX_SLOT_QUERY: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(45);
const HEALTH_WINDOW: Duration = Duration::from_millis(750);
const POLL: Duration = Duration::from_millis(100);

pub type EnforcerResult<T> = Result<T, EnforcerError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcerError {
    InvalidInput,
    UnsafeFilesystem,
    Unauthorized,
    Unavailable,
    Conflict,
    Capacity,
    NotReady,
    AlreadyPrepared,
    Unhealthy,
    NotIdle,
}
impl<'de> Deserialize<'de> for EnforcerError {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Wire {
            InvalidInput,
            UnsafeFilesystem,
            Unauthorized,
            Unavailable,
            Conflict,
            Capacity,
            NotReady,
            AlreadyPrepared,
            Unhealthy,
            NotIdle,
        }
        Ok(
            match Wire::deserialize(decoder)
                .map_err(|_| D::Error::custom("invalid private enforcer code"))?
            {
                Wire::InvalidInput => Self::InvalidInput,
                Wire::UnsafeFilesystem => Self::UnsafeFilesystem,
                Wire::Unauthorized => Self::Unauthorized,
                Wire::Unavailable => Self::Unavailable,
                Wire::Conflict => Self::Conflict,
                Wire::Capacity => Self::Capacity,
                Wire::NotReady => Self::NotReady,
                Wire::AlreadyPrepared => Self::AlreadyPrepared,
                Wire::Unhealthy => Self::Unhealthy,
                Wire::NotIdle => Self::NotIdle,
            },
        )
    }
}
impl fmt::Display for EnforcerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid private enforcer request",
            Self::UnsafeFilesystem => "private enforcer filesystem validation failed",
            Self::Unauthorized => "private enforcer authentication failed",
            Self::Unavailable => "private enforcer is unavailable",
            Self::Conflict => "private enforcer registration conflicts with retained state",
            Self::Capacity => "private enforcer slot capacity is exhausted",
            Self::NotReady => "private enforcer stop actor is not ready; no start permitted",
            Self::AlreadyPrepared => "private enforcer start permit has already been consumed",
            Self::Unhealthy => "private enforcer progress or clock is no longer trusted",
            Self::NotIdle => "private enforcer retains armed targets; shutdown refused",
        })
    }
}
impl std::error::Error for EnforcerError {}
impl From<super::local_ipc::IpcError> for EnforcerError {
    fn from(error: super::local_ipc::IpcError) -> Self {
        use super::local_ipc::IpcError;
        match error {
            IpcError::Unauthorized => Self::Unauthorized,
            IpcError::UnsafeFilesystem | IpcError::PathTooLong => Self::UnsafeFilesystem,
            IpcError::Conflict => Self::Conflict,
            IpcError::LimitExceeded => Self::Capacity,
            IpcError::InvalidInput | IpcError::TooLarge => Self::InvalidInput,
            IpcError::Timeout | IpcError::Unavailable => Self::Unavailable,
        }
    }
}

/// Closed static refusal site of one Legacy fresh reservation attempt. It is
/// chosen on the branch that refuses and travels only on that attempt's
/// negotiated response; it grants nothing and names no runtime observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LegacyReservationMotifV1 {
    ClockRejectedBeforeAllocation,
    ClockRejectedBeforeAck,
    InstallDeadlineElapsed,
    StopReservedBeforeAck,
}

/// Closed refusal of one Legacy fresh reservation attempt. The motif is absent
/// when the peer did not negotiate motif support on this authenticated
/// connection, or when the response was lost, unknown or incomplete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct LegacyReservationRefusalV1 {
    code: EnforcerError,
    /// Closed refusal site, read directly by the diagnostic consumer; absent
    /// means unknown, never a guessed site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) motif: Option<LegacyReservationMotifV1>,
}
impl LegacyReservationRefusalV1 {
    pub(crate) fn with_motif(code: EnforcerError, motif: LegacyReservationMotifV1) -> Self {
        Self {
            code,
            motif: Some(motif),
        }
    }
    pub(crate) fn code(&self) -> EnforcerError {
        self.code
    }
}
impl From<EnforcerError> for LegacyReservationRefusalV1 {
    fn from(code: EnforcerError) -> Self {
        Self { code, motif: None }
    }
}

/// In-memory invalidation precedes any awaited durable cancellation. A new
/// explicit post-cancel export can use the new generation; old guards cannot.
#[derive(Clone, Default)]
pub struct CancelGeneration(Arc<Generation>);
#[derive(Default)]
struct Generation {
    value: AtomicU64,
    gate: Mutex<()>,
}
impl fmt::Debug for CancelGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CancelGeneration(<private>)")
    }
}
impl CancelGeneration {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn current(&self) -> u64 {
        self.0.value.load(Ordering::SeqCst)
    }
    /// Order a synchronous submission with generation invalidation.
    /// The caller must keep all preparation and collection outside the gate.
    pub(crate) fn with_current_generation<T>(
        &self,
        expected: u64,
        submit: impl FnOnce() -> T,
    ) -> EnforcerResult<T> {
        let _gate = self.0.gate.lock().map_err(|_| EnforcerError::Unhealthy)?;
        if expected == u64::MAX || self.current() != expected {
            return Err(EnforcerError::NotReady);
        }
        Ok(submit())
    }

    /// Retain an observed recovery generation without granting a new start.
    /// The same gate orders this monotone seed, cancellation and final guards.
    pub fn advance_to(&self, observed: u64) -> u64 {
        let Ok(_guard) = self.0.gate.lock() else {
            self.0.value.store(u64::MAX, Ordering::SeqCst);
            return u64::MAX;
        };
        let next = self.current().max(observed);
        self.0.value.store(next, Ordering::SeqCst);
        next
    }
    pub fn invalidate(&self) -> u64 {
        let Ok(_guard) = self.0.gate.lock() else {
            self.0.value.store(u64::MAX, Ordering::SeqCst);
            return u64::MAX;
        };
        let next = self.current().saturating_add(1);
        self.0.value.store(next, Ordering::SeqCst);
        next
    }
}

#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationV1 {
    control_origin_hash: String,
    tenant_id: String,
    arm: ArmV1,
    receipt: ArmReceiptV1,
    authority: RuntimeAuthority,
    owned: OwnedContainerSnapshot,
}
fn deserialize_owned<'de, D: Deserializer<'de>>(
    decoder: D,
) -> Result<OwnedContainerSnapshot, D::Error> {
    // Register is internally tagged, so its content has already been buffered.
    // Install the guard directly around the legacy snapshot/observation structs.
    let mut ignored = false;
    let value = serde_ignored::deserialize(decoder, |_| ignored = true)
        .map_err(|_| D::Error::custom("invalid private enforcer snapshot"))?;
    if ignored {
        return Err(D::Error::custom("invalid private enforcer snapshot"));
    }
    Ok(value)
}
impl<'de> Deserialize<'de> for RegistrationV1 {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            control_origin_hash: String,
            tenant_id: String,
            arm: ArmV1,
            receipt: ArmReceiptV1,
            authority: RuntimeAuthority,
            #[serde(deserialize_with = "deserialize_owned")]
            owned: OwnedContainerSnapshot,
        }
        let mut ignored = false;
        let wire: Wire = serde_ignored::deserialize(decoder, |_| ignored = true)
            .map_err(|_| D::Error::custom("invalid private enforcer registration"))?;
        if ignored {
            return Err(D::Error::custom("invalid private enforcer registration"));
        }
        Self::new(
            wire.control_origin_hash,
            wire.tenant_id,
            wire.arm,
            wire.receipt,
            wire.authority,
            wire.owned,
        )
        .map_err(|_| D::Error::custom("invalid private enforcer registration"))
    }
}
impl fmt::Debug for RegistrationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationV1(<private stop target>)")
    }
}
impl RegistrationV1 {
    pub fn new(
        control_origin_hash: String,
        tenant_id: String,
        arm: ArmV1,
        receipt: ArmReceiptV1,
        authority: RuntimeAuthority,
        owned: OwnedContainerSnapshot,
    ) -> EnforcerResult<Self> {
        let value = Self {
            control_origin_hash,
            tenant_id,
            arm,
            receipt,
            authority,
            owned,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> EnforcerResult<()> {
        let _validated_target = self.prospective()?;
        self.receipt
            .validate_for_arm(&self.arm)
            .map_err(|_| EnforcerError::InvalidInput)
    }

    pub(crate) fn prospective(&self) -> EnforcerResult<ProspectiveRegistrationV1> {
        ProspectiveRegistrationV1::new(
            self.control_origin_hash.clone(),
            self.tenant_id.clone(),
            self.arm.clone(),
            self.authority.clone(),
            self.owned.clone(),
        )
    }

    pub(crate) fn arm(&self) -> &ArmV1 {
        &self.arm
    }
    pub(crate) fn arm_id(&self) -> &str {
        &self.arm.operation_id
    }
    pub(crate) fn receipt(&self) -> &ArmReceiptV1 {
        &self.receipt
    }
    pub(crate) fn control_origin_hash(&self) -> &str {
        &self.control_origin_hash
    }
    pub(crate) fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub(crate) fn matches_spawn_target(
        &self,
        authority: &RuntimeAuthority,
        created: &OwnedContainerSnapshot,
    ) -> bool {
        let registered = &self.owned.handle;
        let target = &created.handle;
        authority == &self.authority
            && target.id() == registered.id()
            && target.name() == registered.name()
            && target.session_id() == registered.session_id()
            && target.operation_id() == registered.operation_id()
            && target.authority_fingerprint() == registered.authority_fingerprint()
            && target.fingerprint_version() == registered.fingerprint_version()
            && created
                .observation
                .validate_identity_allocation(&self.owned.observation)
                .is_ok()
    }
    pub(crate) fn digest(&self) -> EnforcerResult<String> {
        self.validate()?;
        // Full private binding, including invocation, not authority.fingerprint
        // alone. Serialization traverses structs and ordered invocation maps.
        let bytes = serde_json::to_vec(self).map_err(|_| EnforcerError::InvalidInput)?;
        if bytes.len() > 256 * 1024 {
            return Err(EnforcerError::InvalidInput);
        }
        let mut digest = Sha256::new();
        digest.update(b"ai-guard:enforcer-registration:v1\0");
        digest.update(bytes);
        Ok(hex::encode(digest.finalize()))
    }
}

/// Exact immutable STOP target reserved before an Arm exchange. This is data;
/// only the authenticated native factory can install an owner from it. It has
/// no receipt, no Original grant and no start permission.
#[derive(Clone, Serialize)]
pub(crate) struct ProspectiveRegistrationV1 {
    control_origin_hash: String,
    tenant_id: String,
    arm: ArmV1,
    authority: RuntimeAuthority,
    owned: OwnedContainerSnapshot,
}
impl<'de> Deserialize<'de> for ProspectiveRegistrationV1 {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            control_origin_hash: String,
            tenant_id: String,
            arm: ArmV1,
            authority: RuntimeAuthority,
            #[serde(deserialize_with = "deserialize_owned")]
            owned: OwnedContainerSnapshot,
        }
        let mut ignored = false;
        let wire: Wire = serde_ignored::deserialize(decoder, |_| ignored = true)
            .map_err(|_| D::Error::custom("invalid private prospective target"))?;
        if ignored {
            return Err(D::Error::custom("invalid private prospective target"));
        }
        Self::new(
            wire.control_origin_hash,
            wire.tenant_id,
            wire.arm,
            wire.authority,
            wire.owned,
        )
        .map_err(|_| D::Error::custom("invalid private prospective target"))
    }
}
impl fmt::Debug for ProspectiveRegistrationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProspectiveRegistrationV1(<private stop target>)")
    }
}
impl ProspectiveRegistrationV1 {
    pub(crate) fn new(
        control_origin_hash: String,
        tenant_id: String,
        arm: ArmV1,
        authority: RuntimeAuthority,
        owned: OwnedContainerSnapshot,
    ) -> EnforcerResult<Self> {
        let value = Self {
            control_origin_hash,
            tenant_id,
            arm,
            authority,
            owned,
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn validate(&self) -> EnforcerResult<()> {
        let invalid = || EnforcerError::InvalidInput;
        self.authority
            .validate_docker_launch_profile()
            .map_err(|_| invalid())?;
        if self
            .authority
            .docker_launch_profile
            .as_ref()
            .is_some_and(|profile| profile.intent_hash != self.arm.intent_hash)
        {
            return Err(invalid());
        }
        self.arm.validate().map_err(|_| invalid())?;
        crate::tenancy::validate_tenant_id(&self.tenant_id).map_err(|_| invalid())?;
        let inspection = &self.arm.inspection;
        let handle = &self.owned.handle;
        let observation = &self.owned.observation;
        let runtime_kind = match self.authority.kind {
            RuntimeKind::Docker => RuntimeKindV1::Docker,
            RuntimeKind::Podman => RuntimeKindV1::Podman,
        };
        let cpu = observation.allocation.cpu.as_ref().ok_or_else(invalid)?;
        if !hex_hash(&self.control_origin_hash)
            || self.authority.authority_id.to_string() != inspection.authority_id
            || runtime_kind != inspection.runtime_kind
            || self.authority.invocation.is_none()
            || self.authority.fingerprint() != self.arm.authority_binding_hash
            || handle.authority_fingerprint() != self.arm.authority_binding_hash
            || handle.session_id().is_nil()
            || handle.operation_id().is_nil()
            || !hex_hash(handle.id())
            || handle.id() != inspection.container_id
            || handle.name() != inspection.stable_name
            || observation.id.as_deref() != Some(handle.id())
            || observation.name != inspection.stable_name
            || observation.image_id.as_deref() != Some(inspection.image_id.as_str())
            || observation.configuration_fingerprint.as_deref()
                != Some(self.arm.configuration_fingerprint.as_str())
            || observation.configuration_fingerprint_version.unwrap_or(1)
                != self.arm.configuration_fingerprint_version
            || handle.fingerprint_version() != self.arm.configuration_fingerprint_version
            || cpu.period == 0
            || u128::from(cpu.quota) * 1000
                != u128::from(inspection.cpu_millis) * u128::from(cpu.period)
            || observation.allocation.memory_bytes != Some(inspection.memory_bytes)
            || !observation
                .allocation
                .pids_limit
                .is_some_and(|value| u32::try_from(value).ok() == Some(inspection.pids_limit))
        {
            return Err(invalid());
        }
        if let crate::control::ArmSubjectV1::Helper { helper_id, .. } = &self.arm.subject
            && handle.operation_id().to_string() != *helper_id
        {
            return Err(invalid());
        }
        observation
            .validate_identity_allocation(observation)
            .map_err(|_| invalid())?;
        Ok(())
    }

    // Closed enforcer snapshot accessor; production wiring pending.
    #[allow(dead_code)]
    pub(crate) fn arm(&self) -> &ArmV1 {
        &self.arm
    }
    pub(crate) fn arm_id(&self) -> &str {
        &self.arm.operation_id
    }
    // Closed enforcer snapshot accessor; production wiring pending.
    #[allow(dead_code)]
    pub(crate) fn authority(&self) -> &RuntimeAuthority {
        &self.authority
    }
    // Closed enforcer snapshot accessor; production wiring pending.
    #[allow(dead_code)]
    pub(crate) fn owned(&self) -> &OwnedContainerSnapshot {
        &self.owned
    }
    // Closed enforcer snapshot accessor; production wiring pending.
    #[allow(dead_code)]
    pub(crate) fn control_origin_hash(&self) -> &str {
        &self.control_origin_hash
    }
    // Closed enforcer snapshot accessor; production wiring pending.
    #[allow(dead_code)]
    pub(crate) fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub(crate) fn matches_registration(&self, registration: &RegistrationV1) -> EnforcerResult<()> {
        registration.validate()?;
        if self.digest()? != registration.prospective()?.digest()? {
            return Err(EnforcerError::Conflict);
        }
        Ok(())
    }
    pub(crate) fn digest(&self) -> EnforcerResult<String> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| EnforcerError::InvalidInput)?;
        if bytes.len() > 256 * 1024 {
            return Err(EnforcerError::InvalidInput);
        }
        let mut digest = Sha256::new();
        digest.update(b"ai-guard:enforcer-prospective:v1\0");
        digest.update(bytes);
        Ok(hex::encode(digest.finalize()))
    }
}

#[cfg(test)]
pub(in crate::broker) fn check_verification_prospective_facts_for_test(
    recorded: Box<crate::broker::writer::RecordedLegacyNamedImportVerificationArm>,
    target: ProspectiveRegistrationV1,
    expected_scope: &crate::broker::journal::JournalScopeV1,
    request: &crate::control::session_control::LegacyNamedImportVerificationArmRequestV2,
    other_scope: &crate::broker::journal::JournalScopeV1,
    other_target: &ProspectiveRegistrationV1,
) -> anyhow::Result<(CancelGeneration, u64)> {
    use crate::broker::journal::canonical;
    use legacy_named_stop::{
        NamedImportVerificationArmBirthV2, NamedImportVerificationProspectiveFactsV2,
    };

    let expected_head = recorded.job().head().clone();
    let expected_operation = recorded.job().operation_id();
    let expected_create_hash = recorded
        .job()
        .broker_checkpoint_v2()
        .and_then(|checkpoint| checkpoint.supervision().legacy_named_admission())
        .and_then(|named| named.import_verification_create())
        .ok_or_else(|| anyhow::anyhow!("verification Create prefix missing"))?
        .facts_hash()?;
    let (facts, target, generation) =
        NamedImportVerificationArmBirthV2::from_recorded(recorded, target)?
            .into_prospective_facts()?;
    let bytes = canonical(&facts)?;
    let decoded: NamedImportVerificationProspectiveFactsV2 = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        canonical(&decoded)? == bytes,
        "verification facts changed on decode"
    );
    let payload = serde_json::to_value(&decoded)?;
    anyhow::ensure!(
        payload["operation_id"] == serde_json::to_value(expected_operation)?
            && payload["arm_pending_head"] == serde_json::to_value(expected_head)?
            && payload["create_facts_hash"] == serde_json::to_value(expected_create_hash)?
            && payload["request"] == serde_json::to_value(request)?,
        "verification facts changed confirmed journal data"
    );
    decoded.validate_target(expected_scope, &target)?;
    anyhow::ensure!(
        matches!(
            decoded.validate_target(other_scope, &target),
            Err(EnforcerError::Conflict)
        ),
        "verification facts accepted a different scope"
    );
    anyhow::ensure!(
        matches!(
            decoded.validate_target(expected_scope, other_target),
            Err(EnforcerError::Conflict)
        ),
        "verification facts accepted a different Created snapshot"
    );
    Ok(generation)
}

/// Acknowledgement from a real native prospective owner, bound to its epoch,
/// admission generation and exact pending Arm. Serialized bytes never create
/// an Original grant; the server checks its retained owner on every use.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProspectiveReservationV1 {
    #[serde(deserialize_with = "crate::broker::retirement::strict_uuid")]
    epoch: Uuid,
    admission_generation: u64,
    cancel_generation: u64,
    #[serde(deserialize_with = "crate::broker::retirement::strict_uuid")]
    reservation_nonce: Uuid,
    arm_id: String,
    prospective_hash: String,
}
impl ProspectiveReservationV1 {
    pub(crate) fn validate_for(
        &self,
        prospective: &ProspectiveRegistrationV1,
        epoch: Uuid,
        cancel_generation: u64,
    ) -> EnforcerResult<()> {
        if self.epoch.is_nil()
            || self.epoch != epoch
            || self.reservation_nonce.is_nil()
            || self.admission_generation == u64::MAX
            || self.cancel_generation == u64::MAX
            || self.cancel_generation != cancel_generation
            || !hex_hash(&self.prospective_hash)
            || self.arm_id != prospective.arm_id()
            || self.prospective_hash != prospective.digest()?
        {
            return Err(EnforcerError::Conflict);
        }
        Ok(())
    }
}

/// Authenticated native observations, separate from the closed V1 status.
/// The launch nonce correlates one actual private child spawn; DATA alone
/// cannot reconstruct the launcher's process-local Fresh startup receipt.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LegacyProspectiveCapabilitiesV1 {
    version: u32,
    #[serde(deserialize_with = "crate::broker::retirement::strict_uuid")]
    epoch: Uuid,
    max_slots: u32,
    max_recovery_stop_owners: u32,
    #[serde(deserialize_with = "deserialize_legacy_optional")]
    recovery_generation: Option<u64>,
    #[serde(deserialize_with = "deserialize_legacy_optional_uuid")]
    fresh_launch_nonce: Option<Uuid>,
    known_stop_slots: u32,
    #[serde(deserialize_with = "deserialize_legacy_optional")]
    owned_active: Option<u32>,
    recovery_incomplete: bool,
}
impl LegacyProspectiveCapabilitiesV1 {
    fn validate(&self, epoch: Uuid, slots: u32, recovery: u32) -> EnforcerResult<()> {
        if self.version != 1
            || self.epoch != epoch
            || self.epoch.is_nil()
            || self.max_slots != slots
            || !(1..=MAX_SLOTS).contains(&slots)
            || self.max_recovery_stop_owners != recovery
            || recovery > MAX_SLOTS
            || self
                .recovery_generation
                .is_some_and(|value| value == 0 || value == u64::MAX)
            || self.fresh_launch_nonce.is_some_and(|nonce| nonce.is_nil())
            || self.known_stop_slots > slots + recovery.saturating_sub(1)
            || self
                .owned_active
                .is_some_and(|owned| owned > self.known_stop_slots)
        {
            return Err(EnforcerError::Unauthorized);
        }
        Ok(())
    }
}
fn deserialize_legacy_optional<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}
fn deserialize_legacy_optional_uuid<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Uuid>, D::Error> {
    let value = Option::<String>::deserialize(d)?;
    value
        .map(|raw| {
            let parsed = Uuid::parse_str(&raw).map_err(D::Error::custom)?;
            if parsed.is_nil() || parsed.hyphenated().to_string() != raw {
                return Err(D::Error::custom("invalid native nonce"));
            }
            Ok(parsed)
        })
        .transpose()
}

fn hex_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcerStatusV1 {
    epoch: Uuid,
    slot_count: usize,
    max_slots: u32,
    progress: u64,
    healthy: bool,
}
impl EnforcerStatusV1 {
    pub fn epoch(&self) -> Uuid {
        self.epoch
    }
    pub fn slot_count(&self) -> usize {
        self.slot_count
    }
    pub fn healthy(&self) -> bool {
        self.healthy
    }
    pub fn progress(&self) -> u64 {
        self.progress
    }
    pub fn max_slots(&self) -> u32 {
        self.max_slots
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotPhaseV1 {
    Initializing,
    Ready,
    Stopping,
    Quarantined,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcerSlotStatusV1 {
    arm_id: String,
    registration_hash: String,
    phase: SlotPhaseV1,
    prepared_once: bool,
    generation: u64,
    clock: Option<HostClockSampleV1>,
    #[serde(deserialize_with = "deserialize_observation")]
    observation: Option<ContainerObservation>,
    stop_failures: u64,
}
fn deserialize_observation<'de, D: Deserializer<'de>>(
    decoder: D,
) -> Result<Option<ContainerObservation>, D::Error> {
    // Responses buffer their tagged content too. Close the historical runtime
    // observation exactly here, including process/allocation nested fields.
    let mut ignored = false;
    let value = serde_ignored::deserialize(decoder, |_| ignored = true)
        .map_err(|_| D::Error::custom("invalid private enforcer observation"))?;
    if ignored {
        return Err(D::Error::custom("invalid private enforcer observation"));
    }
    Ok(value)
}
impl fmt::Debug for EnforcerSlotStatusV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnforcerSlotStatusV1(<private stop state>)")
    }
}
impl EnforcerSlotStatusV1 {
    pub fn arm_id(&self) -> &str {
        &self.arm_id
    }
    pub fn phase(&self) -> SlotPhaseV1 {
        self.phase
    }
    pub fn prepared_once(&self) -> bool {
        self.prepared_once
    }
    pub fn observation(&self) -> Option<&ContainerObservation> {
        self.observation.as_ref()
    }
    pub fn stop_failures(&self) -> u64 {
        self.stop_failures
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    epoch: Uuid,
    nonce: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authentication {
    proof: String,
}

/// An immutable distinction at the guardian, independent of the current IPC
/// connection. Named custody is held by the client that issued the first
/// reservation and is never returned by a discovery or recovery request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LegacyProspectiveRailV1 {
    Historical,
    Named(Uuid),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedImportPrepareV1 {
    reservation: ProspectiveReservationV1,
    registration_hash: String,
    generation: u64,
    custody_nonce: Uuid,
    original_exchange_nonce: Uuid,
    claim: LegacyNamedImportClaimRequestV1,
    receipt: MutationReceiptV1,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedVerificationProspectiveCheckV2 {
    import_reservation: ProspectiveReservationV1,
    #[serde(deserialize_with = "crate::broker::retirement::strict_uuid")]
    import_custody_nonce: Uuid,
    generation: u64,
    facts: NamedImportVerificationProspectiveFactsV2,
    prospective: ProspectiveRegistrationV1,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    ProspectiveCapabilities {},
    /// Preamble of one authenticated connection, before its single reservation
    /// write. Historical peers reject this unknown kind and close the
    /// connection without a response; nothing is reserved by negotiating.
    NegotiateReservationMotif {},
    ReserveProspective {
        prospective: Box<ProspectiveRegistrationV1>,
        generation: u64,
        replay_only: bool,
    },
    ReserveNamedProspective {
        prospective: Box<ProspectiveRegistrationV1>,
        generation: u64,
        custody_nonce: Uuid,
        birth: Box<NamedImportArmBirthV1>,
    },
    CheckNamedVerificationProspective {
        request: Box<NamedVerificationProspectiveCheckV2>,
    },
    BeginProspectiveArmExchange {
        reservation: ProspectiveReservationV1,
        generation: u64,
    },
    BeginNamedProspectiveArmExchange {
        reservation: ProspectiveReservationV1,
        generation: u64,
        custody_nonce: Uuid,
    },
    BindProspective {
        reservation: ProspectiveReservationV1,
        registration: Box<RegistrationV1>,
        generation: u64,
        observe_only: bool,
        #[serde(deserialize_with = "deserialize_legacy_optional_uuid")]
        original_exchange_nonce: Option<Uuid>,
    },
    BindNamedProspective {
        reservation: ProspectiveReservationV1,
        registration: Box<RegistrationV1>,
        generation: u64,
        original_exchange_nonce: Uuid,
        custody_nonce: Uuid,
    },
    PrepareNamedImport {
        request: Box<NamedImportPrepareV1>,
    },
    CancelProspective {
        reservation: ProspectiveReservationV1,
        generation: u64,
    },
    BeginRecovery {},
    Status {},
    Watch {},
    Slots {
        arm_ids: Vec<String>,
    },
    Register {
        registration: Box<RegistrationV1>,
        generation: u64,
        observe_only: bool,
    },
    Prepare {
        arm_id: String,
        registration_hash: String,
        generation: u64,
    },
    Cancel {
        arm_id: String,
        registration_hash: String,
        generation: u64,
    },
    ShutdownIfIdle {},
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Response {
    ProspectiveCapabilities {
        value: LegacyProspectiveCapabilitiesV1,
    },
    /// Only ever written as the preamble reply of a connection that asked for
    /// motif support; the epoch binds the negotiation to this incarnation.
    ReservationMotifSupported {
        epoch: Uuid,
    },
    ProspectiveReserved {
        reservation: ProspectiveReservationV1,
    },
    NamedVerificationProspectiveChecked {
        #[serde(deserialize_with = "crate::broker::retirement::strict_uuid")]
        epoch: Uuid,
        generation: u64,
    },
    /// Refusal of the reservation written on this same negotiated connection.
    /// Unnegotiated historical queries keep receiving `Error { code }` exactly.
    ProspectiveRefused {
        code: EnforcerError,
        motif: LegacyReservationMotifV1,
    },
    ProspectiveArmExchange {
        #[serde(deserialize_with = "deserialize_legacy_optional_uuid")]
        original_exchange_nonce: Option<Uuid>,
    },
    RecoveryBegun {
        generation: u64,
    },
    Status {
        value: EnforcerStatusV1,
    },
    Slots {
        values: Vec<EnforcerSlotStatusV1>,
    },
    Registered {
        value: Box<EnforcerSlotStatusV1>,
        replayed: bool,
    },
    Prepared {
        value: Box<EnforcerSlotStatusV1>,
    },
    Acknowledged {},
    Error {
        code: EnforcerError,
    },
}
impl LegacyReservationRefusalV1 {
    /// A motif reaches the wire only on the connection that negotiated support
    /// before this attempt; every other refusal keeps the historical frame.
    fn into_response(self, motif_negotiated: bool) -> Response {
        match (motif_negotiated, self.motif) {
            (true, Some(motif)) => Response::ProspectiveRefused {
                code: self.code,
                motif,
            },
            _ => Response::Error { code: self.code },
        }
    }
}

fn proof(capability: &[u8; 32], challenge: &Challenge) -> String {
    let mut digest = Sha256::new();
    digest.update(b"ai-guard:enforcer-auth:v1\0");
    digest.update(capability);
    digest.update(challenge.epoch.as_bytes());
    digest.update(challenge.nonce.as_bytes());
    hex::encode(digest.finalize())
}

fn capability(root: &crate::control_fs::Directory, create: bool) -> EnforcerResult<[u8; 32]> {
    use std::io::Read;
    let map_error = |_| EnforcerError::UnsafeFilesystem;
    let retained = match root.persistent_read("auth", 32, &[]).map_err(map_error)? {
        Some(file) => file,
        None if create => {
            let mut bytes = [0; 32];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut bytes))
                .map_err(|_| EnforcerError::Unavailable)?;
            match root.persistent_create("auth", &bytes) {
                Ok(file) => {
                    file.persistent_sync().map_err(map_error)?;
                    root.sync().map_err(map_error)?;
                    file
                }
                Err(_) => root
                    .persistent_read("auth", 32, &[])
                    .map_err(map_error)?
                    .ok_or(EnforcerError::UnsafeFilesystem)?,
            }
        }
        None => return Err(EnforcerError::Unauthorized),
    };
    retained.persistent_revalidate().map_err(map_error)?;
    retained
        .bytes()
        .try_into()
        .map_err(|_| EnforcerError::UnsafeFilesystem)
}
