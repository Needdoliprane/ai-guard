//! Owned broker-execution proof for the `broker_execution_owned_v1` profile.
//!
//! It is the presence proof of the parent module, unchanged: the bearer digest
//! resolves one candidate in the complete startup index, then the same bearer
//! authenticates a current broker binding of that tenant in its own retained
//! source, under a real read epoch and inside the discovery-generation window.
//! A worker, human, technical, runner or viewer credential never
//! authenticates here. Only the refusal envelope differs: presence codes are
//! published under the execution profile.
//!
//! The retained work owns the proof, the exact target classified by the gate
//! and the tenant's execution permit, so they outlive an abandoned HTTP
//! observer. Neither the proof nor the work is serializable, clonable or
//! constructible from a DTO. Each member revalidates the engaged broker
//! subject inside its own checked target transaction when it is wired.
use super::*;
use crate::broker_registry::owned_execution::{
    OwnedExecutionErrorCodeV1 as ExecutionCode, OwnedExecutionTargetV1,
};

/// Called only by the control transport gate for an exact execution target,
/// before capacity admission and body polling.
pub(in crate::api) async fn authenticate(
    state: &GatewayState,
    headers: &HeaderMap,
) -> Result<OwnedBrokerExecutionIdentity, ExecutionCode> {
    let presented = present(state, headers).map_err(ExecutionCode::from_supervision)?;
    let shared = Arc::clone(&presented.state.io);
    let tenant = Arc::clone(&presented.tenant.io);
    let outcome = store_io::run(
        shared,
        Some(tenant),
        store_io::Lane::Read,
        true,
        move || Ok(presented.verify()),
    )
    .await;
    match outcome {
        Ok(verified) => verified
            .map(OwnedBrokerExecutionIdentity)
            .map_err(ExecutionCode::from_supervision),
        // Admission refused or the blocking job failed: nothing was accepted
        // and no operation exists yet, so the same request may be retried.
        Err(_) => Err(ExecutionCode::ExecutionUnavailable),
    }
}

/// Authenticated owned broker proof, before the execution permit.
pub(in crate::api) struct OwnedBrokerExecutionIdentity(OwnedBrokerSupervisionIdentity);

impl OwnedBrokerExecutionIdentity {
    /// Tenant selected by the authenticated source, for its execution
    /// capacity only; it is never a permission and never a revalidation.
    pub(in crate::api) fn tenant(&self) -> &TenantState {
        self.0.tenant()
    }

    pub(in crate::api) fn accept(
        self,
        target: OwnedExecutionTargetV1,
        permit: OwnedSemaphorePermit,
    ) -> OwnedBrokerExecutionWork {
        OwnedBrokerExecutionWork {
            _identity: self.0,
            target,
            _permit: permit,
        }
    }
}

/// Private retained work, not a wire object: the proof, the target chosen by
/// the gate's exact classification and the tenant's execution permit.
pub(in crate::api) struct OwnedBrokerExecutionWork {
    /// Retained for the response lifetime with its accepted usage. A wired
    /// member uses it in its checked Store job; an unwired one only refuses.
    _identity: OwnedBrokerSupervisionIdentity,
    target: OwnedExecutionTargetV1,
    _permit: OwnedSemaphorePermit,
}

impl OwnedBrokerExecutionWork {
    /// Target chosen by the transport gate's exact route classification.
    pub(in crate::api) fn target(&self) -> OwnedExecutionTargetV1 {
        self.target
    }
}
