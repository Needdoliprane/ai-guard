//! Owned broker proof shared by the batch and conversation execution profiles.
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
    OwnedExecutionChecked, OwnedExecutionErrorCodeV1 as ExecutionCode,
    conversation::ExecutionTarget,
};

/// Called only by the control transport gate for an exact execution target,
/// before capacity admission and body polling.
pub(in crate::api) async fn authenticate(
    state: &GatewayState,
    headers: &HeaderMap,
    target: ExecutionTarget,
) -> Result<OwnedBrokerExecutionIdentity, ExecutionCode> {
    let presented = present(state, headers).map_err(ExecutionCode::from_supervision)?;
    let shared = Arc::clone(&presented.state.io);
    let tenant = Arc::clone(&presented.tenant.io);
    let outcome = store_io::run(
        shared,
        Some(tenant),
        match target {
            ExecutionTarget::V1(_) => store_io::Lane::ControlAuth,
            ExecutionTarget::Conversation { .. } => store_io::Lane::ConversationAuth,
        },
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
        target: ExecutionTarget,
        permit: OwnedSemaphorePermit,
    ) -> OwnedBrokerExecutionWork {
        OwnedBrokerExecutionWork {
            identity: self.0,
            target,
            _permit: permit,
        }
    }
}

/// Private retained work, not a wire object: the proof, the target chosen by
/// the gate's exact classification and the tenant's execution permit.
pub(in crate::api) struct OwnedBrokerExecutionWork {
    /// Retained for the response lifetime with its accepted usage; a wired
    /// member uses it in its checked Store job.
    identity: OwnedBrokerSupervisionIdentity,
    target: ExecutionTarget,
    _permit: OwnedSemaphorePermit,
}

impl OwnedBrokerExecutionWork {
    /// Gateway state retained for the life of this accepted execution work.
    pub(in crate::api) fn state(&self) -> &GatewayState {
        &self.identity.state
    }

    /// Authenticated tenant identifier for this accepted execution work.
    pub(in crate::api) fn tenant_id(&self) -> &str {
        &self.identity.tenant.tenant_id
    }

    /// Request screening dictionary (gateway secrets + this broker's bearer).
    pub(in crate::api) fn redactor(&self) -> &Redactor {
        &self.identity.redactor
    }

    /// Configured worker quota policy of the authenticated tenant.
    pub(in crate::api) fn worker_quota(&self) -> &crate::control::QuotaPolicyV1 {
        &self.identity.tenant.worker_quota
    }

    /// Charge the tenant's control write quota before a fresh mutating step.
    pub(in crate::api) fn charge_write_quota(&self) -> Result<(), ExecutionCode> {
        self.identity
            .tenant
            .write_quota()
            .map_err(|_| ExecutionCode::ExecutionUnavailable)
    }

    /// Target chosen by the transport gate's exact route classification.
    pub(in crate::api) fn target(&self) -> ExecutionTarget {
        self.target
    }

    /// Whether a typed request carries neither this broker's bearer nor a
    /// gateway secret. Such a request is refused, never stored or masked:
    /// the Store dictionary covers the gateway secrets but not the bearer.
    pub(in crate::api) fn screens<T: Serialize>(&self, value: &T) -> bool {
        serde_json::to_value(value)
            .is_ok_and(|json| self.identity.redactor.value_unclipped(&json) == json)
    }

    /// One slot of the tenant's ingestion budget per submitted event, the
    /// same budget as every other ingestion, taken after pure validation and
    /// before any Store work. An exhausted budget is a temporary refusal.
    pub(in crate::api) fn charge_ingestion(&self, events: usize) -> Result<(), ExecutionCode> {
        self.identity
            .tenant
            .ingestion_quota_for(events)
            .map_err(|_| ExecutionCode::ExecutionUnavailable)
    }

    /// Runs one member in its blocking Store job, in the same discovery
    /// window and checked target transaction as the presence operations. The
    /// job owns `Arc<Self>`, so the permit and the accepted usage outlive an
    /// abandoned HTTP observer. Presence refusals are published under the
    /// execution envelope; after a possible commit they are withheld.
    pub(in crate::api) async fn run<T, F>(self: Arc<Self>, target: F) -> OwnedExecutionChecked<T>
    where
        T: Serialize + Send + 'static,
        F: FnMut(
                &Store,
                &HumanSourceAccess<'_>,
                &OwnedBrokerWindow<'_>,
                &OwnedRetainedSourceFacts,
                &BrokerIdentityV1,
            ) -> OwnedChecked<OwnedExecutionChecked<T>>
            + Send
            + 'static,
    {
        let mutating = self.target.mutating();
        self.run_mode(mutating, target).await
    }

    /// Runs a non-mutating phase of a multi-phase member (such as Phase 1
    /// replay lookup / decision request preparation) on the control lane
    /// without withholding refusals as if a mutation may have committed.
    pub(in crate::api) async fn run_read<T, F>(
        self: Arc<Self>,
        target: F,
    ) -> OwnedExecutionChecked<T>
    where
        T: Serialize + Send + 'static,
        F: FnMut(
                &Store,
                &HumanSourceAccess<'_>,
                &OwnedBrokerWindow<'_>,
                &OwnedRetainedSourceFacts,
                &BrokerIdentityV1,
            ) -> OwnedChecked<OwnedExecutionChecked<T>>
            + Send
            + 'static,
    {
        self.run_mode(false, target).await
    }

    async fn run_mode<T, F>(self: Arc<Self>, mutating: bool, target: F) -> OwnedExecutionChecked<T>
    where
        T: Serialize + Send + 'static,
        F: FnMut(
                &Store,
                &HumanSourceAccess<'_>,
                &OwnedBrokerWindow<'_>,
                &OwnedRetainedSourceFacts,
                &BrokerIdentityV1,
            ) -> OwnedChecked<OwnedExecutionChecked<T>>
            + Send
            + 'static,
    {
        let owned = Arc::clone(&self.identity.owned);
        let shared = Arc::clone(&self.identity.state.io);
        let tenant = Arc::clone(&self.identity.tenant.io);
        // The transport already holds this member's per-tenant permit.
        // Batch and conversation Store work both use the control lane, so
        // polling and execution writes preserve the human read budget.
        let outcome = store_io::run(
            shared,
            Some(tenant),
            store_io::Lane::Control,
            false,
            move || {
                // The Arc retains the permit and the accepted usage in this
                // actual job even if the response future is abandoned.
                Ok(self.identity.revalidated(mutating, target))
            },
        )
        .await;
        let value = match outcome {
            Ok(value) => value.map_err(ExecutionCode::from_supervision)?,
            // Capacity is refused before dispatch: nothing ran.
            Err((status, _)) if status == StatusCode::TOO_MANY_REQUESTS => {
                return Err(ExecutionCode::ExecutionUnavailable);
            }
            // A failed job may have committed a mutation: withhold it.
            Err(_) => return Err(ExecutionCode::ExecutionUnavailable.withheld(mutating)),
        };
        // Memory-only closing/admission check; no filesystem/SQLite on Tokio.
        owned
            .owned_health()
            .map_err(|code| ExecutionCode::from_supervision(code).withheld(mutating))?;
        value
    }
}
