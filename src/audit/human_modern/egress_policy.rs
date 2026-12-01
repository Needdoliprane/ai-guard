//! Nominative owned egress policy metadata inspection: one actual owned
//! checked transaction (Store15 or Store16), no mutation effect.
use super::*;
use crate::control::egress_policy::{EgressPolicyInspectionRequestV1, EgressPolicyInspectionV1};

impl Store {
    pub(crate) fn modern_egress_policy_inspection(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        expected_generation: HumanDiscoveryGeneration,
        request: &EgressPolicyInspectionRequestV1,
    ) -> anyhow::Result<EgressPolicyInspectionV1> {
        let HumanSourceAccess::Read { .. } = access else {
            return Err(egress::EgressStoreFailure::Permission.into());
        };
        self.with_modern_read(access, |tx| {
            tx.require_business_access()?;
            egress::require_inspection_format(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, self.tenant_id())?;
            if current.mode() != ContextModeV1::Administration
                || !(current.has_capability(HumanCapabilityV1::ApproveEgress)
                    || current.has_capability(HumanCapabilityV1::ReadTenantMetadata))
            {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }
            if discovery_generation(tx)? != expected_generation {
                return Err(egress::EgressStoreFailure::DiscoveryStale.into());
            }
            let clock = workload::capture_control_time(tx)?;
            let observation =
                self.egress_policy_inspection_checked(tx, &current, request, &clock)?;
            // These checks precede the true commit in with_modern_read. They
            // never grant mutation authority or advance a durable clock floor.
            let rechecked = identity::revalidate_scope_checked(tx, scope, self.tenant_id())?;
            if rechecked.mode() != ContextModeV1::Administration
                || !(rechecked.has_capability(HumanCapabilityV1::ApproveEgress)
                    || rechecked.has_capability(HumanCapabilityV1::ReadTenantMetadata))
            {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }
            access.check(StoreOperationClass::Business)?;
            egress::require_inspection_format(tx)?;
            if discovery_generation(tx)? != expected_generation {
                return Err(egress::EgressStoreFailure::DiscoveryStale.into());
            }
            let value = serde_json::to_value(&observation)?;
            anyhow::ensure!(
                self.redactor.value(&value) == value,
                "inspection metadata is redacted"
            );
            workload::validate_fresh_control_time(tx, &clock)?;
            tx.require_business_access()?;
            Ok(observation)
        })
    }
}
