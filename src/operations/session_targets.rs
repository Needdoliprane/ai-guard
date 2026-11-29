//! Offline provisioning of native session launch targets (decision D2 of
//! 29 November 2026). The operator stops every consumer of the owned union and
//! opens it exactly like the gateway; one write epoch of the selected tenant
//! source then publishes the exact catalogue command through the Store entry,
//! with its mandatory audit event. An exact replay returns the committed
//! receipt; divergent content under the same operation is a conflict. No HTTP
//! route writes the catalogue.
use crate::{
    control::session_control::{ProvisionSessionLaunchTargetV1, SessionPrepareReceiptV1},
    human_authority::{HumanSourceKindV1, startup::HumanOwnedStartupBundle},
};
use anyhow::{Context, Result};

/// Bound of the private target file read by the maintenance command.
pub const MAX_SESSION_TARGET_FILE_BYTES: u64 = 65_536;

/// Publish one version 2 target, carrying its native execution content, in
/// the tenant source named by the target. The bundle is the retained owned
/// union of a stopped control; dropping it closes the union.
pub fn provision_native_session_target(
    bundle: HumanOwnedStartupBundle,
    command: &ProvisionSessionLaunchTargetV1,
) -> Result<SessionPrepareReceiptV1> {
    let source_id = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| {
            source.kind == HumanSourceKindV1::TenantStore
                && source.tenant_id.as_deref() == Some(command.target.tenant_id.as_str())
        })
        .context("the target tenant is absent from the owned union")?
        .source_id;
    let token = bundle.owner.source_token(source_id)?;
    let store = bundle
        .stores
        .get(&source_id)
        .context("the target tenant Store is not retained")?;
    let epoch = bundle.owner.try_write_epoch()?;
    // The Store enforces the native rules: version 2 with its execution
    // content, this tenant, and a designated broker granted for its runtime.
    let receipt = store.provision_native_session_target_scoped(&epoch, &token, command)?;
    drop(epoch);
    Ok(receipt)
}
