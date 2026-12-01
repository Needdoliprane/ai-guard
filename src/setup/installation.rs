use super::{storage::*, *};
use crate::identity::{IdentityChangeV1, IdentityMutationV1, IdentityReceiptV1};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TenantCompletion {
    pub(super) tenant_id: String,
    pub(super) control_namespace_uuid: String,
    pub(super) receipts: Vec<IdentityReceiptV1>,
}

pub(super) fn registry(preparation: &Preparation) -> serde_json::Value {
    serde_json::json!({"version":1,"tenants":preparation.manifest.tenants.iter().map(|tenant| {
        let root = preparation.final_path.join("tenants").join(&tenant.tenant_id);
        serde_json::json!({"tenant_id":tenant.tenant_id,"data":root.join("audit.sqlite"),"worker_quota":tenant.worker_quota})
    }).collect::<Vec<_>>()})
}

pub(super) fn identity_mutations(
    tenant: &SetupTenantV1,
    identity: &SetupIdentityV1,
    ids: &IdentityOperations,
    actor: &PrincipalRefV1,
) -> [IdentityMutationV1; 2] {
    [
        (
            ids.account,
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: identity.principal.clone(),
                    display_name: identity.display_name.clone(),
                    revision: 1,
                    active: true,
                },
            },
        ),
        (
            ids.membership,
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: MembershipV1 {
                    version: 1,
                    membership_id: ids.membership_id.to_string(),
                    principal: identity.principal.clone(),
                    tenant_id: tenant.tenant_id.clone(),
                    organization_scope: tenant.organization_id.clone(),
                    revision: 1,
                    active: true,
                    capabilities: identity.capabilities.iter().copied().collect(),
                },
            },
        ),
    ]
    .map(|(operation_id, change)| IdentityMutationV1 {
        version: 1,
        operation_id: operation_id.to_string(),
        actor: actor.clone(),
        change,
    })
}

pub(super) fn oidc_configuration(preparation: &Preparation) -> Result<serde_json::Value> {
    let mut oidc = serde_json::json!({
        "version":preparation.manifest.version,"gateway":preparation.manifest.gateway,
        "authentication_audit":{"path":preparation.final_path.join("authentication.sqlite"),"installation_id":preparation.installation_id,"policy":preparation.manifest.authentication_policy},
        "ca_bundle_file":preparation.manifest.ca_bundle_pem.as_ref().map(|_| preparation.final_path.join("ca-bundle.pem"))
    });
    if let Some(plan) = &preparation.manifest.capacity_plan {
        oidc["authentication_audit"]["capacity_plan"] = serde_json::to_value(plan)?;
    }
    Ok(oidc)
}
