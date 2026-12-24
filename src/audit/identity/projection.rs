//! Apply audited identity mutations without an SQL backend.
use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::identity::{
    HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, IdentityFailureV1, IdentityMutationV1,
    LegacyControlRoleV1, LocalCredentialV1, MembershipV1, PrincipalRefV1, ResourceGrantV1,
    ResourceKindV1, ResourcePermissionV1, TrustedControlComponentV1,
};

/// The tenant's origin selects its only trusted-control actor, for writes and
/// replay alike. Every V1 Store15/16 (`TenantOrigin`, read from the chained
/// genesis) admits only `TrustedControl` of the installation that created it
/// and unconditionally refuses `LegacyControl` in production builds.
pub(in crate::audit) fn require_format_actor(
    mutation: &IdentityMutationV1,
    origin: &crate::audit::fresh_tenant::TenantOrigin,
) -> anyhow::Result<()> {
    let allowed = match (&mutation.actor, origin.native_installation()) {
        #[cfg(not(test))]
        (PrincipalRefV1::LegacyControl { .. }, _) => !origin.is_owned_v1_format(),
        #[cfg(test)]
        (PrincipalRefV1::LegacyControl { .. }, native) => native.is_none(),
        (
            PrincipalRefV1::TrustedControl {
                installation_id, ..
            },
            native,
        ) => native.is_some_and(|native| installation_id == &native.to_string()),
        // Human actors keep their own authorization rules below.
        (PrincipalRefV1::HumanLocal { .. } | PrincipalRefV1::HumanOidc { .. }, _) => true,
    };
    if allowed {
        Ok(())
    } else {
        Err(IdentityFailureV1::PermissionDenied.into())
    }
}

#[derive(Default, Clone)]
pub(crate) struct Projection {
    pub(super) accounts: BTreeMap<String, (HumanAccountV1, i64)>,
    pub(super) credentials: BTreeMap<String, (LocalCredentialV1, i64)>,
    pub(super) memberships: BTreeMap<String, (MembershipV1, i64)>,
    pub(super) resources: BTreeMap<String, (ResourceGrantV1, i64)>,
    pub(super) operations: BTreeMap<String, (String, i64)>,
    pub(super) revision: u64,
    /// After the human rights marker, a grant that binds a resource for the
    /// first time only adds rights: it keeps the tenant authorization revision,
    /// so it revokes no live context. Every other change still advances it.
    pub(super) additive_resource_grants: bool,
}

pub(super) fn invalid(ok: bool) -> anyhow::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(IdentityFailureV1::InvalidRequest.into())
    }
}
pub(super) fn conflict(ok: bool) -> anyhow::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(IdentityFailureV1::Conflict.into())
    }
}
fn revision(previous: Option<u64>, expected: u64, next: u64) -> anyhow::Result<()> {
    conflict(previous.unwrap_or(0) == expected)?;
    invalid(expected.checked_add(1) == Some(next))
}

impl Projection {
    fn account_exists(&self, principal: &PrincipalRefV1) -> anyhow::Result<()> {
        invalid(self.accounts.contains_key(&principal.key()?))
    }
    fn member_exists(&self, principal: &PrincipalRefV1, organization: &str) -> bool {
        self.memberships.values().any(|(m, _)| {
            &m.principal == principal && m.active && m.organization_scope == organization
        })
    }
    /// The delegable approval rights (`approve_launch`, `approve_egress`)
    /// pass only from a holder: a human actor adds or reactivates one, for
    /// another member or for itself, only while its own active membership in
    /// the same organization holds it. Removal and retention stay free.
    ///
    /// Checked on the live mutation path before effect. Historical records
    /// keep replaying under the rules they were accepted with, so an existing
    /// format 14/15 history is never refused at reopen.
    pub(crate) fn check_holder_delegation(
        &self,
        mutation: &IdentityMutationV1,
    ) -> anyhow::Result<()> {
        if !mutation.actor.is_human() {
            return Ok(());
        }
        let IdentityChangeV1::Membership { membership, .. } = &mutation.change else {
            return Ok(());
        };
        let previous = self
            .memberships
            .get(&membership.membership_id)
            .map(|(previous, _)| previous);
        for capability in [
            HumanCapabilityV1::ApproveLaunch,
            HumanCapabilityV1::ApproveEgress,
        ] {
            if !membership.capabilities.contains(&capability) {
                continue;
            }
            let retained = previous.is_some_and(|previous| {
                previous.capabilities.contains(&capability)
                    && (previous.active || !membership.active)
            });
            let held = self.memberships.values().any(|(m, _)| {
                m.active
                    && m.principal == mutation.actor
                    && m.organization_scope == membership.organization_scope
                    && m.capabilities.contains(&capability)
            });
            if !retained && !held {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }
        }
        Ok(())
    }
    /// Delegation rules of a human actor, checked on the live mutation path
    /// before effect. Historical records keep replaying under the rules they
    /// were accepted with; trusted control is not a human actor.
    ///
    /// A human actor never changes its own membership or grants itself a
    /// share, and may keep or remove a right but add only one it holds in the
    /// same organization. A share never changes a resource's owner.
    pub(crate) fn check_delegation(&self, mutation: &IdentityMutationV1) -> anyhow::Result<()> {
        let actor = &mutation.actor;
        if !actor.is_human() {
            return Ok(());
        }
        let held = |organization: &str| -> BTreeSet<HumanCapabilityV1> {
            self.memberships
                .values()
                .filter(|(m, _)| {
                    m.active && &m.principal == actor && m.organization_scope == organization
                })
                .flat_map(|(m, _)| m.capabilities.iter().copied())
                .collect()
        };
        match &mutation.change {
            IdentityChangeV1::Membership { membership, .. } => {
                if &membership.principal == actor {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
                let held = held(&membership.organization_scope);
                let previous = self
                    .memberships
                    .get(&membership.membership_id)
                    .map(|(m, _)| m);
                for capability in &membership.capabilities {
                    let retained = previous.is_some_and(|p| {
                        p.capabilities.contains(capability) && (p.active || !membership.active)
                    });
                    if !retained && !held.contains(capability) {
                        return Err(IdentityFailureV1::PermissionDenied.into());
                    }
                }
            }
            IdentityChangeV1::ResourceGrant { grant, .. } => {
                let previous = self.resources.get(&grant.resource.key()?).map(|(g, _)| g);
                let Some(previous) = previous else {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                };
                if previous.owner != grant.owner {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
                let held = held(&grant.organization_scope);
                for share in &grant.shares {
                    let before = previous
                        .shares
                        .iter()
                        .find(|s| s.principal == share.principal)
                        .map(|s| &s.permissions);
                    for permission in &share.permissions {
                        if before.is_some_and(|p| p.contains(permission)) && previous.active {
                            continue;
                        }
                        if &share.principal == actor {
                            return Err(IdentityFailureV1::PermissionDenied.into());
                        }
                        let allowed = match permission {
                            ResourcePermissionV1::Metadata => {
                                held.contains(&HumanCapabilityV1::ReadMetadata)
                                    || held.contains(&HumanCapabilityV1::ReadTenantMetadata)
                            }
                            ResourcePermissionV1::Content => {
                                held.contains(&HumanCapabilityV1::ReadContent)
                            }
                            ResourcePermissionV1::Export => {
                                held.contains(&HumanCapabilityV1::Export)
                            }
                        };
                        if !allowed {
                            return Err(IdentityFailureV1::PermissionDenied.into());
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
    pub(crate) fn apply(
        &mut self,
        mutation: &IdentityMutationV1,
        tenant: &str,
        seq: i64,
    ) -> anyhow::Result<()> {
        mutation.validate()?;
        invalid(!self.operations.contains_key(&mutation.operation_id))?;
        match &mutation.actor {
            PrincipalRefV1::LegacyControl {
                role: LegacyControlRoleV1::Runner,
                ..
            }
            | PrincipalRefV1::TrustedControl {
                component: TrustedControlComponentV1::Installer,
                ..
            } => {}
            // The launch transaction writes only the initial grant of the
            // session it creates, owned by the launching human.
            PrincipalRefV1::TrustedControl {
                component: TrustedControlComponentV1::SessionLaunch,
                ..
            } => {
                let IdentityChangeV1::ResourceGrant {
                    expected_revision: 0,
                    grant,
                } = &mutation.change
                else {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                };
                if !(grant.resource.kind == ResourceKindV1::Session
                    && grant.revision == 1
                    && grant.active
                    && grant.shares.is_empty()
                    && grant.owner.is_human())
                {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
            }
            principal if principal.is_human() => {
                let actor = self
                    .accounts
                    .get(&principal.key()?)
                    .ok_or(IdentityFailureV1::PermissionDenied)?;
                invalid(actor.0.active)?;
                let (capability, organization) = match &mutation.change {
                    IdentityChangeV1::ResourceGrant { grant, .. } => {
                        (HumanCapabilityV1::ManageGrants, &grant.organization_scope)
                    }
                    IdentityChangeV1::Membership { membership, .. } => (
                        HumanCapabilityV1::ManageMemberships,
                        &membership.organization_scope,
                    ),
                    // Accounts and credentials are provisioned by the trusted
                    // operator in this schema foundation, not a tenant role.
                    _ => return Err(IdentityFailureV1::PermissionDenied.into()),
                };
                if !self.memberships.values().any(|(m, _)| {
                    m.active
                        && &m.principal == principal
                        && m.organization_scope == *organization
                        && m.capabilities.contains(&capability)
                }) {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
            }
            _ => return Err(IdentityFailureV1::PermissionDenied.into()),
        }
        let mut keeps_revision = false;
        match &mutation.change {
            IdentityChangeV1::Account {
                expected_revision,
                account,
            } => {
                let key = account.principal.key()?;
                revision(
                    self.accounts.get(&key).map(|a| a.0.revision),
                    *expected_revision,
                    account.revision,
                )?;
                self.accounts.insert(key, (account.clone(), seq));
            }
            IdentityChangeV1::Credential {
                expected_revision,
                binding: credential,
            } => {
                self.account_exists(&credential.principal)?;
                let old = self.credentials.get(&credential.credential_id);
                revision(
                    old.map(|c| c.0.revision),
                    *expected_revision,
                    credential.revision,
                )?;
                invalid(old.is_none_or(|c| c.0.principal == credential.principal))?;
                conflict(!self.credentials.values().any(|(c, _)| {
                    c.sha256_digest == credential.sha256_digest
                        && c.credential_id != credential.credential_id
                }))?;
                self.credentials
                    .insert(credential.credential_id.clone(), (credential.clone(), seq));
            }
            IdentityChangeV1::Membership {
                expected_revision,
                membership,
            } => {
                invalid(membership.tenant_id == tenant)?;
                self.account_exists(&membership.principal)?;
                let old = self.memberships.get(&membership.membership_id);
                revision(
                    old.map(|m| m.0.revision),
                    *expected_revision,
                    membership.revision,
                )?;
                invalid(old.is_none_or(|m| {
                    m.0.principal == membership.principal
                        && m.0.organization_scope == membership.organization_scope
                }))?;
                // Organization administrators may retain or remove an existing
                // control-only grant, but only trusted control may introduce or
                // reactivate it. Identity and organization are immutable above.
                if mutation.actor.is_human()
                    && membership
                        .capabilities
                        .iter()
                        .filter(|capability| capability.is_control_only())
                        .any(|capability| {
                            old.is_none_or(|(previous, _)| {
                                !previous.capabilities.contains(capability)
                                    || (!previous.active && membership.active)
                            })
                        })
                {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
                conflict(!self.memberships.values().any(|(m, _)| {
                    m.principal == membership.principal
                        && m.organization_scope == membership.organization_scope
                        && m.membership_id != membership.membership_id
                }))?;
                self.memberships
                    .insert(membership.membership_id.clone(), (membership.clone(), seq));
            }
            IdentityChangeV1::ResourceGrant {
                expected_revision,
                grant,
            } => {
                let key = grant.resource.key()?;
                // Only the operator may establish a resource's first binding.
                // A tombstone remains an assigned resource, retaining its org.
                if mutation.actor.is_human()
                    && self.resources.get(&key).is_none_or(|previous| {
                        previous.0.organization_scope != grant.organization_scope
                    })
                {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
                invalid(grant.tenant_id == tenant)?;
                self.account_exists(&grant.owner)?;
                invalid(self.member_exists(&grant.owner, &grant.organization_scope))?;
                for share in &grant.shares {
                    self.account_exists(&share.principal)?;
                    invalid(self.member_exists(&share.principal, &grant.organization_scope))?;
                }
                invalid(
                    self.resources
                        .get(&key)
                        .is_none_or(|g| g.0.organization_scope == grant.organization_scope),
                )?;
                revision(
                    self.resources.get(&key).map(|g| g.0.revision),
                    *expected_revision,
                    grant.revision,
                )?;
                keeps_revision =
                    self.additive_resource_grants && !self.resources.contains_key(&key);
                self.resources.insert(key, (grant.clone(), seq));
            }
        }
        if !keeps_revision {
            self.revision = self
                .revision
                .checked_add(1)
                .ok_or(IdentityFailureV1::InvalidRequest)?;
        }
        i64::try_from(self.revision)
            .context("identity authorization revision exceeds SQLite integer range")?;
        self.operations
            .insert(mutation.operation_id.clone(), (mutation.input_hash()?, seq));
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Genesis {
    pub(crate) version: u32,
    pub(crate) control_namespace_uuid: String,
    pub(crate) previous_seq: i64,
    pub(crate) previous_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) version: u32,
    pub(crate) authorization_revision: u64,
    pub(crate) input_hash: String,
    pub(crate) mutation: IdentityMutationV1,
}

impl Genesis {
    pub(crate) fn matches(&self, namespace: &str, seq: i64, previous_hash: &str) -> bool {
        self.version == 4
            && self.control_namespace_uuid == namespace
            && seq.checked_sub(1) == Some(self.previous_seq)
            && self.previous_hash == previous_hash
    }
}

impl Record {
    pub(crate) fn decode_replay(value: &Value) -> anyhow::Result<Self> {
        let record: Self = serde_json::from_value(value.clone())?;
        invalid(record.version == 1 && record.input_hash == record.mutation.input_hash()?)?;
        Ok(record)
    }

    pub(crate) fn verify_revision(&self, projection: &Projection) -> anyhow::Result<()> {
        invalid(self.authorization_revision == projection.revision)
    }
}

const TABLES: [&str; 7] = [
    "identity_meta",
    "identity_accounts",
    "identity_credentials",
    "identity_memberships",
    "identity_resources",
    "identity_shares",
    "identity_operations",
];

pub(crate) enum ProjectionCell {
    Integer(i64),
    Text(String),
}

pub(crate) type ProjectionRows = BTreeMap<&'static str, Vec<Vec<ProjectionCell>>>;

#[cfg(any(feature = "mysql-storage", test))]
impl Projection {
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    /// Visit every local human credential digest (active or revoked, so
    /// candidate indexing matches SQLite and never shadows another class).
    pub(crate) fn visit_local_digests(
        &self,
        mut visit: impl FnMut([u8; 32]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        for (credential, _) in self.credentials.values() {
            let bytes = hex::decode(&credential.sha256_digest)?;
            let digest: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid local credential digest length"))?;
            visit(digest)?;
        }
        Ok(())
    }

    /// Authenticate a local human credential digest against this verified
    /// projection at `now`, matching `Store::authenticate_local_digest_checked`.
    pub(crate) fn authenticate_local_digest(
        &self,
        digest: &[u8; 32],
        now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<Option<crate::identity::VerifiedLocalCredentialV1>> {
        let expected = hex::encode(digest);
        let Some((binding, _)) = self
            .credentials
            .values()
            .find(|(c, _)| c.sha256_digest == expected)
        else {
            return Ok(None);
        };
        binding.validate()?;
        if !binding.active {
            return Err(IdentityFailureV1::IdentityRevoked.into());
        }
        if let Some(expiry) = &binding.expires_at
            && chrono::DateTime::parse_from_rfc3339(expiry)?.with_timezone(&chrono::Utc) <= now
        {
            return Err(IdentityFailureV1::CredentialExpired.into());
        }
        let account = self
            .accounts
            .get(&binding.principal.key()?)
            .map(|(a, _)| a)
            .ok_or(IdentityFailureV1::IdentityRevoked)?;
        if !account.active {
            return Err(IdentityFailureV1::IdentityRevoked.into());
        }
        Ok(Some(crate::identity::VerifiedLocalCredentialV1 {
            principal: binding.principal.clone(),
            credential_id: binding.credential_id.clone(),
            revision: binding.revision,
            expires_at: binding.expires_at.clone(),
        }))
    }

    /// Build a read-only authentication membership snapshot from this verified
    /// projection (`CDX-GUARD-013`), matching the SQLite bounds and tenant
    /// binding checks without mutating audit state.
    #[cfg(feature = "mysql-storage")]
    pub(crate) fn authentication_membership_snapshot(
        &self,
        principal: &PrincipalRefV1,
        tenant_id: &str,
    ) -> anyhow::Result<crate::audit::identity::AuthenticationMembershipSnapshotV1> {
        let key = principal.key()?;
        let account = self.accounts.get(&key).map(|(a, _)| a.clone());
        let mut memberships = Vec::new();
        if let Some(account) = &account {
            anyhow::ensure!(
                account.principal == *principal,
                "authentication account metadata binding mismatch"
            );
            if account.active {
                for (membership, _) in self.memberships.values() {
                    if membership.principal == *principal {
                        anyhow::ensure!(
                            memberships.len() < 256,
                            "human membership capacity exceeded"
                        );
                        anyhow::ensure!(
                            membership.tenant_id == tenant_id,
                            "authentication membership metadata binding mismatch"
                        );
                        memberships.push(membership.clone());
                    }
                }
            }
        }
        Ok(crate::audit::identity::AuthenticationMembershipSnapshotV1 {
            account,
            memberships,
            authorization_revision: self.revision,
        })
    }

    /// Build a human identity profile snapshot from this verified projection.
    pub(crate) fn human_profile_snapshot(
        &self,
        principal: &PrincipalRefV1,
    ) -> anyhow::Result<crate::audit::HumanProfileSnapshotV1> {
        let key = principal.key()?;
        let Some((account, _)) = self.accounts.get(&key).filter(|(a, _)| a.active) else {
            return Ok(crate::audit::HumanProfileSnapshotV1 {
                account: None,
                memberships: vec![],
                authorization_revision: Some(self.revision),
                human_rights_marker: false,
                native_event_content: false,
            });
        };
        let memberships: Vec<MembershipV1> = self
            .memberships
            .values()
            .filter(|(m, _)| m.active && &m.principal == principal)
            .map(|(m, _)| m.clone())
            .collect();
        anyhow::ensure!(
            memberships.len() <= 256,
            "human membership capacity exceeded"
        );
        Ok(crate::audit::HumanProfileSnapshotV1 {
            account: Some(account.clone()),
            memberships,
            authorization_revision: Some(self.revision),
            human_rights_marker: false,
            native_event_content: false,
        })
    }

    /// Authorize one human context selection against this verified projection.
    pub(crate) fn authorize_human_context(
        &self,
        principal: &PrincipalRefV1,
        tenant_id: &str,
        membership_id: &str,
        expected_revision: u64,
        mode: crate::identity::ContextModeV1,
    ) -> anyhow::Result<crate::identity::AuthorizedScopeV1> {
        let key = principal.key()?;
        let account = self
            .accounts
            .get(&key)
            .map(|(a, _)| a)
            .ok_or(IdentityFailureV1::IdentityRevoked)?;
        if !account.active {
            return Err(IdentityFailureV1::IdentityRevoked.into());
        }
        let membership = self
            .memberships
            .get(membership_id)
            .map(|(m, _)| m)
            .ok_or(IdentityFailureV1::ContextRevoked)?;
        invalid(membership.tenant_id == tenant_id)?;
        let scope =
            crate::identity::authorize_context(principal, membership, mode, expected_revision)?
                .at_authorization_revision(self.revision);
        Ok(scope)
    }

    /// Revalidate an already-authorized scope against this verified projection,
    /// preserving any capability ceiling.
    pub(crate) fn revalidate_scope(
        &self,
        scope: &crate::identity::AuthorizedScopeV1,
        tenant_id: &str,
    ) -> anyhow::Result<crate::identity::AuthorizedScopeV1> {
        if scope.tenant_id() != tenant_id || self.revision != scope.authorization_revision() {
            return Err(IdentityFailureV1::ContextRevoked.into());
        }
        let current = self.authorize_human_context(
            scope.principal(),
            tenant_id,
            scope.membership_id(),
            scope.membership_revision(),
            scope.mode(),
        )?;
        Ok(scope.retain_ceiling_on_revalidation(current)?)
    }

    /// Verify a `control.identity.access` read audit event during projection replay.
    #[cfg(test)]
    pub(crate) fn verify_read_audit(
        &self,
        record: &crate::audit::human::HumanReadAuditV1,
    ) -> anyhow::Result<()> {
        self.verify_read_audit_with_rights(record, false)
    }

    pub(crate) fn verify_read_audit_with_rights(
        &self,
        record: &crate::audit::human::HumanReadAuditV1,
        rights_installed: bool,
    ) -> anyhow::Result<()> {
        crate::audit::human::validate_read(record)?;
        invalid(
            rights_installed
                || !crate::audit::human_rights::read_action_requires_marker(&record.action),
        )?;
        invalid(record.authorization_revision == self.revision)?;
        let account = self
            .accounts
            .get(&record.principal.key()?)
            .ok_or(IdentityFailureV1::IdentityRevoked)?;
        invalid(account.0.active)?;
        if let Some(id) = record.membership_id.as_ref() {
            let member = self
                .memberships
                .get(id)
                .ok_or(IdentityFailureV1::ContextRevoked)?;
            let scope = crate::identity::authorize_context(
                &record.principal,
                &member.0,
                record.mode.ok_or(IdentityFailureV1::InvalidRequest)?,
                record
                    .membership_revision
                    .ok_or(IdentityFailureV1::InvalidRequest)?,
            )?;
            invalid(crate::audit::human_rights::read_action_permitted(
                &record.action,
                &scope,
            ))?;
        }
        Ok(())
    }

    /// Project an authorized, keyset-paginated, byte-bounded page of active
    /// resources matching `Store::human_resources_checked`.
    pub(crate) fn human_resources_page(
        &self,
        scope: &crate::identity::AuthorizedScopeV1,
        tenant_id: &str,
        after: &str,
        window: crate::identity::RegistryWindow<'_>,
        transient: &crate::redaction::Redactor,
    ) -> anyhow::Result<(
        crate::identity::AuthorizedScopeV1,
        Vec<crate::identity::HumanResourceItemV1>,
        String,
        bool,
    )> {
        crate::audit::human::validate_resource_page(after, window.limit)?;
        let current = self.revalidate_scope(scope, tenant_id)?;
        let metadata_ok = current.has_capability(HumanCapabilityV1::ReadMetadata)
            || (current.mode() == crate::identity::ContextModeV1::Administration
                && current.has_capability(HumanCapabilityV1::ReadTenantMetadata));
        if !metadata_ok {
            return Err(IdentityFailureV1::PermissionDenied.into());
        }
        let mut items = Vec::new();
        let mut position = after.to_owned();
        let mut has_more = false;
        let mut bytes = 2usize;
        let mut inspected = 0usize;
        for (resource_key, (grant, _)) in self
            .resources
            .range::<str, _>((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
        {
            if !grant.active
                || grant.organization_scope != current.organization_scope()
                || !current.permits_resource(grant, ResourcePermissionV1::Metadata)
            {
                continue;
            }
            if inspected == window.scan_limit() {
                has_more = true;
                break;
            }
            inspected += 1;
            let owner_display_name = grant
                .owner
                .key()
                .ok()
                .and_then(|owner_key| self.accounts.get(&owner_key))
                .map(|(account, _)| account.display_name.clone());
            let item = crate::identity::HumanResourceItemV1 {
                display_name: Some(crate::identity::format_resource_display_name(
                    &grant.resource,
                )),
                resource: grant.resource.clone(),
                owner: grant.owner.clone(),
                owner_display_name,
                revision: grant.revision.to_string(),
                permissions: crate::identity::HumanResourcePermissionsV1 {
                    metadata: current.permits_resource(grant, ResourcePermissionV1::Metadata),
                    content: current.permits_resource(grant, ResourcePermissionV1::Content),
                    export: current.permits_resource(grant, ResourcePermissionV1::Export),
                },
            };
            let item: crate::identity::HumanResourceItemV1 =
                serde_json::from_value(transient.value(&serde_json::to_value(&item)?))?;
            if !window.matches(&[&item.resource.resource_id]) {
                position = resource_key.clone();
                continue;
            }
            if items.len() == window.limit {
                has_more = true;
                break;
            }
            let size = serde_json::to_vec(&item)?
                .len()
                .checked_add(1)
                .ok_or(IdentityFailureV1::InvalidRequest)?;
            if bytes.checked_add(size).is_none_or(|total| {
                total
                    > crate::identity::HUMAN_MAX_PAGE_BYTES
                        - crate::identity::HUMAN_PAGE_ENVELOPE_RESERVE
            }) {
                anyhow::ensure!(
                    !items.is_empty(),
                    "authorized resource exceeds page byte limit"
                );
                has_more = true;
                break;
            }
            bytes += size;
            items.push(item);
            position = resource_key.clone();
        }
        Ok((current, items, position, has_more))
    }

    /// Check whether `event` maps to an active authorized resource under `scope`
    /// and `filter`, matching SQLite `Store::human_events_checked`.
    pub(crate) fn authorized_event_resource(
        &self,
        scope: &crate::identity::AuthorizedScopeV1,
        event: &crate::model::Event,
        filter: &crate::audit::HumanEventFilterV1,
    ) -> anyhow::Result<Option<crate::identity::ResourceRefV1>> {
        if crate::model::event_kind_in_namespace(&event.kind, "control.identity") {
            return Ok(None);
        }
        let (kind, resource_id) = if let Some(session_id) = &event.session_id {
            (ResourceKindV1::Session, session_id.clone())
        } else if let Some(sandbox_id) = &event.sandbox_id {
            (ResourceKindV1::Sandbox, sandbox_id.clone())
        } else if let Some(agent_id) = &event.agent_id {
            (ResourceKindV1::Agent, agent_id.clone())
        } else if let Some(project_id) = &event.project_id {
            (ResourceKindV1::Project, project_id.clone())
        } else {
            return Ok(None);
        };
        let candidate = crate::identity::ResourceRefV1 { kind, resource_id };
        let Ok(key) = candidate.key() else {
            return Ok(None);
        };
        let Some((grant, _)) = self.resources.get(&key) else {
            return Ok(None);
        };
        if !grant.active || grant.organization_scope != scope.organization_scope() {
            return Ok(None);
        }
        if let Some(required) = &filter.resource
            && &grant.resource != required
        {
            return Ok(None);
        }
        if !scope.permits_resource(grant, ResourcePermissionV1::Metadata) {
            return Ok(None);
        }
        if filter.view == crate::identity::HumanReadViewV1::Content
            && !scope.permits_resource(grant, ResourcePermissionV1::Content)
        {
            return Ok(None);
        }
        if filter.export && !scope.permits_resource(grant, ResourcePermissionV1::Export) {
            return Ok(None);
        }
        Ok(Some(grant.resource.clone()))
    }

    /// Check filter view capabilities and optional explicit resource filter.
    pub(crate) fn check_event_filter(
        &self,
        scope: &crate::identity::AuthorizedScopeV1,
        filter: &crate::audit::HumanEventFilterV1,
    ) -> anyhow::Result<()> {
        let metadata = scope.has_capability(HumanCapabilityV1::ReadMetadata)
            || (scope.mode() == crate::identity::ContextModeV1::Administration
                && scope.has_capability(HumanCapabilityV1::ReadTenantMetadata));
        if !metadata
            || (filter.view == crate::identity::HumanReadViewV1::Content
                && !scope.has_capability(HumanCapabilityV1::ReadContent))
            || (filter.export && !scope.has_capability(HumanCapabilityV1::Export))
        {
            return Err(IdentityFailureV1::PermissionDenied.into());
        }
        if let Some(resource) = &filter.resource {
            resource.validate()?;
            let grant = self
                .resources
                .get(&resource.key()?)
                .map(|(g, _)| g)
                .filter(|g| scope.permits_resource(g, ResourcePermissionV1::Metadata))
                .ok_or(IdentityFailureV1::NotFound)?;
            if (filter.view == crate::identity::HumanReadViewV1::Content
                && !scope.permits_resource(grant, ResourcePermissionV1::Content))
                || (filter.export && !scope.permits_resource(grant, ResourcePermissionV1::Export))
            {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }
        }
        Ok(())
    }
}

impl Projection {
    #[cfg(feature = "mysql-storage")]
    pub(crate) fn has_local_credential_binding(&self, digest: &[u8; 32]) -> bool {
        let expected = hex::encode(digest);
        self.credentials
            .values()
            .any(|(credential, _)| credential.sha256_digest == expected)
    }

    pub(crate) fn rows(
        &self,
        genesis_seq: i64,
        genesis_hash: &str,
    ) -> anyhow::Result<ProjectionRows> {
        let text = |s: String| ProjectionCell::Text(s);
        let int = |i: i64| ProjectionCell::Integer(i);
        let mut result: BTreeMap<_, Vec<_>> = TABLES
            .into_iter()
            .map(|table| (table, Vec::new()))
            .collect();
        result
            .get_mut("identity_meta")
            .context("missing identity table")?
            .push(vec![
                int(1),
                int(i64::try_from(self.revision)?),
                int(genesis_seq),
                text(genesis_hash.to_owned()),
            ]);
        for (key, (account, seq)) in &self.accounts {
            result
                .get_mut("identity_accounts")
                .context("missing identity table")?
                .push(vec![
                    text(key.clone()),
                    text(serde_json::to_string(account)?),
                    int(*seq),
                ]);
        }
        for (id, (c, seq)) in &self.credentials {
            result
                .get_mut("identity_credentials")
                .context("missing identity table")?
                .push(vec![
                    text(id.clone()),
                    text(c.principal.key()?),
                    text(c.sha256_digest.clone()),
                    int(i64::from(c.active)),
                    text(serde_json::to_string(c)?),
                    int(*seq),
                ]);
        }
        for (id, (m, seq)) in &self.memberships {
            result
                .get_mut("identity_memberships")
                .context("missing identity table")?
                .push(vec![
                    text(id.clone()),
                    text(m.principal.key()?),
                    text(m.organization_scope.clone()),
                    int(i64::from(m.active)),
                    text(serde_json::to_string(m)?),
                    int(*seq),
                ]);
        }
        for (key, (g, seq)) in &self.resources {
            let kind = serde_json::to_value(g.resource.kind)?
                .as_str()
                .context("invalid resource kind")?
                .to_owned();
            result
                .get_mut("identity_resources")
                .context("missing identity table")?
                .push(vec![
                    text(key.clone()),
                    text(kind),
                    text(g.resource.resource_id.clone()),
                    text(g.owner.key()?),
                    int(i64::from(g.active)),
                    text(serde_json::to_string(g)?),
                    int(*seq),
                ]);
            let mut shares = g
                .shares
                .iter()
                .map(|s| Ok((s.principal.key()?, serde_json::to_string(&s.permissions)?)))
                .collect::<anyhow::Result<Vec<_>>>()?;
            shares.sort();
            for (principal, permissions) in shares {
                result
                    .get_mut("identity_shares")
                    .context("missing identity table")?
                    .push(vec![text(key.clone()), text(principal), text(permissions)]);
            }
        }
        for (id, (hash, seq)) in &self.operations {
            result
                .get_mut("identity_operations")
                .context("missing identity table")?
                .push(vec![text(id.clone()), text(hash.clone()), int(*seq)]);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        audit::{HumanEventFilterV1, human::HumanReadAuditV1},
        identity::{ContextModeV1, HumanReadViewV1, ResourceRefV1, ResourceShareV1},
        model::Event,
        redaction::Redactor,
    };
    use chrono::{Duration, Utc};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    fn installer(installation: Uuid) -> PrincipalRefV1 {
        PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::Installer)
    }

    fn apply_change(
        proj: &mut Projection,
        actor: &PrincipalRefV1,
        seq: i64,
        change: IdentityChangeV1,
    ) {
        proj.apply(
            &IdentityMutationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                actor: actor.clone(),
                change,
            },
            "tenant-a",
            seq,
        )
        .unwrap();
    }

    #[test]
    fn projection_owned_mysql_human_auth_profile_acl_events_and_read_audit_verification() {
        let installation = Uuid::new_v4();
        let actor = installer(installation);
        let mut proj = Projection::default();
        let alice = PrincipalRefV1::HumanLocal {
            installation_id: installation.to_string(),
            account_id: Uuid::new_v4().to_string(),
        };
        let bob = PrincipalRefV1::HumanLocal {
            installation_id: installation.to_string(),
            account_id: Uuid::new_v4().to_string(),
        };
        let mut seq = 1;
        for (principal, name) in [(&alice, "Alice"), (&bob, "Bob")] {
            seq += 1;
            apply_change(
                &mut proj,
                &actor,
                seq,
                IdentityChangeV1::Account {
                    expected_revision: 0,
                    account: HumanAccountV1 {
                        version: 1,
                        principal: principal.clone(),
                        display_name: name.into(),
                        revision: 1,
                        active: true,
                    },
                },
            );
        }
        let active_digest: [u8; 32] = Sha256::digest(b"aigh1_active_token_fixture").into();
        let revoked_digest: [u8; 32] = Sha256::digest(b"aigh1_revoked_token_fixture").into();
        let expired_digest: [u8; 32] = Sha256::digest(b"aigh1_expired_token_fixture").into();
        let now = Utc::now();
        for (digest, active, expires_at) in [
            (
                active_digest,
                true,
                Some((now + Duration::hours(1)).to_rfc3339()),
            ),
            (revoked_digest, false, None),
            (
                expired_digest,
                true,
                Some((now - Duration::seconds(5)).to_rfc3339()),
            ),
        ] {
            seq += 1;
            apply_change(
                &mut proj,
                &actor,
                seq,
                IdentityChangeV1::Credential {
                    expected_revision: 0,
                    binding: LocalCredentialV1 {
                        version: 1,
                        credential_id: Uuid::new_v4().to_string(),
                        principal: alice.clone(),
                        sha256_digest: hex::encode(digest),
                        revision: 1,
                        active,
                        expires_at,
                    },
                },
            );
        }
        let alice_membership = Uuid::new_v4().to_string();
        let bob_membership = Uuid::new_v4().to_string();
        for (mid, principal) in [(&alice_membership, &alice), (&bob_membership, &bob)] {
            seq += 1;
            apply_change(
                &mut proj,
                &actor,
                seq,
                IdentityChangeV1::Membership {
                    expected_revision: 0,
                    membership: MembershipV1 {
                        version: 1,
                        membership_id: mid.clone(),
                        principal: principal.clone(),
                        tenant_id: "tenant-a".into(),
                        organization_scope: "org-a".into(),
                        revision: 1,
                        active: true,
                        capabilities: [HumanCapabilityV1::ReadMetadata].into_iter().collect(),
                    },
                },
            );
        }
        let owned_session = Uuid::new_v4().to_string();
        let shared_session = Uuid::new_v4().to_string();
        let foreign_session = Uuid::new_v4().to_string();
        for (sid, owner, shares) in [
            (&owned_session, &alice, vec![]),
            (
                &shared_session,
                &bob,
                vec![ResourceShareV1 {
                    principal: alice.clone(),
                    permissions: [ResourcePermissionV1::Metadata].into_iter().collect(),
                }],
            ),
            (&foreign_session, &bob, vec![]),
        ] {
            seq += 1;
            apply_change(
                &mut proj,
                &actor,
                seq,
                IdentityChangeV1::ResourceGrant {
                    expected_revision: 0,
                    grant: ResourceGrantV1 {
                        version: 1,
                        tenant_id: "tenant-a".into(),
                        organization_scope: "org-a".into(),
                        resource: ResourceRefV1 {
                            kind: ResourceKindV1::Session,
                            resource_id: sid.clone(),
                        },
                        owner: owner.clone(),
                        revision: 1,
                        active: true,
                        shares,
                    },
                },
            );
        }

        // Candidate indexing visits all three digests (active, revoked, expired).
        let mut seen = Vec::new();
        proj.visit_local_digests(|d| {
            seen.push(d);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen.len(), 3);

        // Local authentication enforces active + unexpired + active account.
        let authed = proj
            .authenticate_local_digest(&active_digest, now)
            .unwrap()
            .expect("active digest authenticates");
        assert_eq!(authed.principal, alice);
        assert!(matches!(
            proj.authenticate_local_digest(&revoked_digest, now),
            Err(error) if error.downcast_ref::<IdentityFailureV1>()
                == Some(&IdentityFailureV1::IdentityRevoked)
        ));
        assert!(matches!(
            proj.authenticate_local_digest(&expired_digest, now),
            Err(error) if error.downcast_ref::<IdentityFailureV1>()
                == Some(&IdentityFailureV1::CredentialExpired)
        ));
        assert!(
            proj.authenticate_local_digest(&[0u8; 32], now)
                .unwrap()
                .is_none()
        );

        // Profile and context authorization.
        let profile = proj.human_profile_snapshot(&alice).unwrap();
        assert_eq!(profile.account.as_ref().unwrap().display_name, "Alice");
        assert_eq!(profile.memberships.len(), 1);
        assert_eq!(profile.authorization_revision, Some(proj.revision()));
        assert!(!profile.human_rights_marker);

        let scope = proj
            .authorize_human_context(
                &alice,
                "tenant-a",
                &alice_membership,
                1,
                ContextModeV1::Personal,
            )
            .unwrap();
        assert!(proj.revalidate_scope(&scope, "tenant-b").is_err());

        // Resource ACL & keyset pagination: Alice sees owned + shared, never Bob's unshared.
        let redactor = Redactor::new(vec![]);
        let (_, page1, cursor1, has_more1) = proj
            .human_resources_page(&scope, "tenant-a", "", 1.into(), &redactor)
            .unwrap();
        assert_eq!(page1.len(), 1);
        assert!(has_more1);
        let (_, page2, _, has_more2) = proj
            .human_resources_page(&scope, "tenant-a", &cursor1, 5.into(), &redactor)
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert!(!has_more2);
        let visible: BTreeSet<String> = page1
            .into_iter()
            .chain(page2)
            .map(|item| item.resource.resource_id)
            .collect();
        assert_eq!(
            visible,
            BTreeSet::from([owned_session.clone(), shared_session.clone()])
        );
        assert!(!visible.contains(&foreign_session));

        // Event resource ACL excludes control.identity.* and unshared resources.
        let filter = HumanEventFilterV1 {
            view: HumanReadViewV1::Metadata,
            resource: None,
            event_id: None,
            export: false,
            stream: false,
        };
        proj.check_event_filter(&scope, &filter).unwrap();
        let mut content_filter = filter.clone();
        content_filter.view = HumanReadViewV1::Content;
        assert!(proj.check_event_filter(&scope, &content_filter).is_err());
        let mut owned_ev = Event::new("agent.message");
        owned_ev.session_id = Some(owned_session.clone());
        assert!(
            proj.authorized_event_resource(&scope, &owned_ev, &filter)
                .unwrap()
                .is_some()
        );

        let mut foreign_ev = Event::new("agent.message");
        foreign_ev.session_id = Some(foreign_session);
        assert!(
            proj.authorized_event_resource(&scope, &foreign_ev, &filter)
                .unwrap()
                .is_none()
        );

        let mut identity_ev = Event::new("control.identity.access");
        identity_ev.session_id = Some(owned_session);
        assert!(
            proj.authorized_event_resource(&scope, &identity_ev, &filter)
                .unwrap()
                .is_none()
        );

        // Read audit verification accepts valid MySQL reads and rejects wrong revision or marker-only actions.
        let valid_audit = HumanReadAuditV1 {
            version: 1,
            request_id: Uuid::new_v4().to_string(),
            principal: alice.clone(),
            membership_id: Some(alice_membership.clone()),
            mode: Some(ContextModeV1::Personal),
            membership_revision: Some(1),
            authorization_revision: proj.revision(),
            action: "resources".into(),
            result_count: 2,
        };
        proj.verify_read_audit(&valid_audit).unwrap();

        let mut stale_audit = valid_audit.clone();
        stale_audit.authorization_revision += 1;
        assert!(proj.verify_read_audit(&stale_audit).is_err());

        let mut marker_only_audit = valid_audit;
        marker_only_audit.action = "summary".into();
        assert!(proj.verify_read_audit(&marker_only_audit).is_err());
    }
}
