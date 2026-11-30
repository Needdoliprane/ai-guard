//! Native Store15 human-rights delegation, capability fencing, and additive
//! resource-grant regressions (ported from legacy human_rights_migration tests).
use super::super::*;
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
    HumanConfigurationFileV1, HumanSourceDescriptorV1, HumanSourcesConfigurationV1,
    HumanStorageProfileV1, OwnedHumanSources, OwnedSourceToken, SourceStorageBindingV1,
};
use crate::identity::*;
use sha2::{Digest, Sha256};
use std::{ffi::OsStr, os::unix::fs::PermissionsExt, path::PathBuf};
use uuid::Uuid;

const NEW_CAPABILITIES: [HumanCapabilityV1; 4] = [
    HumanCapabilityV1::ReadMemberships,
    HumanCapabilityV1::ReadConfiguration,
    HumanCapabilityV1::LaunchSession,
    HumanCapabilityV1::SendSessionMessage,
];

fn binding(parent: &Directory, name: &str) -> SourceStorageBindingV1 {
    let (parent_device, parent_inode) = parent.physical_identity().unwrap();
    let (source_device, source_inode) = parent
        .private_entry(OsStr::new(name))
        .unwrap()
        .unwrap()
        .physical_identity();
    SourceStorageBindingV1 {
        parent_path: parent.path().to_owned(),
        file_name: name.into(),
        parent_device,
        parent_inode,
        source_device,
        source_inode,
    }
}

pub(super) struct NativeIdentityFixture {
    _temporary: tempfile::TempDir,
    root: Directory,
    pub(super) installation_id: Uuid,
    pub(super) tenant_id: String,
    pub(super) descriptor: HumanSourceDescriptorV1,
    configuration: HumanAuthorityConfigurationV1,
    configuration_files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
}

pub(super) struct OwnedRetained {
    pub(super) installation_id: Uuid,
    pub(super) store: Store,
    pub(super) source: OwnedSourceToken,
    pub(super) owner: OwnedHumanSources,
}

impl NativeIdentityFixture {
    pub(super) fn new(tenant_id: &str) -> Self {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let installation_id = Uuid::new_v4();
        let parent = root.persistent_child("source-0", true).unwrap().unwrap();
        let descriptor = Store::create_fresh_owned_tenant(
            &parent.path().join("tenant.sqlite"),
            tenant_id,
            installation_id,
            Redactor::new(vec![]),
            10_000,
            AuditCapacityPolicyV1::resolved(10_000),
        )
        .unwrap();
        let config = root
            .persistent_child("configuration", true)
            .unwrap()
            .unwrap();
        let control = config
            .persistent_create("control.json", b"synthetic configuration")
            .unwrap();
        let credentials = config
            .persistent_create("credentials.json", b"synthetic reference")
            .unwrap();
        let configuration = HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "ac".repeat(32),
            oidc: None,
            files: vec![
                HumanConfigurationFileV1 {
                    kind: HumanConfigurationFileKindV1::ControlConfiguration,
                    storage_binding: binding(&config, "control.json"),
                },
                HumanConfigurationFileV1 {
                    kind: HumanConfigurationFileKindV1::TechnicalCredentials,
                    storage_binding: binding(&config, "credentials.json"),
                },
            ],
        };
        let configuration_files = vec![
            (HumanConfigurationFileKindV1::ControlConfiguration, control),
            (
                HumanConfigurationFileKindV1::TechnicalCredentials,
                credentials,
            ),
        ];
        Self {
            _temporary: temporary,
            root,
            installation_id,
            tenant_id: tenant_id.into(),
            descriptor,
            configuration,
            configuration_files,
        }
    }

    pub(super) fn path(&self) -> PathBuf {
        self.descriptor.storage_binding.path()
    }

    pub(super) fn try_reopen(&self, manifest_name: &str) -> anyhow::Result<OwnedRetained> {
        let descriptors = vec![self.descriptor.clone()];
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: self.installation_id,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: descriptors.clone(),
            configuration: self.configuration.clone(),
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest()?;
        let config = Directory::open_existing(&self.root.path().join("configuration"))?;
        let manifest = config.persistent_create(manifest_name, &serde_json::to_vec(&closure)?)?;
        let owner = OwnedHumanSources::acquire(
            manifest,
            HumanSourcesConfigurationV1::new(
                descriptors,
                closure.configuration,
                self.configuration_files.clone(),
            )?,
        )?;
        let source = owner.source_token(self.descriptor.source_id)?;
        let startup = Store::open_review_startup_with_origin(
            &self.descriptor.storage_binding.path(),
            &self.tenant_id,
            Redactor::new(vec![]),
            10_000,
            &source,
            true,
        )?;
        let epoch = owner.try_write_epoch()?;
        let revision = startup.current_incarnation_revision(&epoch)?;
        startup.append_incarnation(&epoch, &source, Uuid::new_v4(), revision)?;
        let store = startup.retain(&epoch, &source)?;
        drop(epoch);
        Ok(OwnedRetained {
            installation_id: self.installation_id,
            store,
            source,
            owner,
        })
    }

    pub(super) fn open(&self, manifest_name: &str) -> OwnedRetained {
        self.try_reopen(manifest_name).unwrap()
    }
}

impl OwnedRetained {
    pub(super) fn control(&self, change: IdentityChangeV1) -> IdentityMutationV1 {
        by(
            PrincipalRefV1::trusted_control(
                self.installation_id,
                TrustedControlComponentV1::Installer,
            ),
            change,
        )
    }

    pub(super) fn mutate(
        &self,
        mutation: &IdentityMutationV1,
    ) -> anyhow::Result<IdentityReceiptV1> {
        let epoch = self.owner.try_write_epoch()?;
        self.store
            .mutate_identity_scoped(&epoch, &self.source, mutation)
    }

    pub(super) fn provision(
        &self,
        provision: &LocalHumanProvisionV1,
    ) -> anyhow::Result<Vec<IdentityReceiptV1>> {
        let epoch = self.owner.try_write_epoch()?;
        self.store
            .provision_local_human_scoped(&epoch, &self.source, provision)
    }

    pub(super) fn authorize(
        &self,
        principal: &PrincipalRefV1,
        membership_id: &str,
        expected_revision: u64,
        mode: ContextModeV1,
    ) -> anyhow::Result<AuthorizedScopeV1> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.source)?;
        self.store.authorize_human_context_scoped(
            &access,
            principal,
            membership_id,
            expected_revision,
            mode,
        )
    }

    pub(super) fn authorized_grant(
        &self,
        scope: &AuthorizedScopeV1,
        resource: &ResourceRefV1,
        permission: ResourcePermissionV1,
    ) -> anyhow::Result<Option<ResourceGrantV1>> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.source)?;
        self.store
            .authorized_resource_grant_scoped(&access, scope, resource, permission)
    }

    pub(super) fn resource_grant(
        &self,
        resource: &ResourceRefV1,
    ) -> anyhow::Result<Option<ResourceGrantV1>> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.source)?;
        self.store.identity_resource_grant_scoped(&access, resource)
    }

    pub(super) fn memberships(
        &self,
        principal: &PrincipalRefV1,
    ) -> anyhow::Result<Vec<MembershipV1>> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.source)?;
        self.store.identity_memberships_scoped(&access, principal)
    }

    pub(super) fn account(
        &self,
        principal: &PrincipalRefV1,
    ) -> anyhow::Result<Option<HumanAccountV1>> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.source)?;
        self.store.human_account_scoped(&access, principal)
    }

    pub(super) fn authorization_revision(&self) -> anyhow::Result<u64> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.source)?;
        self.store.identity_authorization_revision_scoped(&access)
    }

    pub(super) fn head(&self) -> (i64, String) {
        let db = self.store.db.lock().unwrap();
        audit_head(&db).unwrap()
    }

    pub(super) fn known_session(&self, session: &str) {
        let epoch = self.owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &self.source).unwrap();
        let mut db = self.store.db.lock().unwrap();
        let tx = self
            .store
            .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
            .unwrap();
        let mut event = Event::new("fixture.authorized");
        event.session_id = Some(session.into());
        let (event, payload) = self.store.prepare_event(event).unwrap();
        self.store
            .append_in_transaction(&tx, event, payload)
            .unwrap();
        self.store.commit_checked(tx).unwrap();
    }

    pub(super) fn verify_integrity(&self) {
        let epoch = self.owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &self.source).unwrap();
        let mut db = self.store.db.lock().unwrap();
        let tx = self
            .store
            .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
            .unwrap();
        tx.require_business_access().unwrap();
        validate_schema(&tx, false).unwrap();
        Store::validate_metadata(&tx, self.store.tenant_id()).unwrap();
        let integrity = Store::check_integrity(&tx).unwrap();
        assert!(integrity.valid);
        control::validate(&tx).unwrap();
        self.store.commit_checked(tx).unwrap();
    }
}

pub(super) fn by(actor: PrincipalRefV1, change: IdentityChangeV1) -> IdentityMutationV1 {
    IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor,
        change,
    }
}

fn preparation(
    retained: &OwnedRetained,
    capabilities: &[HumanCapabilityV1],
) -> (LocalHumanProvisionV1, MembershipV1) {
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: retained.installation_id.to_string(),
        account_id: Uuid::new_v4().to_string(),
    };
    let token = generate_local_credential().unwrap();
    let membership = MembershipV1 {
        version: 1,
        membership_id: Uuid::new_v4().to_string(),
        principal: principal.clone(),
        tenant_id: "tenant-a".into(),
        organization_scope: "organization-a".into(),
        revision: 1,
        active: true,
        capabilities: capabilities.iter().copied().collect(),
    };
    let provision = LocalHumanProvisionV1 {
        version: 1,
        mutations: [
            retained.control(IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: principal.clone(),
                    display_name: "Human rights reader".into(),
                    revision: 1,
                    active: true,
                },
            }),
            retained.control(IdentityChangeV1::Credential {
                expected_revision: 0,
                binding: LocalCredentialV1 {
                    version: 1,
                    credential_id: Uuid::new_v4().to_string(),
                    principal,
                    sha256_digest: hex::encode(Sha256::digest(token.as_bytes())),
                    revision: 1,
                    active: true,
                    expires_at: None,
                },
            }),
            retained.control(IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: membership.clone(),
            }),
        ],
    };
    (provision, membership)
}

fn refusal(result: anyhow::Result<impl std::fmt::Debug>) -> Option<IdentityFailureV1> {
    result
        .unwrap_err()
        .downcast_ref::<IdentityFailureV1>()
        .copied()
}

fn membership_change(
    retained: &OwnedRetained,
    actor: Option<&PrincipalRefV1>,
    membership: &MembershipV1,
    capabilities: &[HumanCapabilityV1],
    active: bool,
) -> IdentityMutationV1 {
    let change = IdentityChangeV1::Membership {
        expected_revision: membership.revision,
        membership: MembershipV1 {
            revision: membership.revision + 1,
            active,
            capabilities: capabilities.iter().copied().collect(),
            ..membership.clone()
        },
    };
    match actor {
        Some(actor) => by(actor.clone(), change),
        None => retained.control(change),
    }
}

fn next(
    membership: &MembershipV1,
    capabilities: &[HumanCapabilityV1],
    active: bool,
) -> MembershipV1 {
    MembershipV1 {
        revision: membership.revision + 1,
        active,
        capabilities: capabilities.iter().copied().collect(),
        ..membership.clone()
    }
}

fn session_grant(
    owner: &PrincipalRefV1,
    session: &str,
    shares: Vec<ResourceShareV1>,
    revision: u64,
) -> ResourceGrantV1 {
    ResourceGrantV1 {
        version: 1,
        tenant_id: "tenant-a".into(),
        organization_scope: "organization-a".into(),
        resource: ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: session.into(),
        },
        owner: owner.clone(),
        revision,
        active: true,
        shares,
    }
}

#[test]
fn organization_administrators_cannot_introduce_control_only_capabilities() {
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    // The administrator holds what it delegates: delegation never escalates.
    let (admin, admin_membership) = preparation(
        &retained,
        &[
            HumanCapabilityV1::ManageMemberships,
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ReadContent,
        ],
    );
    retained.provision(&admin).unwrap();
    let (member, member_membership) = preparation(&retained, &[HumanCapabilityV1::ReadMetadata]);
    retained.provision(&member).unwrap();
    let grant = |capabilities: &[HumanCapabilityV1], revision: u64| {
        by(
            admin_membership.principal.clone(),
            IdentityChangeV1::Membership {
                expected_revision: revision,
                membership: MembershipV1 {
                    revision: revision + 1,
                    capabilities: capabilities.iter().copied().collect(),
                    ..member_membership.clone()
                },
            },
        )
    };
    for capability in NEW_CAPABILITIES {
        let head = retained.head();
        assert_eq!(
            refusal(retained.mutate(&grant(&[HumanCapabilityV1::ReadMetadata, capability], 1))),
            Some(IdentityFailureV1::PermissionDenied),
            "an organization administrator must not grant {capability:?}"
        );
        assert_eq!(retained.head(), head);
    }
    // The existing organization delegation is unchanged by the fence.
    retained
        .mutate(&grant(
            &[
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadContent,
            ],
            1,
        ))
        .unwrap();
    // Trusted control may still introduce a control-only capability.
    retained
        .mutate(
            &retained.control(IdentityChangeV1::Membership {
                expected_revision: 2,
                membership: MembershipV1 {
                    revision: 3,
                    capabilities: [
                        HumanCapabilityV1::ReadMetadata,
                        HumanCapabilityV1::ReadContent,
                        HumanCapabilityV1::LaunchSession,
                    ]
                    .into_iter()
                    .collect(),
                    ..member_membership
                },
            }),
        )
        .unwrap();
}

#[test]
fn control_only_capabilities_are_kept_or_removed_never_reintroduced_by_an_administrator() {
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let (admin, admin_membership) = preparation(
        &retained,
        &[
            HumanCapabilityV1::ManageMemberships,
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ReadContent,
        ],
    );
    retained.provision(&admin).unwrap();
    let (member, member_membership) = preparation(
        &retained,
        &[
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::LaunchSession,
        ],
    );
    retained.provision(&member).unwrap();
    let actor = Some(&admin_membership.principal);
    use HumanCapabilityV1 as C;
    // Keep: the existing control-only right survives another change.
    retained
        .mutate(&membership_change(
            &retained,
            actor,
            &member_membership,
            &[C::ReadMetadata, C::ReadContent, C::LaunchSession],
            true,
        ))
        .unwrap();
    let kept = next(
        &member_membership,
        &[C::ReadMetadata, C::ReadContent, C::LaunchSession],
        true,
    );
    // Remove: allowed.
    retained
        .mutate(&membership_change(
            &retained,
            actor,
            &kept,
            &[C::ReadMetadata],
            true,
        ))
        .unwrap();
    let removed = next(&kept, &[C::ReadMetadata], true);
    // Re-add after removal: refused.
    let head = retained.head();
    assert_eq!(
        refusal(retained.mutate(&membership_change(
            &retained,
            actor,
            &removed,
            &[C::ReadMetadata, C::LaunchSession],
            true
        ))),
        Some(IdentityFailureV1::PermissionDenied)
    );
    assert_eq!(retained.head(), head);
    // Reactivation of an inactive membership that holds it: refused.
    retained
        .mutate(&membership_change(
            &retained,
            None,
            &removed,
            &[C::ReadMetadata, C::LaunchSession],
            false,
        ))
        .unwrap();
    let inactive = next(&removed, &[C::ReadMetadata, C::LaunchSession], false);
    assert_eq!(
        refusal(retained.mutate(&membership_change(
            &retained,
            actor,
            &inactive,
            &[C::ReadMetadata, C::LaunchSession],
            true
        ))),
        Some(IdentityFailureV1::PermissionDenied),
        "reactivating a control-only right is introducing it again"
    );
    // Self-grant of a new capability: refused.
    assert_eq!(
        refusal(retained.mutate(&membership_change(
            &retained,
            actor,
            &admin_membership,
            &[
                C::ManageMemberships,
                C::ReadMetadata,
                C::ReadContent,
                C::ReadMemberships
            ],
            true
        ))),
        Some(IdentityFailureV1::PermissionDenied)
    );
    drop(retained);
    let reopened = fixture.open("active-2.json");
    reopened.verify_integrity();
}

#[test]
fn launch_grant_does_not_revoke_unrelated_contexts() {
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let (a, a_membership) = preparation(&retained, &[HumanCapabilityV1::ReadMetadata]);
    retained.provision(&a).unwrap();
    let (b, b_membership) = preparation(&retained, &[HumanCapabilityV1::ReadMetadata]);
    retained.provision(&b).unwrap();
    let revision = retained.authorization_revision().unwrap();
    let scope = retained
        .authorize(
            &b_membership.principal,
            &b_membership.membership_id,
            b_membership.revision,
            ContextModeV1::Personal,
        )
        .unwrap();
    retained.known_session("session-launched-by-a");
    retained
        .mutate(&retained.control(IdentityChangeV1::ResourceGrant {
            expected_revision: 0,
            grant: session_grant(&a_membership.principal, "session-launched-by-a", vec![], 1),
        }))
        .unwrap();
    assert_eq!(
        retained.authorization_revision().unwrap(),
        revision,
        "a first binding only adds rights"
    );
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: "session-launched-by-a".into(),
    };
    assert!(
        retained
            .authorized_grant(&scope, &resource, ResourcePermissionV1::Metadata)
            .unwrap()
            .is_none(),
        "B's context is still current and still does not see A's session"
    );
    drop(retained);
    let reopened = fixture.open("active-2.json");
    reopened.verify_integrity();
}

#[test]
fn grant_reduction_still_revokes_contexts() {
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let (a, a_membership) = preparation(&retained, &[HumanCapabilityV1::ReadMetadata]);
    retained.provision(&a).unwrap();
    let (b, b_membership) = preparation(&retained, &[HumanCapabilityV1::ReadMetadata]);
    retained.provision(&b).unwrap();
    retained.known_session("session-shared-then-withdrawn");
    let shared = session_grant(
        &a_membership.principal,
        "session-shared-then-withdrawn",
        vec![ResourceShareV1 {
            principal: b_membership.principal.clone(),
            permissions: [ResourcePermissionV1::Metadata].into_iter().collect(),
        }],
        1,
    );
    retained
        .mutate(&retained.control(IdentityChangeV1::ResourceGrant {
            expected_revision: 0,
            grant: shared.clone(),
        }))
        .unwrap();
    let scope = retained
        .authorize(
            &b_membership.principal,
            &b_membership.membership_id,
            b_membership.revision,
            ContextModeV1::Personal,
        )
        .unwrap();
    let resource = shared.resource.clone();
    assert!(
        retained
            .authorized_grant(&scope, &resource, ResourcePermissionV1::Metadata)
            .unwrap()
            .is_some()
    );
    let revision = retained.authorization_revision().unwrap();
    retained
        .mutate(&retained.control(IdentityChangeV1::ResourceGrant {
            expected_revision: 1,
            grant: ResourceGrantV1 {
                revision: 2,
                shares: vec![],
                ..shared
            },
        }))
        .unwrap();
    assert_eq!(retained.authorization_revision().unwrap(), revision + 1);
    assert_eq!(
        refusal(retained.authorized_grant(&scope, &resource, ResourcePermissionV1::Metadata)),
        Some(IdentityFailureV1::ContextRevoked),
        "a context issued before the withdrawal no longer reads"
    );
}

#[test]
fn approval_rights_pass_only_from_a_holder() {
    use HumanCapabilityV1 as C;
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let (plain, plain_membership) =
        preparation(&retained, &[C::ManageMemberships, C::ReadMetadata]);
    retained.provision(&plain).unwrap();
    let (holder, holder_membership) = preparation(
        &retained,
        &[
            C::ManageMemberships,
            C::ReadMetadata,
            C::ApproveLaunch,
            C::ApproveEgress,
        ],
    );
    retained.provision(&holder).unwrap();
    let (member, mut member_membership) = preparation(&retained, &[C::ReadMetadata]);
    retained.provision(&member).unwrap();
    let plain_actor = Some(&plain_membership.principal);
    let holder_actor = Some(&holder_membership.principal);
    for capability in [C::ApproveLaunch, C::ApproveEgress] {
        let head = retained.head();
        assert_eq!(
            refusal(retained.mutate(&membership_change(
                &retained,
                plain_actor,
                &member_membership,
                &[C::ReadMetadata, capability],
                true
            ))),
            Some(IdentityFailureV1::PermissionDenied),
            "a non-holder never passes {capability:?} to another member"
        );
        assert_eq!(
            refusal(retained.mutate(&membership_change(
                &retained,
                plain_actor,
                &plain_membership,
                &[C::ManageMemberships, C::ReadMetadata, capability],
                true
            ))),
            Some(IdentityFailureV1::PermissionDenied),
            "a non-holder never grants {capability:?} to itself"
        );
        assert_eq!(retained.head(), head);
        let mut granted = member_membership.capabilities.clone();
        granted.insert(capability);
        let granted: Vec<C> = granted.into_iter().collect();
        retained
            .mutate(&membership_change(
                &retained,
                holder_actor,
                &member_membership,
                &granted,
                true,
            ))
            .unwrap_or_else(|error| panic!("a holder passes {capability:?}: {error:#}"));
        member_membership = next(&member_membership, &granted, true);
    }
    // Trusted control removes a right that the former holder cannot restore.
    retained
        .mutate(&membership_change(
            &retained,
            None,
            &holder_membership,
            &[C::ManageMemberships, C::ReadMetadata, C::ApproveLaunch],
            true,
        ))
        .unwrap();
    let removed = next(
        &holder_membership,
        &[C::ManageMemberships, C::ReadMetadata, C::ApproveLaunch],
        true,
    );
    assert_eq!(
        refusal(retained.mutate(&membership_change(
            &retained,
            holder_actor,
            &removed,
            &[
                C::ManageMemberships,
                C::ReadMetadata,
                C::ApproveLaunch,
                C::ApproveEgress
            ],
            true
        ))),
        Some(IdentityFailureV1::PermissionDenied),
        "approve_egress is not self-reactivated after removal"
    );
    drop(retained);
    // Every accepted change replays at reopen.
    let reopened = fixture.open("active-2.json");
    assert!(reopened.store.healthy());
    assert_eq!(
        reopened.memberships(&removed.principal).unwrap(),
        vec![removed]
    );
}

#[test]
fn rebinding_a_tombstoned_resource_advances_the_revision() {
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let (a, a_membership) = preparation(&retained, &[HumanCapabilityV1::ReadMetadata]);
    retained.provision(&a).unwrap();
    retained.known_session("session-bound-twice");
    let bound = session_grant(&a_membership.principal, "session-bound-twice", vec![], 1);
    retained
        .mutate(&retained.control(IdentityChangeV1::ResourceGrant {
            expected_revision: 0,
            grant: bound.clone(),
        }))
        .unwrap();
    let first = retained.authorization_revision().unwrap();
    retained
        .mutate(&retained.control(IdentityChangeV1::ResourceGrant {
            expected_revision: 1,
            grant: ResourceGrantV1 {
                revision: 2,
                active: false,
                ..bound.clone()
            },
        }))
        .unwrap();
    let tombstoned = retained.authorization_revision().unwrap();
    assert_eq!(tombstoned, first + 1, "a tombstone withdraws rights");
    retained
        .mutate(&retained.control(IdentityChangeV1::ResourceGrant {
            expected_revision: 2,
            grant: ResourceGrantV1 {
                revision: 3,
                ..bound
            },
        }))
        .unwrap();
    assert_eq!(
        retained.authorization_revision().unwrap(),
        tombstoned + 1,
        "only a first binding keeps the revision; a re-binding is a new authorization"
    );
    drop(retained);
    let reopened = fixture.open("active-2.json");
    reopened.verify_integrity();
}
