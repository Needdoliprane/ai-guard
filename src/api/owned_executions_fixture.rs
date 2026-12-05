//! Natively prepared two-tenant owned gateway with one owned broker enrolled
//! per tenant, for the execution profile tests. Every Store is created fresh
//! by the native setup; nothing is adopted or migrated. The broker bindings
//! come from the real offline enrollment (backup proof, durable plan, grant
//! and digest-only binding), with the control stopped, before the gateway
//! opens the same union and rebuilds its candidate index.
#[cfg(unix)]
pub(crate) use super::stop_tests::with_stopped_owned_worker_for_test;
use super::*;
use crate::{
    audit::HumanSourceAccess,
    broker_registry::BrokerRuntimeKindV1,
    control::{
        NetworkV1, RestartPolicyV1, RuntimeKindV1, SecurityPresetV1,
        session_control::{
            ProvisionSessionLaunchTargetV1, SessionLaunchPrepareRequestV1, SessionLaunchReceiptV1,
            SessionLaunchRequestV1, SessionLaunchTargetRecordV1,
        },
        session_execution::{SessionExecutionTargetV1, SessionLaunchTemplateV1},
    },
    human_authority::{
        broker_identity::{
            BrokerEnrollmentRequestV1, BrokerIdentityBackupV1, BrokerIdentityMaintenance,
            BrokerRevocationRequestV1, BrokerRevocationScopeV1,
        },
        startup::HumanOwnedStartupBundle,
    },
    identity::{ContextModeV1, HumanCapabilityV1, PrincipalRefV1},
    model::CommandSpec,
};
use anyhow::Context;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(crate) const TENANT_A: &str = "tenant-a";
pub(crate) const TENANT_B: &str = "tenant-b";
/// Canonical loopback origin pinned in the enrollment; tests drive the
/// router in process, so no listener is bound at this address.
pub(crate) const GATEWAY_ORIGIN: &str = "http://127.0.0.1:18787";

/// One enrolled owned broker: its private bearer and its public handoff.
pub(crate) struct EnrolledBroker {
    pub(crate) broker_id: Uuid,
    pub(crate) bearer: String,
    pub(crate) enrollment: Value,
}

/// Committed launches of the offline catalogue phase, by fixture role.
pub(crate) struct FixtureLaunches {
    /// Tenant A, current version 2 target designating broker A.
    pub(crate) a_open: SessionLaunchReceiptV1,
    /// Tenant A, launched on revision 1, then re-provisioned at revision 2.
    pub(crate) a_reprovisioned: SessionLaunchReceiptV1,
    /// Tenant A, version 1 catalogue target without execution content.
    pub(crate) a_catalogue_only: SessionLaunchReceiptV1,
    /// Tenant A, version 2 target designating another broker.
    pub(crate) a_other_broker: SessionLaunchReceiptV1,
    /// Tenant B, current version 2 target designating broker B.
    pub(crate) b_open: SessionLaunchReceiptV1,
    /// Tenant A, launched by a second operator who then lost launch_session.
    pub(crate) a_initiator_revoked: SessionLaunchReceiptV1,
    /// Tenant A, launched on revision 1, then deactivated at revision 2.
    pub(crate) a_deactivated: SessionLaunchReceiptV1,
    /// Tenant A, launched with a deadline of a few seconds, closed before the
    /// fixture returns; only with `FollowUp::ExpiringLaunch`, so that only the
    /// test needing that deadline waits for it.
    pub(crate) a_expiring: Option<SessionLaunchReceiptV1>,
    /// Tenant A, a Podman template designating broker A, granted for Docker.
    pub(crate) a_wrong_runtime: SessionLaunchReceiptV1,
    /// Tenant A, launched on revision 1 designating broker A, then
    /// re-provisioned at revision 2 designating the second tenant-A broker.
    pub(crate) a_redesignated: SessionLaunchReceiptV1,
}

/// Deadline of the expiring launch, after its commit.
pub(crate) const EXPIRING_LAUNCH_SECONDS: i64 = 3;

/// Maintenance applied after the first enrollment session, in a new one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FollowUp {
    None,
    /// Revoke broker B's grant (its binding stays, no longer granted).
    RevokeGrantB,
    /// Enroll broker A again with a replaced active grant: new incarnation.
    ReplaceIncarnationA,
    /// The catalogue also provisions local humans and one native session per
    /// tenant, for the STOP tests; no maintenance follows.
    LocalSessions,
    /// Enroll a second owned broker in tenant A, `broker_a2`.
    SecondBrokerA,
    /// The catalogue also commits one launch per way its initiator loses the
    /// right afterwards; no maintenance follows.
    InitiatorVariants,
    /// The catalogue also commits a launch with a deadline of a few seconds,
    /// and the fixture waits until it has passed; no maintenance follows.
    ExpiringLaunch,
    /// Like `LocalSessions`, plus a `SettleExecution` administrator and extra
    /// open tenant-A launches for full V1 lifecycle / D2 / native R5 tests.
    ExecutionLifecycle,
}

/// Launches of tenant A designating broker A whose initiator, a local human,
/// lost the right after committing them, one per way.
pub(crate) struct InitiatorVariants {
    /// The initiator's account was deactivated.
    pub(crate) account_inactive: SessionLaunchReceiptV1,
    /// The initiator's membership was deactivated.
    pub(crate) membership_inactive: SessionLaunchReceiptV1,
    /// The initiator moved to another organization: its launching membership
    /// was closed and a new one, still with launch_session, opened elsewhere.
    pub(crate) organization_changed: SessionLaunchReceiptV1,
    /// The target was re-provisioned without the initiator among its launchers.
    pub(crate) launcher_removed: SessionLaunchReceiptV1,
}

/// One local human of the fixture: its principal and private bearer.
pub(crate) struct LocalHuman {
    pub(crate) principal: PrincipalRefV1,
    pub(crate) bearer: String,
}

/// Local humans and their two native sessions, for the STOP tests. Tenant A's
/// session is shared with `metadata` to `a_stopper` and `a_reader`.
pub(crate) struct LocalSessions {
    pub(crate) a_launcher: LocalHuman,
    /// `stop_session`, with a `metadata` share on the session.
    pub(crate) a_stopper: LocalHuman,
    /// `stop_session`, without any share on the session.
    pub(crate) a_unshared_stopper: LocalHuman,
    /// A `metadata` share on the session, without `stop_session`.
    pub(crate) a_reader: LocalHuman,
    /// `stop_session` and an administration capability
    /// (`read_tenant_metadata`), with a `metadata` share on the session.
    pub(crate) a_administrator: LocalHuman,
    pub(crate) a_launch: SessionLaunchReceiptV1,
    pub(crate) b_launcher: LocalHuman,
    /// `stop_session` in tenant B, without access to tenant A.
    pub(crate) b_stopper: LocalHuman,
    pub(crate) b_launch: SessionLaunchReceiptV1,
    /// `settle_execution` + administration metadata on tenant A (only populated
    /// for `FollowUp::ExecutionLifecycle`).
    pub(crate) a_settler: Option<LocalHuman>,
    /// Additional open tenant-A launches (only populated for `FollowUp::ExecutionLifecycle`).
    pub(crate) extra_a_launches: Vec<SessionLaunchReceiptV1>,
    /// Open tenant-A launches designated to `broker_a2` (only populated for `FollowUp::ExecutionLifecycle`).
    pub(crate) extra_a2_launches: Vec<SessionLaunchReceiptV1>,
}

pub(crate) struct NativeBrokerFixture {
    _files: tempfile::TempDir,
    root: PathBuf,
    pub(crate) state: GatewayState,
    pub(crate) broker_a: EnrolledBroker,
    pub(crate) broker_b: EnrolledBroker,
    /// Broker A's bearer of the replacing incarnation, after that follow-up.
    pub(crate) broker_a_replaced: Option<EnrolledBroker>,
    /// A second broker of tenant A, after `FollowUp::SecondBrokerA`.
    pub(crate) broker_a2: Option<EnrolledBroker>,
    pub(crate) launches: FixtureLaunches,
    /// Local humans and their sessions, with `FollowUp::LocalSessions`.
    pub(crate) local: Option<LocalSessions>,
    /// With `FollowUp::InitiatorVariants`.
    pub(crate) initiators: Option<InitiatorVariants>,
}

fn operator(issuer: &str, subject: &str) -> anyhow::Result<PrincipalRefV1> {
    Ok(serde_json::from_value(json!({
        "kind": "human_oidc",
        "issuer": issuer,
        "subject": subject,
    }))?)
}

pub(crate) fn fixture_template() -> SessionLaunchTemplateV1 {
    SessionLaunchTemplateV1 {
        conversation: None,
        version: 1,
        command: CommandSpec {
            argv: vec!["/bin/echo".into(), "sandbox-ok".into()],
            cwd: "/workspace".into(),
        },
        profile: "strict".into(),
        runtime_kind: RuntimeKindV1::Docker,
        image_ref: "ai-guard/worker:fixture".into(),
        image_id: format!("sha256:{}", "a".repeat(64)),
        network: NetworkV1::None,
        cpu_millis: 2000,
        memory_bytes: 1_073_741_824,
        pids_limit: 256,
        timeout_seconds: 60,
        security_preset: SecurityPresetV1::FixedSandboxV2,
        restart_policy: RestartPolicyV1::No,
        workspace_import_policy_version: 1,
        provider: "generic".into(),
        capture_output: false,
        egress: None,
        provider_resolution: None,
    }
}

/// Offline catalogue session of one tenant source in the maintenance union:
/// provisions targets and commits nominative launches through the real Store
/// entries, before any gateway opens the same union.
pub(super) struct Catalogue<'a> {
    pub(super) bundle: &'a HumanOwnedStartupBundle,
    pub(super) tenant: &'static str,
    pub(super) principal: PrincipalRefV1,
}

impl Catalogue<'_> {
    /// The declared installer of the installation that created this tenant's
    /// Store: the only trusted-control actor a native Store15/16 admits.
    fn installer(&self) -> anyhow::Result<PrincipalRefV1> {
        let descriptor = self
            .bundle
            .owner
            .closure()
            .sources
            .iter()
            .find(|source| source.tenant_id.as_deref() == Some(self.tenant))
            .context("fixture tenant source absent")?;
        Ok(PrincipalRefV1::trusted_control(
            descriptor.installation_id,
            crate::identity::TrustedControlComponentV1::Installer,
        ))
    }

    pub(super) fn source(
        &self,
    ) -> anyhow::Result<(crate::human_authority::OwnedSourceToken, &Store)> {
        let source_id = self
            .bundle
            .owner
            .closure()
            .sources
            .iter()
            .find(|source| source.tenant_id.as_deref() == Some(self.tenant))
            .context("fixture tenant source absent")?
            .source_id;
        Ok((
            self.bundle.owner.source_token(source_id)?,
            self.bundle
                .stores
                .get(&source_id)
                .context("fixture tenant store absent")?,
        ))
    }

    pub(super) fn provision(
        &self,
        target_id: Uuid,
        revision: u64,
        execution: Option<SessionExecutionTargetV1>,
    ) -> anyhow::Result<()> {
        self.provision_as(target_id, revision, execution, true)
    }

    fn provision_as(
        &self,
        target_id: Uuid,
        revision: u64,
        execution: Option<SessionExecutionTargetV1>,
        active: bool,
    ) -> anyhow::Result<()> {
        let (token, store) = self.source()?;
        let epoch = self.bundle.owner.try_write_epoch()?;
        store.provision_session_launch_target_scoped(
            &epoch,
            &token,
            &ProvisionSessionLaunchTargetV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                expected_revision: revision - 1,
                target: SessionLaunchTargetRecordV1 {
                    display_name: None,
                    version: if execution.is_some() { 2 } else { 1 },
                    launch_target_id: target_id,
                    revision,
                    tenant_id: self.tenant.into(),
                    organization_scope: format!("org-{}", &self.tenant[self.tenant.len() - 1..]),
                    active,
                    launchers: vec![self.principal.clone()],
                    execution,
                },
            },
        )?;
        Ok(())
    }

    pub(super) fn launch(
        &self,
        target_id: Uuid,
        revision: u64,
    ) -> anyhow::Result<SessionLaunchReceiptV1> {
        self.launch_within(target_id, revision, chrono::Duration::hours(4))
    }

    /// The current personal scope of this principal and the discovery
    /// generation, as the gateway would build them for a request. An OIDC
    /// context carries the ceiling of its verified token; this offline
    /// operator's token grants launch_session. A local one has no ceiling.
    pub(super) fn scope(
        &self,
    ) -> anyhow::Result<(
        crate::identity::AuthorizedScopeV1,
        crate::audit::HumanDiscoveryGeneration,
    )> {
        let (token, store) = self.source()?;
        let epoch = self.bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let membership = store
            .identity_memberships_scoped(&access, &self.principal)?
            .into_iter()
            .next()
            .context("fixture operator membership absent")?;
        let revision = store.identity_authorization_revision_scoped(&access)?;
        let generation = store.modern_discovery_generation(&access)?;
        let scope = crate::identity::authorize_context(
            &self.principal,
            &membership,
            ContextModeV1::Personal,
            membership.revision,
        )
        .map_err(|failure| anyhow::anyhow!("fixture operator context refused: {failure:?}"))?
        .at_authorization_revision(revision);
        let scope = if matches!(self.principal, PrincipalRefV1::HumanOidc { .. }) {
            scope
                .restrict_capabilities([HumanCapabilityV1::LaunchSession].into_iter().collect())
                .map_err(|failure| {
                    anyhow::anyhow!("fixture operator ceiling refused: {failure:?}")
                })?
        } else {
            scope
        };
        Ok((scope, generation))
    }

    /// One local human of this tenant and organization, with a bearer.
    pub(super) fn provision_local(
        &self,
        name: &str,
        capabilities: &[HumanCapabilityV1],
    ) -> anyhow::Result<LocalHuman> {
        use crate::identity::{
            HumanAccountV1, IdentityChangeV1, LocalCredentialV1, LocalHumanProvisionV1,
            MembershipV1,
        };
        let descriptor = self
            .bundle
            .owner
            .closure()
            .sources
            .iter()
            .find(|source| source.tenant_id.as_deref() == Some(self.tenant))
            .context("fixture tenant source absent")?;
        let principal = PrincipalRefV1::HumanLocal {
            installation_id: descriptor.installation_id.to_string(),
            account_id: Uuid::new_v4().to_string(),
        };
        let bearer = crate::identity::generate_local_credential()?;
        let installer = self.installer()?;
        let change = |change| fixture_mutation(&installer, change);
        let provision = LocalHumanProvisionV1 {
            version: 1,
            mutations: [
                change(IdentityChangeV1::Account {
                    expected_revision: 0,
                    account: HumanAccountV1 {
                        version: 1,
                        principal: principal.clone(),
                        display_name: format!("Fixture {name}"),
                        revision: 1,
                        active: true,
                    },
                }),
                change(IdentityChangeV1::Credential {
                    expected_revision: 0,
                    binding: LocalCredentialV1 {
                        version: 1,
                        credential_id: Uuid::new_v4().to_string(),
                        principal: principal.clone(),
                        sha256_digest: hex::encode(Sha256::digest(bearer.as_bytes())),
                        revision: 1,
                        active: true,
                        expires_at: None,
                    },
                }),
                change(IdentityChangeV1::Membership {
                    expected_revision: 0,
                    membership: MembershipV1 {
                        version: 1,
                        membership_id: Uuid::new_v4().to_string(),
                        principal: principal.clone(),
                        tenant_id: self.tenant.into(),
                        organization_scope: self.organization(),
                        revision: 1,
                        active: true,
                        capabilities: capabilities.iter().copied().collect(),
                    },
                }),
            ],
        };
        let (token, store) = self.source()?;
        let epoch = self.bundle.owner.try_write_epoch()?;
        store.provision_local_human_scoped(&epoch, &token, &provision)?;
        Ok(LocalHuman { principal, bearer })
    }

    /// Share the session grant of a launch with `metadata` to `readers`.
    fn share_session(
        &self,
        launch: &SessionLaunchReceiptV1,
        readers: &[&PrincipalRefV1],
    ) -> anyhow::Result<()> {
        use crate::identity::{
            IdentityChangeV1, ResourceGrantV1, ResourceKindV1, ResourcePermissionV1, ResourceRefV1,
            ResourceShareV1,
        };
        let mut shares: Vec<ResourceShareV1> = readers
            .iter()
            .map(|principal| ResourceShareV1 {
                principal: (*principal).clone(),
                permissions: [ResourcePermissionV1::Metadata].into_iter().collect(),
            })
            .collect();
        shares.sort_by(|left, right| left.principal.cmp(&right.principal));
        let mutation = fixture_mutation(
            &self.installer()?,
            IdentityChangeV1::ResourceGrant {
                expected_revision: 1,
                grant: ResourceGrantV1 {
                    version: 1,
                    tenant_id: self.tenant.into(),
                    organization_scope: self.organization(),
                    resource: ResourceRefV1 {
                        kind: ResourceKindV1::Session,
                        resource_id: launch.session_id.clone(),
                    },
                    owner: self.principal.clone(),
                    revision: 2,
                    active: true,
                    shares,
                },
            },
        );
        let (token, store) = self.source()?;
        let epoch = self.bundle.owner.try_write_epoch()?;
        store.mutate_identity_scoped(&epoch, &token, &mutation)?;
        Ok(())
    }

    fn organization(&self) -> String {
        format!("org-{}", &self.tenant[self.tenant.len() - 1..])
    }

    /// Withdraw launch_session from this operator's membership, through the
    /// trusted offline control, as an operator changing the membership would.
    fn withdraw_launch_session(&self) -> anyhow::Result<()> {
        self.change_membership(|membership| {
            membership.capabilities = [HumanCapabilityV1::ReadMetadata].into_iter().collect();
        })
    }

    /// Change this principal's membership through the trusted offline control.
    fn change_membership(
        &self,
        edit: impl FnOnce(&mut crate::identity::MembershipV1),
    ) -> anyhow::Result<()> {
        use crate::identity::IdentityChangeV1;
        let (token, store) = self.source()?;
        let membership = {
            let epoch = self.bundle.owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &token)?;
            store
                .identity_memberships_scoped(&access, &self.principal)?
                .into_iter()
                .next()
                .context("fixture operator membership absent")?
        };
        let mut changed = membership.clone();
        changed.revision = membership.revision + 1;
        edit(&mut changed);
        let mutation = fixture_mutation(
            &self.installer()?,
            IdentityChangeV1::Membership {
                expected_revision: membership.revision,
                membership: changed,
            },
        );
        let epoch = self.bundle.owner.try_write_epoch()?;
        store.mutate_identity_scoped(&epoch, &token, &mutation)?;
        Ok(())
    }

    /// A new active membership of this principal in `organization`.
    fn add_membership(
        &self,
        organization: &str,
        capabilities: &[HumanCapabilityV1],
    ) -> anyhow::Result<()> {
        use crate::identity::{IdentityChangeV1, MembershipV1};
        let mutation = fixture_mutation(
            &self.installer()?,
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: MembershipV1 {
                    version: 1,
                    membership_id: Uuid::new_v4().to_string(),
                    principal: self.principal.clone(),
                    tenant_id: self.tenant.into(),
                    organization_scope: organization.into(),
                    revision: 1,
                    active: true,
                    capabilities: capabilities.iter().copied().collect(),
                },
            },
        );
        let (token, store) = self.source()?;
        let epoch = self.bundle.owner.try_write_epoch()?;
        store.mutate_identity_scoped(&epoch, &token, &mutation)?;
        Ok(())
    }

    /// Deactivate this local principal's account, provisioned at revision 1.
    fn deactivate_account(&self, display_name: &str) -> anyhow::Result<()> {
        use crate::identity::{HumanAccountV1, IdentityChangeV1};
        let mutation = fixture_mutation(
            &self.installer()?,
            IdentityChangeV1::Account {
                expected_revision: 1,
                account: HumanAccountV1 {
                    version: 1,
                    principal: self.principal.clone(),
                    display_name: display_name.into(),
                    revision: 2,
                    active: false,
                },
            },
        );
        let (token, store) = self.source()?;
        let epoch = self.bundle.owner.try_write_epoch()?;
        store.mutate_identity_scoped(&epoch, &token, &mutation)?;
        Ok(())
    }

    fn launch_within(
        &self,
        target_id: Uuid,
        revision: u64,
        ttl: chrono::Duration,
    ) -> anyhow::Result<SessionLaunchReceiptV1> {
        let (token, store) = self.source()?;
        let current = || self.scope();
        let expires_at =
            (chrono::Utc::now() + ttl).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let (scope, generation) = current()?;
        let epoch = self.bundle.owner.try_write_epoch()?;
        let (preparation, _) = store.modern_session_launch_prepare(
            &epoch,
            &token,
            &scope,
            &SessionLaunchPrepareRequestV1 {
                conversation: None,
                version: 1,
                operation_id: Uuid::new_v4(),
                launch_target_id: target_id,
                expected_target_revision: revision,
                expires_at,
            },
            generation,
        )?;
        drop(epoch);
        let (scope, generation) = current()?;
        let epoch = self.bundle.owner.try_write_epoch()?;
        let (launch, _) = store.modern_session_launch(
            &epoch,
            &token,
            &scope,
            &SessionLaunchRequestV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                launch_target_id: target_id,
                expected_target_revision: revision,
                preparation_operation_id: preparation.operation_id,
                preparation_input_hash: preparation.input_hash.clone(),
            },
            generation,
        )?;
        Ok(launch)
    }
}

/// A change of the trusted offline control, attributed as the native setup
/// attributes its own: to the declared installer of the installation.
fn fixture_mutation(
    installer: &PrincipalRefV1,
    change: crate::identity::IdentityChangeV1,
) -> crate::identity::IdentityMutationV1 {
    crate::identity::IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor: installer.clone(),
        change,
    }
}

/// A new local launcher of `tenant` who launches its own new target
/// designating `broker`: its catalogue session, the target and the launch.
fn local_launch<'a>(
    tenant: &Catalogue<'a>,
    name: &str,
    broker: Uuid,
) -> anyhow::Result<(Catalogue<'a>, Uuid, SessionLaunchReceiptV1)> {
    let launcher = tenant.provision_local(
        name,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadMetadata,
        ],
    )?;
    let owner = Catalogue {
        bundle: tenant.bundle,
        tenant: tenant.tenant,
        principal: launcher.principal,
    };
    let target = Uuid::new_v4();
    owner.provision(target, 1, Some(execution(broker, "local-a")))?;
    let launch = owner.launch(target, 1)?;
    Ok((owner, target, launch))
}

fn execution(broker_id: Uuid, profile: &str) -> SessionExecutionTargetV1 {
    SessionExecutionTargetV1 {
        version: 1,
        broker_id,
        broker_profile_id: profile.into(),
        source_identity_hash: "b".repeat(64),
        template: fixture_template(),
    }
}

fn catalogue(
    root: &Path,
    issuer: &str,
    [broker_a, broker_b, broker_a2]: [Uuid; 3],
    follow_up: FollowUp,
) -> anyhow::Result<(
    FixtureLaunches,
    Option<LocalSessions>,
    Option<InitiatorVariants>,
)> {
    let (bundle, _technical) = crate::setup::open_owned_maintenance_fixture(root)?;
    let a_seed = Catalogue {
        bundle: &bundle,
        tenant: TENANT_A,
        principal: operator(issuer, &format!("{TENANT_A}-operator"))?,
    };
    let b_seed = Catalogue {
        bundle: &bundle,
        tenant: TENANT_B,
        principal: operator(issuer, &format!("{TENANT_B}-operator"))?,
    };
    // Provision nominative local launchers so these non-OIDC fixture launches
    // carry real HumanLocal attribution (HumanOidc launches without a live
    // admitted OIDC session fail closed under G04/G05).
    let a_local = a_seed.provision_local(
        "tenant A operator",
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadMetadata,
        ],
    )?;
    let a_second_local = a_seed.provision_local(
        "tenant A second operator",
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadMetadata,
        ],
    )?;
    let b_local = b_seed.provision_local(
        "tenant B operator",
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadMetadata,
        ],
    )?;
    let a = Catalogue {
        bundle: &bundle,
        tenant: TENANT_A,
        principal: a_local.principal,
    };
    let a_second = Catalogue {
        bundle: &bundle,
        tenant: TENANT_A,
        principal: a_second_local.principal,
    };
    let b = Catalogue {
        bundle: &bundle,
        tenant: TENANT_B,
        principal: b_local.principal,
    };
    let mut targets = BTreeMap::new();
    for role in ["open", "reprovisioned", "catalogue", "other"] {
        targets.insert(role, Uuid::new_v4());
    }
    a.provision(targets["open"], 1, Some(execution(broker_a, "local-a")))?;
    a.provision(
        targets["reprovisioned"],
        1,
        Some(execution(broker_a, "local-a")),
    )?;
    a.provision(targets["catalogue"], 1, None)?;
    a.provision(
        targets["other"],
        1,
        Some(execution(Uuid::new_v4(), "local-other")),
    )?;
    let a_open = a.launch(targets["open"], 1)?;
    let a_reprovisioned = a.launch(targets["reprovisioned"], 1)?;
    a.provision(
        targets["reprovisioned"],
        2,
        Some(execution(broker_a, "local-a")),
    )?;
    let a_catalogue_only = a.launch(targets["catalogue"], 1)?;
    let a_other_broker = a.launch(targets["other"], 1)?;
    let target_b = Uuid::new_v4();
    b.provision(target_b, 1, Some(execution(broker_b, "local-b")))?;
    let b_open = b.launch(target_b, 1)?;
    // The second operator launches its own target, then loses the right.
    let second_target = Uuid::new_v4();
    a_second.provision(second_target, 1, Some(execution(broker_a, "local-a")))?;
    let a_initiator_revoked = a_second.launch(second_target, 1)?;
    a_second.withdraw_launch_session()?;
    let deactivated = Uuid::new_v4();
    a.provision(deactivated, 1, Some(execution(broker_a, "local-a")))?;
    let a_deactivated = a.launch(deactivated, 1)?;
    a.provision_as(deactivated, 2, Some(execution(broker_a, "local-a")), false)?;
    let wrong_runtime = Uuid::new_v4();
    let mut podman = execution(broker_a, "local-a");
    podman.template.runtime_kind = RuntimeKindV1::Podman;
    a.provision(wrong_runtime, 1, Some(podman))?;
    let a_wrong_runtime = a.launch(wrong_runtime, 1)?;
    let redesignated = Uuid::new_v4();
    a.provision(redesignated, 1, Some(execution(broker_a, "local-a")))?;
    let a_redesignated = a.launch(redesignated, 1)?;
    a.provision(redesignated, 2, Some(execution(broker_a2, "local-a2")))?;
    let local = if matches!(
        follow_up,
        FollowUp::LocalSessions | FollowUp::ExecutionLifecycle
    ) {
        use HumanCapabilityV1::{LaunchSession, ReadMetadata, StopSession};
        let local_session = |catalogue: &Catalogue<'_>,
                             launcher: &LocalHuman,
                             broker: Uuid,
                             profile: &str|
         -> anyhow::Result<SessionLaunchReceiptV1> {
            let owner = Catalogue {
                bundle: catalogue.bundle,
                tenant: catalogue.tenant,
                principal: launcher.principal.clone(),
            };
            let target = Uuid::new_v4();
            owner.provision(target, 1, Some(execution(broker, profile)))?;
            owner.launch(target, 1)
        };
        let a_launcher = a.provision_local("tenant A launcher", &[LaunchSession, ReadMetadata])?;
        let a_stopper = a.provision_local("tenant A stopper", &[StopSession, ReadMetadata])?;
        let a_unshared_stopper =
            a.provision_local("tenant A unshared stopper", &[StopSession, ReadMetadata])?;
        let a_reader = a.provision_local("tenant A reader", &[ReadMetadata])?;
        let a_administrator = a.provision_local(
            "tenant A administrator",
            &[
                StopSession,
                ReadMetadata,
                HumanCapabilityV1::ReadTenantMetadata,
            ],
        )?;
        let a_settler = if follow_up == FollowUp::ExecutionLifecycle {
            Some(a.provision_local(
                "tenant A settler",
                &[
                    HumanCapabilityV1::SettleExecution,
                    ReadMetadata,
                    HumanCapabilityV1::ReadTenantMetadata,
                ],
            )?)
        } else {
            None
        };
        let a_launch = local_session(&a, &a_launcher, broker_a, "local-a")?;
        let extra_a_launches = if follow_up == FollowUp::ExecutionLifecycle {
            vec![
                local_session(&a, &a_launcher, broker_a, "local-a")?,
                local_session(&a, &a_launcher, broker_a, "local-a")?,
                local_session(&a, &a_launcher, broker_a, "local-a")?,
            ]
        } else {
            Vec::new()
        };
        let extra_a2_launches = if follow_up == FollowUp::ExecutionLifecycle {
            vec![
                local_session(&a, &a_launcher, broker_a2, "local-a2")?,
                local_session(&a, &a_launcher, broker_a2, "local-a2")?,
            ]
        } else {
            Vec::new()
        };
        Catalogue {
            bundle: &bundle,
            tenant: TENANT_A,
            principal: a_launcher.principal.clone(),
        }
        .share_session(
            &a_launch,
            &[
                &a_stopper.principal,
                &a_reader.principal,
                &a_administrator.principal,
            ],
        )?;
        let b_launcher = b.provision_local("tenant B launcher", &[LaunchSession, ReadMetadata])?;
        let b_stopper = b.provision_local("tenant B stopper", &[StopSession, ReadMetadata])?;
        let b_launch = local_session(&b, &b_launcher, broker_b, "local-b")?;
        Some(LocalSessions {
            a_launcher,
            a_stopper,
            a_unshared_stopper,
            a_reader,
            a_administrator,
            a_launch,
            b_launcher,
            b_stopper,
            b_launch,
            a_settler,
            extra_a_launches,
            extra_a2_launches,
        })
    } else {
        None
    };
    let initiators = if follow_up == FollowUp::InitiatorVariants {
        let (owner, _, account_inactive) = local_launch(&a, "initiator deactivated", broker_a)?;
        owner.deactivate_account("Fixture initiator deactivated")?;
        let (owner, _, membership_inactive) =
            local_launch(&a, "initiator membership deactivated", broker_a)?;
        owner.change_membership(|membership| membership.active = false)?;
        // A membership's organization is immutable: moving the initiator
        // closes its launching membership and opens one in another
        // organization, where it holds launch_session again.
        let (owner, _, organization_changed) =
            local_launch(&a, "initiator moved to another organization", broker_a)?;
        owner.change_membership(|membership| membership.active = false)?;
        owner.add_membership(
            "org-z",
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
            ],
        )?;
        let (_, target, launcher_removed) =
            local_launch(&a, "initiator removed from launchers", broker_a)?;
        // Re-provisioned by the operator: its launchers list only them.
        a.provision(target, 2, Some(execution(broker_a, "local-a")))?;
        Some(InitiatorVariants {
            account_inactive,
            membership_inactive,
            organization_changed,
            launcher_removed,
        })
    } else {
        None
    };
    // Last, so that its few seconds start as late as possible.
    let a_expiring = if follow_up == FollowUp::ExpiringLaunch {
        let expiring = Uuid::new_v4();
        a.provision(expiring, 1, Some(execution(broker_a, "local-a")))?;
        Some(a.launch_within(
            expiring,
            1,
            chrono::Duration::seconds(EXPIRING_LAUNCH_SECONDS),
        )?)
    } else {
        None
    };
    Ok((
        FixtureLaunches {
            a_open,
            a_reprovisioned,
            a_catalogue_only,
            a_other_broker,
            b_open,
            a_initiator_revoked,
            a_deactivated,
            a_expiring,
            a_wrong_runtime,
            a_redesignated,
        },
        local,
        initiators,
    ))
}

fn private_directory(path: &Path) -> anyhow::Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Consistent single-file copy of a stopped tenant Store, with its digest,
/// in a private directory outside every source directory.
fn backup(root: &Path, tenant: &str, backups: &Path) -> anyhow::Result<BrokerIdentityBackupV1> {
    crate::operations::backup_owned_tenant_store(
        &root.join("tenants").join(tenant).join("audit.sqlite"),
        &backups.join(format!("{tenant}.sqlite")),
    )
}

fn enrollment_request(
    tenant: &str,
    broker_id: Uuid,
    backup: BrokerIdentityBackupV1,
    plan_dir: PathBuf,
) -> BrokerEnrollmentRequestV1 {
    // An owned execution broker enrolls one canonical UUID authority, the
    // runtime authority of every launch it prepares.
    crate::operations::owned_enrollment_request(
        tenant,
        broker_id,
        BrokerRuntimeKindV1::Docker,
        chrono::Utc::now() + chrono::Duration::days(30),
        GATEWAY_ORIGIN,
        backup,
        plan_dir,
    )
}

fn enrolled(plan_dir: &Path, broker_id: Uuid) -> anyhow::Result<EnrolledBroker> {
    let bearer = fs::read_to_string(plan_dir.join("bearer"))?;
    let bearer = bearer
        .strip_suffix('\n')
        .ok_or_else(|| anyhow::anyhow!("fixture bearer framing differs"))?
        .to_owned();
    let enrollment: Value = serde_json::from_slice(&fs::read(plan_dir.join("enrollment.json"))?)?;
    anyhow::ensure!(
        enrollment["subject"]["broker_id"] == broker_id.to_string(),
        "fixture enrollment names another broker"
    );
    Ok(EnrolledBroker {
        broker_id,
        bearer,
        enrollment,
    })
}

/// The natively prepared two-tenant owned installation of the fixture, under
/// `files`, with its OIDC operators; returns its root and the OIDC issuer.
pub(super) fn prepare_root(files: &Path) -> anyhow::Result<(PathBuf, String)> {
    let root = files.join("native");
    let config: Value = serde_json::from_str(include_str!(
        "../../docs/setup/sso/examples/gateway.https.json"
    ))?;
    let issuer = config["gateway"]["provider"]["issuer"]
        .as_str()
        .context("fixture issuer absent")?
        .to_owned();
    let identity = |subject: String| {
        json!({
            "principal": {"kind": "human_oidc", "issuer": issuer, "subject": subject},
            "display_name": format!("Fixture {subject}"),
            "capabilities": ["launch_session"],
        })
    };
    let manifest = json!({
        "version": 2,
        "gateway": config["gateway"],
        "authentication_policy": config["authentication_audit"]["policy"],
        "capacity_plan": config["authentication_audit"]["capacity_plan"],
        "ca_bundle_pem": include_str!("../../tests/diagnose_support/fixtures/public-test-root.pem"),
        "tenants": [
            {"tenant_id": TENANT_A, "organization_id": "org-a", "identities": [
                identity(format!("{TENANT_A}-operator")),
                identity(format!("{TENANT_A}-operator-2")),
            ]},
            {"tenant_id": TENANT_B, "organization_id": "org-b", "identities": [
                identity(format!("{TENANT_B}-operator")),
            ]},
        ],
    });
    crate::setup::prepare_owned_gateway_fixture(&root, manifest)?;
    Ok((root, issuer))
}

impl NativeBrokerFixture {
    pub(crate) fn new() -> anyhow::Result<Self> {
        Self::with(FollowUp::None)
    }

    pub(crate) fn with(follow_up: FollowUp) -> anyhow::Result<Self> {
        Self::build(follow_up, false)
    }

    pub(crate) fn with_activated(follow_up: FollowUp) -> anyhow::Result<Self> {
        Self::build(follow_up, true)
    }

    /// Drain and drop the live owned gateway (releasing every POSIX flock),
    /// execute one offline maintenance pass on the retained union, and reopen
    /// the gateway with a freshly rebuilt CandidateIndex.
    pub(crate) async fn reopen_after_maintenance(
        self,
        work: impl FnOnce(&HumanOwnedStartupBundle) -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let Self {
            _files,
            root,
            state,
            broker_a,
            broker_b,
            broker_a_replaced,
            broker_a2,
            launches,
            local,
            initiators,
        } = self;
        if let Some(retirement) = state.human_retirement() {
            retirement.drain().await?;
        }
        drop(state);
        {
            let (bundle, _technical) = crate::setup::open_owned_maintenance_fixture(&root)?;
            work(&bundle)?;
        }
        let state = crate::setup::open_activated_owned_gateway_fixture(&root)?;
        Ok(Self {
            _files,
            root,
            state,
            broker_a,
            broker_b,
            broker_a_replaced,
            broker_a2,
            launches,
            local,
            initiators,
        })
    }

    fn build(follow_up: FollowUp, activate: bool) -> anyhow::Result<Self> {
        let files = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let (root, issuer) = prepare_root(files.path())?;
        let (broker_a_id, broker_b_id, broker_a2_id) =
            (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        // Offline catalogue: targets, preparations and launches are committed
        // before the enrollment session and before any gateway start.
        let (launches, local, initiators) = catalogue(
            &root,
            &issuer,
            [broker_a_id, broker_b_id, broker_a2_id],
            follow_up,
        )?;
        let backups = files.path().join("backups");
        let plans = files.path().join("plans");
        private_directory(&backups)?;
        private_directory(&plans)?;
        // Backups precede the maintenance session's own incarnation record.
        let backup_a = backup(&root, TENANT_A, &backups)?;
        let backup_b = backup(&root, TENANT_B, &backups)?;
        {
            let (bundle, technical) = crate::setup::open_owned_maintenance_fixture(&root)?;
            let maintenance = BrokerIdentityMaintenance::open(bundle, technical)?;
            maintenance.enroll(enrollment_request(
                TENANT_A,
                broker_a_id,
                backup_a,
                plans.join("a"),
            ))?;
            maintenance.enroll(enrollment_request(
                TENANT_B,
                broker_b_id,
                backup_b,
                plans.join("b"),
            ))?;
        }
        let broker_a = enrolled(&plans.join("a"), broker_a_id)?;
        let broker_b = enrolled(&plans.join("b"), broker_b_id)?;
        // A follow-up is its own maintenance session: its backup is taken
        // once the previous session is closed, as an operator would.
        let mut broker_a2 = None;
        let broker_a_replaced = if matches!(
            follow_up,
            FollowUp::None
                | FollowUp::LocalSessions
                | FollowUp::InitiatorVariants
                | FollowUp::ExpiringLaunch
        ) {
            None
        } else {
            let later = files.path().join("backups-follow-up");
            private_directory(&later)?;
            let tenant = match follow_up {
                FollowUp::RevokeGrantB => TENANT_B,
                _ => TENANT_A,
            };
            let backup = backup(&root, tenant, &later)?;
            let (bundle, technical) = crate::setup::open_owned_maintenance_fixture(&root)?;
            let maintenance = BrokerIdentityMaintenance::open(bundle, technical)?;
            match follow_up {
                FollowUp::RevokeGrantB => {
                    maintenance.revoke(BrokerRevocationRequestV1 {
                        tenant_id: TENANT_B.into(),
                        broker_id: broker_b_id,
                        scope: BrokerRevocationScopeV1::Grant,
                        backup,
                        plan_dir: plans.join("b-revoked"),
                    })?;
                    None
                }
                FollowUp::SecondBrokerA | FollowUp::ExecutionLifecycle => {
                    maintenance.enroll(enrollment_request(
                        TENANT_A,
                        broker_a2_id,
                        backup,
                        plans.join("a2"),
                    ))?;
                    broker_a2 = Some(enrolled(&plans.join("a2"), broker_a2_id)?);
                    None
                }
                _ => {
                    let mut request =
                        enrollment_request(TENANT_A, broker_a_id, backup, plans.join("a-replaced"));
                    request.replace_active_grant = true;
                    maintenance.enroll(request)?;
                    Some(enrolled(&plans.join("a-replaced"), broker_a_id)?)
                }
            }
        };
        let state = if activate {
            crate::setup::open_activated_owned_gateway_fixture(&root)?
        } else {
            crate::setup::open_owned_gateway_fixture(&root)?
        };
        // The expiring launch is closed before its test reads it.
        if let Some(expiring) = &launches.a_expiring {
            let deadline = chrono::DateTime::parse_from_rfc3339(&expiring.conversation.expires_at)?
                .with_timezone(&chrono::Utc);
            let remaining = deadline - chrono::Utc::now() + chrono::Duration::milliseconds(200);
            if let Ok(remaining) = remaining.to_std() {
                std::thread::sleep(remaining);
            }
        }
        Ok(Self {
            _files: files,
            root,
            state,
            broker_a,
            broker_b,
            broker_a_replaced,
            broker_a2,
            launches,
            local,
            initiators,
        })
    }

    pub(super) fn tenant_database(&self, tenant: &str) -> PathBuf {
        self.root.join("tenants").join(tenant).join("audit.sqlite")
    }

    /// Number of audit events of one kind in a tenant's chain.
    pub(crate) fn events_of_kind(&self, tenant: &str, kind: &str) -> anyhow::Result<i64> {
        let db = rusqlite::Connection::open_with_flags(
            self.tenant_database(tenant),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Ok(
            db.query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |row| {
                row.get(0)
            })?,
        )
    }

    /// Fault injection on this disposable fixture only: make every append of
    /// one event kind fail in a tenant's Store, as an unavailable audit would.
    pub(crate) fn refuse_appends_of(&self, tenant: &str, kind: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            kind.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_')),
            "fixture event kind"
        );
        let db = rusqlite::Connection::open_with_flags(
            self.tenant_database(tenant),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.execute_batch(&format!(
            "CREATE TRIGGER fixture_refused_append BEFORE INSERT ON events WHEN NEW.kind='{kind}'
             BEGIN SELECT RAISE(ABORT,'fixture audit unavailable'); END;"
        ))?;
        Ok(())
    }

    /// Sequence and hash of each tenant's audit chain head, read directly
    /// from its Store file, so a test can prove that a read appended nothing.
    pub(crate) fn audit_heads(&self) -> anyhow::Result<Vec<(i64, String)>> {
        [TENANT_A, TENANT_B]
            .iter()
            .map(|tenant| {
                let db = rusqlite::Connection::open_with_flags(
                    self.tenant_database(tenant),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )?;
                Ok(db.query_row(
                    "SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })
            .collect()
    }
}
