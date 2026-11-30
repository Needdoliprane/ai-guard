//! Native owned Store15 regression tests for broker-side OIDC refusal at the
//! conversation bind and emission revalidation seams.
use super::*;
use crate::audit::session_prepare::LaunchInitiator;
use crate::control::session_control::{
    OidcInitiatorSessionV1, ProvisionSessionLaunchTargetV1, SessionConversationChannelV1,
    SessionLaunchPrepareRequestV1, SessionLaunchReceiptV1, SessionLaunchRequestV1,
    SessionLaunchTargetRecordV1,
};
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
    HumanConfigurationFileV1, HumanSourcesConfigurationV1, HumanStorageProfileV1,
    OwnedHumanSources, OwnedSourceToken,
    startup::{
        HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
        observe_human_storage_binding,
    },
};
use crate::identity::{
    HumanAccountV1, IdentityChangeV1, IdentityMutationV1, PrincipalRefV1, TrustedControlComponentV1,
};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

const MAX_EVENTS: u64 = 10_000;
const TENANT_ID: &str = "tenant-a";
const ORG_SCOPE: &str = "org-a";
const FUTURE_DEADLINE: &str = "2126-01-01T00:00:00Z";

struct NativeStore15 {
    _temporary: tempfile::TempDir,
    _files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    opened: HumanOwnedStartupBundle,
    source_id: Uuid,
    source: OwnedSourceToken,
}

impl NativeStore15 {
    fn store(&self) -> &Store {
        &self.opened.stores[&self.source_id]
    }

    fn owner(&self) -> &OwnedHumanSources {
        &self.opened.owner
    }

    fn open() -> anyhow::Result<Self> {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
        let directory = Directory::open_existing(temporary.path())?;
        let installation = Uuid::new_v4();
        let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
        let descriptor = Store::create_fresh_owned_tenant(
            &directory.path().join("tenant.sqlite"),
            TENANT_ID,
            installation,
            Redactor::new(vec![]),
            MAX_EVENTS,
            capacity.clone(),
        )?;
        let files = vec![(
            HumanConfigurationFileKindV1::ControlConfiguration,
            directory.persistent_create("control.json", b"synthetic control")?,
        )];
        let config_files = files
            .iter()
            .map(|(kind, file)| {
                Ok(HumanConfigurationFileV1 {
                    kind: *kind,
                    storage_binding: observe_human_storage_binding(file.path())?,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: installation,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: vec![descriptor.clone()],
            mysql_sources: Vec::new(),
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "ab".repeat(32),
                oidc: None,
                files: config_files,
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        };
        closure.closure_digest = closure.compute_digest()?;
        let manifest =
            directory.persistent_create("manifest.json", &serde_json::to_vec(&closure)?)?;
        let options = HumanOwnedSourceOptions::TenantStore {
            redactor: Redactor::new(vec![]),
            max_events: MAX_EVENTS,
            workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
            capacity,
            retention: Default::default(),
        };
        let opened = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
            manifest,
            configuration: HumanSourcesConfigurationV1::new(
                closure.sources,
                closure.configuration,
                files.clone(),
            )?,
            sources: BTreeMap::from([(descriptor.source_id, options)]),
        })?;
        let source = opened.owner.source_token(descriptor.source_id)?;
        Ok(Self {
            _temporary: temporary,
            _files: files,
            opened,
            source_id: descriptor.source_id,
            source,
        })
    }

    fn head(&self) -> (i64, String) {
        let db = self.store().db.lock().unwrap();
        audit_head(&db).unwrap()
    }

    fn discovery_generation(&self) -> HumanDiscoveryGeneration {
        let epoch = self.owner().try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &self.source).unwrap();
        self.store()
            .with_modern_read(&access, human_modern::discovery_generation)
            .unwrap()
    }

    fn mutate_identity(&self, change: IdentityChangeV1) -> anyhow::Result<()> {
        let epoch = self.owner().try_write_epoch()?;
        self.store().mutate_identity_scoped(
            &epoch,
            &self.source,
            &IdentityMutationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                actor: PrincipalRefV1::trusted_control(
                    self.source.descriptor().installation_id,
                    TrustedControlComponentV1::Installer,
                ),
                change,
            },
        )?;
        Ok(())
    }

    fn provision_principal(&self, principal: &PrincipalRefV1) -> anyhow::Result<MembershipV1> {
        self.mutate_identity(IdentityChangeV1::Account {
            expected_revision: 0,
            account: HumanAccountV1 {
                version: 1,
                principal: principal.clone(),
                display_name: "Synthetic human".into(),
                revision: 1,
                active: true,
            },
        })?;
        let membership = MembershipV1 {
            version: 1,
            membership_id: Uuid::new_v4().to_string(),
            principal: principal.clone(),
            tenant_id: TENANT_ID.into(),
            organization_scope: ORG_SCOPE.into(),
            revision: 1,
            active: true,
            capabilities: [
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::SendSessionMessage,
                HumanCapabilityV1::ReadTenantMetadata,
            ]
            .into_iter()
            .collect(),
        };
        self.mutate_identity(IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: membership.clone(),
        })?;
        Ok(membership)
    }

    fn personal_scope(
        &self,
        principal: &PrincipalRefV1,
        membership: &MembershipV1,
    ) -> AuthorizedScopeV1 {
        let revision = {
            let db = self.store().db.lock().unwrap();
            identity::authorization_revision(&db).unwrap()
        };
        let scope = crate::identity::authorize_context(
            principal,
            membership,
            ContextModeV1::Personal,
            membership.revision,
        )
        .unwrap()
        .at_authorization_revision(revision);
        if matches!(principal, PrincipalRefV1::HumanOidc { .. }) {
            scope
                .restrict_capabilities(membership.capabilities.clone())
                .unwrap()
        } else {
            scope
        }
    }

    fn provision_target(&self, launchers: Vec<PrincipalRefV1>) -> anyhow::Result<Uuid> {
        let mut launchers = launchers;
        launchers.sort();
        let target_id = Uuid::new_v4();
        let epoch = self.owner().try_write_epoch()?;
        self.store().provision_session_launch_target_scoped(
            &epoch,
            &self.source,
            &ProvisionSessionLaunchTargetV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                expected_revision: 0,
                target: SessionLaunchTargetRecordV1 {
                    version: 1,
                    launch_target_id: target_id,
                    revision: 1,
                    tenant_id: TENANT_ID.into(),
                    organization_scope: ORG_SCOPE.into(),
                    active: true,
                    launchers,
                    execution: None,
                },
            },
        )?;
        Ok(target_id)
    }

    fn launch_session(
        &self,
        scope: &AuthorizedScopeV1,
        target_id: Uuid,
        initiator: &LaunchInitiator,
    ) -> anyhow::Result<SessionLaunchReceiptV1> {
        let expected = self.discovery_generation();
        let epoch = self.owner().try_write_epoch()?;
        let (prepared, _) = self.store().modern_session_launch_prepare_guarded(
            crate::audit::session_prepare::OwnedSessionWrite {
                epoch: &epoch,
                source: &self.source,
                expected,
            },
            scope,
            &SessionLaunchPrepareRequestV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                launch_target_id: target_id,
                expected_target_revision: 1,
                expires_at: FUTURE_DEADLINE.into(),
            },
            initiator,
            &|| Ok(()),
        )?;
        drop(epoch);
        let expected = self.discovery_generation();
        let epoch = self.owner().try_write_epoch()?;
        let (launched, _) = self.store().modern_session_launch_guarded(
            crate::audit::session_prepare::OwnedSessionWrite {
                epoch: &epoch,
                source: &self.source,
                expected,
            },
            scope,
            &SessionLaunchRequestV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                launch_target_id: target_id,
                expected_target_revision: 1,
                preparation_operation_id: prepared.operation_id,
                preparation_input_hash: prepared.input_hash,
            },
            initiator,
            &|| Ok(()),
        )?;
        Ok(launched)
    }
}

fn channel(tag: &str) -> SessionConversationChannelV1 {
    SessionConversationChannelV1 {
        broker_id: format!("broker-{tag}"),
        broker_incarnation: format!("incarnation-{tag}"),
        worker_id: format!("worker-{tag}"),
        attempt_id: format!("attempt-{tag}"),
        runtime_instance: format!("runtime-{tag}"),
        provider: "codex".into(),
        protocol: "codex-app-server-v2".into(),
    }
}

fn bind_command(
    session_id: &str,
    expected_input_epoch: u64,
    tag: &str,
) -> BindSessionConversationV1 {
    BindSessionConversationV1 {
        version: 1,
        operation_id: Uuid::new_v4(),
        session_id: session_id.into(),
        expected_input_epoch,
        channel: channel(tag),
    }
}

/// On a native owned Store15, broker conversation bind and emission
/// revalidation refuse sessions whose nominative grant is owned by an OIDC
/// principal (or inactive), while continuing to serve active local sessions.
#[test]
fn broker_refuses_oidc_initiator_on_bind_and_emission_revalidation() -> anyhow::Result<()> {
    let native = NativeStore15::open()?;
    let oidc_principal = PrincipalRefV1::HumanOidc {
        issuer: "https://issuer.example.test/realms/demo".into(),
        subject: "oidc-launcher".into(),
    };
    let local_principal = PrincipalRefV1::HumanLocal {
        installation_id: native.source.descriptor().installation_id.to_string(),
        account_id: Uuid::new_v4().to_string(),
    };
    let oidc_membership = native.provision_principal(&oidc_principal)?;
    let local_membership = native.provision_principal(&local_principal)?;
    let target_id =
        native.provision_target(vec![oidc_principal.clone(), local_principal.clone()])?;

    let oidc_scope = native.personal_scope(&oidc_principal, &oidc_membership);
    let oidc_initiator = LaunchInitiator {
        oidc_session: Some(OidcInitiatorSessionV1 {
            authentication_id: Uuid::new_v4(),
            generation: 1,
        }),
        not_after: Some(chrono::Utc::now() + chrono::Duration::minutes(5)),
    };
    let oidc_launch = native.launch_session(&oidc_scope, target_id, &oidc_initiator)?;

    let local_scope = native.personal_scope(&local_principal, &local_membership);
    let local_launch = native.launch_session(&local_scope, target_id, &LaunchInitiator::LOCAL)?;

    // 1. Broker bind refuses an OIDC-owned session without mutating the audit
    //    chain or advancing the conversation binding.
    let before_oidc_bind = native.head();
    let oidc_bind_error = {
        let epoch = native.owner().try_write_epoch()?;
        native
            .store()
            .bind_session_conversation_scoped(
                &epoch,
                &native.source,
                &bind_command(&oidc_launch.session_id, 0, "oidc"),
            )
            .unwrap_err()
    };
    assert_eq!(
        oidc_bind_error.downcast_ref::<IdentityFailureV1>(),
        Some(&IdentityFailureV1::PermissionDenied)
    );
    assert_eq!(native.head(), before_oidc_bind);
    {
        let epoch = native.owner().try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &native.source)?;
        let retained = native
            .store()
            .session_conversation_binding_read(&access, &oidc_launch.session_id)?;
        assert_eq!(retained.status, SessionConversationStatusV1::Prepared);
        assert_eq!(retained.input_epoch, 0);
    }

    // 2. Positive control: an active HumanLocal session binds and emits cleanly.
    let local_bound = {
        let epoch = native.owner().try_write_epoch()?;
        native.store().bind_session_conversation_scoped(
            &epoch,
            &native.source,
            &bind_command(&local_launch.session_id, 0, "local-1"),
        )?
    };
    assert_eq!(local_bound.status, SessionConversationStatusV1::Active);
    assert_eq!(local_bound.input_epoch, 1);
    let local_msg_op = Uuid::new_v4();
    let local_msg = {
        let expected = native.discovery_generation();
        let epoch = native.owner().try_write_epoch()?;
        native
            .store()
            .modern_session_message_send(
                &epoch,
                &native.source,
                &local_scope,
                &SessionMessageRequestV1 {
                    version: 1,
                    operation_id: local_msg_op,
                    session_id: Uuid::parse_str(&local_launch.session_id)?,
                    expected_input_epoch: local_bound.input_epoch,
                    content: "local instruction".into(),
                },
                expected,
            )?
            .0
    };
    {
        let epoch = native.owner().try_write_epoch()?;
        let emitted = native.store().issue_session_message_emission_scoped(
            &epoch,
            &native.source,
            &IssueSessionMessageEmissionV1 {
                version: 1,
                operation_id: local_msg_op,
                expected_binding_fingerprint: local_msg.binding_fingerprint.clone(),
            },
        )?;
        assert_eq!(emitted.operation_id, local_msg_op);
    }

    // 3. Deactivating the local session's grant closes subsequent broker binds.
    native.mutate_identity(IdentityChangeV1::ResourceGrant {
        expected_revision: 1,
        grant: ResourceGrantV1 {
            version: 1,
            tenant_id: TENANT_ID.into(),
            organization_scope: ORG_SCOPE.into(),
            resource: ResourceRefV1 {
                kind: ResourceKindV1::Session,
                resource_id: local_launch.session_id.clone(),
            },
            owner: local_principal.clone(),
            revision: 2,
            active: false,
            shares: vec![],
        },
    })?;
    let before_inactive_bind = native.head();
    let inactive_bind_error = {
        let epoch = native.owner().try_write_epoch()?;
        native
            .store()
            .bind_session_conversation_scoped(
                &epoch,
                &native.source,
                &bind_command(&local_launch.session_id, 1, "local-2"),
            )
            .unwrap_err()
    };
    assert_eq!(
        inactive_bind_error.downcast_ref::<IdentityFailureV1>(),
        Some(&IdentityFailureV1::PermissionDenied)
    );
    assert_eq!(native.head(), before_inactive_bind);

    // 4. Defense-in-depth at `revalidate_initiator`: even if an OIDC session
    //    reaches an Active binding row with a queued message, issuing an
    //    emission fails closed with PermissionDenied without mutating the audit.
    {
        let mut active_oidc = oidc_launch.conversation.clone();
        let ch = channel("oidc-defense");
        active_oidc.broker_id = Some(ch.broker_id);
        active_oidc.broker_incarnation = Some(ch.broker_incarnation);
        active_oidc.worker_id = Some(ch.worker_id);
        active_oidc.attempt_id = Some(ch.attempt_id);
        active_oidc.runtime_instance = Some(ch.runtime_instance);
        active_oidc.provider = Some(ch.provider);
        active_oidc.protocol = Some(ch.protocol);
        active_oidc.input_epoch = 1;
        active_oidc.status = SessionConversationStatusV1::Active;
        let db = native.store().db.lock().unwrap();
        db.execute(
            "UPDATE session_conversations SET binding_json=?1 WHERE session_id=?2",
            params![serde_json::to_string(&active_oidc)?, oidc_launch.session_id],
        )?;
    }
    // Step 3 deactivated a grant, advancing authorization_revision: refresh the
    // OIDC caller's scope before enqueuing the synthetic message.
    let oidc_scope = native.personal_scope(&oidc_principal, &oidc_membership);
    let oidc_msg_op = Uuid::new_v4();
    let oidc_msg = {
        let expected = native.discovery_generation();
        let epoch = native.owner().try_write_epoch()?;
        native
            .store()
            .modern_session_message_send(
                &epoch,
                &native.source,
                &oidc_scope,
                &SessionMessageRequestV1 {
                    version: 1,
                    operation_id: oidc_msg_op,
                    session_id: Uuid::parse_str(&oidc_launch.session_id)?,
                    expected_input_epoch: 1,
                    content: "oidc instruction".into(),
                },
                expected,
            )?
            .0
    };
    let before_oidc_emit = native.head();
    let oidc_emit_error = {
        let epoch = native.owner().try_write_epoch()?;
        native
            .store()
            .issue_session_message_emission_scoped(
                &epoch,
                &native.source,
                &IssueSessionMessageEmissionV1 {
                    version: 1,
                    operation_id: oidc_msg_op,
                    expected_binding_fingerprint: oidc_msg.binding_fingerprint,
                },
            )
            .unwrap_err()
    };
    assert_eq!(
        oidc_emit_error.downcast_ref::<IdentityFailureV1>(),
        Some(&IdentityFailureV1::PermissionDenied)
    );
    assert_eq!(native.head(), before_oidc_emit);
    Ok(())
}

/// Defense-in-depth at the Store prepare seam: an OIDC preparation must carry
/// its `not_after` clamp so it can never bypass session/context expiry clamping.
#[test]
fn oidc_prepare_requires_not_after_deadline() -> anyhow::Result<()> {
    let native = NativeStore15::open()?;
    let oidc_principal = PrincipalRefV1::HumanOidc {
        issuer: "https://issuer.example.test/realms/demo".into(),
        subject: "oidc-unclamped".into(),
    };
    let membership = native.provision_principal(&oidc_principal)?;
    let target_id = native.provision_target(vec![oidc_principal.clone()])?;
    let scope = native.personal_scope(&oidc_principal, &membership);
    let session = OidcInitiatorSessionV1 {
        authentication_id: Uuid::new_v4(),
        generation: 1,
    };

    let before = native.head();
    let refused = {
        let expected = native.discovery_generation();
        let epoch = native.owner().try_write_epoch()?;
        let Err(refused) = native.store().modern_session_launch_prepare_guarded(
            crate::audit::session_prepare::OwnedSessionWrite {
                epoch: &epoch,
                source: &native.source,
                expected,
            },
            &scope,
            &SessionLaunchPrepareRequestV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                launch_target_id: target_id,
                expected_target_revision: 1,
                expires_at: FUTURE_DEADLINE.into(),
            },
            &LaunchInitiator {
                oidc_session: Some(session),
                not_after: None,
            },
            &|| Ok(()),
        ) else {
            panic!("OIDC prepare without not_after must be refused");
        };
        refused
    };
    assert_eq!(
        refused.downcast_ref::<IdentityFailureV1>(),
        Some(&IdentityFailureV1::InvalidRequest)
    );
    assert_eq!(native.head(), before);

    // Positive control: supplying `not_after` admits and clamps the expiry.
    let limit = chrono::Utc::now() + chrono::Duration::minutes(5);
    let (prepared, _) = {
        let expected = native.discovery_generation();
        let epoch = native.owner().try_write_epoch()?;
        native.store().modern_session_launch_prepare_guarded(
            crate::audit::session_prepare::OwnedSessionWrite {
                epoch: &epoch,
                source: &native.source,
                expected,
            },
            &scope,
            &SessionLaunchPrepareRequestV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                launch_target_id: target_id,
                expected_target_revision: 1,
                expires_at: FUTURE_DEADLINE.into(),
            },
            &LaunchInitiator {
                oidc_session: Some(session),
                not_after: Some(limit),
            },
            &|| Ok(()),
        )?
    };
    assert_eq!(
        prepared.expires_at,
        crate::broker_registry::format_time(limit)
    );
    Ok(())
}
