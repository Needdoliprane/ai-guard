//! Native Store15 owned session prepare, launch, message delivery,
//! acknowledgement fencing, masking, and queue-capacity regressions.
use super::*;
use crate::control::session_control::{
    ProvisionSessionLaunchTargetV1, SessionLaunchPrepareRequestV1, SessionLaunchTargetRecordV1,
};
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
    HumanConfigurationFileV1, HumanSourceDescriptorV1, HumanSourcesConfigurationV1,
    HumanStorageProfileV1, OwnedHumanSources, OwnedSourceToken, SourceStorageBindingV1,
};
use std::{ffi::OsStr, os::unix::fs::PermissionsExt};
use uuid::Uuid;

const PREPARE_MARKER_KIND: &str = "control.session_prepare.genesis";
const PREPARED_KIND: &str = "control.session_prepare.prepared";
const FUTURE_DEADLINE: &str = "2126-01-01T00:00:00Z";
const PAST_DEADLINE: &str = "2000-01-01T00:00:00Z";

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

struct Retained {
    store: Store,
    source: OwnedSourceToken,
    owner: OwnedHumanSources,
}

/// Native Store15 owned source union for tenant "A" (and isolated neighbor "B").
struct NativeHarness {
    _temporary: tempfile::TempDir,
    root: Directory,
    installation_id: Uuid,
    descriptors: Vec<HumanSourceDescriptorV1>,
    configuration: HumanAuthorityConfigurationV1,
    configuration_files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
}

impl NativeHarness {
    fn new() -> Self {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let installation_id = Uuid::new_v4();
        let tenants = ["A", "B"];
        let mut descriptors = Vec::new();
        for (index, tenant) in tenants.iter().enumerate() {
            let parent = root
                .persistent_child(&format!("source-{index}"), true)
                .unwrap()
                .unwrap();
            let descriptor = Store::create_fresh_owned_tenant(
                &parent.path().join("tenant.sqlite"),
                tenant,
                installation_id,
                Redactor::new(vec![]),
                10_000,
                AuditCapacityPolicyV1::resolved(10_000),
            )
            .unwrap();
            descriptors.push(descriptor);
        }
        let config = root
            .persistent_child("configuration", true)
            .unwrap()
            .unwrap();
        let control = config
            .persistent_create("control.json", b"synthetic configuration")
            .unwrap();
        let configuration = HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "ac".repeat(32),
            oidc: None,
            files: vec![HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::ControlConfiguration,
                storage_binding: binding(&config, "control.json"),
            }],
        };
        let configuration_files =
            vec![(HumanConfigurationFileKindV1::ControlConfiguration, control)];
        Self {
            _temporary: temporary,
            root,
            installation_id,
            descriptors,
            configuration,
            configuration_files,
        }
    }

    fn owner(&self, manifest_name: &str) -> OwnedHumanSources {
        let mut closure_sources = self.descriptors.clone();
        closure_sources.sort_by_key(|source| source.source_id);
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: self.installation_id,
            closure_id: Uuid::from_u128(9000),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: closure_sources.clone(),
            configuration: self.configuration.clone(),
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest().unwrap();
        let config = Directory::open_existing(&self.root.path().join("configuration")).unwrap();
        let manifest = config
            .persistent_create(manifest_name, &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        OwnedHumanSources::acquire(
            manifest,
            HumanSourcesConfigurationV1::new(
                closure_sources,
                closure.configuration,
                self.configuration_files.clone(),
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn retained(&self, index: usize, manifest: &str) -> Retained {
        self.retained_with_redactor(index, manifest, Redactor::new(vec![]))
    }

    fn retained_with_redactor(&self, index: usize, manifest: &str, redactor: Redactor) -> Retained {
        let owner = self.owner(manifest);
        let descriptor = &self.descriptors[index];
        let source = owner.source_token(descriptor.source_id).unwrap();
        let startup = Store::open_review_startup_with_origin(
            &descriptor.storage_binding.path(),
            descriptor.tenant_id.as_deref().unwrap(),
            redactor,
            160,
            &source,
            true,
        )
        .unwrap();
        let epoch = owner.try_write_epoch().unwrap();
        let revision = startup.current_incarnation_revision(&epoch).unwrap();
        startup
            .append_incarnation(&epoch, &source, Uuid::new_v4(), revision)
            .unwrap();
        let store = startup.retain(&epoch, &source).unwrap();
        drop(epoch);
        Retained {
            store,
            source,
            owner,
        }
    }
}

fn provision_membership(
    retained: &Retained,
    capabilities: &[crate::identity::HumanCapabilityV1],
) -> anyhow::Result<(
    crate::identity::PrincipalRefV1,
    crate::identity::MembershipV1,
)> {
    use crate::identity::*;
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: retained.source.descriptor().installation_id.to_string(),
        account_id: Uuid::new_v4().to_string(),
    };
    let membership = MembershipV1 {
        version: 1,
        membership_id: Uuid::new_v4().to_string(),
        principal: principal.clone(),
        tenant_id: "A".into(),
        organization_scope: "org-a".into(),
        revision: 1,
        active: true,
        capabilities: capabilities.iter().copied().collect(),
    };
    let mutation = |change| IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor: PrincipalRefV1::trusted_control(
            retained.source.descriptor().installation_id,
            TrustedControlComponentV1::Installer,
        ),
        change,
    };
    let provision = LocalHumanProvisionV1 {
        version: 1,
        mutations: [
            mutation(IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: principal.clone(),
                    display_name: "Synthetic launcher".into(),
                    revision: 1,
                    active: true,
                },
            }),
            mutation(IdentityChangeV1::Credential {
                expected_revision: 0,
                binding: LocalCredentialV1 {
                    version: 1,
                    credential_id: Uuid::new_v4().to_string(),
                    principal: principal.clone(),
                    // Unique per provisioning: the credential digest is unique
                    // across the source, so several test principals may coexist.
                    sha256_digest: format!(
                        "{}{}",
                        Uuid::new_v4().simple(),
                        Uuid::new_v4().simple()
                    ),
                    revision: 1,
                    active: true,
                    expires_at: None,
                },
            }),
            mutation(IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: membership.clone(),
            }),
        ],
    };
    let epoch = retained.owner.try_write_epoch()?;
    retained
        .store
        .provision_local_human_scoped(&epoch, &retained.source, &provision)?;
    Ok((principal, membership))
}

/// Deactivate the account, credential and membership of a prior provisioning.
fn revoke_membership(
    retained: &Retained,
    principal: &crate::identity::PrincipalRefV1,
    membership: &crate::identity::MembershipV1,
) -> anyhow::Result<()> {
    use crate::identity::*;
    let _ = principal;
    let mut revoked = membership.clone();
    revoked.revision = membership.revision + 1;
    revoked.active = false;
    // Deactivating the membership closes the personal launch context; the
    // individual mutation path advances the existing record (the triple
    // provisioning entry point only admits fresh revision-1 records).
    let mutation = IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor: PrincipalRefV1::trusted_control(
            retained.source.descriptor().installation_id,
            TrustedControlComponentV1::Installer,
        ),
        change: IdentityChangeV1::Membership {
            expected_revision: membership.revision,
            membership: revoked,
        },
    };
    let epoch = retained.owner.try_write_epoch()?;
    retained
        .store
        .mutate_identity_scoped(&epoch, &retained.source, &mutation)?;
    Ok(())
}

/// A personal scope bound to the source's current authorization revision.
fn personal_scope(
    retained: &Retained,
    principal: &crate::identity::PrincipalRefV1,
    membership: &crate::identity::MembershipV1,
    mode: crate::identity::ContextModeV1,
) -> crate::identity::AuthorizedScopeV1 {
    let revision = {
        let db = retained.store.db.lock().unwrap();
        crate::audit::identity::authorization_revision(&db).unwrap()
    };
    crate::identity::authorize_context(principal, membership, mode, membership.revision)
        .unwrap()
        .at_authorization_revision(revision)
}

/// The discovery generation the gateway would pass, read under a read epoch.
fn generation(retained: &Retained) -> crate::audit::human_modern::HumanDiscoveryGeneration {
    let epoch = retained.owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &retained.source).unwrap();
    let mut db = retained.store.db.lock().unwrap();
    let tx = retained
        .store
        .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
        .unwrap();
    let generation = crate::audit::human_modern::discovery_generation(&tx).unwrap();
    drop(tx);
    generation
}

fn target_command(
    operation_id: Uuid,
    launch_target_id: Uuid,
    revision: u64,
    expected_revision: u64,
    launcher: &crate::identity::PrincipalRefV1,
) -> ProvisionSessionLaunchTargetV1 {
    ProvisionSessionLaunchTargetV1 {
        version: 1,
        operation_id,
        expected_revision,
        target: SessionLaunchTargetRecordV1 {
            display_name: None,
            version: 1,
            launch_target_id,
            revision,
            tenant_id: "A".into(),
            organization_scope: "org-a".into(),
            active: true,
            launchers: vec![launcher.clone()],
            execution: None,
        },
    }
}

fn prepare_request(
    operation_id: Uuid,
    launch_target_id: Uuid,
    expected_target_revision: u64,
    expires_at: &str,
) -> SessionLaunchPrepareRequestV1 {
    SessionLaunchPrepareRequestV1 {
        conversation: None,
        version: 1,
        operation_id,
        launch_target_id,
        expected_target_revision,
        expires_at: expires_at.into(),
    }
}

fn prepare(
    retained: &Retained,
    scope: &crate::identity::AuthorizedScopeV1,
    request: &SessionLaunchPrepareRequestV1,
) -> anyhow::Result<crate::control::session_control::SessionPrepareReceiptV1> {
    let expected = generation(retained);
    let epoch = retained.owner.try_write_epoch()?;
    retained
        .store
        .modern_session_launch_prepare(&epoch, &retained.source, scope, request, expected)
        .map(|(receipt, _)| receipt)
}

fn identity_failure(error: &anyhow::Error) -> Option<crate::identity::IdentityFailureV1> {
    error
        .downcast_ref::<crate::identity::IdentityFailureV1>()
        .copied()
}

fn table_count(store: &Store, table: &str) -> i64 {
    let db = store.db.lock().unwrap();
    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

fn head(store: &Store) -> (i64, String) {
    let db = store.db.lock().unwrap();
    audit_head(&db).unwrap()
}

/// The complete Prepare contract on native Store15: durable receipt,
/// exact replay, divergence conflict, stale revision, revocation, unavailable
/// audit, zero grant/reservation/claim, and fail-closed schema validation.
#[test]
fn owned_store15_session_prepare_is_durable_idempotent_and_fenced() {
    use crate::identity::{ContextModeV1, HumanCapabilityV1, IdentityFailureV1 as F};
    let harness = NativeHarness::new();
    let retained = harness.retained(0, "prepare-installed.json");
    assert!(
        retained
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE kind=?1)",
                [PREPARE_MARKER_KIND],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );

    // ReadTenantMetadata is an administration capability: it lets the same
    // membership form an Administration context, which Prepare must refuse.
    let (principal, membership) = provision_membership(
        &retained,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadTenantMetadata,
        ],
    )
    .unwrap();
    let scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);
    let target_id = Uuid::new_v4();

    // Offline catalog provisioning: exact replay, divergent conflict, revision.
    // Each provisioning takes its own fresh write epoch: the product bounds an
    // epoch hold to MAX_EPOCH_TIME, so one epoch must not span several writes.
    let provision = |command: &crate::control::session_control::ProvisionSessionLaunchTargetV1| {
        let epoch = retained.owner.try_write_epoch().unwrap();
        retained
            .store
            .provision_session_launch_target_scoped(&epoch, &retained.source, command)
    };
    let command = target_command(Uuid::new_v4(), target_id, 1, 0, &principal);
    let first = provision(&command).unwrap();
    assert!(!first.replayed);
    let replayed = provision(&command).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.audit_seq, first.audit_seq);
    assert_eq!(replayed.audit_hash, first.audit_hash);
    let mut divergent = command.clone();
    divergent.target.organization_scope = "org-other".into();
    let conflict = provision(&divergent).unwrap_err();
    assert_eq!(
        identity_failure(&conflict),
        Some(F::Conflict),
        "{conflict:#}"
    );
    // Contract-valid (revision = expected + 1) but stale against the catalog.
    let wrong_revision = target_command(Uuid::new_v4(), target_id, 4, 3, &principal);
    let conflict = provision(&wrong_revision).unwrap_err();
    assert_eq!(
        identity_failure(&conflict),
        Some(F::Conflict),
        "{conflict:#}"
    );

    // Prepare retains one durable receipt and nothing else.
    let operation = Uuid::new_v4();
    let request = prepare_request(operation, target_id, 1, FUTURE_DEADLINE);
    let resources_before = table_count(&retained.store, "identity_resources");
    let workers_before = table_count(&retained.store, "workers");
    let before = head(&retained.store);
    let receipt = prepare(&retained, &scope, &request).unwrap();
    assert!(!receipt.replayed);
    assert_eq!(receipt.operation_id, operation);
    assert_eq!(receipt.launch_target_id, target_id);
    assert_eq!(receipt.target_revision, 1);
    assert_eq!(receipt.input_hash, request.input_hash().unwrap());
    assert_eq!(receipt.audit_seq, before.0 + 1);
    assert_eq!(head(&retained.store).0, before.0 + 1);
    assert_eq!(table_count(&retained.store, "session_preparations"), 1);
    // Zero grant, reservation or claim: only the preparation row and its event.
    assert_eq!(
        table_count(&retained.store, "identity_resources"),
        resources_before
    );
    assert_eq!(table_count(&retained.store, "workers"), workers_before);
    {
        let db = retained.store.db.lock().unwrap();
        let (kind, payload): (String, String) = db
            .query_row(
                "SELECT kind,payload FROM events WHERE seq=?1",
                [receipt.audit_seq],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(kind, PREPARED_KIND);
        let event: Event = serde_json::from_str(&payload).unwrap();
        assert_eq!(event.session_id, None);
        assert_eq!(event.id, receipt.preparation_id);
        let prepared: Vec<(i64,)> = db
            .prepare("SELECT seq FROM events WHERE kind=?1")
            .unwrap()
            .query_map([PREPARED_KIND], |r| Ok((r.get(0)?,)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(prepared.len(), 1);
    }

    // A lost response replays to the identical receipt without a second event.
    let again = prepare(&retained, &scope, &request).unwrap();
    assert!(again.replayed);
    assert_eq!(again.audit_seq, receipt.audit_seq);
    assert_eq!(again.audit_hash, receipt.audit_hash);
    assert_eq!(again.preparation_id, receipt.preparation_id);
    assert_eq!(head(&retained.store).0, before.0 + 1);
    assert_eq!(table_count(&retained.store, "session_preparations"), 1);

    // A divergent intent under the same operation is a conflict.
    let divergent = prepare_request(operation, target_id, 1, "2127-01-01T00:00:00Z");
    let conflict = prepare(&retained, &scope, &divergent).unwrap_err();
    assert_eq!(
        identity_failure(&conflict),
        Some(F::Conflict),
        "{conflict:#}"
    );
    assert_eq!(head(&retained.store).0, before.0 + 1);

    // A stale expected revision is a conflict, never a retained preparation.
    let stale = prepare_request(Uuid::new_v4(), target_id, 2, FUTURE_DEADLINE);
    let conflict = prepare(&retained, &scope, &stale).unwrap_err();
    assert_eq!(
        identity_failure(&conflict),
        Some(F::Conflict),
        "{conflict:#}"
    );
    assert_eq!(head(&retained.store).0, before.0 + 1);
    assert_eq!(table_count(&retained.store, "session_preparations"), 1);

    // The catalog advances; the old expectation becomes stale, the new admits.
    let epoch = retained.owner.try_write_epoch().unwrap();
    let advance = target_command(Uuid::new_v4(), target_id, 2, 1, &principal);
    retained
        .store
        .provision_session_launch_target_scoped(&epoch, &retained.source, &advance)
        .unwrap();
    drop(epoch);
    let stale = prepare_request(Uuid::new_v4(), target_id, 1, FUTURE_DEADLINE);
    assert_eq!(
        identity_failure(&prepare(&retained, &scope, &stale).unwrap_err()),
        Some(F::Conflict)
    );
    let current = prepare_request(Uuid::new_v4(), target_id, 2, FUTURE_DEADLINE);
    assert!(prepare(&retained, &scope, &current).is_ok());

    // Unknown target, expired deadline and wrong context are refused.
    let unknown = prepare_request(Uuid::new_v4(), Uuid::new_v4(), 1, FUTURE_DEADLINE);
    assert_eq!(
        identity_failure(&prepare(&retained, &scope, &unknown).unwrap_err()),
        Some(F::NotFound)
    );
    let expired = prepare_request(Uuid::new_v4(), target_id, 2, PAST_DEADLINE);
    assert_eq!(
        identity_failure(&prepare(&retained, &scope, &expired).unwrap_err()),
        Some(F::InvalidRequest)
    );
    let admin = personal_scope(
        &retained,
        &principal,
        &membership,
        ContextModeV1::Administration,
    );
    let refused = prepare_request(Uuid::new_v4(), target_id, 2, FUTURE_DEADLINE);
    assert_eq!(
        identity_failure(&prepare(&retained, &admin, &refused).unwrap_err()),
        Some(F::PermissionDenied)
    );

    // The retained receipt reads back for a still-authorized caller.
    let read = |retained: &Retained, operation: Uuid| {
        let epoch = retained.owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &retained.source).unwrap();
        retained.store.modern_session_preparation(
            &access,
            &personal_scope(retained, &principal, &membership, ContextModeV1::Personal),
            &operation.to_string(),
            &crate::audit::session_prepare::LaunchInitiator::LOCAL,
        )
    };
    let read_receipt = read(&retained, operation).unwrap();
    assert!(read_receipt.replayed);
    assert_eq!(read_receipt.audit_seq, receipt.audit_seq);
    assert_eq!(read_receipt.audit_hash, receipt.audit_hash);
    assert_eq!(read_receipt.input_hash, receipt.input_hash);

    // An unavailable mandatory audit blocks the effect: nothing is retained.
    let quota_before: i64 = {
        let db = retained.store.db.lock().unwrap();
        db.query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
            .unwrap()
    };
    let blocked_operation = Uuid::new_v4();
    let blocked = prepare_request(blocked_operation, target_id, 2, FUTURE_DEADLINE);
    let before = head(&retained.store);
    // The storage fault refuses the checked transaction itself; drive the
    // Store entry point with the last good generation to observe the refusal.
    let expected_before = generation(&retained);
    {
        let db = retained.store.db.lock().unwrap();
        db.execute("UPDATE quota SET bytes=?1", [i64::MAX / 2])
            .unwrap();
    }
    let epoch = retained.owner.try_write_epoch().unwrap();
    assert!(
        retained
            .store
            .modern_session_launch_prepare(
                &epoch,
                &retained.source,
                &scope,
                &blocked,
                expected_before
            )
            .is_err()
    );
    drop(epoch);
    assert_eq!(head(&retained.store), before);
    assert_eq!(table_count(&retained.store, "session_preparations"), 2);
    {
        let db = retained.store.db.lock().unwrap();
        db.execute("UPDATE quota SET bytes=?1", [quota_before])
            .unwrap();
    }
    // The integrity fault latched the live store; clearing the backing alone
    // does not unlatch it. Recovery is a reopen that revalidates the source.
    drop(retained);
    let retained = harness.retained(0, "prepare-recovered.json");
    assert!(prepare(&retained, &scope, &blocked).is_ok());

    // A reopened source replays the preparation and serves the same receipt.
    drop(retained);
    let reopened = harness.retained(0, "prepare-reopened.json");
    let reread = read(&reopened, operation).unwrap();
    assert_eq!(reread.audit_seq, receipt.audit_seq);
    assert_eq!(reread.audit_hash, receipt.audit_hash);
    let replayed = prepare(&reopened, &scope, &request).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.audit_hash, receipt.audit_hash);

    // Revocation closes both the replay and the read.
    revoke_membership(&reopened, &principal, &membership).unwrap();
    let before = head(&reopened.store);
    let refusal = prepare(&reopened, &scope, &request).unwrap_err();
    assert!(
        matches!(
            identity_failure(&refusal),
            Some(F::ContextRevoked) | Some(F::IdentityRevoked)
        ),
        "{refusal:#}"
    );
    assert!(read(&reopened, operation).is_err());
    assert_eq!(head(&reopened.store), before);
    drop(reopened);

    // Fail-closed schema: a marker without its tables never opens healthy.
    let copies = harness
        .root
        .persistent_child("prepare-copies", true)
        .unwrap()
        .unwrap();
    let marker_without_tables = copies.path().join("marker-without-tables.sqlite");
    let installed = harness.retained(0, "prepare-failclosed.json");
    let installed_path: String = {
        let db = installed.store.db.lock().unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        db.query_row("PRAGMA database_list", [], |r| r.get(2))
            .unwrap()
    };
    std::fs::copy(&installed_path, &marker_without_tables).unwrap();
    drop(installed);
    {
        let db = rusqlite::Connection::open(&marker_without_tables).unwrap();
        db.execute_batch(
            "DROP TABLE session_preparations; DROP TABLE session_launch_target_operations; DROP TABLE session_launch_targets;",
        )
        .unwrap();
    }
    let refused =
        Store::open_existing_for_tenant(&marker_without_tables, "A", Redactor::new(vec![]), 10_000);
    if let Ok(store) = refused {
        assert!(!store.healthy());
    }
}

const LAUNCHED_KIND: &str = "control.session_prepare.launched";

fn launch_request(
    operation_id: Uuid,
    launch_target_id: Uuid,
    expected_target_revision: u64,
    preparation: &crate::control::session_control::SessionPrepareReceiptV1,
) -> crate::control::session_control::SessionLaunchRequestV1 {
    crate::control::session_control::SessionLaunchRequestV1 {
        version: 1,
        operation_id,
        launch_target_id,
        expected_target_revision,
        preparation_operation_id: preparation.operation_id,
        preparation_input_hash: preparation.input_hash.clone(),
    }
}

fn launch(
    retained: &Retained,
    scope: &crate::identity::AuthorizedScopeV1,
    request: &crate::control::session_control::SessionLaunchRequestV1,
) -> anyhow::Result<crate::control::session_control::SessionLaunchReceiptV1> {
    let expected = generation(retained);
    let epoch = retained.owner.try_write_epoch()?;
    retained
        .store
        .modern_session_launch(&epoch, &retained.source, scope, request, expected)
        .map(|(receipt, _)| receipt)
}

/// The complete Launch contract on native Store15: exact consumption of a
/// preparation, atomic creation of the initial session grant, exact replay,
/// stale target, expiry, nominative/permission refusal, revocation and
/// unavailable audit.
#[test]
fn owned_store15_session_launch_is_durable_idempotent_and_fenced() {
    use crate::identity::{ContextModeV1, HumanCapabilityV1, IdentityFailureV1 as F};
    let harness = NativeHarness::new();
    let retained = harness.retained(0, "launch-installed.json");
    let (principal, membership) = provision_membership(
        &retained,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadTenantMetadata,
        ],
    )
    .unwrap();
    let scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);
    let target_id = Uuid::new_v4();
    let epoch = retained.owner.try_write_epoch().unwrap();
    retained
        .store
        .provision_session_launch_target_scoped(
            &epoch,
            &retained.source,
            &target_command(Uuid::new_v4(), target_id, 1, 0, &principal),
        )
        .unwrap();
    drop(epoch);

    // Retain one preparation, then commit it as a real launch.
    let prepare_intent = prepare_request(Uuid::new_v4(), target_id, 1, FUTURE_DEADLINE);
    let preparation = prepare(&retained, &scope, &prepare_intent).unwrap();
    let resources_before = table_count(&retained.store, "identity_resources");
    let before = head(&retained.store);
    let operation = Uuid::new_v4();
    let request = launch_request(operation, target_id, 1, &preparation);
    let receipt = launch(&retained, &scope, &request).unwrap();
    assert!(!receipt.replayed);
    assert_eq!(receipt.operation_id, operation);
    assert_eq!(receipt.launch_target_id, target_id);
    assert_eq!(receipt.target_revision, 1);
    assert_eq!(receipt.preparation_operation_id, preparation.operation_id);
    assert_eq!(receipt.preparation_id, preparation.preparation_id);
    assert_eq!(receipt.input_hash, request.input_hash().unwrap());
    assert_eq!(receipt.grant_revision, 1);
    // The launch audit is the first new event; the grant follows it durably.
    assert_eq!(receipt.audit_seq, before.0 + 1);
    assert_eq!(receipt.grant_audit_seq, before.0 + 2);
    assert_eq!(head(&retained.store).0, before.0 + 2);
    assert_eq!(table_count(&retained.store, "session_launches"), 1);
    // A real nominative session grant was created through the grant producer.
    assert_eq!(
        table_count(&retained.store, "identity_resources"),
        resources_before + 1
    );
    {
        let db = retained.store.db.lock().unwrap();
        let (kind, payload): (String, String) = db
            .query_row(
                "SELECT kind,payload FROM events WHERE seq=?1",
                [receipt.audit_seq],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(kind, LAUNCHED_KIND);
        let event: Event = serde_json::from_str(&payload).unwrap();
        assert_eq!(
            event.session_id.as_deref(),
            Some(receipt.session_id.as_str())
        );
        assert_eq!(event.id, receipt.launch_id);
        // The grant names the authenticated initiator as owner, never a share.
        let (owner_key, resource_kind, resource_id, shares): (String, String, String, String) = db
            .query_row(
                "SELECT owner_key,resource_kind,resource_id,payload_json FROM identity_resources WHERE resource_id=?1",
                [&receipt.session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(owner_key, principal.key().unwrap());
        assert_eq!(resource_kind, "session");
        assert_eq!(resource_id, receipt.session_id);
        let grant: crate::identity::ResourceGrantV1 = serde_json::from_str(&shares).unwrap();
        assert!(grant.shares.is_empty());
        assert_eq!(grant.owner, principal);
        assert!(grant.active);
    }
    // The retained conversation binding anchors the future message channel; the
    // broker-side facts stay unknown until the supervised admission resolves them.
    assert_eq!(receipt.conversation.tenant_id, "A");
    assert_eq!(receipt.conversation.session_id, receipt.session_id);
    assert_eq!(receipt.conversation.launch_target_id, target_id);
    assert_eq!(receipt.conversation.target_revision, 1);
    assert_eq!(receipt.conversation.input_epoch, 0);
    assert_eq!(receipt.conversation.expires_at, FUTURE_DEADLINE);
    assert_eq!(
        receipt.conversation.status,
        crate::control::session_control::SessionConversationStatusV1::Prepared
    );
    assert!(receipt.conversation.worker_id.is_none());
    assert!(receipt.conversation.attempt_id.is_none());
    assert!(receipt.conversation.broker_incarnation.is_none());
    assert!(receipt.conversation.provider.is_none());

    // A lost response replays to the identical receipt without a second effect.
    let again = launch(&retained, &scope, &request).unwrap();
    assert!(again.replayed);
    assert_eq!(again.audit_seq, receipt.audit_seq);
    assert_eq!(again.audit_hash, receipt.audit_hash);
    assert_eq!(again.grant_audit_seq, receipt.grant_audit_seq);
    assert_eq!(again.session_id, receipt.session_id);
    assert_eq!(again.launch_id, receipt.launch_id);
    assert_eq!(head(&retained.store).0, before.0 + 2);
    assert_eq!(table_count(&retained.store, "session_launches"), 1);
    assert_eq!(
        table_count(&retained.store, "identity_resources"),
        resources_before + 1
    );

    // A divergent intent under the same launch operation is a conflict.
    let mut divergent = request.clone();
    divergent.preparation_input_hash = "f".repeat(64);
    let conflict = launch(&retained, &scope, &divergent).unwrap_err();
    assert_eq!(
        identity_failure(&conflict),
        Some(F::Conflict),
        "{conflict:#}"
    );
    assert_eq!(head(&retained.store).0, before.0 + 2);

    // One preparation commits at most one launch: a second distinct operation
    // referencing the consumed preparation is a conflict, never a second session.
    let second = launch_request(Uuid::new_v4(), target_id, 1, &preparation);
    let conflict = launch(&retained, &scope, &second).unwrap_err();
    assert_eq!(
        identity_failure(&conflict),
        Some(F::Conflict),
        "{conflict:#}"
    );
    assert_eq!(table_count(&retained.store, "session_launches"), 1);

    // An unknown preparation and a wrong fingerprint are refused.
    let unknown = launch_request(Uuid::new_v4(), target_id, 1, &preparation);
    let mut unknown = unknown;
    unknown.preparation_operation_id = Uuid::new_v4();
    assert_eq!(
        identity_failure(&launch(&retained, &scope, &unknown).unwrap_err()),
        Some(F::NotFound)
    );

    // A source/config change invalidates the preparation: retain a preparation at
    // the current revision, advance the catalog, then the launch re-resolves the
    // target and refuses the now-stale revision before any effect.
    let epoch = retained.owner.try_write_epoch().unwrap();
    retained
        .store
        .provision_session_launch_target_scoped(
            &epoch,
            &retained.source,
            &target_command(Uuid::new_v4(), target_id, 2, 1, &principal),
        )
        .unwrap();
    drop(epoch);
    let fresh_preparation = prepare(
        &retained,
        &scope,
        &prepare_request(Uuid::new_v4(), target_id, 2, FUTURE_DEADLINE),
    )
    .unwrap();
    let epoch = retained.owner.try_write_epoch().unwrap();
    retained
        .store
        .provision_session_launch_target_scoped(
            &epoch,
            &retained.source,
            &target_command(Uuid::new_v4(), target_id, 3, 2, &principal),
        )
        .unwrap();
    drop(epoch);
    let stale = launch_request(Uuid::new_v4(), target_id, 2, &fresh_preparation);
    let before_stale = head(&retained.store);
    assert_eq!(
        identity_failure(&launch(&retained, &scope, &stale).unwrap_err()),
        Some(F::Conflict)
    );
    assert_eq!(head(&retained.store), before_stale);

    // An expired preparation is refused before any effect. Prepare retains a
    // future deadline; expire the retained row to exercise the launch guard.
    let expiring = prepare(
        &retained,
        &scope,
        &prepare_request(Uuid::new_v4(), target_id, 3, FUTURE_DEADLINE),
    )
    .unwrap();
    {
        let db = retained.store.db.lock().unwrap();
        db.execute(
            "UPDATE session_preparations SET expires_at=?1 WHERE operation_id=?2",
            rusqlite::params![PAST_DEADLINE, expiring.operation_id.to_string()],
        )
        .unwrap();
    }
    let expired = launch_request(Uuid::new_v4(), target_id, 3, &expiring);
    let before_expired = head(&retained.store);
    assert_eq!(
        identity_failure(&launch(&retained, &scope, &expired).unwrap_err()),
        Some(F::InvalidRequest)
    );
    assert_eq!(head(&retained.store), before_expired);

    // The launch is nominative: another principal cannot commit this preparation,
    // and an administration context is refused even for the same membership.
    let (other_principal, other_membership) =
        provision_membership(&retained, &[HumanCapabilityV1::LaunchSession]).unwrap();
    let other_scope = personal_scope(
        &retained,
        &other_principal,
        &other_membership,
        ContextModeV1::Personal,
    );
    // Provisioning the other principal advanced the authorization revision; the
    // initiator's scope must be reacquired at the current revision.
    let scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);

    // Another personal launcher in the same tenant and organization does not
    // inherit the initiator's access to either retained receipt.
    let before_receipt_access = head(&retained.store);
    {
        let epoch = retained.owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &retained.source).unwrap();
        let result = retained.store.modern_session_preparation(
            &access,
            &other_scope,
            &preparation.operation_id.to_string(),
            &crate::audit::session_prepare::LaunchInitiator::LOCAL,
        );
        assert_eq!(
            identity_failure(&result.unwrap_err()),
            Some(F::PermissionDenied)
        );
    }
    assert_eq!(
        identity_failure(&prepare(&retained, &other_scope, &prepare_intent).unwrap_err()),
        Some(F::PermissionDenied)
    );
    assert_eq!(
        identity_failure(&launch(&retained, &other_scope, &request).unwrap_err()),
        Some(F::PermissionDenied)
    );

    // The initiator can still reconcile both original receipts after the target
    // advances and the authorization revision changes.
    let mut expected_preparation = preparation.clone();
    expected_preparation.replayed = true;
    assert_eq!(
        prepare(&retained, &scope, &prepare_intent).unwrap(),
        expected_preparation
    );
    let mut expected_launch = receipt.clone();
    expected_launch.replayed = true;
    assert_eq!(
        launch(&retained, &scope, &request).unwrap(),
        expected_launch
    );
    assert_eq!(head(&retained.store), before_receipt_access);

    let current_preparation = prepare(
        &retained,
        &scope,
        &prepare_request(Uuid::new_v4(), target_id, 3, FUTURE_DEADLINE),
    )
    .unwrap();
    let stolen = launch_request(Uuid::new_v4(), target_id, 3, &current_preparation);
    assert_eq!(
        identity_failure(&launch(&retained, &other_scope, &stolen).unwrap_err()),
        Some(F::PermissionDenied)
    );
    let admin = personal_scope(
        &retained,
        &principal,
        &membership,
        ContextModeV1::Administration,
    );
    let admin_launch = launch_request(Uuid::new_v4(), target_id, 3, &current_preparation);
    assert_eq!(
        identity_failure(&launch(&retained, &admin, &admin_launch).unwrap_err()),
        Some(F::PermissionDenied)
    );
    // The intended initiator still commits it after the refused attempts.
    let committed = launch(
        &retained,
        &scope,
        &launch_request(Uuid::new_v4(), target_id, 3, &current_preparation),
    )
    .unwrap();
    assert!(!committed.replayed);

    // An unavailable mandatory audit blocks the launch: nothing is retained.
    let blocked_preparation = prepare(
        &retained,
        &scope,
        &prepare_request(Uuid::new_v4(), target_id, 3, FUTURE_DEADLINE),
    )
    .unwrap();
    let blocked = launch_request(Uuid::new_v4(), target_id, 3, &blocked_preparation);
    let before_blocked = head(&retained.store);
    let launches_before = table_count(&retained.store, "session_launches");
    let expected_before = generation(&retained);
    // Snapshot after the PREPARED append so the fault-injection restore matches
    // the durable payload sum checked at reopen.
    let quota_before: i64 = {
        let db = retained.store.db.lock().unwrap();
        db.query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
            .unwrap()
    };
    {
        let db = retained.store.db.lock().unwrap();
        db.execute("UPDATE quota SET bytes=?1", [i64::MAX / 2])
            .unwrap();
    }
    let epoch = retained.owner.try_write_epoch().unwrap();
    assert!(
        retained
            .store
            .modern_session_launch(&epoch, &retained.source, &scope, &blocked, expected_before)
            .is_err()
    );
    drop(epoch);
    assert_eq!(head(&retained.store), before_blocked);
    assert_eq!(
        table_count(&retained.store, "session_launches"),
        launches_before
    );
    {
        let db = retained.store.db.lock().unwrap();
        db.execute("UPDATE quota SET bytes=?1", [quota_before])
            .unwrap();
    }
    // The integrity fault latched the store; recovery is a reopen.
    drop(retained);
    let retained = harness.retained(0, "launch-recovered.json");
    assert!(launch(&retained, &scope, &blocked).is_ok());

    // A reopened source replays the launch and serves the same receipt.
    drop(retained);
    let reopened = harness.retained(0, "launch-reopened.json");
    let replayed = launch(&reopened, &scope, &request).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.audit_hash, receipt.audit_hash);
    assert_eq!(replayed.session_id, receipt.session_id);

    // Revocation closes the replay.
    revoke_membership(&reopened, &principal, &membership).unwrap();
    let before_revoke = head(&reopened.store);
    let refusal = launch(&reopened, &scope, &request).unwrap_err();
    assert!(
        matches!(
            identity_failure(&refusal),
            Some(F::ContextRevoked) | Some(F::IdentityRevoked)
        ),
        "{refusal:#}"
    );
    assert_eq!(head(&reopened.store), before_revoke);
}

// delivery statuses, STOP priority, idempotence and mandatory audit.

const MESSAGE_ENQUEUED_KIND: &str = "control.session_message.enqueued";

fn message_request(
    operation_id: Uuid,
    session_id: Uuid,
    expected_input_epoch: u64,
    content: &str,
) -> crate::control::session_control::SessionMessageRequestV1 {
    crate::control::session_control::SessionMessageRequestV1 {
        version: 1,
        operation_id,
        session_id,
        expected_input_epoch,
        content: content.into(),
    }
}

fn send_message(
    retained: &Retained,
    scope: &crate::identity::AuthorizedScopeV1,
    request: &crate::control::session_control::SessionMessageRequestV1,
) -> anyhow::Result<crate::control::session_control::SessionMessageReceiptV1> {
    let expected = generation(retained);
    let epoch = retained.owner.try_write_epoch()?;
    retained
        .store
        .modern_session_message_send(&epoch, &retained.source, scope, request, expected)
        .map(|(receipt, _)| receipt)
}

fn message_failure(
    error: &anyhow::Error,
) -> Option<crate::audit::session_message::SessionMessageFailureV1> {
    error
        .downcast_ref::<crate::audit::session_message::SessionMessageFailureV1>()
        .copied()
}

fn bind_command(
    operation_id: Uuid,
    session_id: &str,
    expected_input_epoch: u64,
) -> crate::control::session_control::BindSessionConversationV1 {
    crate::control::session_control::BindSessionConversationV1 {
        version: 1,
        operation_id,
        session_id: session_id.into(),
        expected_input_epoch,
        channel: crate::control::session_control::SessionConversationChannelV1 {
            broker_id: "broker-1".into(),
            broker_incarnation: "incarnation-1".into(),
            worker_id: "worker-1".into(),
            attempt_id: "attempt-1".into(),
            runtime_instance: "runtime-1".into(),
            provider: "codex".into(),
            protocol: "codex-app-server-v2".into(),
        },
    }
}

fn bind_conversation(
    retained: &Retained,
    command: &crate::control::session_control::BindSessionConversationV1,
) -> anyhow::Result<crate::control::session_control::SessionConversationBindingV1> {
    let epoch = retained.owner.try_write_epoch()?;
    retained
        .store
        .bind_session_conversation_scoped(&epoch, &retained.source, command)
}

fn close_conversation(
    retained: &Retained,
    operation_id: Uuid,
    session_id: &str,
) -> anyhow::Result<crate::control::session_control::SessionConversationBindingV1> {
    let epoch = retained.owner.try_write_epoch()?;
    retained.store.close_session_conversation_scoped(
        &epoch,
        &retained.source,
        &crate::control::session_control::CloseSessionConversationV1 {
            version: 1,
            operation_id,
            session_id: session_id.into(),
        },
    )
}

fn issue_emission(
    retained: &Retained,
    operation_id: Uuid,
    expected_binding_fingerprint: &str,
) -> anyhow::Result<crate::control::session_control::SessionMessageEmissionV1> {
    let epoch = retained.owner.try_write_epoch()?;
    retained.store.issue_session_message_emission_scoped(
        &epoch,
        &retained.source,
        &crate::control::session_control::IssueSessionMessageEmissionV1 {
            version: 1,
            operation_id,
            expected_binding_fingerprint: expected_binding_fingerprint.into(),
        },
    )
}

fn record_transmitted(
    retained: &Retained,
    operation_id: Uuid,
) -> anyhow::Result<crate::control::session_control::SessionMessageReceiptV1> {
    let epoch = retained.owner.try_write_epoch()?;
    retained
        .store
        .record_session_message_transmitted_scoped(&epoch, &retained.source, operation_id)
}

fn record_acknowledged(
    retained: &Retained,
    operation_id: Uuid,
    ack: &crate::control::session_control::SessionMessageAckV1,
) -> anyhow::Result<crate::control::session_control::SessionMessageReceiptV1> {
    let epoch = retained.owner.try_write_epoch()?;
    retained.store.record_session_message_acknowledged_scoped(
        &epoch,
        &retained.source,
        operation_id,
        ack,
    )
}

/// One launched session with its retained Prepared binding.
fn launched_session(
    retained: &Retained,
    scope: &crate::identity::AuthorizedScopeV1,
    principal: &crate::identity::PrincipalRefV1,
    target_id: Uuid,
    revision: u64,
) -> crate::control::session_control::SessionLaunchReceiptV1 {
    let epoch = retained.owner.try_write_epoch().unwrap();
    retained
        .store
        .provision_session_launch_target_scoped(
            &epoch,
            &retained.source,
            &target_command(Uuid::new_v4(), target_id, revision, revision - 1, principal),
        )
        .unwrap();
    drop(epoch);
    let preparation = prepare(
        retained,
        scope,
        &prepare_request(Uuid::new_v4(), target_id, revision, FUTURE_DEADLINE),
    )
    .unwrap();
    launch(
        retained,
        scope,
        &launch_request(Uuid::new_v4(), target_id, revision, &preparation),
    )
    .unwrap()
}

/// The complete SendSessionMessage control-plane contract on one owned format.
/// The complete SendSessionMessage control-plane contract on native Store15.
#[test]
fn owned_store15_session_message_is_durable_idempotent_and_fenced() {
    use crate::audit::session_message::SessionMessageFailureV1 as M;
    use crate::control::session_control::SessionMessageStatusV1 as S;
    use crate::identity::{ContextModeV1, HumanCapabilityV1, IdentityFailureV1 as F};
    let harness = NativeHarness::new();
    let retained = harness.retained(0, "message-installed.json");
    let (principal, membership) = provision_membership(
        &retained,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SendSessionMessage,
            HumanCapabilityV1::ReadTenantMetadata,
        ],
    )
    .unwrap();
    let scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);
    let target_id = Uuid::new_v4();
    let session = launched_session(&retained, &scope, &principal, target_id, 1);
    let session_id = Uuid::parse_str(&session.session_id).unwrap();
    let prepared_fingerprint = session.conversation.fingerprint().unwrap();

    // Enqueue is durable, nominative and audited before any byte. The audit
    // records metadata only: the body never enters the chain.
    let body = "synthetic instruction: summarize the fixture report";
    let operation = Uuid::new_v4();
    let request = message_request(operation, session_id, 0, body);
    let before = head(&retained.store);
    let receipt = send_message(&retained, &scope, &request).unwrap();
    assert!(!receipt.replayed);
    assert_eq!(receipt.operation_id, operation);
    assert_eq!(receipt.session_id, session_id);
    assert_eq!(receipt.status, S::Queued);
    assert!(receipt.ack.is_none());
    assert_eq!(receipt.input_hash, request.input_hash().unwrap());
    assert_eq!(receipt.content_hash, request.content_hash().unwrap());
    assert_eq!(receipt.binding_fingerprint, prepared_fingerprint);
    assert_eq!(receipt.input_epoch, 0);
    assert_eq!(receipt.audit_seq, before.0 + 1);
    assert_eq!(head(&retained.store).0, before.0 + 1);
    {
        let db = retained.store.db.lock().unwrap();
        let (kind, payload): (String, String) = db
            .query_row(
                "SELECT kind,payload FROM events WHERE seq=?1",
                [receipt.audit_seq],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(kind, MESSAGE_ENQUEUED_KIND);
        assert!(
            !payload.contains(body),
            "the audit must not duplicate the body"
        );
        let event: Event = serde_json::from_str(&payload).unwrap();
        assert_eq!(
            event.session_id.as_deref(),
            Some(session.session_id.as_str())
        );
        assert_eq!(event.id, receipt.message_id);
        // The body is protected tenant business data in the tenant store.
        let stored: String = db
            .query_row(
                "SELECT content FROM session_messages WHERE operation_id=?1",
                [operation.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, body);
    }

    // A lost response replays to the identical retained result, no second effect.
    let again = send_message(&retained, &scope, &request).unwrap();
    assert!(again.replayed);
    assert_eq!(again.audit_seq, receipt.audit_seq);
    assert_eq!(again.audit_hash, receipt.audit_hash);
    assert_eq!(again.message_id, receipt.message_id);
    assert_eq!(head(&retained.store).0, before.0 + 1);

    // Divergent content under the same operation is a conflict.
    let divergent = message_request(operation, session_id, 0, "a different instruction");
    assert_eq!(
        identity_failure(&send_message(&retained, &scope, &divergent).unwrap_err()),
        Some(F::Conflict)
    );
    // A stale epoch pin never silently retargets the binding.
    let stale_epoch = message_request(Uuid::new_v4(), session_id, 7, body);
    assert_eq!(
        message_failure(&send_message(&retained, &scope, &stale_epoch).unwrap_err()),
        Some(M::BindingChanged)
    );
    assert_eq!(head(&retained.store).0, before.0 + 1);

    // Emission requires the resolved channel: a Prepared binding is explicitly
    // not admitted, never a silent fallback.
    assert_eq!(
        message_failure(&issue_emission(&retained, operation, &prepared_fingerprint).unwrap_err()),
        Some(M::ChannelNotAdmitted)
    );

    // SendSessionMessage is distinct and nominative: another principal, an
    // administration context, or LaunchSession alone never imply it.
    let (other_principal, other_membership) =
        provision_membership(&retained, &[HumanCapabilityV1::SendSessionMessage]).unwrap();
    let other_scope = personal_scope(
        &retained,
        &other_principal,
        &other_membership,
        ContextModeV1::Personal,
    );
    let _scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);
    let stolen = message_request(Uuid::new_v4(), session_id, 0, body);
    assert_eq!(
        identity_failure(&send_message(&retained, &other_scope, &stolen).unwrap_err()),
        Some(F::PermissionDenied)
    );
    let admin = personal_scope(
        &retained,
        &principal,
        &membership,
        ContextModeV1::Administration,
    );
    assert_eq!(
        identity_failure(&send_message(&retained, &admin, &stolen).unwrap_err()),
        Some(F::PermissionDenied)
    );
    let (launcher_principal, launcher_membership) =
        provision_membership(&retained, &[HumanCapabilityV1::LaunchSession]).unwrap();
    let launcher_scope = personal_scope(
        &retained,
        &launcher_principal,
        &launcher_membership,
        ContextModeV1::Personal,
    );
    assert_eq!(
        identity_failure(&send_message(&retained, &launcher_scope, &stolen).unwrap_err()),
        Some(F::PermissionDenied)
    );
    let scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);

    // The trusted control binds the resolved channel explicitly; the epoch
    // advances. The message pinned to the Prepared binding is never retargeted.
    let bound = bind_conversation(
        &retained,
        &bind_command(Uuid::new_v4(), &session.session_id, 0),
    )
    .unwrap();
    assert_eq!(
        bound.status,
        crate::control::session_control::SessionConversationStatusV1::Active
    );
    assert_eq!(bound.input_epoch, 1);
    assert_eq!(bound.worker_id.as_deref(), Some("worker-1"));
    assert_eq!(bound.protocol.as_deref(), Some("codex-app-server-v2"));
    let active_fingerprint = bound.fingerprint().unwrap();
    assert_ne!(active_fingerprint, prepared_fingerprint);
    assert_eq!(
        message_failure(&issue_emission(&retained, operation, &prepared_fingerprint).unwrap_err()),
        Some(M::BindingChanged)
    );
    // Bind replay is idempotent and returns the retained binding.
    let bind_op = Uuid::new_v4();
    let session2 = launched_session(&retained, &scope, &principal, Uuid::new_v4(), 1);
    let first =
        bind_conversation(&retained, &bind_command(bind_op, &session2.session_id, 0)).unwrap();
    let replayed_bind =
        bind_conversation(&retained, &bind_command(bind_op, &session2.session_id, 0)).unwrap();
    assert_eq!(first, replayed_bind);

    // A fresh message pinned to the Active binding emits: the durable issue
    // latch precedes the first byte; delivery stays unknown until the complete
    // write is observed, then acknowledged only by the exact correlated ack.
    let active_request = message_request(Uuid::new_v4(), session_id, 1, body);
    let active_receipt = send_message(&retained, &scope, &active_request).unwrap();
    assert_eq!(active_receipt.binding_fingerprint, active_fingerprint);
    let before_issue = head(&retained.store);
    let emission =
        issue_emission(&retained, active_receipt.operation_id, &active_fingerprint).unwrap();
    assert_eq!(emission.content, body);
    assert_eq!(emission.session_id, session.session_id);
    assert_eq!(emission.input_epoch, 1);
    assert_eq!(head(&retained.store).0, before_issue.0 + 1);
    let issued = send_message(&retained, &scope, &active_request).unwrap();
    assert_eq!(issued.status, S::Unknown);
    // A replayed issue never re-emits: delivery uncertainty is retained.
    assert_eq!(
        message_failure(
            &issue_emission(&retained, active_receipt.operation_id, &active_fingerprint)
                .unwrap_err()
        ),
        Some(M::EmissionAlreadyIssued)
    );
    let transmitted = record_transmitted(&retained, active_receipt.operation_id).unwrap();
    assert_eq!(transmitted.status, S::Transmitted);
    let transmitted_again = record_transmitted(&retained, active_receipt.operation_id).unwrap();
    assert!(transmitted_again.replayed);
    assert_eq!(transmitted_again.status, S::Transmitted);
    let ack = crate::control::session_control::SessionMessageAckV1 {
        rpc_id: 7,
        turn_id: "turn-fixture-1".into(),
    };
    let acknowledged = record_acknowledged(&retained, active_receipt.operation_id, &ack).unwrap();
    assert_eq!(acknowledged.status, S::Acknowledged);
    assert_eq!(acknowledged.ack.as_ref(), Some(&ack));
    let acknowledged_again =
        record_acknowledged(&retained, active_receipt.operation_id, &ack).unwrap();
    assert!(acknowledged_again.replayed);
    // A divergent acknowledgement under the same operation is a conflict.
    let divergent_ack = crate::control::session_control::SessionMessageAckV1 {
        rpc_id: 7,
        turn_id: "turn-other".into(),
    };
    assert_eq!(
        identity_failure(
            &record_acknowledged(&retained, active_receipt.operation_id, &divergent_ack)
                .unwrap_err()
        ),
        Some(F::Conflict)
    );
    // Acknowledging a message that was never transmitted is refused.
    let queued_only = message_request(Uuid::new_v4(), session_id, 1, "never transmitted");
    let queued_receipt = send_message(&retained, &scope, &queued_only).unwrap();
    assert!(record_acknowledged(&retained, queued_receipt.operation_id, &ack).is_err());

    // STOP closes the right to emit first. The queued message is never emitted
    // and a new enqueue is refused; the close replay is idempotent.
    let stop_op = Uuid::new_v4();
    let closed = close_conversation(&retained, stop_op, &session.session_id).unwrap();
    assert_eq!(
        closed.status,
        crate::control::session_control::SessionConversationStatusV1::Closed
    );
    let closed_again = close_conversation(&retained, stop_op, &session.session_id).unwrap();
    assert_eq!(closed, closed_again);
    assert_eq!(
        message_failure(
            &issue_emission(&retained, queued_receipt.operation_id, &active_fingerprint)
                .unwrap_err()
        ),
        Some(M::SessionClosed)
    );
    let after_stop = message_request(Uuid::new_v4(), session_id, 1, "after stop");
    assert_eq!(
        message_failure(&send_message(&retained, &scope, &after_stop).unwrap_err()),
        Some(M::SessionClosed)
    );

    // The original deadline keeps priority: an expired binding refuses both
    // enqueue and emission before any effect.
    let session3 = launched_session(&retained, &scope, &principal, Uuid::new_v4(), 1);
    let session3_id = Uuid::parse_str(&session3.session_id).unwrap();
    let bound3 = bind_conversation(
        &retained,
        &bind_command(Uuid::new_v4(), &session3.session_id, 0),
    )
    .unwrap();
    let expiring = message_request(Uuid::new_v4(), session3_id, 1, "before expiry");
    let expiring_receipt = send_message(&retained, &scope, &expiring).unwrap();
    {
        let db = retained.store.db.lock().unwrap();
        let mut binding = bound3.clone();
        binding.expires_at = PAST_DEADLINE.into();
        db.execute(
            "UPDATE session_conversations SET binding_json=?1 WHERE session_id=?2",
            rusqlite::params![
                serde_json::to_string(&binding).unwrap(),
                session3.session_id
            ],
        )
        .unwrap();
    }
    let before_expired = head(&retained.store);
    assert_eq!(
        message_failure(
            &issue_emission(
                &retained,
                expiring_receipt.operation_id,
                &bound3.fingerprint().unwrap()
            )
            .unwrap_err()
        ),
        Some(M::BindingExpired)
    );
    assert_eq!(
        message_failure(
            &send_message(
                &retained,
                &scope,
                &message_request(Uuid::new_v4(), session3_id, 1, "after expiry")
            )
            .unwrap_err()
        ),
        Some(M::BindingExpired)
    );
    assert_eq!(head(&retained.store), before_expired);

    // An unavailable mandatory audit blocks the enqueue: nothing is retained.
    let session4 = launched_session(&retained, &scope, &principal, Uuid::new_v4(), 1);
    let session4_id = Uuid::parse_str(&session4.session_id).unwrap();
    let blocked = message_request(Uuid::new_v4(), session4_id, 0, "blocked by audit");
    let before_blocked = head(&retained.store);
    let expected_before = generation(&retained);
    let quota_before: i64 = {
        let db = retained.store.db.lock().unwrap();
        db.query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
            .unwrap()
    };
    {
        let db = retained.store.db.lock().unwrap();
        db.execute("UPDATE quota SET bytes=?1", [i64::MAX / 2])
            .unwrap();
    }
    let epoch = retained.owner.try_write_epoch().unwrap();
    assert!(
        retained
            .store
            .modern_session_message_send(
                &epoch,
                &retained.source,
                &scope,
                &blocked,
                expected_before
            )
            .is_err()
    );
    drop(epoch);
    assert_eq!(head(&retained.store), before_blocked);
    assert_eq!(table_count(&retained.store, "session_messages"), 4);
    {
        let db = retained.store.db.lock().unwrap();
        db.execute("UPDATE quota SET bytes=?1", [quota_before])
            .unwrap();
    }
    // The integrity fault latched the store; recovery is a reopen.
    drop(retained);
    let retained = harness.retained(0, "message-recovered.json");
    assert!(send_message(&retained, &scope, &blocked).is_ok());

    // A reopened source replays the enqueue and serves the same receipt.
    drop(retained);
    let reopened = harness.retained(0, "message-reopened.json");
    let replayed = send_message(&reopened, &scope, &request).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.audit_hash, receipt.audit_hash);
    assert_eq!(replayed.message_id, receipt.message_id);

    // Revocation closes both a new enqueue and the replay.
    revoke_membership(&reopened, &principal, &membership).unwrap();
    let before_revoke = head(&reopened.store);
    let refusal = send_message(&reopened, &scope, &request).unwrap_err();
    assert!(
        matches!(
            identity_failure(&refusal),
            Some(F::ContextRevoked) | Some(F::IdentityRevoked)
        ),
        "{refusal:#}"
    );
    assert_eq!(head(&reopened.store), before_revoke);
}

fn assert_session_message_ack_fenced(
    change_binding: impl FnOnce(
        &Retained,
        &str,
    ) -> crate::audit::session_message::SessionMessageFailureV1,
) {
    use crate::control::session_control::{SessionMessageAckV1, SessionMessageStatusV1};
    use crate::identity::{ContextModeV1, HumanCapabilityV1};

    let harness = NativeHarness::new();
    let retained = harness.retained(0, "message-ack-fence.json");
    let (principal, membership) = provision_membership(
        &retained,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SendSessionMessage,
        ],
    )
    .unwrap();
    let scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);
    let session = launched_session(&retained, &scope, &principal, Uuid::new_v4(), 1);
    let session_id = Uuid::parse_str(&session.session_id).unwrap();
    let bound = bind_conversation(
        &retained,
        &bind_command(Uuid::new_v4(), &session.session_id, 0),
    )
    .unwrap();
    let fingerprint = bound.fingerprint().unwrap();
    let transmit = |content| {
        let operation_id = Uuid::new_v4();
        let request = message_request(operation_id, session_id, bound.input_epoch, content);
        send_message(&retained, &scope, &request).unwrap();
        issue_emission(&retained, operation_id, &fingerprint).unwrap();
        let receipt = record_transmitted(&retained, operation_id).unwrap();
        assert_eq!(receipt.status, SessionMessageStatusV1::Transmitted);
        assert!(receipt.ack.is_none());
        receipt
    };

    let canary = transmit("acknowledge on the active binding");
    let ack = SessionMessageAckV1 {
        rpc_id: 1,
        turn_id: "turn-before-binding-change".into(),
    };
    let before_ack = head(&retained.store);
    let acknowledged = record_acknowledged(&retained, canary.operation_id, &ack).unwrap();
    assert_eq!(acknowledged.status, SessionMessageStatusV1::Acknowledged);
    assert_eq!(acknowledged.ack.as_ref(), Some(&ack));
    assert!(!acknowledged.replayed);
    assert_eq!(head(&retained.store).0, before_ack.0 + 1);

    let pending = transmit("leave the acknowledgement pending");
    // Change the binding directly through the Store. No local slot or
    // retirement notification participates in this ordering.
    let expected_refusal = change_binding(&retained, &session.session_id);
    let fenced_head = head(&retained.store);
    let late_ack = SessionMessageAckV1 {
        rpc_id: 2,
        turn_id: "turn-after-binding-change".into(),
    };
    let refusal = record_acknowledged(&retained, pending.operation_id, &late_ack).unwrap_err();
    assert_eq!(message_failure(&refusal), Some(expected_refusal));
    assert_eq!(head(&retained.store), fenced_head);

    let mut expected_replay = acknowledged;
    expected_replay.replayed = true;
    let replay = record_acknowledged(&retained, canary.operation_id, &ack).unwrap();
    assert_eq!(replay, expected_replay);
    assert_eq!(head(&retained.store), fenced_head);

    let epoch = retained.owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &retained.source).unwrap();
    let receipt = retained
        .store
        .modern_session_message_receipt(&access, &scope, &pending.operation_id.to_string())
        .unwrap();
    let mut expected_receipt = pending;
    expected_receipt.replayed = true;
    assert_eq!(receipt, expected_receipt);
}

#[test]
fn owned_store15_session_message_ack_is_fenced_by_stop() {
    use crate::control::session_control::SessionConversationStatusV1;

    assert_session_message_ack_fenced(|retained, session_id| {
        let closed = close_conversation(retained, Uuid::new_v4(), session_id).unwrap();
        assert_eq!(closed.status, SessionConversationStatusV1::Closed);
        assert_eq!(closed.input_epoch, 1);
        crate::audit::session_message::SessionMessageFailureV1::SessionClosed
    });
}

#[test]
fn owned_store15_session_message_ack_is_fenced_by_rebind() {
    use crate::control::session_control::SessionConversationStatusV1;

    assert_session_message_ack_fenced(|retained, session_id| {
        let mut command = bind_command(Uuid::new_v4(), session_id, 1);
        command.channel.attempt_id = "attempt-2".into();
        command.channel.runtime_instance = "runtime-2".into();
        let rebound = bind_conversation(retained, &command).unwrap();
        assert_eq!(rebound.status, SessionConversationStatusV1::Active);
        assert_eq!(rebound.input_epoch, 2);
        crate::audit::session_message::SessionMessageFailureV1::BindingChanged
    });
}

/// The masking policy refuses an instruction it cannot preserve safely, before
/// enqueue; the bounded unresolved queue refuses overflow without consuming the
/// stop reserves. Both are proven on a real native Store15 source.
#[test]
fn owned_store15_session_message_masking_and_capacity() {
    use crate::audit::session_message::SessionMessageFailureV1 as M;
    use crate::identity::{ContextModeV1, HumanCapabilityV1};
    let harness = NativeHarness::new();
    let retained = harness.retained_with_redactor(
        0,
        "message-mask-cap-installed.json",
        Redactor::new(vec!["synthetic-secret-value".into()]),
    );
    let (principal, membership) = provision_membership(
        &retained,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SendSessionMessage,
        ],
    )
    .unwrap();
    let scope = personal_scope(&retained, &principal, &membership, ContextModeV1::Personal);
    let session = launched_session(&retained, &scope, &principal, Uuid::new_v4(), 1);
    let session_id = Uuid::parse_str(&session.session_id).unwrap();

    // An instruction containing a known secret is refused before enqueue: the
    // masking policy cannot preserve its meaning safely, and it is never
    // silently altered. Nothing is retained.
    let before = head(&retained.store);
    let secret = message_request(
        Uuid::new_v4(),
        session_id,
        0,
        "use synthetic-secret-value to authenticate",
    );
    assert_eq!(
        message_failure(&send_message(&retained, &scope, &secret).unwrap_err()),
        Some(M::ContentRequiresRedaction)
    );
    assert_eq!(head(&retained.store), before);
    assert_eq!(table_count(&retained.store, "session_messages"), 0);
    // A clean instruction is retained.
    assert!(
        send_message(
            &retained,
            &scope,
            &message_request(Uuid::new_v4(), session_id, 0, "clean instruction")
        )
        .is_ok()
    );

    // The bounded unresolved per-session queue refuses overflow. The first
    // clean message occupies one slot; fill the rest, then refuse the next.
    for _ in 1..32 {
        assert!(
            send_message(
                &retained,
                &scope,
                &message_request(Uuid::new_v4(), session_id, 0, "queued instruction")
            )
            .is_ok()
        );
    }
    assert_eq!(table_count(&retained.store, "session_messages"), 32);
    let before_overflow = head(&retained.store);
    assert_eq!(
        message_failure(
            &send_message(
                &retained,
                &scope,
                &message_request(Uuid::new_v4(), session_id, 0, "overflow")
            )
            .unwrap_err()
        ),
        Some(M::CapacityExhausted)
    );
    assert_eq!(head(&retained.store), before_overflow);
    assert_eq!(table_count(&retained.store, "session_messages"), 32);
}

/// CLD-007: an approval decision for an evaluation of a data workspace the
/// caller is not authorized for is refused as unknown and never audited.
#[test]
fn approval_decision_refuses_unauthorized_data_workspace() {
    use crate::audit::guard_v1::NewGuardEvaluation;
    use crate::guard_v1::wire::WireGuardDecision;
    use crate::identity::{ContextModeV1, HumanCapabilityV1, IdentityFailureV1};
    let harness = NativeHarness::new();
    let retained = harness.retained(0, "approval-dws-installed.json");
    let (principal, membership) = provision_membership(
        &retained,
        &[
            HumanCapabilityV1::ApproveLaunch,
            HumanCapabilityV1::ReadTenantMetadata,
        ],
    )
    .unwrap();
    let scope = personal_scope(
        &retained,
        &principal,
        &membership,
        ContextModeV1::Administration,
    );
    let (ws_a, ws_b) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    let now_ms = chrono::Utc::now().timestamp_millis();
    {
        let epoch = retained.owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &retained.source).unwrap();
        retained
            .store
            .guard_v1_record_evaluation(
                Some(&access),
                NewGuardEvaluation {
                    request_id: &Uuid::new_v4().to_string(),
                    evaluation_id: "fake:eval:ws-b",
                    action_id: "action",
                    request_hash: &format!("sha256:{}", "0".repeat(64)),
                    decision: WireGuardDecision::RequireApproval,
                    reason_code: "APPROVAL_REQUIRED",
                    reason_message: "fake",
                    policy_version: "1",
                    expires_at_ms: Some(now_ms + 300_000),
                    reasons: vec![],
                    subject_keys: &["agent:fake".to_owned()],
                    approval_context_hash: None,
                    consumed_approval_evaluation_id: None,
                    require_local_human_approval: true,
                    intent_digest: &format!("sha256:{}", "1".repeat(64)),
                    target_scope: "project:fake",
                    project_id: Some("fake"),
                    agent_id: Some("fake"),
                    data_workspace_id: Some(&ws_b),
                    data_workspace_slug: None,
                    observed_at_ms: now_ms,
                    duration_us: Some(1),
                },
                |_| Ok("{}".to_owned()),
                || Ok(()),
            )
            .unwrap();
    }
    let decide = |allowed: &str| {
        let epoch = retained.owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &retained.source).unwrap();
        retained.store.guard_v1_record_human_approval_decision(
            Some(&access),
            &scope,
            |id, _| id == Some(allowed),
            "fake:eval:ws-b",
            &Uuid::new_v4().to_string(),
            "approve",
            None,
            "Operator",
            now_ms,
            || Ok(()),
        )
    };
    let refused = decide(&ws_a).expect_err("workspace B is outside the caller's scope");
    assert_eq!(
        refused.downcast_ref::<IdentityFailureV1>(),
        Some(&IdentityFailureV1::NotFound)
    );
    decide(&ws_b).expect("authorized workspace keeps working");
}
