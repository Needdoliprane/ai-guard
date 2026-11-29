//! Native Store15 startup regressions and fail-closed refusal proofs for
//! removed SQLite format 14 and offline migration entrypoints.
use super::*;
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
    HumanConfigurationFileV1, HumanSourceDescriptorV1, HumanSourcesConfigurationV1,
    HumanStorageProfileV1, OwnedHumanSources, SourceStorageBindingV1,
    maintenance::{
        HumanMaintenanceResolvedViewV1, HumanMaintenanceSourceV1, HumanMaintenanceViewV1,
        HumanSourcesMaintenanceConfigurationV1, HumanSourcesMaintenanceGuard,
        HumanSourcesMaintenancePlanV1,
    },
};
use std::{ffi::OsStr, os::unix::fs::PermissionsExt};
use uuid::Uuid;

struct Fixture {
    _temporary: tempfile::TempDir,
    root: Directory,
    installation_id: Uuid,
    descriptors: Vec<HumanSourceDescriptorV1>,
    configuration: HumanAuthorityConfigurationV1,
    configuration_files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
}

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

impl Fixture {
    fn new(tenants: &[&str]) -> Self {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let installation_id = Uuid::new_v4();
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
        Self {
            _temporary: temporary,
            root,
            installation_id,
            descriptors,
            configuration,
            configuration_files: vec![
                (HumanConfigurationFileKindV1::ControlConfiguration, control),
                (
                    HumanConfigurationFileKindV1::TechnicalCredentials,
                    credentials,
                ),
            ],
        }
    }

    fn owner(&self, file_name: &str) -> OwnedHumanSources {
        self.owner_with_descriptors(self.descriptors.clone(), file_name)
    }

    fn owner_with_descriptors(
        &self,
        mut sources: Vec<HumanSourceDescriptorV1>,
        file_name: &str,
    ) -> OwnedHumanSources {
        sources.sort_by_key(|source| source.source_id);
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: self.installation_id,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: sources.clone(),
            configuration: self.configuration.clone(),
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest().unwrap();
        let config = Directory::open_existing(&self.root.path().join("configuration")).unwrap();
        let manifest = config
            .persistent_create(file_name, &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        OwnedHumanSources::acquire(
            manifest,
            HumanSourcesConfigurationV1::new(
                sources,
                closure.configuration,
                self.configuration_files.clone(),
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn startup(&self, index: usize, source: &OwnedSourceToken) -> ReviewStoreStartup {
        let descriptor = &self.descriptors[index];
        Store::open_review_startup_with_origin(
            &descriptor.storage_binding.path(),
            descriptor.tenant_id.as_deref().unwrap(),
            Redactor::new(vec![]),
            10_000,
            source,
            true,
        )
        .unwrap()
    }
}

#[test]
fn native_startup_refuses_format14_preflight_and_open_without_modifying_storage() {
    let fixture = Fixture::new(&["A"]);
    let mut format14_descriptors = fixture.descriptors.clone();
    format14_descriptors[0].required_format = 14;
    let path = format14_descriptors[0].storage_binding.path();
    let before = std::fs::read(&path).unwrap();
    let owner = fixture.owner_with_descriptors(format14_descriptors, "format14-active.json");
    let source = owner
        .source_token(fixture.descriptors[0].source_id)
        .unwrap();

    let preflight = Store::preflight_native_review_startup(&source, None).unwrap_err();
    assert_eq!(
        preflight.downcast_ref::<ReviewAuthorityFailure>(),
        Some(&ReviewAuthorityFailure::Required)
    );
    let opened = Store::open_review_startup_with_origin(
        &path,
        "A",
        Redactor::new(vec![]),
        10_000,
        &source,
        true,
    )
    .err()
    .expect("native startup must refuse SQLite format 14");
    assert_eq!(
        opened.downcast_ref::<ReviewAuthorityFailure>(),
        Some(&ReviewAuthorityFailure::Required)
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "refusing SQLite format 14 must not alter the database file"
    );
}

#[test]
fn removed_offline_migration_entrypoints_fail_closed_without_modifying_storage() {
    let fixture = Fixture::new(&["A"]);
    let d = &fixture.descriptors[0];
    let path = d.storage_binding.path();
    let before = std::fs::read(&path).unwrap();
    let sources = vec![HumanMaintenanceSourceV1 {
        source_id: d.source_id,
        kind: d.kind,
        installation_id: d.installation_id,
        durable_namespace_id: d.durable_namespace_id,
        tenant_id: d.tenant_id.clone(),
        storage_binding: d.storage_binding.clone(),
        required_format: 14,
    }];
    let plan = HumanSourcesMaintenancePlanV1 {
        version: 1,
        migration_id: Uuid::new_v4(),
        installation_id: fixture.installation_id,
        prior: None,
        target: HumanMaintenanceViewV1 {
            sources: sources.clone(),
            configuration: fixture.configuration.clone(),
        },
        prior_active_manifest: None,
        supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        selected_source_id: None,
    };
    let config = Directory::open_existing(&fixture.root.path().join("configuration")).unwrap();
    let plan_file = config
        .persistent_create(
            "removed-maintenance.json",
            &serde_json::to_vec(&plan).unwrap(),
        )
        .unwrap();
    let target = HumanMaintenanceResolvedViewV1::new(
        sources,
        fixture.configuration.clone(),
        fixture.configuration_files.clone(),
    )
    .unwrap();
    let guard = HumanSourcesMaintenanceGuard::acquire(
        plan_file,
        HumanSourcesMaintenanceConfigurationV1::new(None, target, None),
    )
    .unwrap();
    let token = guard.target_source(d.source_id).unwrap();
    let backup = fixture.root.path().join("never-created.sqlite");

    let open_err = Store::open_review_maintenance_for_tenant(
        &path,
        "A",
        Redactor::new(vec![]),
        10_000,
        &token,
    )
    .err()
    .expect("removed maintenance opener must fail closed");
    assert_eq!(
        open_err.downcast_ref::<ReviewAuthorityFailure>(),
        Some(&ReviewAuthorityFailure::Required)
    );

    let confirm_egress_err = Store::confirm_egress_format15_with(
        &token,
        Redactor::new(vec![]),
        10_000,
        &backup,
        &egress::EgressStoreLimitsV1::default(),
        |_, _| Ok(()),
    )
    .unwrap_err();
    assert_eq!(
        confirm_egress_err.downcast_ref::<ReviewAuthorityFailure>(),
        Some(&ReviewAuthorityFailure::Required)
    );

    let confirm_markers_err = Store::confirm_identity_markers_with(
        &token,
        Redactor::new(vec![]),
        10_000,
        &backup,
        &[],
        |_, _| Ok(()),
    )
    .unwrap_err();
    assert_eq!(
        confirm_markers_err.downcast_ref::<ReviewAuthorityFailure>(),
        Some(&ReviewAuthorityFailure::Required)
    );

    let unchanged_err = Store::observe_unchanged_review_store(&token).unwrap_err();
    assert_eq!(
        unchanged_err.downcast_ref::<ReviewAuthorityFailure>(),
        Some(&ReviewAuthorityFailure::Required)
    );
    assert!(!backup.exists());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

// Break: returning a usable Store on anchor/manifest alone, or retaining a
// previous owner's incarnation instead of committing this actual WriteEpoch.
#[test]
fn startup_requires_current_real_incarnation_before_retention_and_scoped_access() {
    let fixture = Fixture::new(&["A"]);
    let anchor_seq = fixture.descriptors[0].authority_marker_receipt.seq;
    let owner = fixture.owner("active.json");
    let source = owner
        .source_token(fixture.descriptors[0].source_id)
        .unwrap();
    let startup = fixture.startup(0, &source);
    let epoch = owner.try_write_epoch().unwrap();
    assert_eq!(startup.current_incarnation_revision(&epoch).unwrap(), 0);
    assert!(startup.retain(&epoch, &source).is_err());
    let startup = fixture.startup(0, &source);
    let before = startup.durable_wall_floor().unwrap();
    let receipt = startup
        .append_incarnation(&epoch, &source, Uuid::new_v4(), 0)
        .unwrap();
    assert_eq!(startup.current_incarnation_revision(&epoch).unwrap(), 1);
    assert!(receipt.seq > anchor_seq);
    assert!(startup.durable_wall_floor().unwrap() >= before);
    let store = startup.retain(&epoch, &source).unwrap();
    assert!(
        store
            .append(Event::new("fixture.legacy_on_retained"))
            .is_err()
    );
    let access = HumanSourceAccess::write(&epoch, &source).unwrap();
    let mut db = store.db.lock().unwrap();
    let tx = store
        .begin_checked_scoped(&mut db, &access, StoreOperationClass::IdentityAuthority)
        .unwrap();
    tx.require_identity_authority().unwrap();
    drop(tx);
    drop(db);
    drop(store);
    drop(epoch);
    drop(source);
    drop(owner);
    let next_owner = fixture.owner("next-active.json");
    let next_source = next_owner
        .source_token(fixture.descriptors[0].source_id)
        .unwrap();
    let next_epoch = next_owner.try_write_epoch().unwrap();
    assert!(
        fixture
            .startup(0, &next_source)
            .retain(&next_epoch, &next_source)
            .is_err()
    );
    let startup = fixture.startup(0, &next_source);
    startup
        .append_incarnation(&next_epoch, &next_source, Uuid::new_v4(), 1)
        .unwrap();
    startup.retain(&next_epoch, &next_source).unwrap();
}

// Break: a caller-selected neighbouring source becomes the active authority,
// or its refusal permanently invalidates the correctly retained source.
#[test]
fn startup_refuses_foreign_source_and_tenant_without_poisoning_exact_owner() {
    let fixture = Fixture::new(&["A", "B"]);
    let owner = fixture.owner("active.json");
    let a = owner
        .source_token(fixture.descriptors[0].source_id)
        .unwrap();
    let b = owner
        .source_token(fixture.descriptors[1].source_id)
        .unwrap();
    let path = fixture.descriptors[0].storage_binding.path();
    assert!(
        Store::open_review_startup_with_origin(&path, "A", Redactor::new(vec![]), 10_000, &b, true)
            .is_err()
    );
    assert!(
        Store::open_review_startup_with_origin(&path, "B", Redactor::new(vec![]), 10_000, &a, true)
            .is_err()
    );
    let startup = fixture.startup(0, &a);
    let epoch = owner.try_write_epoch().unwrap();
    assert!(
        startup
            .append_incarnation(&epoch, &b, Uuid::new_v4(), 0)
            .is_err()
    );
    startup
        .append_incarnation(&epoch, &a, Uuid::new_v4(), 0)
        .unwrap();
    startup.retain(&epoch, &a).unwrap();
}

// Break: a late epoch expiry erases the known COMMIT floor or returns a fresh
// ACK. Closing admissions is deliberately not used: accepted epochs may drain.
#[test]
fn startup_known_commit_floor_survives_late_epoch_expiry_without_ack() {
    let fixture = Fixture::new(&["A"]);
    let anchor_seq = fixture.descriptors[0].authority_marker_receipt.seq;
    let owner = fixture.owner("active.json");
    let source = owner
        .source_token(fixture.descriptors[0].source_id)
        .unwrap();
    let startup = fixture.startup(0, &source);
    let epoch = owner.try_write_epoch().unwrap();
    let reached_known_commit = std::cell::Cell::new(false);
    let result = startup.append_incarnation_inner(&epoch, &source, Uuid::new_v4(), 0, || {
        reached_known_commit.set(true);
        std::thread::sleep(std::time::Duration::from_millis(2_100));
        assert!(
            epoch.check().is_err(),
            "the admitted epoch must have expired"
        );
    });
    assert!(
        reached_known_commit.get(),
        "the real commit must be reached"
    );
    assert!(result.is_err());
    let head = audit_head(&startup.store.db.lock().unwrap()).unwrap();
    assert!(head.0 > anchor_seq);
    assert_eq!(
        startup.store.supervision_lease.state.lock().unwrap().floor,
        head
    );
    assert!(startup.store.review_authority.is_none());
    assert!(startup.retain(&epoch, &source).is_err());
    drop(epoch);
    let retry_epoch = owner.try_write_epoch().unwrap();
    fixture
        .startup(0, &source)
        .retain(&retry_epoch, &source)
        .unwrap();
}

// F1 break: a second startup wrapper returns a getter value from a newer real
// committed head but keeps only the older head witnessed at its own opening.
#[test]
fn startup_getters_retain_the_real_head_observed_after_another_wrapper_commits() {
    for revision_getter in [true, false] {
        let fixture = Fixture::new(&["A"]);
        let owner = fixture.owner("active.json");
        let source = owner
            .source_token(fixture.descriptors[0].source_id)
            .unwrap();
        let writer = fixture.startup(0, &source);
        let reader = fixture.startup(0, &source);
        let h0 = writer
            .store
            .supervision_lease
            .state
            .lock()
            .unwrap()
            .floor
            .clone();
        assert_eq!(
            reader.store.supervision_lease.state.lock().unwrap().floor,
            h0
        );
        let epoch = owner.try_write_epoch().unwrap();
        let receipt = writer
            .append_incarnation(&epoch, &source, Uuid::new_v4(), 0)
            .unwrap();
        assert!(receipt.seq > h0.0);
        let (expected_revision, expected_wall_floor) = {
            let db = writer.store.db.lock().unwrap();
            let snapshot = authority::replay(&db).unwrap();
            assert_eq!(snapshot.incarnation_receipt(), Some(&receipt));
            let wall_floor: String = db
                .query_row(
                    "SELECT f.max_received_at FROM audit_time_floors f JOIN events e ON e.seq=f.event_seq WHERE e.seq=?1 AND e.hash=?2",
                    rusqlite::params![receipt.seq, receipt.hash],
                    |row| row.get(0),
                )
                .unwrap();
            (
                snapshot.incarnation_revision(),
                chrono::DateTime::parse_from_rfc3339(&wall_floor)
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            )
        };
        let getter = if revision_getter {
            assert_eq!(
                reader.current_incarnation_revision(&epoch).unwrap(),
                expected_revision
            );
            "current_incarnation_revision"
        } else {
            assert_eq!(reader.durable_wall_floor().unwrap(), expected_wall_floor);
            "durable_wall_floor"
        };
        let witness = reader
            .store
            .supervision_lease
            .state
            .lock()
            .unwrap()
            .floor
            .clone();
        assert!(
            witness.0 >= receipt.seq && (witness.0 != receipt.seq || witness.1 == receipt.hash),
            "F1: startup getter {getter} returned the real H1 value but retained witness seq {} below committed receipt seq {} or with a divergent hash",
            witness.0,
            receipt.seq,
        );
    }
}
