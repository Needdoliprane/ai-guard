//! Native Store15 startup regressions and fail-closed refusal proofs for
//! removed SQLite format 14.
use super::*;
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanAuthorityMarkerReceiptV1,
    HumanConfigurationFileKindV1, HumanConfigurationFileV1, HumanSourceDescriptorV1,
    HumanSourceKindV1, HumanSourcesConfigurationV1, HumanStorageProfileV1, OwnedHumanSources,
    SourceStorageBindingV1,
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
        let configuration = HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "ac".repeat(32),
            oidc: None,
            files: vec![HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::ControlConfiguration,
                storage_binding: binding(&config, "control.json"),
            }],
        };
        Self {
            _temporary: temporary,
            root,
            installation_id,
            descriptors,
            configuration,
            configuration_files: vec![(
                HumanConfigurationFileKindV1::ControlConfiguration,
                control,
            )],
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

fn dir_entries(parent: &Path) -> Vec<String> {
    let mut entries: Vec<String> = std::fs::read_dir(parent)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    entries
}

fn assert_format14_removed(error: &anyhow::Error) {
    assert_eq!(
        error.downcast_ref::<ReviewAuthorityFailure>(),
        Some(&ReviewAuthorityFailure::Required),
        "unexpected error type: {error:#}"
    );
    assert!(
        format!("{error:#}").contains("SQLite format 14 was removed in V1"),
        "expected format 14 removal message, got: {error:#}"
    );
}

#[test]
fn native_startup_refuses_format14_preflight_and_open_without_modifying_storage() {
    let fixture = Fixture::new(&["A"]);

    // Case 1: format-14 descriptor against a native Store15 file must fail before
    // opening storage, creating sidecars, or modifying the file on ALL paths.
    let mut format14_descriptors = fixture.descriptors.clone();
    format14_descriptors[0].required_format = 14;
    let store15_path = format14_descriptors[0].storage_binding.path();
    let store15_parent = store15_path.parent().unwrap();
    let store15_before_bytes = std::fs::read(&store15_path).unwrap();
    let owner = fixture.owner_with_descriptors(format14_descriptors, "format14-store15.json");
    let source = owner
        .source_token(fixture.descriptors[0].source_id)
        .unwrap();
    let store15_before_entries = dir_entries(store15_parent);

    assert_format14_removed(
        &Store::validate_review_startup_profile(HumanSourceKindV1::TenantStore, 14, None)
            .unwrap_err(),
    );
    assert_format14_removed(&Store::preflight_native_review_startup(&source, None).unwrap_err());
    for require_native in [true, false] {
        assert_format14_removed(
            &Store::open_review_startup_with_origin(
                &store15_path,
                "A",
                Redactor::new(vec![]),
                10_000,
                &source,
                require_native,
            )
            .err()
            .expect("startup must unconditionally refuse format-14 descriptor"),
        );
    }
    assert_format14_removed(
        &Store::open_review_startup_for_tenant(
            &store15_path,
            "A",
            Redactor::new(vec![]),
            10_000,
            &source,
        )
        .err()
        .expect("open_review_startup_for_tenant must unconditionally refuse format-14 descriptor"),
    );
    assert_eq!(std::fs::read(&store15_path).unwrap(), store15_before_bytes);
    assert_eq!(dir_entries(store15_parent), store15_before_entries);
    drop(source);
    drop(owner);

    // Case 2: real PRAGMA user_version = 14 SQLite database in a clean private
    // directory, tested against BOTH a format-14 descriptor (fails before even
    // creating the SQLite init lock) and a format-15 descriptor (fails during
    // read-only probe without modifying bytes or creating WAL/SHM/journal sidecars).
    let legacy14_dir = fixture
        .root
        .persistent_child("legacy14-source", true)
        .unwrap()
        .unwrap();
    let legacy14_path = legacy14_dir.path().join("tenant.sqlite");
    {
        let conn = Connection::open(&legacy14_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA user_version=14; CREATE TABLE events(seq INTEGER PRIMARY KEY);",
        )
        .unwrap();
        conn.close().map_err(|(_, error)| error).unwrap();
    }
    std::fs::set_permissions(&legacy14_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let legacy14_before_bytes = std::fs::read(&legacy14_path).unwrap();
    assert_eq!(
        dir_entries(legacy14_dir.path()),
        vec!["tenant.sqlite".to_string()]
    );

    let base_descriptor = HumanSourceDescriptorV1 {
        source_id: Uuid::new_v4(),
        kind: HumanSourceKindV1::TenantStore,
        installation_id: fixture.installation_id,
        durable_namespace_id: Uuid::new_v4(),
        tenant_id: Some("A".into()),
        storage_binding: binding(&legacy14_dir, "tenant.sqlite"),
        required_format: 14,
        authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
            seq: 1,
            hash: "11".repeat(32),
        },
    };

    let owner14 = fixture.owner_with_descriptors(
        vec![base_descriptor.clone()],
        "real-user-version-14-desc14.json",
    );
    let source14 = owner14.source_token(base_descriptor.source_id).unwrap();
    let legacy14_before_entries = dir_entries(legacy14_dir.path());
    assert_eq!(
        legacy14_before_entries,
        vec![
            ".ai-guard-human-authority-v1.lock".to_string(),
            "tenant.sqlite".to_string()
        ]
    );
    assert_format14_removed(&Store::preflight_native_review_startup(&source14, None).unwrap_err());
    for require_native in [true, false] {
        assert_format14_removed(
            &Store::open_review_startup_with_origin(
                &legacy14_path,
                "A",
                Redactor::new(vec![]),
                10_000,
                &source14,
                require_native,
            )
            .err()
            .expect(
                "startup must unconditionally refuse real format-14 DB with format-14 descriptor",
            ),
        );
    }
    assert_eq!(
        std::fs::read(&legacy14_path).unwrap(),
        legacy14_before_bytes
    );
    assert_eq!(
        dir_entries(legacy14_dir.path()),
        legacy14_before_entries,
        "format-14 descriptor refusal must not create any sidecar or lock file"
    );
    drop(source14);
    drop(owner14);

    let mut desc15 = base_descriptor;
    desc15.required_format = 15;
    let owner15 =
        fixture.owner_with_descriptors(vec![desc15.clone()], "real-user-version-14-desc15.json");
    let source15 = owner15.source_token(desc15.source_id).unwrap();
    assert_format14_removed(&Store::preflight_native_review_startup(&source15, None).unwrap_err());
    let after_preflight_entries = dir_entries(legacy14_dir.path());
    for require_native in [true, false] {
        assert_format14_removed(
            &Store::open_review_startup_with_origin(
                &legacy14_path,
                "A",
                Redactor::new(vec![]),
                10_000,
                &source15,
                require_native,
            )
            .err()
            .expect("startup must unconditionally refuse real user_version=14 DB under format-15 descriptor"),
        );
    }
    assert_eq!(
        std::fs::read(&legacy14_path).unwrap(),
        legacy14_before_bytes,
        "refusing a real user_version=14 DB must not modify the database file"
    );
    let final_entries = dir_entries(legacy14_dir.path());
    assert_eq!(final_entries, after_preflight_entries);
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !final_entries.contains(&format!("tenant.sqlite{suffix}")),
            "refusing a real user_version=14 DB must not create SQLite sidecar {suffix}"
        );
    }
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
        std::thread::sleep(
            crate::human_authority::MAX_EPOCH_TIME + std::time::Duration::from_millis(200),
        );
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

type CasAuditRows = Vec<(i64, String, String, String, String)>;

fn cas_audit_rows(db: &rusqlite::Connection, sql: &str) -> CasAuditRows {
    let mut statement = db.prepare(sql).unwrap();
    statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[derive(Debug, PartialEq, Eq)]
struct StoreCasObservation {
    revision: i64,
    projection: String,
    projection_hash: String,
    audit: CasAuditRows,
    floors: Vec<(i64, String)>,
}

fn observe_store_cas(db: &rusqlite::Connection) -> StoreCasObservation {
    let (revision, projection, projection_hash) = db
        .query_row(
            "SELECT incarnation_revision,snapshot_json,snapshot_hash FROM review_authority_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let audit = cas_audit_rows(
        db,
        "SELECT seq,received_at,prev_hash,hash,payload FROM events ORDER BY seq",
    );
    let mut statement = db
        .prepare("SELECT event_seq,max_received_at FROM audit_time_floors ORDER BY event_seq")
        .unwrap();
    let floors = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    StoreCasObservation {
        revision,
        projection,
        projection_hash,
        audit,
        floors,
    }
}

fn assert_cas_projection_current(
    projection: &str,
    owner: &crate::human_authority::OwnedHumanSources,
    revision: u64,
) {
    let snapshot: serde_json::Value = serde_json::from_str(projection).unwrap();
    assert_eq!(
        snapshot["incarnation"][0]["owner_incarnation"],
        serde_json::json!(owner.incarnation())
    );
    assert_eq!(
        snapshot["incarnation"][0]["revision"],
        serde_json::json!(revision)
    );
}

#[tokio::test]
async fn store15_startup_stale_cas_refuses_without_changing_revision_head_incarnation_or_floor() {
    use crate::human_authority::{
        OwnedHumanSources, native_fixture::NativeFixture, startup::HumanOwnedSourceOptions,
    };
    let fixture = NativeFixture::new_owned_local();
    let mut request = fixture.owned_request();
    let descriptor = HumanAuthorityClosureV1::from_bytes(request.manifest.bytes())
        .unwrap()
        .sources
        .into_iter()
        .find(|source| source.kind == HumanSourceKindV1::TenantStore)
        .unwrap();
    assert_eq!(descriptor.required_format, 15);
    let HumanOwnedSourceOptions::TenantStore {
        redactor,
        max_events,
        capacity,
        workload,
        retention,
    } = request.sources.remove(&descriptor.source_id).unwrap()
    else {
        panic!("tenant fixture option required")
    };
    let owner = OwnedHumanSources::acquire(request.manifest, request.configuration).unwrap();
    let source = owner.source_token(descriptor.source_id).unwrap();
    let mut startup = Store::open_review_startup_with_origin(
        &descriptor.storage_binding.path(),
        descriptor.tenant_id.as_deref().unwrap(),
        redactor,
        max_events,
        &source,
        true,
    )
    .unwrap();
    startup
        .configure_owned_read_policies(capacity, workload, retention)
        .unwrap();
    let observer = rusqlite::Connection::open_with_flags(
        descriptor.storage_binding.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let predecessor = {
        let epoch = owner.try_write_epoch().unwrap();
        startup.current_incarnation_revision(&epoch).unwrap()
    };
    let accepted = {
        let epoch = owner.try_write_epoch().unwrap();
        startup
            .append_incarnation(&epoch, &source, Uuid::new_v4(), predecessor)
            .unwrap()
    };
    let current = predecessor.checked_add(1).unwrap();
    let before = observe_store_cas(&observer);
    let floor = startup.durable_wall_floor().unwrap();
    assert_eq!(u64::try_from(before.revision).unwrap(), current);
    assert_eq!(
        (
            before.audit.last().unwrap().0,
            before.audit.last().unwrap().3.as_str()
        ),
        (accepted.seq, accepted.hash.as_str())
    );
    assert_cas_projection_current(&before.projection, &owner, current);
    let stale_operation = Uuid::new_v4();
    {
        let epoch = owner.try_write_epoch().unwrap();
        epoch.validate_source(&source).unwrap();
        assert_eq!(
            startup.current_incarnation_revision(&epoch).unwrap(),
            current
        );
        let refusal = startup
            .append_incarnation(&epoch, &source, stale_operation, predecessor)
            .unwrap_err();
        assert_eq!(
            refusal.to_string(),
            "human source authority differs from durable source"
        );
        assert!(
            refusal
                .downcast_ref::<crate::human_authority::HumanAuthorityFailure>()
                .is_none()
        );
        epoch.validate_source(&source).unwrap();
    }
    assert_eq!(observe_store_cas(&observer), before);
    assert_eq!(startup.durable_wall_floor().unwrap(), floor);
    // Positive control with the SAME previously refused operation proves that
    // owner/source/gate/operation are valid: only the CAS predecessor changes.
    {
        let epoch = owner.try_write_epoch().unwrap();
        assert_eq!(
            startup.current_incarnation_revision(&epoch).unwrap(),
            current
        );
        let corrected = startup
            .append_incarnation(&epoch, &source, stale_operation, current)
            .unwrap();
        assert!(corrected.seq > accepted.seq);
        assert_eq!(
            startup.current_incarnation_revision(&epoch).unwrap(),
            current + 1
        );
    }
    drop(startup);
    drop(observer);
    owner.begin_close();
    owner.drain().await.unwrap();
}
