use super::*;
use crate::human_authority::migration::tests::Fixture;
use rusqlite::{Connection, OpenFlags};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

const MAX_EVENTS: u64 = 10_000;

mod native_authentication;

struct StartupTestUnion {
    manifest: PrivateFile,
    closure: HumanAuthorityClosureV1,
    files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
}

impl StartupTestUnion {
    fn new(
        directory: &Directory,
        mut sources: Vec<HumanSourceDescriptorV1>,
        oidc: Option<HumanOidcConfigurationV1>,
    ) -> Result<Self> {
        sources.sort_by_key(|source| source.source_id);
        let mut files = vec![
            (
                HumanConfigurationFileKindV1::ControlConfiguration,
                directory.persistent_create("control.json", b"synthetic control")?,
            ),
            (
                HumanConfigurationFileKindV1::TechnicalCredentials,
                directory
                    .persistent_create("technical.json", b"synthetic technical configuration")?,
            ),
        ];
        if oidc.is_some() {
            files.push((
                HumanConfigurationFileKindV1::OidcConfiguration,
                directory.persistent_create("oidc.json", b"synthetic OIDC configuration")?,
            ));
            files.push((
                HumanConfigurationFileKindV1::OidcTrustBundle,
                directory.persistent_create("trust.pem", b"synthetic trust configuration")?,
            ));
        }
        let config_files = files
            .iter()
            .map(|(kind, file)| {
                Ok(HumanConfigurationFileV1 {
                    kind: *kind,
                    storage_binding: observe_human_storage_binding(file.path())?,
                })
            })
            .collect::<Result<_>>()?;
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: sources[0].installation_id,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources,
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "ab".repeat(32),
                oidc,
                files: config_files,
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest()?;
        let manifest =
            directory.persistent_create("manifest.json", &serde_json::to_vec(&closure)?)?;
        Ok(Self {
            manifest,
            closure,
            files,
        })
    }

    fn request(&self) -> Result<HumanOwnedStartupRequest> {
        let sources = self
            .closure
            .sources
            .iter()
            .map(|source| {
                let options = match source.kind {
                    HumanSourceKindV1::TenantStore => {
                        let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
                        HumanOwnedSourceOptions::TenantStore {
                            redactor: Redactor::new(vec![]),
                            max_events: MAX_EVENTS,
                            workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
                            capacity,
                            retention: Default::default(),
                        }
                    }
                    HumanSourceKindV1::AuthenticationLedger => {
                        let (policy, capacity_plan) = native_authentication::policy_and_capacity();
                        HumanOwnedSourceOptions::AuthenticationLedger {
                            redactor: Redactor::new(vec![]),
                            policy,
                            capacity_plan,
                        }
                    }
                };
                (source.source_id, options)
            })
            .collect();
        Ok(HumanOwnedStartupRequest {
            manifest: self.manifest.clone(),
            configuration: HumanSourcesConfigurationV1::new(
                self.closure.sources.clone(),
                self.closure.configuration.clone(),
                self.files.clone(),
            )?,
            sources,
        })
    }
}

fn private_directory() -> Result<(tempfile::TempDir, Directory)> {
    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let directory = Directory::open_existing(temporary.path())?;
    Ok((temporary, directory))
}

fn fresh_source(
    directory: &Directory,
    tenant: &str,
    installation: Uuid,
) -> Result<HumanSourceDescriptorV1> {
    Store::create_fresh_owned_tenant(
        &directory.path().join(format!("{tenant}.sqlite")),
        tenant,
        installation,
        Redactor::new(vec![]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
    )
}

fn source_state(path: &Path) -> Result<(u32, i64)> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    Ok((
        db.pragma_query_value(None, "user_version", |row| row.get(0))?,
        db.query_row(
            "SELECT incarnation_revision FROM review_authority_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )?,
    ))
}

fn fresh_store16(
    directory: &Directory,
    tenant: &str,
    installation: Uuid,
    limits: Source16EgressLimitsV1,
) -> Result<HumanSourceDescriptorV1> {
    Store::create_fresh_owned_tenant_with_profile(
        &directory.path().join(format!("{tenant}.sqlite")),
        tenant,
        installation,
        Redactor::new(vec![]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
        crate::audit::fresh_tenant::FreshTenantProfile::Store16(limits),
    )
}

fn store16_head(path: &Path) -> Result<(i64, String, i64, String)> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let (seq, hash, revision) = db.query_row(
        "SELECT e.seq,e.hash,r.incarnation_revision FROM events e,review_authority_meta r
         WHERE e.seq=(SELECT MAX(seq) FROM events) AND r.singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    Ok((
        seq,
        hash,
        revision,
        db.pragma_query_value(None, "journal_mode", |row| row.get(0))?,
    ))
}

#[derive(Debug, PartialEq, Eq)]
struct FixtureFileState {
    identity: (u64, u64),
    modified: (i64, i64),
    changed: (i64, i64),
    content: [u8; 32],
}

fn fixture_file_state(path: &Path, facts: fs::Metadata) -> Result<FixtureFileState> {
    use sha2::{Digest, Sha256};
    assert!(facts.is_file());
    Ok(FixtureFileState {
        identity: (facts.dev(), facts.ino()),
        modified: (facts.mtime(), facts.mtime_nsec()),
        changed: (facts.ctime(), facts.ctime_nsec()),
        content: Sha256::digest(fs::read(path)?).into(),
    })
}

fn fixture_directory_entries(
    directory: &Directory,
) -> Result<BTreeMap<std::ffi::OsString, FixtureFileState>> {
    let mut entries = BTreeMap::new();
    for entry in fs::read_dir(directory.path())? {
        let entry = entry?;
        let path = entry.path();
        entries.insert(
            entry.file_name(),
            fixture_file_state(&path, fs::symlink_metadata(&path)?)?,
        );
    }
    Ok(entries)
}

fn sqlite_fixture_entries(path: &Path) -> Result<Vec<(&'static str, FixtureFileState)>> {
    let mut entries = Vec::new();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let facts = match fs::symlink_metadata(&name) {
            Ok(facts) => facts,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        entries.push((suffix, fixture_file_state(Path::new(&name), facts)?));
    }
    Ok(entries)
}

fn close_fixture_in_wal_mode(path: &Path) -> Result<()> {
    let setup = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let mode: String = setup.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    assert_eq!(mode, "wal");
    setup.close().map_err(|(_, error)| error)?;
    Ok(())
}

#[test]
fn native_store16_cold_preflight_preserves_the_main_and_all_companion_names() -> Result<()> {
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    for case in ["delete", "wal", "-wal", "-shm", "-journal"] {
        let (_temporary, directory) = private_directory()?;
        let store = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
        let path = store.storage_binding.path();
        let source_id = store.source_id;
        match case {
            "wal" => close_fixture_in_wal_mode(&path)?,
            "delete" => {}
            suffix => {
                let name = format!("{}{suffix}", store.storage_binding.file_name);
                directory.persistent_create(&name, b"retained fixture companion")?;
            }
        }
        let union = StartupTestUnion::new(&directory, vec![store], None)?;
        // Observe the original namespace exclusively through the filesystem.
        let before = sqlite_fixture_entries(&path)?;
        let expected_header = if case == "wal" { [2, 2] } else { [1, 1] };
        assert_eq!(fs::read(&path)?[18..20], expected_header);
        assert_eq!(before.len(), if case.starts_with('-') { 2 } else { 1 });
        let opened = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
            union.request()?,
            &BTreeMap::from([(source_id, limits)]),
        );
        if case == "delete" {
            // The cold source opens in its rollback journal and closes
            // without a companion, ready for the next cold preflight.
            drop(opened?);
            assert_eq!(sqlite_fixture_entries(&path)?.len(), 1);
            assert_eq!(fs::read(&path)?[18..20], [1, 1]);
            assert_eq!(store16_head(&path)?.2, 1);
            continue;
        }
        let Err(error) = opened else {
            anyhow::bail!("SQLite16 cold preflight returned a writer");
        };
        match case {
            "wal" => assert_eq!(
                error.to_string(),
                "native SQLite16 preflight requires a cold rollback SQLite16 header"
            ),
            _ => assert_eq!(
                error.to_string(),
                "native SQLite16 preflight requires absent SQLite companions"
            ),
        }
        assert!(
            sqlite_fixture_entries(&path)? == before,
            "SQLite namespace changed for {case}"
        );
    }
    Ok(())
}

#[test]
fn native_store16_without_limits_refuses_cold_wal_before_owner_or_sqlite() -> Result<()> {
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    for open in [
        HumanOwnedStartupBundle::open,
        HumanOwnedStartupBundle::open_native_sqlite,
    ] {
        let (_temporary, directory) = private_directory()?;
        let source = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
        let path = source.storage_binding.path();
        let id = source.source_id;
        close_fixture_in_wal_mode(&path)?;
        let union = StartupTestUnion::new(&directory, vec![source], None)?;
        assert_eq!(fs::read(&path)?[18..20], [2, 2]);
        assert_eq!(sqlite_fixture_entries(&path)?.len(), 1);
        let before = fixture_directory_entries(&directory)?;
        assert!(before.contains_key(OsStr::new(SQLITE_INITIALIZATION_LOCK_NAME)));
        assert!(!before.contains_key(OsStr::new(OWNER_LOCK_NAME)));
        let Err(error) = open(union.request()?) else {
            anyhow::bail!("SQLite16 without tenant limits returned a writer");
        };
        let expected = "native SQLite16 preflight requires explicit tenant limits";
        assert_eq!(error.to_string(), expected);
        assert_eq!(fixture_directory_entries(&directory)?, before);

        let request = union.request()?;
        let owner = OwnedHumanSources::acquire(request.manifest, request.configuration)?;
        let token = owner.source_token(id)?;
        let under_owner = fixture_directory_entries(&directory)?;
        assert!(under_owner.contains_key(OsStr::new(OWNER_LOCK_NAME)));
        let error = Store::preflight_native_review_startup(&token, None).unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(fixture_directory_entries(&directory)?, under_owner);
    }
    Ok(())
}

#[test]
fn native_store16_missing_initialization_lock_refuses_without_recreating_it() -> Result<()> {
    let (_temporary, directory) = private_directory()?;
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    let source = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
    let source_id = source.source_id;
    let union = StartupTestUnion::new(&directory, vec![source], None)?;
    let name = SQLITE_INITIALIZATION_LOCK_NAME;
    fs::rename(
        directory.path().join(name),
        directory.path().join("retained-fixture-lock"),
    )?;
    let before = fixture_directory_entries(&directory)?;
    assert!(!before.contains_key(OsStr::new(name)));
    assert!(!before.contains_key(OsStr::new(OWNER_LOCK_NAME)));
    let Err(error) = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
        union.request()?,
        &BTreeMap::from([(source_id, limits)]),
    ) else {
        anyhow::bail!("SQLite16 without its initialization lock returned a writer");
    };
    let expected = "native SQLite16 preflight requires the existing SQLite initialization lock";
    assert_eq!(error.to_string(), expected);
    assert_eq!(fixture_directory_entries(&directory)?, before);

    // Exercise the guarded open itself, including an already-provisioned Owner lock.
    let request = union.request()?;
    let owner = OwnedHumanSources::acquire(request.manifest, request.configuration)?;
    let token = owner.source_token(source_id)?;
    let under_owner = fixture_directory_entries(&directory)?;
    assert!(under_owner.contains_key(OsStr::new(OWNER_LOCK_NAME)));
    assert!(!under_owner.contains_key(OsStr::new(name)));
    let error = Store::preflight_native_review_startup(&token, Some(limits)).unwrap_err();
    assert_eq!(error.to_string(), expected);
    assert_eq!(fixture_directory_entries(&directory)?, under_owner);
    Ok(())
}

#[test]
fn native_store16_preflight_checks_every_tenant_before_any_writer() -> Result<()> {
    let (_temporary, directory) = private_directory()?;
    let installation = Uuid::new_v4();
    let a = Source16EgressLimitsV1 {
        max_open_flows: 3,
        max_retained_flows: 11,
    };
    let b = Source16EgressLimitsV1 {
        max_open_flows: 7,
        max_retained_flows: 23,
    };
    let a_source = fresh_store16(&directory, "A", installation, a)?;
    let b_source = fresh_store16(&directory, "B", installation, b)?;
    let (a_id, b_id) = (a_source.source_id, b_source.source_id);
    let paths = [
        a_source.storage_binding.path(),
        b_source.storage_binding.path(),
    ];
    let before = [store16_head(&paths[0])?, store16_head(&paths[1])?];
    let files = [fs::read(&paths[0])?, fs::read(&paths[1])?];
    let union = StartupTestUnion::new(&directory, vec![a_source, b_source], None)?;
    let refusal = |limits: &BTreeMap<Uuid, Source16EgressLimitsV1>| -> Result<anyhow::Error> {
        HumanOwnedStartupBundle::open_native_sqlite_with_limits(union.request()?, limits)
            .err()
            .ok_or_else(|| anyhow::anyhow!("SQLite16 startup returned a writer"))
    };
    let selected = BTreeMap::from([(a_id, a), (b_id, b)]);

    // Change only the final source in the actual closure order.
    let last = union.closure.sources[1].source_id;
    let mut wrong_last = selected.clone();
    wrong_last.insert(last, if last == a_id { b } else { a });
    let swapped = BTreeMap::from([(a_id, b), (b_id, a)]);
    for limits in [wrong_last, swapped] {
        assert!(refusal(&limits)?.chain().any(
            |cause| cause.to_string() == "E2 genesis differs from the initial tenant authority"
        ));
    }
    let mut extra = selected.clone();
    extra.insert(Uuid::new_v4(), a);
    for limits in [BTreeMap::from([(a_id, a)]), extra] {
        assert_eq!(
            refusal(&limits)?.to_string(),
            "SQLite16 limits differ from the tenant source union"
        );
    }
    for (i, path) in paths.iter().enumerate() {
        assert_eq!(before[i].2, 0);
        assert_eq!(store16_head(path)?, before[i]);
        assert_eq!(fs::read(path)?, files[i]);
    }
    // With the exact limits, both tenants open through the owned startup.
    let bundle =
        HumanOwnedStartupBundle::open_native_sqlite_with_limits(union.request()?, &selected)?;
    assert_eq!(bundle.stores.len(), 2);
    drop(bundle);
    for (i, path) in paths.iter().enumerate() {
        let (seq, _, revision, journal) = store16_head(path)?;
        assert_eq!(
            (seq, revision, journal.as_str()),
            (before[i].0 + 1, 1, "delete")
        );
    }
    Ok(())
}

#[test]
fn native_store16_first_incarnation_respects_capacity_and_reopens_its_private_receipt() -> Result<()>
{
    for spare in [0_u64, 1] {
        let (_temporary, directory) = private_directory()?;
        let limits = Source16EgressLimitsV1 {
            max_open_flows: 2,
            max_retained_flows: 5,
        };
        let descriptor = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
        let source_id = descriptor.source_id;
        let path = descriptor.storage_binding.path();
        let selected = BTreeMap::from([(source_id, limits)]);
        let union = StartupTestUnion::new(&directory, vec![descriptor], None)?;
        let (head, previous_hash, revision, journal) = store16_head(&path)?;
        assert_eq!((revision, journal.as_str()), (0, "delete"));
        let quota = |db: &Connection| -> rusqlite::Result<i64> {
            db.query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
        };
        let read = || {
            Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
        };
        let used = quota(&read()?)?;
        let max_events = u64::try_from(head)? + spare;
        let request_at_limit = || -> Result<HumanOwnedStartupRequest> {
            let mut request = union.request()?;
            let HumanOwnedSourceOptions::TenantStore {
                max_events: configured,
                capacity,
                workload,
                ..
            } = request.sources.get_mut(&source_id).unwrap()
            else {
                unreachable!()
            };
            *configured = max_events;
            *capacity = AuditCapacityPolicyV1::resolved(max_events);
            *workload = WorkloadAuditPolicyV1 {
                version: 1,
                tenant: crate::audit::AuditCapacityV1 {
                    events: 2,
                    bytes: 4096,
                },
                principal: crate::audit::AuditCapacityV1 {
                    events: 1,
                    bytes: 1024,
                },
            };
            Ok(request)
        };
        // Without room for its incarnation, the owned startup refuses the
        // source before any write.
        let assert_public_capacity_refusal = || -> Result<()> {
            let head = store16_head(&path)?;
            let error = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
                request_at_limit()?,
                &selected,
            )
            .err()
            .ok_or_else(|| anyhow::anyhow!("an SQLite16 writer was served past its capacity"))?;
            assert_eq!(
                error.to_string(),
                "audit capacity exhausted; preserve audit and contact operator"
            );
            assert_eq!(store16_head(&path)?, head);
            Ok(())
        };
        if spare == 0 {
            assert_public_capacity_refusal()?;
        }
        let preparation =
            OwnedStartupPreparation::acquire_with_limits(request_at_limit()?, true, &selected)?;
        let source = preparation.owner.source_token(source_id)?;
        let owner_id = source.incarnation();
        let operation_id = Uuid::new_v4();
        let before = fixture_directory_entries(&directory)?;
        let startup = Store::open_review_startup_with_preparation(
            &path,
            "A",
            Redactor::new(vec![]),
            max_events,
            &source,
            true,
            Some(&preparation),
        )?;
        let result = startup.append_incarnation(
            &preparation.owner.try_write_epoch()?,
            &source,
            operation_id,
            0,
        );
        if let Ok(receipt) = &result {
            assert_eq!(
                startup.append_incarnation(
                    &preparation.owner.try_write_epoch()?,
                    &source,
                    operation_id,
                    0
                )?,
                *receipt
            );
            assert_eq!(
                startup
                    .append_incarnation(
                        &preparation.owner.try_write_epoch()?,
                        &source,
                        Uuid::new_v4(),
                        1
                    )
                    .unwrap_err()
                    .to_string(),
                "human source authority differs from durable source"
            );
        }
        drop(startup);
        drop(source);
        preparation.owner.begin_close();
        drop(preparation);
        if spare == 0 {
            assert_eq!(
                result.unwrap_err().to_string(),
                "audit capacity exhausted; preserve audit and contact operator"
            );
            assert_eq!(fixture_directory_entries(&directory)?, before);
            continue;
        }
        let receipt = result?;
        assert_eq!(receipt.seq, head + 1);
        assert_public_capacity_refusal()?;
        let reopened =
            OwnedStartupPreparation::acquire_with_limits(request_at_limit()?, true, &selected)?;
        let source = reopened.owner.source_token(source_id)?;
        assert_ne!(source.incarnation(), owner_id);
        assert_eq!(
            Store::preflight_native_review_startup(&source, Some(limits))?,
            Some(receipt.clone())
        );
        assert_eq!(
            store16_head(&path)?,
            (receipt.seq, receipt.hash.clone(), 1, "delete".to_owned())
        );
        let db = read()?;
        let (prev, bytes, owner): (String, i64, String) = db.query_row(
            "SELECT prev_hash,octet_length(payload),json_extract(payload,'$.data.record.owner_incarnation')
             FROM events WHERE kind='control.review_authority.incarnation' AND id=?1 AND seq=?2 AND hash=?3",
            rusqlite::params![operation_id.to_string(), receipt.seq, receipt.hash], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!(prev, previous_hash);
        assert_eq!(owner, owner_id.to_string());
        assert!(bytes > 0);
        assert_eq!(quota(&db)?, used + bytes);
    }
    Ok(())
}

#[test]
fn native_store16_preflight_refuses_an_inherited_worker_projection_without_writing() -> Result<()> {
    let (_temporary, directory) = private_directory()?;
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 2,
        max_retained_flows: 5,
    };
    let source = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
    let path = source.storage_binding.path();
    let selected = BTreeMap::from([(source.source_id, limits)]);
    let union = StartupTestUnion::new(&directory, vec![source], None)?;
    let preflight = || -> Result<anyhow::Error> {
        HumanOwnedStartupBundle::open_native_sqlite_with_limits(union.request()?, &selected)
            .err()
            .ok_or_else(|| anyhow::anyhow!("SQLite16 preflight returned a writer"))
    };
    // The valid source provisions the Owner lock and opens through the owned startup.
    drop(HumanOwnedStartupBundle::open_native_sqlite_with_limits(
        union.request()?,
        &selected,
    )?);
    let head = store16_head(&path)?;
    {
        let fixture = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        assert_eq!(
            fixture.execute(
                "INSERT INTO worker_mutations(operation_id,worker_id,action,input_hash,event_seq)
             SELECT ?1,NULL,'fixture',?2,seq FROM events WHERE kind='control.egress_flow.genesis'",
                rusqlite::params![Uuid::new_v4().to_string(), "ab".repeat(32)],
            )?,
            1
        );
    }
    assert_eq!(store16_head(&path)?, head);
    let before = fixture_directory_entries(&directory)?;
    let error = preflight()?;
    assert_eq!(
        error.to_string(),
        "control projection differs from audit: worker_mutations"
    );
    assert_eq!(fixture_directory_entries(&directory)?, before);
    Ok(())
}

#[test]
fn native_store16_bounds_event_bytes_before_decoding_the_source_anchor() -> Result<()> {
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    for update in [
        "UPDATE events SET payload=?1 WHERE seq=1",
        "UPDATE events SET payload=?1 WHERE kind='control.identity.human_rights.genesis'",
    ] {
        let (_temporary, directory) = private_directory()?;
        let source = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
        let path = source.storage_binding.path();
        let source_id = source.source_id;
        {
            let mut fixture = Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            let tx = fixture.transaction()?;
            // The character length fits the limit. The encoded bytes do not.
            let payload = serde_json::to_string(&"é".repeat(64 * 1024))?;
            assert_eq!(tx.execute(update, [payload])?, 1);
            assert_eq!(
                tx.execute(
                    "UPDATE quota SET bytes=(SELECT SUM(octet_length(payload)) FROM events) WHERE id=1",
                    [],
                )?,
                1
            );
            tx.commit()?;
        }
        let before = fs::read(&path)?;
        let union = StartupTestUnion::new(&directory, vec![source], None)?;
        let Err(error) = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
            union.request()?,
            &BTreeMap::from([(source_id, limits)]),
        ) else {
            anyhow::bail!("oversized native audit record admitted");
        };
        assert_eq!(
            error.to_string(),
            "native E2 suffix needs a complete bounded audit history"
        );
        assert_eq!(fs::read(path)?, before);
    }
    Ok(())
}

#[test]
fn native_store16_and_auth5_refuse_before_either_source_is_opened_for_writing() -> Result<()> {
    let (_temporary, directory) = private_directory()?;
    let installation = Uuid::new_v4();
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    let store = fresh_store16(&directory, "A", installation, limits)?;
    let source_id = store.source_id;
    let (policy, plan) = native_authentication::policy_and_capacity();
    let auth = AuthenticationAudit::create_fresh_owned_source(
        &directory.path().join("authentication.sqlite"),
        installation,
        policy,
        plan,
        Redactor::new(vec![]),
    )?;
    let paths = [
        store.storage_binding.path(),
        auth.descriptor().storage_binding.path(),
    ];
    let before = [fs::read(&paths[0])?, fs::read(&paths[1])?];
    let oidc = HumanOidcConfigurationV1 {
        public_config_digest: "cd".repeat(32),
        mapping_revision: 1,
    };
    let union = StartupTestUnion::new(
        &directory,
        vec![store, auth.descriptor().clone()],
        Some(oidc),
    )?;
    let Err(refusal) = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
        union.request()?,
        &BTreeMap::from([(source_id, limits)]),
    ) else {
        anyhow::bail!("SQLite16 startup returned an authentication writer");
    };
    assert_eq!(
        refusal.downcast_ref(),
        Some(&NativeStore16StartupRefusal::AuthenticationPreflightUnavailable)
    );
    for (i, path) in paths.iter().enumerate() {
        assert_eq!(fs::read(path)?, before[i]);
    }
    Ok(())
}

#[test]
fn native_startup_refuses_an_adopted_store15_in_a_mixed_union() -> Result<()> {
    let mut adopted_fixture = Store::owned_control_fixture_for_test(15);
    let (adopted, _, _) = adopted_fixture.take_startup();
    let adopted_source = adopted.owner.closure().sources[0].clone();
    drop(adopted);

    let (_temporary, directory) = private_directory()?;
    let native_source = fresh_source(&directory, "native", adopted_source.installation_id)?;
    let adopted_path = adopted_source.storage_binding.path();
    let native_path = native_source.storage_binding.path();
    let configuration =
        StartupTestUnion::new(&directory, vec![adopted_source, native_source], None)?;
    let adopted_before = source_state(&adopted_path)?;
    assert_eq!(adopted_before.0, 15);
    assert_eq!(source_state(&native_path)?, (15, 0));

    let Err(refusal) = HumanOwnedStartupBundle::open_native_sqlite(configuration.request()?) else {
        panic!("native startup accepted a Store15 of adopted origin");
    };
    assert_eq!(refusal.to_string(), "native SQLite tenant genesis required");
    assert_eq!(source_state(&adopted_path)?, adopted_before);
    assert_eq!(source_state(&native_path)?, (15, 0));

    let compatible = HumanOwnedStartupBundle::open(configuration.request()?)?;
    assert_eq!(compatible.stores.len(), 2);
    drop(compatible);
    assert_eq!(source_state(&adopted_path)?, (15, adopted_before.1 + 1));
    assert_eq!(source_state(&native_path)?, (15, 1));
    Ok(())
}

#[test]
fn native_startup_preflights_the_last_store_before_preparing_the_first_writer() -> Result<()> {
    let (_temporary, directory) = private_directory()?;
    let installation = Uuid::new_v4();
    let mut sources = [
        fresh_source(&directory, "A", installation)?,
        fresh_source(&directory, "B", installation)?,
    ];
    sources.sort_by_key(|source| source.source_id);
    let first = sources[0].storage_binding.path();
    let last = sources[1].storage_binding.path();

    // A writer would switch the first database to WAL before reaching the last Store.
    let db = Connection::open_with_flags(
        &first,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
    assert_eq!(mode, "delete");
    drop(db);
    let first_before = fs::read(&first)?;
    let last_before = fs::read(&last)?;

    // Change only the manifest expectation. The second Store remains a complete
    // native database with a real, different anchor receipt.
    sources[1].authority_marker_receipt.seq += 1;
    let configuration = StartupTestUnion::new(&directory, Vec::from(sources), None)?;
    let Err(refusal) = HumanOwnedStartupBundle::open_native_sqlite(configuration.request()?) else {
        panic!("native startup accepted a mismatched receipt");
    };
    assert!(refusal.chain().any(|cause| {
        cause.to_string() == "human source authority differs from durable source"
    }));
    assert_eq!(fs::read(&first)?, first_before);
    assert_eq!(fs::read(&last)?, last_before);
    assert_eq!(source_state(&first)?, (15, 0));
    assert_eq!(source_state(&last)?, (15, 0));
    Ok(())
}

#[test]
fn exact_union_is_required_before_any_new_incarnation() {
    let fixture = Fixture::new_owned_local();
    let (mut request, _, _) = fixture.owned_request();
    let path = request.configuration.sources[0].storage_binding.path();
    let read_revision = || {
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT incarnation_revision FROM review_authority_meta WHERE singleton=1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    let before = read_revision();
    request.sources.remove(&Uuid::from_u128(2));
    assert!(HumanOwnedStartupBundle::open(request).is_err());
    assert_eq!(read_revision(), before);
}

#[test]
fn later_source_busy_cannot_append_an_incarnation_in_first_source() {
    let fixture = Fixture::new_owned_local();
    let (request, _, _) = fixture.owned_request();
    let first = request.configuration.sources[0].storage_binding.path();
    let second = request.configuration.sources[1].storage_binding.path();
    let first_db = rusqlite::Connection::open(first).unwrap();
    let before: i64 = first_db
        .query_row(
            "SELECT incarnation_revision FROM review_authority_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let busy = rusqlite::Connection::open(second).unwrap();
    busy.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(HumanOwnedStartupBundle::open(request).is_err());
    let after: i64 = first_db
        .query_row(
            "SELECT incarnation_revision FROM review_authority_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(before, after);
    assert!(!busy.is_autocommit());
    busy.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn configured_auth_capacity_mismatch_refuses_before_first_incarnation() {
    let fixture = Fixture::new_owned();
    let (mut request, _, _) = fixture.owned_request();
    let first = request
        .configuration
        .sources
        .iter()
        .find(|source| source.kind == HumanSourceKindV1::TenantStore)
        .unwrap()
        .storage_binding
        .path();
    let db = rusqlite::Connection::open(first).unwrap();
    let before: i64 = db
        .query_row(
            "SELECT incarnation_revision FROM review_authority_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let options = request
        .sources
        .values_mut()
        .find(|options| {
            matches!(
                options,
                HumanOwnedSourceOptions::AuthenticationLedger { .. }
            )
        })
        .unwrap();
    if let HumanOwnedSourceOptions::AuthenticationLedger { capacity_plan, .. } = options {
        capacity_plan.unscoped.max_records += 1;
    }
    assert!(HumanOwnedStartupBundle::open(request).is_err());
    let after: i64 = db
        .query_row(
            "SELECT incarnation_revision FROM review_authority_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(before, after);
}

#[tokio::test]
async fn drain_error_does_not_release_owner_retained_by_a_real_epoch() {
    let fixture = Fixture::new_owned_local();
    let (bundle, _, _) = fixture.owned_startup();
    let owner = bundle.owner.clone();
    let weak = Arc::downgrade(&owner.owner);
    let epoch = owner.try_read_epoch().unwrap();
    // Poison only synthetic owner memory. This is an error-path ownership
    // test, not a forged successful drain or a source authority constructor.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _state = owner.owner.state.lock().unwrap();
        panic!("synthetic owner state poison");
    }));
    assert!(owner.drain().await.is_err());
    drop(bundle);
    drop(owner);
    assert!(
        weak.upgrade().is_some(),
        "real epoch must retain owner/FDs after unestablished drain"
    );
    drop(epoch);
    assert!(weak.upgrade().is_none());
}

#[test]
fn native_store16_cold_value_budget_refuses_an_oversized_authority_projection() -> Result<()> {
    let (_temporary, directory) = private_directory()?;
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    let source = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
    let path = source.storage_binding.path();
    let selected = BTreeMap::from([(source.source_id, limits)]);
    let union = StartupTestUnion::new(&directory, vec![source], None)?;
    let open = || -> Result<anyhow::Error> {
        HumanOwnedStartupBundle::open_native_sqlite_with_limits(union.request()?, &selected)
            .err()
            .ok_or_else(|| anyhow::anyhow!("SQLite16 preflight returned a writer"))
    };
    drop(HumanOwnedStartupBundle::open_native_sqlite_with_limits(
        union.request()?,
        &selected,
    )?);
    let head = store16_head(&path)?;
    {
        let fixture = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let oversized = serde_json::to_string(&"x".repeat(512 * 1024))?;
        assert_eq!(
            fixture.execute(
                "UPDATE review_authority_meta SET snapshot_json=?1 WHERE singleton=1",
                [oversized],
            )?,
            1
        );
    }
    assert_eq!(store16_head(&path)?, head);
    let before = fixture_directory_entries(&directory)?;
    let error = open()?;
    assert_eq!(
        error.to_string(),
        "native SQLite16 cold preflight exceeded the SQLite value byte budget"
    );
    assert_eq!(
        error
            .downcast_ref::<rusqlite::Error>()
            .and_then(rusqlite::Error::sqlite_error_code),
        Some(rusqlite::ErrorCode::TooBig)
    );
    assert_eq!(fixture_directory_entries(&directory)?, before);
    Ok(())
}

#[test]
fn native_store16_preflight_bounds_projection_cells_and_excess_rows_before_writing() -> Result<()> {
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    let wide_hash = "é".repeat(64);
    assert_eq!(wide_hash.chars().count(), 64);
    assert_eq!(wide_hash.len(), 128);
    for (change, refusal) in [
        (
            "UPDATE workers SET snapshot_hash=?1",
            "control projection cell type or byte length differs from audit: workers",
        ),
        (
            // Decoding every row as a Rust Value would encounter the invalid text.
            "INSERT INTO worker_mutations(operation_id,worker_id,action,input_hash,event_seq)
             VALUES('00000000-0000-4000-8000-000000000001',NULL,?1,CAST(X'FF' AS TEXT),1)",
            "control projection differs from audit: worker_mutations",
        ),
        (
            "UPDATE control_meta SET genesis_hash=?1 WHERE singleton=1",
            "native E2 control genesis projection has invalid storage bounds",
        ),
    ] {
        let (_temporary, directory) = private_directory()?;
        let source = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
        let source_id = source.source_id;
        let path = source.storage_binding.path();
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        {
            let mut db = Connection::open_with_flags(&path, flags)?;
            let tx = db.transaction()?;
            Store::append_native16_worker_admission_for_test(&tx)?;
            tx.commit()?;
        }
        let union = StartupTestUnion::new(&directory, vec![source], None)?;
        {
            let request = union.request()?;
            let owner = OwnedHumanSources::acquire(request.manifest, request.configuration)?;
            Store::preflight_native_review_startup(&owner.source_token(source_id)?, Some(limits))?;
        }

        let head = store16_head(&path)?;
        let db = Connection::open_with_flags(&path, flags)?;
        assert_eq!(db.execute(change, [&wide_hash])?, 1);
        db.close().map_err(|(_, error)| error)?;
        let before = fixture_directory_entries(&directory)?;
        let Err(error) = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
            union.request()?,
            &BTreeMap::from([(source_id, limits)]),
        ) else {
            anyhow::bail!("native startup accepted a divergent projection");
        };
        assert_eq!(error.to_string(), refusal);
        assert_eq!(fixture_directory_entries(&directory)?, before);
        assert_eq!(store16_head(&path)?, head);
    }
    Ok(())
}

#[test]
fn native_store16_preflight_bounds_supervision_genesis_and_extra_arm() -> Result<()> {
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };
    for extra_arm in [false, true] {
        let (_temporary, directory) = private_directory()?;
        let source = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
        let selected = BTreeMap::from([(source.source_id, limits)]);
        let path = source.storage_binding.path();
        let union = StartupTestUnion::new(&directory, vec![source], None)?;
        let preflight = || -> Result<anyhow::Error> {
            HumanOwnedStartupBundle::open_native_sqlite_with_limits(union.request()?, &selected)
                .err()
                .ok_or_else(|| anyhow::anyhow!("SQLite16 preflight returned a writer"))
        };
        let open_owned = || -> Result<()> {
            drop(HumanOwnedStartupBundle::open_native_sqlite_with_limits(
                union.request()?,
                &selected,
            )?);
            Ok(())
        };
        open_owned()?;
        let open_fixture = || {
            Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
        };
        if extra_arm {
            let mut fixture = open_fixture()?;
            let tx = fixture.transaction()?;
            Store::append_native16_worker_admission_for_test(&tx)?;
            tx.commit()?;
            fixture.close().map_err(|(_, error)| error)?;
            open_owned()?;
        }
        let head = store16_head(&path)?;
        let fixture = open_fixture()?;
        fixture.pragma_update(None, "foreign_keys", true)?;
        let refusal = if extra_arm {
            // The row has real fixture parents. Its payload would exceed the
            // connection's byte limit if read before the row-count check.
            assert_eq!(
                fixture.execute(
                    "INSERT INTO execution_arms(arm_id,worker_id,attempt_id,subject_key,input_hash,payload_json,event_seq)
                     SELECT w.admission_operation_id,w.worker_id,a.attempt_id,'fixture',?1,?2,w.last_event_seq
                     FROM workers w JOIN worker_attempts a ON a.worker_id=w.worker_id",
                    rusqlite::params!["ab".repeat(32), "x".repeat(512 * 1024)],
                )?,
                1
            );
            "supervision projection differs from audit: execution_arms"
        } else {
            let wide_hash = "é".repeat(64);
            assert_eq!(wide_hash.len(), 128);
            assert_eq!(
                fixture.execute(
                    "UPDATE supervision_meta SET genesis_hash=?1 WHERE singleton=1",
                    [wide_hash],
                )?,
                1
            );
            "native E2 supervision genesis projection has invalid storage bounds"
        };
        fixture.close().map_err(|(_, error)| error)?;
        let before = fixture_directory_entries(&directory)?;
        let error = preflight()?;
        assert_eq!(error.to_string(), refusal);
        assert!(error.downcast_ref::<rusqlite::Error>().is_none());
        assert_eq!(fixture_directory_entries(&directory)?, before);
        assert_eq!(store16_head(&path)?, head);
    }
    Ok(())
}

#[test]
fn native_preflight_proof_is_kept_only_for_store15_in_a_mixed_store16_union() -> Result<()> {
    let (_temporary, directory) = private_directory()?;
    let installation = Uuid::new_v4();
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 2,
        max_retained_flows: 5,
    };
    let store15 = Store::create_fresh_owned_tenant_with_profile(
        &directory.path().join("A.sqlite"),
        "A",
        installation,
        Redactor::new(vec![]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
        crate::audit::fresh_tenant::FreshTenantProfile::Store15,
    )?;
    let store16 = Store::create_fresh_owned_tenant_with_profile(
        &directory.path().join("B.sqlite"),
        "B",
        installation,
        Redactor::new(vec![]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
        crate::audit::fresh_tenant::FreshTenantProfile::Store16(limits),
    )?;
    let store15_id = store15.source_id;
    let store15_path = store15.storage_binding.path();
    let store16_id = store16.source_id;
    let store16_path = store16.storage_binding.path();
    let store16_before = store16_head(&store16_path)?;
    let store16_bytes = fs::read(&store16_path)?;
    let union = StartupTestUnion::new(&directory, vec![store15, store16], None)?;
    let selected = BTreeMap::from([(store16_id, limits)]);
    let preparation =
        OwnedStartupPreparation::acquire_with_limits(union.request()?, true, &selected)?;
    assert_eq!(
        preparation.preflights.keys().copied().collect::<Vec<_>>(),
        vec![store15_id]
    );
    assert!(!preparation.preflights.contains_key(&store16_id));
    let store15_token = preparation.owner.source_token(store15_id)?;
    let Some(store15_preflight) = preparation.preflights.get(&store15_id) else {
        anyhow::bail!("missing Store15 preflight proof");
    };
    let store15_startup = Store::open_review_startup_preflighted(
        &store15_path,
        "A",
        Redactor::new(vec![]),
        MAX_EVENTS,
        &store15_token,
        store15_preflight,
    )?;
    drop(store15_startup);
    drop(store15_token);
    let store16_token = preparation.owner.source_token(store16_id)?;
    assert_eq!(
        Store::preflight_native_review_contents(&store16_token)
            .err()
            .map(|error| error.to_string()),
        Some("retained human source authority required".to_owned())
    );
    assert_eq!(store16_head(&store16_path)?, store16_before);
    assert_eq!(fs::read(&store16_path)?, store16_bytes);
    drop(store16_token);
    preparation.owner.begin_close();
    drop(preparation);
    Ok(())
}

/// G05 store16-open (d): a native Store16 opens through the owned startup,
/// receives one incarnation per startup and reopens in its rollback journal
/// without companions, so each later cold preflight admits it again. The
/// same union without its tenant limits is still refused before the Owner.
#[test]
fn native_store16_opens_through_the_owned_startup_and_reopens_in_its_rollback_journal() -> Result<()>
{
    let (_temporary, directory) = private_directory()?;
    let limits = Source16EgressLimitsV1 {
        max_open_flows: 2,
        max_retained_flows: 5,
    };
    let descriptor = fresh_store16(&directory, "A", Uuid::new_v4(), limits)?;
    let source_id = descriptor.source_id;
    let path = descriptor.storage_binding.path();
    let selected = BTreeMap::from([(source_id, limits)]);
    let union = StartupTestUnion::new(&directory, vec![descriptor], None)?;
    let (genesis, _, revision, journal) = store16_head(&path)?;
    assert_eq!((revision, journal.as_str()), (0, "delete"));
    for incarnation in [1_i64, 2] {
        let bundle =
            HumanOwnedStartupBundle::open_native_sqlite_with_limits(union.request()?, &selected)?;
        assert_eq!(bundle.stores.len(), 1);
        assert!(bundle.stores.contains_key(&source_id));
        drop(bundle);
        let (seq, _, revision, journal) = store16_head(&path)?;
        assert_eq!(
            (seq, revision, journal.as_str()),
            (genesis + incarnation, incarnation, "delete")
        );
        assert_eq!(sqlite_fixture_entries(&path)?.len(), 1);
        assert_eq!(fs::read(&path)?[18..20], [1, 1]);
    }
    let Err(refused) = HumanOwnedStartupBundle::open_native_sqlite(union.request()?) else {
        anyhow::bail!("SQLite16 without its tenant limits returned a writer");
    };
    assert_eq!(
        refused.to_string(),
        "native SQLite16 preflight requires explicit tenant limits"
    );
    assert_eq!(store16_head(&path)?.2, 2);
    Ok(())
}
