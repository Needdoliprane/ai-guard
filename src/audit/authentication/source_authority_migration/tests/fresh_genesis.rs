use super::*;
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanSourcesConfigurationV1, OwnedHumanSources,
};

#[test]
fn exclusive_auth5_genesis_reopens_under_the_exact_owner() {
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let root = Directory::open_existing(temporary.path()).unwrap();
    let source = root.persistent_child("source", true).unwrap().unwrap();
    let installation = Uuid::new_v4();
    let (policy, plan) = policy_and_capacity(2);
    let redactor = Redactor::new(vec![]);
    let create = |name: &str, capacity: &AuthenticationCapacityPlanV1| {
        AuthenticationAudit::create_fresh_owned_source(
            &source.path().join(name),
            installation,
            policy.clone(),
            capacity.clone(),
            redactor.clone(),
        )
    };
    let partial = source.persistent_create("partial.sqlite", b"").unwrap();
    assert!(create("partial.sqlite", &plan).is_err());
    partial.persistent_revalidate().unwrap();
    let orphan = source
        .persistent_create("orphan.sqlite-wal", b"reserved fixture")
        .unwrap();
    assert!(create("orphan.sqlite", &plan).is_err());
    assert!(!source.path().join("orphan.sqlite").exists());
    orphan.persistent_revalidate().unwrap();
    let reserved = ".AI-GUARD-HUMAN-AUTHORITY-V1.LOCK";
    assert!(create(reserved, &plan).is_err());
    assert!(!source.path().join(reserved).exists());
    let mut exhausted = plan.clone();
    exhausted.unscoped.max_records = 0;
    assert!(
        matches!(create("unfunded.sqlite", &exhausted), Err(ref error)
        if error.downcast_ref::<AuthenticationAuditFailureV1>() == Some(&AuthenticationAuditFailureV1::Capacity))
    );
    assert!(!source.path().join("unfunded.sqlite").exists());

    let name = "authentication.sqlite";
    let fresh = create(name, &plan).unwrap();
    let descriptor = fresh.descriptor();
    assert!(create(name, &plan).is_err());
    assert!(descriptor.storage_binding == storage_binding(&source, name));
    assert_eq!(descriptor.installation_id, installation);
    assert_eq!(descriptor.kind, HumanSourceKindV1::AuthenticationLedger);
    assert_eq!(descriptor.required_format, 5);
    assert!(descriptor.tenant_id.is_none());
    let marker = AuthenticationReceiptV1 {
        namespace_id: descriptor.durable_namespace_id,
        sequence: u64::try_from(descriptor.authority_marker_receipt.seq).unwrap(),
        hash: descriptor.authority_marker_receipt.hash.clone(),
    };
    let path = descriptor.storage_binding.path();
    {
        let (backing, _guard) = StoreStorage::open_existing(&path).unwrap();
        let db = modern_connection(&backing, true, Duration::ZERO).unwrap();
        let checked =
            format::replay_review(&db, installation, &policy, &redactor, Some(&marker)).unwrap();
        assert_eq!(checked.version, 1_000_006);
        assert_eq!(
            db.pragma_query_value(None, "application_id", |r| r.get::<_, i64>(0))
                .unwrap(),
            0x4149_4741
        );
        assert_eq!(checked.verified.records, 3);
        assert_eq!(checked.verified.head, marker);
        let snapshot = checked.authority.unwrap();
        assert!(snapshot.anchor.from_format.is_none() && snapshot.anchor.migration_id.is_none());
        assert_eq!(snapshot.anchor.version, 2);
        assert_eq!(snapshot.anchor.previous_sequence, 2);
        assert!(snapshot.incarnation.is_none());
        snapshot.match_descriptor(descriptor).unwrap();
        db.close().map_err(|(_, e)| e).unwrap();
    }
    let config_parent = root
        .persistent_child("configuration", true)
        .unwrap()
        .unwrap();
    let (configuration, files) = private_configuration(&config_parent);
    let acquire = |name: &str, expected: &HumanSourceDescriptorV1| {
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: installation,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: vec![expected.clone()],
            configuration: configuration.clone(),
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest().unwrap();
        let manifest = root
            .persistent_create(name, &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        let configured =
            HumanSourcesConfigurationV1::new(closure.sources, configuration.clone(), files.clone())
                .unwrap();
        OwnedHumanSources::acquire(manifest, configured).unwrap()
    };
    {
        let mut wrong = descriptor.clone();
        wrong.authority_marker_receipt.seq += 1;
        let owner = acquire("wrong-authority.json", &wrong);
        let token = owner.source_token(wrong.source_id).unwrap();
        let error = AuthenticationAudit::open_review_startup(
            &path,
            installation,
            policy.clone(),
            redactor.clone(),
            &token,
        )
        .err()
        .unwrap();
        assert_eq!(
            error.downcast_ref::<AuthenticationSourceFailure>(),
            Some(&AuthenticationSourceFailure::Mismatch)
        );
    }
    let owner = acquire("authority.json", descriptor);
    let token = owner.source_token(descriptor.source_id).unwrap();
    let startup =
        AuthenticationAudit::open_review_startup(&path, installation, policy, redactor, &token)
            .unwrap();
    startup.require_capacity_plan(&plan).unwrap();
    let epoch = owner.try_write_epoch().unwrap();
    assert_eq!(
        startup
            .current_incarnation_revision(&epoch, &token)
            .unwrap(),
        0
    );
    let incarnation = startup
        .append_incarnation(&epoch, &token, Uuid::new_v4(), 0)
        .unwrap();
    assert_eq!(incarnation.namespace_id, marker.namespace_id);
    assert_eq!(incarnation.sequence, marker.sequence + 1);
    let audit = startup.retain(&epoch, &token).unwrap();
    drop(epoch);
    let epoch = owner.try_read_epoch().unwrap();
    let access = AuthenticationSourceAccess::read(&epoch, &token).unwrap();
    assert_eq!(audit.verify_owned(&access).unwrap().head, incarnation);
}

/// A native Auth5 ledger written by an earlier development build (held-close
/// accounting absent, physical 1_000_005) is refused explicitly at its anchor,
/// before any accounting is replayed, and nothing is written.
#[test]
fn an_earlier_native_ledger_is_refused_with_recreate_required() {
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let root = Directory::open_existing(temporary.path()).unwrap();
    let source = root.persistent_child("source", true).unwrap().unwrap();
    let installation = Uuid::new_v4();
    let (policy, plan) = policy_and_capacity(2);
    let redactor = Redactor::new(vec![]);
    let fresh = AuthenticationAudit::create_fresh_owned_source(
        &source.path().join("authentication.sqlite"),
        installation,
        policy.clone(),
        plan,
        redactor.clone(),
    )
    .unwrap();
    let path = fresh.descriptor().storage_binding.path();
    drop(fresh);
    {
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            format::HELD_CLOSE_VERSION
        );
        // What an earlier development build wrote for the same native ledger.
        db.pragma_update(None, "user_version", format::HUMAN_AUTHORITY_VERSION)
            .unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    let (backing, _guard) = StoreStorage::open_existing(&path).unwrap();
    let db = modern_connection(&backing, true, Duration::ZERO).unwrap();
    let error = format::replay_review(&db, installation, &policy, &redactor, None)
        .err()
        .expect("an earlier native ledger must be refused");
    assert_eq!(
        error.downcast_ref::<AuthenticationAuditFailureV1>(),
        Some(&AuthenticationAuditFailureV1::RecreateRequired),
        "{error:#}"
    );
    drop(db);
    drop(backing);
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing is written");
}
