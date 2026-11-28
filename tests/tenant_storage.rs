use agentsandbox::{audit::Store, model::Event, redaction::Redactor};
use rusqlite::{Connection, Error, ErrorCode, OpenFlags, TransactionBehavior};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

fn private_directory() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().unwrap()
}

#[test]
fn database_cannot_be_reassigned_to_another_tenant_after_restart() {
    let directory = private_directory();
    let path = directory.path().join("tenant.sqlite");
    let store = Store::open_for_tenant(&path, "tenant-a", Redactor::new(vec![]), 100).unwrap();
    store.append(Event::new("tenant.event")).unwrap();
    drop(store);
    let error = Store::open_for_tenant(&path, "tenant-b", Redactor::new(vec![]), 100)
        .err()
        .expect("a different tenant must be refused");
    assert_eq!(error.to_string(), "database tenant binding mismatch");
    let store = Store::open_for_tenant(&path, "tenant-a", Redactor::new(vec![]), 100).unwrap();
    assert_eq!(store.head().unwrap(), 2);
    assert_eq!(store.tenant_id(), "tenant-a");
}

fn create_empty_audit(path: &Path) {
    drop(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap(),
    );
}

fn closed_bound_v1_audit(path: &Path) {
    create_empty_audit(path);
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "CREATE TABLE events(seq INTEGER PRIMARY KEY,id TEXT UNIQUE NOT NULL,received_at TEXT NOT NULL,prev_hash TEXT NOT NULL,hash TEXT NOT NULL,payload TEXT NOT NULL,kind TEXT NOT NULL,agent_id TEXT,sandbox_id TEXT,project_id TEXT,decision TEXT);
         CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1),bytes INTEGER NOT NULL);
         CREATE TABLE tenant_binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),tenant_id TEXT NOT NULL UNIQUE,schema_version INTEGER NOT NULL CHECK(schema_version=1));
         CREATE INDEX events_agent ON events(agent_id,seq);
         CREATE INDEX events_sandbox ON events(sandbox_id,seq);
         CREATE INDEX events_project ON events(project_id,seq);
         CREATE INDEX events_kind ON events(kind,seq);
         INSERT INTO quota VALUES(1,0);
         INSERT INTO tenant_binding VALUES(1,'local',1);
         PRAGMA user_version=1;",
    )
    .unwrap();
    drop(db);
    let store = Store::open(path, Redactor::new(vec![]), 100).unwrap();
    store.append(Event::new("legacy.event")).unwrap();
    assert_eq!(store.head().unwrap(), 1);
    drop(store);

    let db = Connection::open(path).unwrap();
    let mode: String = db
        .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

type FileSnapshot = Option<(u64, u64, Vec<u8>)>;

fn snapshot_file(path: &Path, suffix: &str) -> FileSnapshot {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    match fs::symlink_metadata(&name) {
        Ok(metadata) => Some((metadata.dev(), metadata.ino(), fs::read(&name).unwrap())),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => panic!("inspect {name:?}: {error}"),
    }
}

fn sqlite_sidecars(path: &Path) -> [FileSnapshot; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| snapshot_file(path, suffix))
}

fn sqlite_files(path: &Path) -> (FileSnapshot, [FileSnapshot; 3]) {
    (snapshot_file(path, ""), sqlite_sidecars(path))
}

#[test]
fn v0_and_unbound_v1_audits_are_refused_without_storage_changes() {
    let directory = private_directory();
    for (name, prepare, version, diagnostic) in [
        (
            "v0-unbound",
            "DROP TABLE tenant_binding; PRAGMA user_version=0;",
            0,
            "unversioned audit schema is not empty",
        ),
        (
            "v0-bound",
            "PRAGMA user_version=0;",
            0,
            "unversioned audit schema is not empty",
        ),
        (
            "v1-unbound",
            "DELETE FROM tenant_binding;",
            1,
            "existing audit tenant binding is missing",
        ),
    ] {
        let path = directory.path().join(format!("{name}.sqlite"));
        closed_bound_v1_audit(&path);
        let db = Connection::open(&path).unwrap();
        db.execute_batch(prepare).unwrap();
        drop(db);

        let before = sqlite_files(&path);
        assert!(before.0.is_some());
        assert!(before.1.iter().all(Option::is_none));
        let error = Store::open(&path, Redactor::new(vec![]), 100)
            .err()
            .expect("refuse an existing unversioned or unbound audit");
        assert_eq!(error.to_string(), diagnostic, "{name}");
        assert_eq!(sqlite_files(&path), before, "{name}");

        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        let actual_version: i64 = db
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        let mode: String = db
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        let events: i64 = db
            .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            (actual_version, mode.as_str(), events),
            (version, "delete", 1)
        );
    }
}

#[test]
fn unbound_v1_audit_refusal_preserves_an_active_rollback_journal() {
    let directory = private_directory();
    let path = directory.path().join("legacy.sqlite");
    closed_bound_v1_audit(&path);
    let db = Connection::open(&path).unwrap();
    db.execute("DELETE FROM tenant_binding", []).unwrap();
    drop(db);

    let before = sqlite_files(&path);
    let main_metadata = || {
        let metadata = fs::symlink_metadata(&path).unwrap();
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        )
    };
    let metadata_before = main_metadata();
    let mut db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA cache_spill=OFF").unwrap();
    let transaction = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    transaction
        .execute("UPDATE quota SET bytes=bytes+1 WHERE id=1", [])
        .unwrap();
    let pending_sidecars = sqlite_sidecars(&path);
    assert!(
        pending_sidecars[2]
            .as_ref()
            .is_some_and(|(_, _, bytes)| !bytes.is_empty())
    );

    let error = Store::open(&path, Redactor::new(vec![]), 100)
        .err()
        .expect("refuse without changing the active rollback journal");
    assert_eq!(
        error.to_string(),
        "existing audit tenant binding is missing"
    );
    // Closing an independent descriptor for the main file could release POSIX locks.
    assert_eq!(main_metadata(), metadata_before);
    assert_eq!(sqlite_sidecars(&path), pending_sidecars);

    let competing = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    competing.busy_timeout(Duration::ZERO).unwrap();
    let lock_error = competing
        .execute_batch("BEGIN IMMEDIATE")
        .expect_err("the original SQLite writer must still hold its lock");
    assert!(
        matches!(&lock_error, Error::SqliteFailure(code, _) if code.code == ErrorCode::DatabaseBusy),
        "{lock_error}"
    );
    drop(competing);
    transaction.rollback().unwrap();
    drop(db);
    assert_eq!(sqlite_files(&path), before);
}

#[test]
fn bound_v1_audit_reopens_without_changing_delete_journal_or_bytes() {
    let directory = private_directory();
    let path = directory.path().join("legacy.sqlite");
    closed_bound_v1_audit(&path);
    let before = sqlite_files(&path);

    let store = Store::open(&path, Redactor::new(vec![]), 100).unwrap();
    assert_eq!(store.tenant_id(), "local");
    assert_eq!(store.head().unwrap(), 1);
    assert!(store.integrity().unwrap().valid);
    drop(store);
    assert_eq!(sqlite_files(&path), before);

    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let mode: String = db
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

#[test]
fn absent_file_initializes_format_two_in_wal_and_reopens_for_same_tenant() {
    let directory = private_directory();
    let path = directory.path().join("new.sqlite");
    assert!(!path.exists());

    let open = || Store::open_for_tenant(&path, "tenant-a", Redactor::new(vec![]), 100).unwrap();
    let store = open();
    assert_eq!(store.tenant_id(), "tenant-a");
    assert_eq!(store.head().unwrap(), 1);
    drop(store);

    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let version: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    let mode: String = db
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    let tenant: String = db
        .query_row(
            "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        (version, mode.as_str(), tenant.as_str()),
        (2, "wal", "tenant-a")
    );
    drop(db);

    let reopened = open();
    assert_eq!(reopened.tenant_id(), "tenant-a");
    assert_eq!(reopened.head().unwrap(), 1);
    assert!(reopened.integrity().unwrap().valid);
}

#[test]
fn existing_zero_byte_private_file_initializes_format_two() {
    let directory = private_directory();
    let path = directory.path().join("empty.sqlite");
    create_empty_audit(&path);
    let metadata_before = fs::symlink_metadata(&path).unwrap();
    assert_eq!(metadata_before.len(), 0);

    let store = Store::open_for_tenant(&path, "tenant-a", Redactor::new(vec![]), 100).unwrap();
    assert_eq!(store.tenant_id(), "tenant-a");
    assert_eq!(store.head().unwrap(), 1);
    drop(store);
    let metadata_after = fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        (metadata_after.dev(), metadata_after.ino()),
        (metadata_before.dev(), metadata_before.ino())
    );

    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let version: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    let mode: String = db
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    assert_eq!((version, mode.as_str()), (2, "delete"));
}

#[test]
fn version_zero_with_residual_pages_is_refused_without_storage_changes() {
    let directory = private_directory();
    let path = directory.path().join("residual.sqlite");
    create_empty_audit(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE scratch(value INTEGER); DROP TABLE scratch;")
        .unwrap();
    let objects: i64 = db
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
        .unwrap();
    let pages: i64 = db
        .pragma_query_value(None, "page_count", |row| row.get(0))
        .unwrap();
    let version: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!((objects, version), (0, 0));
    assert!(pages > 0);
    drop(db);

    let before = sqlite_files(&path);
    let error = Store::open(&path, Redactor::new(vec![]), 100)
        .err()
        .expect("unversioned SQLite pages must be preserved");
    assert_eq!(
        error.to_string(),
        "unversioned audit contains residual SQLite pages"
    );
    assert_eq!(sqlite_files(&path), before);
}

#[test]
fn invalid_tenant_identity_does_not_create_database() {
    let directory = private_directory();
    let path = directory.path().join("invalid.sqlite");
    for tenant in ["", "../tenant", "tenant/a", "tenant\n", &"a".repeat(129)] {
        assert!(Store::open_for_tenant(&path, tenant, Redactor::new(vec![]), 100).is_err());
    }
    assert!(!path.exists());
}
