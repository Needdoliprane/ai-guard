use agentsandbox::{audit::Store, model::Event, redaction::Redactor};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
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

fn closed_bound_v1_audit(path: &Path) {
    drop(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap(),
    );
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

fn sqlite_files(path: &Path) -> [Option<(u64, u64, Vec<u8>)>; 4] {
    ["", "-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        match fs::symlink_metadata(&name) {
            Ok(metadata) => Some((metadata.dev(), metadata.ino(), fs::read(&name).unwrap())),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => panic!("inspect {name:?}: {error}"),
        }
    })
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
        assert!(before[0].is_some());
        assert!(before[1..].iter().all(Option::is_none));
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
    let mut db = Connection::open(&path).unwrap();
    db.execute("DELETE FROM tenant_binding", []).unwrap();
    let transaction = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    transaction
        .execute("UPDATE quota SET bytes=bytes+1 WHERE id=1", [])
        .unwrap();
    let before = sqlite_files(&path);
    assert!(
        before[3]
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
    assert_eq!(sqlite_files(&path), before);
    transaction.rollback().unwrap();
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
