//! Native owned Stores A and B from a fresh installation; the fixture person
//! holds one local credential and one metadata/content membership per tenant.
use super::*;
use crate::human_authority::native_fixture::{NativeFixture, NativeOpened};

fn read<T>(
    opened: &NativeOpened,
    tenant: &str,
    work: impl FnOnce(&Store, &HumanSourceAccess<'_>) -> T,
) -> T {
    let token = opened
        .owner()
        .source_token(opened.source_id(tenant))
        .unwrap();
    let epoch = opened.owner().try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &token).unwrap();
    work(opened.store(tenant), &access)
}

#[test]
fn mutex_a_stays_locked_until_b_authentication_and_profile_receipt_commit() {
    let fixture = NativeFixture::new_owned();
    let opened = fixture.open();
    let a = opened.store("A");
    let held = a.db.lock().unwrap();
    read(&opened, "B", |store, access| {
        let before = audit_head(&store.db.lock().unwrap()).unwrap().0;
        let credential = store
            .modern_authenticate_local_digest(access, &NativeFixture::bearer_digest("B"))
            .unwrap()
            .unwrap();
        let profile = store
            .modern_human_profile(access, &credential.principal, &Redactor::new(vec![]))
            .unwrap();
        assert!(profile.account.is_some());
        assert!(audit_head(&store.db.lock().unwrap()).unwrap().0 > before);
    });
    assert!(a.db.try_lock().is_err());
    drop(held);
}

#[test]
fn sqlite_a_immediate_lock_remains_held_until_b_authentication_and_receipt() {
    let fixture = NativeFixture::new_owned();
    let opened = fixture.open();
    let a = opened.store("A");
    let connection = rusqlite::Connection::open(a.backing.path()).unwrap();
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    read(&opened, "A", |store, access| {
        let error = store
            .modern_human_profile(access, fixture.principal(), &Redactor::new(vec![]))
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<review_access::ReviewAccessFailure>(),
            Some(&review_access::ReviewAccessFailure::Busy)
        );
        assert!(store.healthy());
    });
    read(&opened, "B", |store, access| {
        let credential = store
            .modern_authenticate_local_digest(access, &NativeFixture::bearer_digest("B"))
            .unwrap()
            .unwrap();
        let profile = store
            .modern_human_profile(access, &credential.principal, &Redactor::new(vec![]))
            .unwrap();
        assert!(profile.account.is_some());
    });
    assert!(!connection.is_autocommit());
    connection.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn own_sqlite_busy_refuses_without_latching_and_restores_timeout() {
    let fixture = NativeFixture::new_owned();
    let opened = fixture.open();
    read(&opened, "B", |store, access| {
        store
            .db
            .lock()
            .unwrap()
            .busy_timeout(std::time::Duration::from_millis(713))
            .unwrap();
        let connection = rusqlite::Connection::open(store.backing.path()).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(
            store
                .modern_authenticate_local_digest(access, &NativeFixture::bearer_digest("B"))
                .is_err()
        );
        let timeout: i64 = store
            .db
            .lock()
            .unwrap()
            .pragma_query_value(None, "busy_timeout", |row| row.get(0))
            .unwrap();
        assert_eq!(timeout, 713);
        assert!(store.healthy());
        connection.execute_batch("ROLLBACK").unwrap();
        assert!(
            store
                .modern_authenticate_local_digest(access, &NativeFixture::bearer_digest("B"))
                .unwrap()
                .is_some()
        );
    });
}

#[test]
fn own_mutex_busy_refuses_without_waiting_or_changing_timeout() {
    let fixture = NativeFixture::new_owned();
    let opened = fixture.open();
    read(&opened, "B", |store, access| {
        let held = store.db.lock().unwrap();
        let error = store
            .modern_authenticate_local_digest(access, &NativeFixture::bearer_digest("B"))
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<review_access::ReviewAccessFailure>(),
            Some(&review_access::ReviewAccessFailure::Busy)
        );
        drop(held);
    });
}

#[test]
fn tampered_credential_index_is_refused_by_digest_check_and_integrity_check() {
    let fixture = NativeFixture::new_owned();
    let path = fixture.source("B").storage_binding.path();
    let original_digest = NativeFixture::bearer_digest("B");
    let original_hex = hex::encode(original_digest);
    let attacker_digest: [u8; 32] = sha2::Sha256::digest(
        b"aigh1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .into();
    let attacker_hex = hex::encode(attacker_digest);
    assert_ne!(original_hex, attacker_hex);

    // Flush WAL into the single SQLite file so every B-tree page lives on disk.
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;")
            .unwrap();
    }

    // Open the healthy owned Store first so we can also exercise
    // `authenticate_local_digest_checked` directly against the poisoned index.
    let opened = fixture.open();

    // Locate the operator credential's 64-byte ASCII hex digest inside a SQLite
    // index B-tree page (page type 0x0a leaf index or 0x02 interior index),
    // leaving the table leaf pages (0x0d) and event chain untouched.
    let mut bytes = std::fs::read(&path).unwrap();
    let raw_page_size = u16::from_be_bytes([bytes[16], bytes[17]]);
    let page_size = if raw_page_size == 1 {
        65_536
    } else {
        usize::from(raw_page_size)
    };
    let needle = original_hex.as_bytes();
    let mut index_offsets = Vec::new();
    for offset in 0..=bytes.len().saturating_sub(needle.len()) {
        if &bytes[offset..offset + needle.len()] == needle {
            let page_start = (offset / page_size) * page_size;
            let header_offset = if page_start == 0 { 100 } else { page_start };
            let page_type = bytes[header_offset];
            if matches!(page_type, 0x0a | 0x02) {
                index_offsets.push(offset);
            }
        }
    }
    assert!(
        !index_offsets.is_empty(),
        "expected operator credential digest in sqlite_autoindex_identity_credentials_2"
    );
    for offset in index_offsets {
        bytes[offset..offset + needle.len()].copy_from_slice(attacker_hex.as_bytes());
    }
    std::fs::write(&path, &bytes).unwrap();

    // Confirm we reproduced the exact 05-001/05-002 scenario: PRAGMA quick_check
    // still reports "ok" and an indexed lookup by attacker_hex returns the
    // operator's credential row, while Store::check_integrity rejects it via
    // PRAGMA integrity_check.
    {
        let raw_db = rusqlite::Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        let quick: String = raw_db
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(quick, "ok");
        let poisoned_payload: String = raw_db
            .query_row(
                "SELECT payload_json FROM identity_credentials WHERE digest=?1",
                [&attacker_hex],
                |row| row.get(0),
            )
            .unwrap();
        assert!(poisoned_payload.contains(&original_hex));

        let integrity = Store::check_integrity(&raw_db).unwrap();
        assert!(!integrity.valid);
        assert!(
            integrity
                .error
                .as_deref()
                .is_some_and(|message| message.contains("sqlite integrity_check failed")),
            "unexpected integrity error: {:?}",
            integrity.error
        );
    }

    // Layer 1 defense-in-depth: even if a connection bypasses open-time
    // integrity_check and hits authenticate_local_digest_checked directly, the
    // JSON payload digest re-verification refuses the attacker token.
    {
        let store = opened.store("B");
        let fresh_conn = rusqlite::Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        fresh_conn
            .execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")
            .unwrap();
        let data_version: i64 = fresh_conn
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .unwrap();
        let total_changes = fresh_conn.total_changes();
        *store.db.lock().unwrap() = fresh_conn;
        store.validated.publish(data_version, total_changes);

        read(&opened, "B", |store, access| {
            let error = store
                .modern_authenticate_local_digest(access, &attacker_digest)
                .err()
                .expect("attacker digest via poisoned index must be rejected");
            assert!(
                error
                    .to_string()
                    .contains("identity credential digest mismatch"),
                "{error:#}"
            );
        });
    }
    drop(opened);

    // Layer 2 defense-in-depth: reopening the tampered owned Store fails closed
    // because Store::check_integrity runs PRAGMA integrity_check.
    assert!(
        crate::human_authority::startup::HumanOwnedStartupBundle::open_native_sqlite(
            fixture.owned_request()
        )
        .is_err(),
        "opening an index-tampered owned Store must fail"
    );
}
