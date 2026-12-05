use super::*;
use std::os::unix::fs::PermissionsExt;

fn fixture() -> (tempfile::TempDir, Store) {
    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let parent = std::fs::canonicalize(temp.path()).unwrap();
    let store = Store::open_for_tenant(
        &parent.join("audit.sqlite"),
        "tenant-A",
        Redactor::new(vec![]),
        1000,
    )
    .unwrap();
    (temp, store)
}

// This is an unsupported-header refusal fixture, not a migrated modern Store:
// no source anchor, owner, incarnation, marker receipt or Ready is manufactured.
// Removing the pre-recovery fence would replay or invalidate this legacy origin.
#[test]
fn legacy_header_refusal_precedes_suspended_recovery_and_cache_publication() {
    let (_temp, store) = fixture();
    store.append(Event::new("fixture.before")).unwrap();
    let mut db = store.db.lock().unwrap();
    let floor = store.supervision_lease.state.lock().unwrap().floor.clone();
    let validated = store.validated.values();
    let actual_format: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    db.pragma_update(None, "user_version", 14).unwrap();
    store
        .supervision_lease
        .suspended
        .store(true, Ordering::Release);
    let error = match store.begin_checked(&mut db) {
        Ok(_) => panic!("a header alone must never authorize a modern transaction"),
        Err(error) => error,
    };
    assert_eq!(
        error.downcast_ref::<review_authority::ReviewAuthorityFailure>(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    assert!(store.permanently_healthy());
    assert!(store.supervision_lease.suspended.load(Ordering::Acquire));
    assert_eq!(store.supervision_lease.state.lock().unwrap().floor, floor);
    assert_eq!(store.validated.values(), validated);
    db.pragma_update(None, "user_version", actual_format)
        .unwrap();
    let tx = store.begin_checked(&mut db).unwrap();
    store.commit_checked(tx).unwrap();
    drop(db);
    assert!(store.healthy());
    store.append(Event::new("fixture.after")).unwrap();
}

#[test]
fn unscoped_storage_and_diagnostic_checks_refuse_header_without_latching() {
    let (_temp, store) = fixture();
    let db = store.db.lock().unwrap();
    let actual_format: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    db.pragma_update(None, "user_version", 14).unwrap();
    for result in [
        store.verify_storage(&db),
        store.verify_diagnostic_backing(&db),
    ] {
        assert_eq!(
            result
                .unwrap_err()
                .downcast_ref::<review_authority::ReviewAuthorityFailure>(),
            Some(&review_authority::ReviewAuthorityFailure::Required)
        );
        assert!(store.permanently_healthy());
    }
    drop(db);
    assert_eq!(
        store
            .integrity()
            .unwrap_err()
            .downcast_ref::<review_authority::ReviewAuthorityFailure>(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    assert!(store.permanently_healthy());
    let db = store.db.lock().unwrap();
    db.pragma_update(None, "user_version", actual_format)
        .unwrap();
    store.verify_storage(&db).unwrap();
}

// A transaction received through a legacy signature cannot upgrade itself by
// changing its header and returning through the shared commit helper.
#[test]
fn legacy_commit_rechecks_format_and_rolls_back_without_advancing_floor() {
    let (_temp, store) = fixture();
    let mut db = store.db.lock().unwrap();
    let head = audit_head(&db).unwrap();
    let actual_format: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    let tx = store.begin_checked(&mut db).unwrap();
    tx.pragma_update(None, "user_version", 14).unwrap();
    let error = store.commit_checked(tx).unwrap_err();
    assert_eq!(
        error.downcast_ref::<review_authority::ReviewAuthorityFailure>(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    assert!(store.healthy());
    assert_eq!(audit_head(&db).unwrap(), head);
    assert_eq!(store.supervision_lease.state.lock().unwrap().floor, head);
    assert_eq!(
        db.pragma_query_value::<i64, _>(None, "user_version", |row| row.get(0))
            .unwrap(),
        actual_format
    );
}

// A real transaction of another Store is a caller error, not evidence that
// either retained origin has diverged. Both real legacy origins remain usable.
#[test]
fn foreign_checked_transaction_refuses_without_invalidating_either_origin() {
    let (_first_temp, first) = fixture();
    let (_second_temp, second) = fixture();
    let mut db = first.db.lock().unwrap();
    let head = audit_head(&db).unwrap();
    let tx = first.begin_checked(&mut db).unwrap();
    assert_eq!(
        second
            .commit_checked(tx)
            .unwrap_err()
            .downcast_ref::<review_authority::ReviewAuthorityFailure>(),
        Some(&review_authority::ReviewAuthorityFailure::ForeignTransaction)
    );
    assert_eq!(audit_head(&db).unwrap(), head);
    drop(db);
    assert!(first.healthy());
    assert!(second.healthy());
    first.append(Event::new("fixture.first")).unwrap();
    second.append(Event::new("fixture.second")).unwrap();
}

#[test]
fn legacy_authority_helper_rechecks_current_header_before_identity_replay() {
    let (_temp, store) = fixture();
    let mut db = store.db.lock().unwrap();
    let tx = store.begin_checked(&mut db).unwrap();
    tx.require_identity_authority().unwrap();
    tx.require_business_access().unwrap();
    tx.pragma_update(None, "user_version", 14).unwrap();
    assert_eq!(
        tx.require_identity_authority()
            .unwrap_err()
            .downcast_ref::<review_authority::ReviewAuthorityFailure>(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    assert_eq!(
        tx.require_business_access()
            .unwrap_err()
            .downcast_ref::<review_authority::ReviewAuthorityFailure>(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    drop(tx);
    assert!(store.healthy());
}

#[test]
fn fair_turnstile_serves_waiters_fifo_and_unblocks_after_middle_timeout_or_abort() {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    let turnstile = Arc::new(FairTurnstile::default());
    let first = turnstile
        .acquire_until(Instant::now() + Duration::from_secs(5), || false)
        .expect("uncontended acquisition must succeed immediately");
    let order = Arc::new(Mutex::new(Vec::new()));

    // Enqueue three waiters in strict order:
    // - waiter 1: normal long deadline, must run first after `first` drops
    // - waiter 2: short deadline, times out while queued without blocking waiter 3
    // - waiter 3: aborted via predicate while queued without blocking waiter 4
    // - waiter 4: normal long deadline, must run right after waiter 1
    let w1 = {
        let turnstile = Arc::clone(&turnstile);
        let order = Arc::clone(&order);
        std::thread::spawn(move || {
            let guard = turnstile
                .acquire_until(Instant::now() + Duration::from_secs(5), || false)
                .expect("waiter 1 must acquire turn");
            order.lock().unwrap().push(1u8);
            std::thread::sleep(Duration::from_millis(20));
            drop(guard);
        })
    };
    while turnstile.state.lock().unwrap().queue.is_empty() {
        std::thread::sleep(Duration::from_millis(1));
    }

    let w2 = {
        let turnstile = Arc::clone(&turnstile);
        std::thread::spawn(move || {
            turnstile
                .acquire_until(Instant::now() + Duration::from_millis(40), || false)
                .is_some()
        })
    };
    while turnstile.state.lock().unwrap().queue.len() < 2 {
        std::thread::sleep(Duration::from_millis(1));
    }

    let abort_w3 = Arc::new(AtomicBool::new(false));
    let w3 = {
        let turnstile = Arc::clone(&turnstile);
        let abort_w3 = Arc::clone(&abort_w3);
        std::thread::spawn(move || {
            turnstile
                .acquire_until(Instant::now() + Duration::from_secs(5), || {
                    abort_w3.load(Ordering::Acquire)
                })
                .is_some()
        })
    };
    while turnstile.state.lock().unwrap().queue.len() < 3 {
        std::thread::sleep(Duration::from_millis(1));
    }

    let w4 = {
        let turnstile = Arc::clone(&turnstile);
        let order = Arc::clone(&order);
        std::thread::spawn(move || {
            let guard = turnstile
                .acquire_until(Instant::now() + Duration::from_secs(5), || false)
                .expect("waiter 4 must acquire turn");
            order.lock().unwrap().push(4u8);
            drop(guard);
        })
    };
    while turnstile.state.lock().unwrap().queue.len() < 4 {
        std::thread::sleep(Duration::from_millis(1));
    }

    assert!(!w2.join().unwrap(), "waiter 2 must time out cleanly");
    abort_w3.store(true, Ordering::Release);
    assert!(!w3.join().unwrap(), "waiter 3 must abort promptly");

    drop(first);
    w1.join().unwrap();
    w4.join().unwrap();
    assert_eq!(*order.lock().unwrap(), vec![1u8, 4u8]);
    assert!(turnstile.state.lock().unwrap().queue.is_empty());
}
