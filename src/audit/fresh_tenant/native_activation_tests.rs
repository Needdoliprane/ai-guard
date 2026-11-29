//! G11 F regressions on a fresh native Store15 opened through the real owned
//! startup. No Legacy store, migration or fixture authority is involved.
use super::*;
use crate::audit::kubernetes_session::native_gates_tests::Native;
use crate::human_authority::startup::HumanOwnedStartupBundle;

fn lease_active(bundle: &HumanOwnedStartupBundle, source: Uuid) -> bool {
    bundle.stores[&source]
        .supervision_lease
        .state
        .lock()
        .map(|lease| lease.active)
        .unwrap_or(false)
}

/// Read-only observation of the file itself: head, count and the startup
/// incarnation bound by every activation record, in order.
fn observed(native: &Native) -> anyhow::Result<((i64, String), i64, Vec<i64>)> {
    let db = Connection::open_with_flags(
        native.descriptor.storage_binding.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let head = audit_head(&db)?;
    let count = db.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
    let mut statement = db.prepare("SELECT payload FROM events WHERE kind=?1 ORDER BY seq")?;
    let bound = statement
        .query_map([ACTIVATION_KIND], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|payload| {
            let event: Event = serde_json::from_str(&payload)?;
            let record: ActivationV1 = serde_json::from_value(event.data)?;
            Ok(record.incarnation.seq)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok((head, count, bound))
}

fn outcome(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
) -> anyhow::Result<NativeActivationOutcomeV1> {
    let mut outcomes = bundle.activate_native_execution_outcomes()?;
    assert_eq!(outcomes.len(), 1);
    outcomes
        .remove(&source)
        .context("activation outcome of the tenant source")
}

#[test]
fn a_quiescent_native_store15_is_activated_once_per_startup_incarnation() -> anyhow::Result<()> {
    let native = Native::create()?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    assert!(!lease_active(&bundle, source), "opening never activates");
    let (_, before, none) = observed(&native)?;
    assert!(none.is_empty());

    let NativeActivationOutcomeV1::Activated { seq } = outcome(&bundle, source)? else {
        panic!("a fresh quiescent native source must activate");
    };
    assert!(lease_active(&bundle, source));
    let (head, count, first) = observed(&native)?;
    assert_eq!((head.0, count), (seq, before + 1), "one activation record");
    assert_eq!(first.len(), 1);

    // The same incarnation never records a second activation.
    assert_eq!(
        outcome(&bundle, source)?,
        NativeActivationOutcomeV1::AlreadyActive
    );
    assert_eq!(observed(&native)?, (head.clone(), count, first.clone()));

    // A new startup proves quiescence again for its own incarnation; the
    // previous record is kept and validated by the reopen.
    drop(bundle);
    let bundle = native.open()?;
    assert!(
        !lease_active(&bundle, source),
        "a reopen never inherits the lease"
    );
    assert!(matches!(
        outcome(&bundle, source)?,
        NativeActivationOutcomeV1::Activated { .. }
    ));
    assert!(lease_active(&bundle, source));
    let (_, _, bound) = observed(&native)?;
    assert_eq!(bound.len(), 2);
    assert_eq!(bound[0], first[0]);
    assert!(bound[0] < bound[1], "one record per distinct incarnation");
    drop(bundle);
    native.open()?;
    Ok(())
}

#[test]
fn a_refused_activation_write_leaves_the_audit_head_and_the_lease_inactive() -> anyhow::Result<()> {
    let native = Native::create()?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    let before = observed(&native)?;
    FAIL_ACTIVATION_WRITE.with(|fail| fail.set(true));
    assert!(
        bundle.activate_native_execution_outcomes().is_err(),
        "a refused audit write activated the source"
    );
    assert!(
        !FAIL_ACTIVATION_WRITE.with(std::cell::Cell::get),
        "the fault reached the activation write"
    );
    assert!(!lease_active(&bundle, source));
    assert_eq!(observed(&native)?, before, "no record and no other write");

    // A later startup of the same file activates normally.
    drop(bundle);
    let bundle = native.open()?;
    assert!(matches!(
        outcome(&bundle, source)?,
        NativeActivationOutcomeV1::Activated { .. }
    ));
    Ok(())
}
