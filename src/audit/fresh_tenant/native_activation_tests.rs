//! G11 F regressions on a fresh native Store15 opened through the real owned
//! startup, and their Store16 variants (G05 store16-open, G11 grant). No
//! Legacy store, migration or fixture authority is involved.
use super::*;
use crate::audit::kubernetes_session::native_gates_tests::Native;
use crate::human_authority::startup::HumanOwnedStartupBundle;

/// The fixture constructor of one native profile.
type Create = fn(&[&str]) -> anyhow::Result<Native>;

fn lease_active(bundle: &HumanOwnedStartupBundle, source: Uuid) -> bool {
    bundle.stores[&source]
        .supervision_lease
        .state
        .lock()
        .map(|lease| lease.active)
        .expect("supervision lease lock poisoned")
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
        .context("activation outcome of the tenant source")?
        .map_err(|_| anyhow::anyhow!("the tenant activation failed"))
}

#[test]
fn a_quiescent_native_store15_is_activated_once_per_startup_incarnation() -> anyhow::Result<()> {
    activated_once_per_startup_incarnation(Native::create_many)
}

#[test]
fn a_quiescent_native_store16_is_activated_once_per_startup_incarnation() -> anyhow::Result<()> {
    activated_once_per_startup_incarnation(Native::create_store16)
}

fn activated_once_per_startup_incarnation(create: Create) -> anyhow::Result<()> {
    let native = create(&["A"])?;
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
    native.assert_cold();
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
    native.assert_cold();
    native.open()?;
    Ok(())
}

#[test]
fn a_refused_activation_write_leaves_the_audit_head_and_the_lease_inactive() -> anyhow::Result<()> {
    refused_activation_write(Native::create_many)
}

#[test]
fn a_refused_store16_activation_write_leaves_the_audit_head_and_the_lease_inactive()
-> anyhow::Result<()> {
    refused_activation_write(Native::create_store16)
}

fn refused_activation_write(create: Create) -> anyhow::Result<()> {
    let native = create(&["A"])?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    let before = observed(&native)?;
    FAIL_ACTIVATION_WRITE.with(|fail| fail.set(true));
    assert_eq!(
        bundle.activate_native_execution_outcomes()?.remove(&source),
        Some(Err(crate::human_authority::startup::ActivationFailed)),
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
    native.assert_cold();
    let bundle = native.open()?;
    assert!(matches!(
        outcome(&bundle, source)?,
        NativeActivationOutcomeV1::Activated { .. }
    ));
    Ok(())
}

/// Spec 1: one tenant's refused activation never stops the others. The
/// refused tenant keeps an inactive lease and an intact head; the other
/// tenant of the same installation activates, and the gateway diagnostics
/// name only the refused tenant.
#[test]
fn one_refused_tenant_activation_leaves_the_other_tenants_active() -> anyhow::Result<()> {
    one_refused_tenant_activation(Native::create_many)
}

#[test]
fn one_refused_store16_tenant_activation_leaves_the_other_tenants_active() -> anyhow::Result<()> {
    one_refused_tenant_activation(Native::create_store16)
}

fn one_refused_tenant_activation(create: Create) -> anyhow::Result<()> {
    let native = create(&["A", "B"])?;
    let bundle = native.open()?;
    let heads = |native: &Native| -> anyhow::Result<Vec<(i64, String)>> {
        native
            .descriptors
            .iter()
            .map(|descriptor| {
                let db = Connection::open_with_flags(
                    descriptor.storage_binding.path(),
                    OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?;
                audit_head(&db)
            })
            .collect()
    };
    let before = heads(&native)?;
    // The first attempt in source order meets the refused write.
    FAIL_ACTIVATION_WRITE.with(|fail| fail.set(true));
    let outcomes = bundle.activate_native_execution_outcomes()?;
    assert!(!FAIL_ACTIVATION_WRITE.with(std::cell::Cell::get));
    assert_eq!(outcomes.len(), 2);
    let refused: Vec<_> = outcomes
        .iter()
        .filter(|(_, outcome)| outcome.is_err())
        .map(|(source, _)| *source)
        .collect();
    let activated: Vec<_> = outcomes
        .iter()
        .filter(|(_, outcome)| matches!(outcome, Ok(NativeActivationOutcomeV1::Activated { .. })))
        .map(|(source, _)| *source)
        .collect();
    assert_eq!((refused.len(), activated.len()), (1, 1));
    assert!(!lease_active(&bundle, refused[0]));
    assert!(lease_active(&bundle, activated[0]));
    let after = heads(&native)?;
    for (index, descriptor) in native.descriptors.iter().enumerate() {
        if descriptor.source_id == refused[0] {
            assert_eq!(
                after[index], before[index],
                "the refused tenant has no trace"
            );
        } else {
            assert_eq!(after[index].0, before[index].0 + 1, "one activation record");
        }
    }
    // A later startup activates both tenants and reports nothing.
    drop(bundle);
    native.assert_cold();
    let bundle = native.open()?;
    assert!(bundle.activate_native_execution()?.is_empty());
    assert!(lease_active(&bundle, refused[0]) && lease_active(&bundle, activated[0]));
    Ok(())
}

/// F on Store16 (G05 store16-open): a worker admitted by an earlier life
/// keeps a native Store16 from being quiescent. The startup leaves the lease
/// inactive, writes nothing and names the tenant with its recovery action.
#[test]
fn a_native_store16_with_an_outstanding_worker_is_refused_activation() -> anyhow::Result<()> {
    let native = Native::create_store16(&["A"])?;
    let source = native.descriptor.source_id;
    {
        let mut db = Connection::open_with_flags(
            native.descriptor.storage_binding.path(),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let tx = db.transaction()?;
        Store::append_native16_worker_admission_for_test(&tx)?;
        tx.commit()?;
    }
    let bundle = native.open()?;
    let before = observed(&native)?;
    assert_eq!(
        outcome(&bundle, source)?,
        NativeActivationOutcomeV1::NotQuiescent
    );
    assert!(!lease_active(&bundle, source));
    assert_eq!(
        observed(&native)?,
        before,
        "a refused activation writes nothing"
    );
    let diagnostics = bundle.activate_native_execution()?;
    assert_eq!(
        diagnostics,
        [
            "native execution authority of tenant A: not activated: an earlier execution may be \
          outstanding; reconcile it (observation, cleanup, terminal, settlement), then restart \
          the gateway"
        ]
    );
    assert!(!lease_active(&bundle, source));
    {
        // The scoped supervision state of the inactive source, as served.
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let state = bundle.stores[&source].supervision_state_scoped(&access)?;
        assert_eq!((state.schema_version, state.active), (16, false));
    }
    assert_eq!(observed(&native)?, before);
    Ok(())
}
