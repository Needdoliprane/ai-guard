//! Scale of a native owned Store15 under the owned epochs (lot store-scale).
//!
//! An owned epoch bounds every phase held under it to two seconds. Such a
//! phase must therefore cost what changed since this connection last verified
//! its Store, never the size of the Store. A full content check sums every
//! stored payload length against the quota (metadata), checks every chain
//! link (chain) and replays every control projection (control);
//! `content_check_probe` counts each part on the test thread. The full check
//! runs when the Store opens, outside any epoch, and again whenever another
//! connection, or an unchecked change of this one, has touched the database.
//!
//! Ordinary events are written by the test-only fixture seeder: fixture setup,
//! never evidence of native event ingestion (R7).
use super::*;
use crate::human_authority::{
    OwnedHumanSources, OwnedSourceToken,
    native_fixture::{BulkyFill, NativeFixture, ordinary_budget_refusal, thread_cpu_seconds},
    startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle},
};
use std::{io::Write as _, time::Instant};

/// The epoch itself bounds each phase held under it to two seconds of wall
/// time: an expiry refuses the phase and fails the test. The margin is
/// checked on the CPU time of the test thread, which measures the work done
/// under the epoch whatever the host's load: a quarter of the bound for one
/// checked transaction, in a debug test build.
const EPOCH_PHASE_SECONDS: f64 = 0.5;
/// Half of the bound for one epoch that holds several transactions: the four
/// of the startup incarnation, or a 64-event batch of 2 MiB.
const EPOCH_COMPOSITE_SECONDS: f64 = 1.0;

/// The parts of a full content check that one phase ran:
/// `[metadata, chain, control]`.
type Checks = [u64; 3];
const NONE: Checks = [0, 0, 0];
const FULL: Checks = [1, 1, 1];
/// Recovery after a suspension: the quota sum, not the chain or the replay.
const QUOTA_ONLY: Checks = [1, 0, 0];

fn checks_since(before: Checks) -> Checks {
    let now = content_check_probe::counts();
    [now[0] - before[0], now[1] - before[1], now[2] - before[2]]
}

fn activity(index: usize, padding: usize) -> Event {
    let mut event = Event::new("command.requested");
    event.agent_id = Some(format!("agent-{}", index % 2));
    event.sandbox_id = Some("sandbox-1".into());
    event.data = serde_json::json!({"index": index, "padding": "x".repeat(padding)});
    event
}

/// One measured phase: its wall and CPU times and the content checks it ran.
#[derive(Debug)]
struct Phase {
    name: &'static str,
    seconds: f64,
    cpu_seconds: f64,
    checks: Checks,
}

#[derive(Debug, Default)]
struct Phases(Vec<Phase>);

impl Phases {
    /// A failure names its phase, times and checks first, on the line that
    /// the lane receipt captures, then the phases measured before it.
    fn run<T>(&mut self, name: &'static str, work: impl FnOnce() -> anyhow::Result<T>) -> T {
        let checks = content_check_probe::counts();
        let cpu = thread_cpu_seconds();
        let started = Instant::now();
        let result = work();
        let phase = Phase {
            name,
            seconds: started.elapsed().as_secs_f64(),
            cpu_seconds: thread_cpu_seconds() - cpu,
            checks: checks_since(checks),
        };
        match result {
            Ok(value) => {
                self.0.push(phase);
                value
            }
            Err(error) => panic!(
                "Error stage={name} seconds={:.3} cpu={:.3} checks={:?}: {error:#}; before: {}",
                phase.seconds,
                phase.cpu_seconds,
                phase.checks,
                self.summary()
            ),
        }
    }

    fn checks(&self, name: &str) -> Checks {
        self.0
            .iter()
            .rev()
            .find(|phase| phase.name == name)
            .unwrap_or_else(|| panic!("phase {name} was not measured"))
            .checks
    }

    /// `name=wall/cpu/metadata:chain:control`; consecutive repeats of one
    /// phase are merged into their count, largest times and total checks.
    fn summary(&self) -> String {
        let mut parts: Vec<(&str, usize, f64, f64, Checks)> = Vec::new();
        for phase in &self.0 {
            match parts.last_mut() {
                Some((name, count, wall, cpu, checks)) if *name == phase.name => {
                    *count += 1;
                    *wall = wall.max(phase.seconds);
                    *cpu = cpu.max(phase.cpu_seconds);
                    for (total, part) in checks.iter_mut().zip(phase.checks) {
                        *total += part;
                    }
                }
                _ => parts.push((
                    phase.name,
                    1,
                    phase.seconds,
                    phase.cpu_seconds,
                    phase.checks,
                )),
            }
        }
        parts
            .iter()
            .map(|(name, count, wall, cpu, [metadata, chain, control])| {
                let repeated = if *count > 1 {
                    format!("x{count}max")
                } else {
                    String::new()
                };
                format!("{name}{repeated}={wall:.3}s/{cpu:.3}s/{metadata}:{chain}:{control}")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// lane-check keeps only its receipt. On a GitHub runner the report is
/// appended there too, so a passing run still carries its measured margins.
fn publish_report(report: &str) {
    println!("store-scale {report}");
    let Some(directory) = std::env::var_os("RUNNER_TEMP") else {
        return;
    };
    let receipt = std::path::Path::new(&directory).join("lane-check-receipt.txt");
    if receipt.is_file()
        && let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(&receipt)
    {
        let _ = writeln!(file, "  report: store-scale {report}");
    }
}

/// One tenant source started as `HumanOwnedStartupBundle::open_owned` starts
/// it, with the retained owner and token for later scoped transactions.
struct Started {
    owner: OwnedHumanSources,
    source: OwnedSourceToken,
    store: Store,
}

impl Started {
    fn read<T>(
        &self,
        work: impl FnOnce(&CheckedTransaction<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.source)?;
        self.store.with_modern_read(&access, work)
    }

    fn head(&self) -> anyhow::Result<(i64, String)> {
        self.read(|tx| audit_head(tx))
    }

    fn write(&self, events: Vec<Event>) -> anyhow::Result<Vec<StoredEvent>> {
        let epoch = self.owner.try_write_epoch()?;
        self.store
            .seed_fixture_events_scoped(&epoch, &self.source, events)
    }
}

/// The owned startup of one tenant source up to its incarnation epoch, with
/// the calls and order of `HumanOwnedStartupBundle::open_owned`: owner,
/// union preflight, opener, policies and durable wall floor, all outside any
/// epoch.
fn open_startup(
    fixture: &NativeFixture,
    tenant: &str,
    phases: &mut Phases,
) -> (OwnedHumanSources, OwnedSourceToken, ReviewStoreStartup) {
    let (request, _, _) = fixture.owned_request();
    let descriptor = fixture.source(tenant);
    let (source_id, path) = (descriptor.source_id, descriptor.storage_binding.path());
    let mut sources = request.sources;
    let Some(HumanOwnedSourceOptions::TenantStore {
        redactor,
        max_events,
        capacity,
        workload,
        retention,
    }) = sources.remove(&source_id)
    else {
        panic!("fixture tenant options");
    };
    let owner = phases.run("owner", || {
        Ok(OwnedHumanSources::acquire(
            request.manifest,
            request.configuration,
        )?)
    });
    let source = owner.source_token(source_id).unwrap();
    let preflight = phases.run("preflight", || {
        Store::preflight_native_review_contents(&source)
    });
    let mut startup = phases.run("open", || {
        Store::open_review_startup_preflighted(
            &path, tenant, redactor, max_events, &source, &preflight,
        )
    });
    startup
        .configure_owned_read_policies(capacity, workload, retention)
        .unwrap();
    phases.run("wall_floor", || startup.durable_wall_floor());
    (owner, source, startup)
}

/// The whole owned startup of one tenant: `open_startup`, then one write
/// epoch for the incarnation CAS and the retained authority.
fn start(fixture: &NativeFixture, tenant: &str, phases: &mut Phases) -> Started {
    let (owner, source, startup) = open_startup(fixture, tenant, phases);
    let store = phases.run("startup_epoch", || {
        let epoch = owner.try_write_epoch()?;
        let revision = startup.current_incarnation_revision(&epoch)?;
        startup.append_incarnation(&epoch, &source, uuid::Uuid::new_v4(), revision)?;
        let store = startup.retain(&epoch, &source)?;
        epoch.validate_source(&source)?;
        Ok(store)
    });
    Started {
        owner,
        source,
        store,
    }
}

#[test]
fn owned_epochs_reuse_the_opening_validation_of_the_store() {
    let fixture = NativeFixture::new_owned_local();
    fixture.seed_events("A", (0..8).map(|index| activity(index, 200)).collect());
    let mut phases = Phases::default();
    let started = start(&fixture, "A", &mut phases);
    phases.run("first_read", || started.head());
    phases.run("first_write", || started.write(vec![activity(8, 200)]));
    phases.run("second_read", || started.head());
    publish_report(&format!("small {}", phases.summary()));
    // The opening checks the whole Store on the union preflight, read-only,
    // and in its writer. Nothing held under an epoch checks it.
    assert_eq!(
        [
            "preflight",
            "open",
            "wall_floor",
            "startup_epoch",
            "first_read",
            "first_write",
            "second_read"
        ]
        .map(|name| phases.checks(name)),
        [FULL, FULL, NONE, NONE, NONE, NONE, NONE],
        "{}",
        phases.summary()
    );
}

#[test]
fn a_union_preflight_proof_opens_only_its_own_source() {
    let fixture = NativeFixture::new_owned_local();
    let (request, _, _) = fixture.owned_request();
    let a = fixture.source("A");
    let Some(HumanOwnedSourceOptions::TenantStore {
        redactor,
        max_events,
        ..
    }) = request.sources.get(&a.source_id)
    else {
        panic!("fixture tenant options");
    };
    let owner = OwnedHumanSources::acquire(request.manifest, request.configuration).unwrap();
    let source = owner.source_token(a.source_id).unwrap();
    let other = owner.source_token(fixture.source("B").source_id).unwrap();
    let foreign = Store::preflight_native_review_contents(&other).unwrap();
    let refused = Store::open_review_startup_preflighted(
        &a.storage_binding.path(),
        "A",
        redactor.clone(),
        *max_events,
        &source,
        &foreign,
    );
    assert_eq!(
        refused.err().and_then(|error| error
            .downcast::<review_authority::ReviewAuthorityFailure>()
            .ok()),
        Some(review_authority::ReviewAuthorityFailure::Required)
    );
    // Without its own proof, the opener's read-only probe checks the whole
    // contents again before its writer does.
    let checks = content_check_probe::counts();
    Store::open_review_startup_with_origin(
        &a.storage_binding.path(),
        "A",
        redactor.clone(),
        *max_events,
        &source,
        true,
    )
    .unwrap();
    assert_eq!(checks_since(checks), [2, 2, 2]);
}

#[test]
fn a_foreign_commit_between_preflight_and_open_is_refused() {
    let fixture = NativeFixture::new_owned_local();
    let stored = fixture.seed_events("A", vec![activity(0, 200)]);
    let (request, _, _) = fixture.owned_request();
    let a = fixture.source("A");
    let Some(HumanOwnedSourceOptions::TenantStore {
        redactor,
        max_events,
        ..
    }) = request.sources.get(&a.source_id)
    else {
        panic!("fixture tenant options");
    };
    let owner = OwnedHumanSources::acquire(request.manifest, request.configuration).unwrap();
    let source = owner.source_token(a.source_id).unwrap();
    let preflight_checks = content_check_probe::counts();
    let preflight = Store::preflight_native_review_contents(&source).unwrap();
    assert_eq!(checks_since(preflight_checks), FULL);

    // Another SQLite connection alters a stored payload after the union
    // preflight succeeded and before the preflighted opener runs.
    let other = Connection::open(a.storage_binding.path()).unwrap();
    alter_payload(&other, stored[0].seq);
    drop(other);

    let open_checks = content_check_probe::counts();
    let refused = Store::open_review_startup_preflighted(
        &a.storage_binding.path(),
        "A",
        redactor.clone(),
        *max_events,
        &source,
        &preflight,
    );
    assert_eq!(
        refused.err().and_then(|error| error
            .downcast::<review_authority::ReviewAuthorityFailure>()
            .ok()),
        Some(review_authority::ReviewAuthorityFailure::Mismatch)
    );
    // The preflighted probe stayed catalog-only; the writer's quota + chain
    // check caught the payload tamper before control replay or returning a handle.
    assert_eq!(checks_since(open_checks), [1, 1, 0]);
}

#[test]
fn a_rolled_back_checked_write_keeps_the_validated_snapshot() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let kept = started.write(vec![activity(0, 200)]).unwrap();
    let before = started.head().unwrap();
    // Two new events, then the kept event's id with another payload: the
    // batch conflicts after two inserts and rolls back.
    let mut conflicting = activity(1, 200);
    conflicting.id = kept[0].event.id.clone();
    let refused = started.write(vec![activity(2, 200), activity(3, 200), conflicting]);
    assert!(
        refused
            .as_ref()
            .is_err_and(|error| error.is::<EventIdConflict>()),
        "{:?}",
        refused.map(|stored| stored.len())
    );
    let checks = content_check_probe::counts();
    assert_eq!(started.head().unwrap(), before);
    let appended = started.write(vec![activity(4, 200)]).unwrap();
    assert_eq!(appended[0].seq, before.0 + 1);
    assert_eq!(checks_since(checks), NONE);
    assert!(started.store.healthy());
}

/// Same byte length: the quota still matches and only the chain differs.
fn alter_payload(db: &Connection, seq: i64) {
    let changed = db
        .execute(
            "UPDATE events SET payload=replace(payload,'xxxx','yyyy') WHERE seq=?1",
            [seq],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

#[test]
fn an_unchecked_change_by_the_store_connection_is_verified_again() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let stored = started.write(vec![activity(0, 200)]).unwrap();
    alter_payload(&started.store.db.lock().unwrap(), stored[0].seq);
    let checks = content_check_probe::counts();
    assert!(started.head().is_err());
    // The quota still matches; the chain refuses, before any replay.
    assert_eq!(checks_since(checks), [1, 1, 0]);
    assert!(!started.store.healthy());
}

#[test]
fn a_commit_by_another_connection_is_verified_again() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let stored = started.write(vec![activity(0, 200)]).unwrap();
    let other = Connection::open(started.store.backing.path()).unwrap();
    alter_payload(&other, stored[0].seq);
    drop(other);
    let checks = content_check_probe::counts();
    assert!(started.head().is_err());
    assert_eq!(checks_since(checks), [1, 1, 0]);
    assert!(!started.store.healthy());
}

#[test]
fn a_suspended_store_recovers_without_rechecking_its_unchanged_chain() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let before = started.write(vec![activity(0, 200)]).unwrap();
    // As after a descriptor shortage: closed, not invalidated.
    started
        .store
        .supervision_lease
        .suspended
        .store(true, Ordering::Release);
    assert!(!started.store.healthy());
    let checks = content_check_probe::counts();
    assert_eq!(started.head().unwrap().0, before[0].seq);
    assert_eq!(checks_since(checks), QUOTA_ONLY);
    assert!(started.store.healthy());
}

#[test]
fn a_suspended_store_changed_by_another_connection_is_verified_again() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let stored = started.write(vec![activity(0, 200)]).unwrap();
    started
        .store
        .supervision_lease
        .suspended
        .store(true, Ordering::Release);
    let other = Connection::open(started.store.backing.path()).unwrap();
    alter_payload(&other, stored[0].seq);
    drop(other);
    let checks = content_check_probe::counts();
    assert!(started.head().is_err());
    assert_eq!(checks_since(checks), [1, 1, 0]);
    assert!(!started.store.permanently_healthy());
}

/// A scoped checked commit runs eight storage checks: two in each of its three
/// source validations (the connection association checks the backing before
/// and after comparing the binding), the pre-commit check of the backing
/// third, and the name check after COMMIT last.
const COMMIT_STORAGE_CHECKS: usize = 8;
const PRE_COMMIT_CHECK: usize = 3;
const POST_COMMIT_NAME_CHECK: usize = 8;

/// Append one ordinary event in a scoped checked transaction, then install
/// `hook` on the Store's storage checks after its DML and before its checked
/// commit, and remove it once the commit returns.
fn commit_with_hook(
    started: &Started,
    hook: impl FnMut() -> anyhow::Result<()> + Send + 'static,
) -> anyhow::Result<()> {
    let epoch = started.owner.try_write_epoch()?;
    let access = HumanSourceAccess::write(&epoch, &started.source)?;
    let store = &started.store;
    let (event, payload) = store.prepare_event(activity(0, 200))?;
    let mut db = store
        .db
        .lock()
        .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
    let tx = store.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
    store.append_with_capacity_class(&tx, event, payload, super::capacity::Class::OrdinaryWrite)?;
    store.backing.test_hook.set(hook);
    let result = store.commit_checked(tx);
    store.backing.test_hook.set(|| Ok(()));
    result
}

/// Fail only the `nth` storage check with EMFILE: a descriptor shortage,
/// which suspends the Store instead of invalidating it.
fn fail_storage_check(nth: usize) -> impl FnMut() -> anyhow::Result<()> + Send + 'static {
    let mut calls = 0;
    move || {
        calls += 1;
        if calls == nth {
            return Err(std::io::Error::from_raw_os_error(libc::EMFILE))
                .context("injected descriptor shortage");
        }
        Ok(())
    }
}

#[test]
fn a_scoped_checked_commit_runs_its_storage_checks_in_order() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    commit_with_hook(&started, move || {
        observed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .unwrap();
    // The fault positions below depend on this order.
    assert_eq!(calls.load(Ordering::SeqCst), COMMIT_STORAGE_CHECKS);
}

#[test]
fn a_descriptor_shortage_before_commit_keeps_the_validated_snapshot() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let before = started.head().unwrap();
    let error = commit_with_hook(&started, fail_storage_check(PRE_COMMIT_CHECK)).unwrap_err();
    assert!(storage::descriptor_shortage(&error), "{error:#}");
    // Suspended with DML to undo: the witness rolls it back and carries the
    // validated snapshot over its rows.
    assert!(
        started
            .store
            .supervision_lease
            .suspended
            .load(Ordering::Acquire)
    );
    assert!(started.store.permanently_healthy());
    let checks = content_check_probe::counts();
    assert_eq!(started.head().unwrap(), before);
    assert_eq!(checks_since(checks), QUOTA_ONLY);
    assert!(started.store.healthy());
}

#[test]
fn a_descriptor_shortage_after_a_known_commit_keeps_its_validation() {
    let fixture = NativeFixture::new_owned_local();
    let started = start(&fixture, "A", &mut Phases::default());
    let before = started.head().unwrap();
    let error = commit_with_hook(&started, fail_storage_check(POST_COMMIT_NAME_CHECK)).unwrap_err();
    assert!(storage::descriptor_shortage(&error), "{error:#}");
    assert!(
        started
            .store
            .supervision_lease
            .suspended
            .load(Ordering::Acquire)
    );
    assert!(started.store.permanently_healthy());
    let checks = content_check_probe::counts();
    assert_eq!(
        started.head().unwrap().0,
        before.0 + 1,
        "the COMMIT is known"
    );
    assert_eq!(checks_since(checks), QUOTA_ONLY);
    assert!(started.store.healthy());
}

/// The startup step that a foreign commit precedes, in the trust window that
/// runs from the opener's full check until the Store is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Window {
    Revision,
    Incarnation,
    Retain,
}

#[test]
fn a_foreign_commit_inside_the_startup_window_is_verified_again() {
    for window in [Window::Revision, Window::Incarnation, Window::Retain] {
        let fixture = NativeFixture::new_owned_local();
        let stored = fixture.seed_events("A", vec![activity(0, 200)]);
        let (owner, source, startup) = open_startup(&fixture, "A", &mut Phases::default());
        let tamper = || {
            let other = Connection::open(fixture.source("A").storage_binding.path()).unwrap();
            alter_payload(&other, stored[0].seq);
        };
        let epoch = owner.try_write_epoch().unwrap();
        if window == Window::Revision {
            tamper();
        }
        let checks = content_check_probe::counts();
        let revision = startup.current_incarnation_revision(&epoch);
        if window == Window::Revision {
            assert!(revision.is_err(), "{window:?}");
            // The quota still matches; the chain refuses before control replay.
            assert_eq!(checks_since(checks), [1, 1, 0], "{window:?}");
            continue;
        }
        let revision = revision.unwrap();
        if window == Window::Incarnation {
            tamper();
        }
        let checks = content_check_probe::counts();
        let appended = startup.append_incarnation(&epoch, &source, uuid::Uuid::new_v4(), revision);
        if window == Window::Incarnation {
            assert!(appended.is_err(), "{window:?}");
            assert_eq!(checks_since(checks), [1, 1, 0], "{window:?}");
            continue;
        }
        appended.unwrap();
        tamper();
        let checks = content_check_probe::counts();
        assert!(startup.retain(&epoch, &source).is_err(), "{window:?}");
        assert_eq!(checks_since(checks), [1, 1, 0], "{window:?}");
    }
}

#[test]
fn an_unchecked_change_by_the_startup_connection_is_verified_again() {
    let fixture = NativeFixture::new_owned_local();
    let stored = fixture.seed_events("A", vec![activity(0, 200)]);
    let (owner, _source, startup) = open_startup(&fixture, "A", &mut Phases::default());
    {
        let store = startup.store_for_tests();
        let db = store.db.lock().unwrap();
        alter_payload(&db, stored[0].seq);
        // Only the second branch of the predicate can see this change: no
        // other connection committed, but this one changed a row.
        let data_version: i64 = db
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .unwrap();
        let (validated_version, validated_changes) = store.validated.values();
        assert_eq!(data_version, validated_version);
        assert_ne!(db.total_changes(), validated_changes);
    }
    let epoch = owner.try_write_epoch().unwrap();
    let checks = content_check_probe::counts();
    assert!(startup.current_incarnation_revision(&epoch).is_err());
    assert_eq!(checks_since(checks), [1, 1, 0]);
}

/// At the cap, the remaining ordinary bytes admit a few small events, then the
/// same checked transaction refuses and rolls back; both are measured.
fn admitted_or_capped<T>(result: anyhow::Result<T>, at_cap: bool) -> anyhow::Result<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(error) if at_cap && ordinary_budget_refusal(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Start the large tenant again and measure every phase held under an epoch:
/// the startup incarnation, the first checked read and write, steady appends,
/// a 64-event batch, a rolled-back write and a recovery after a suspension.
/// None checks the chain or replays the control projections.
fn measure_owned_phases(fixture: &NativeFixture, at_cap: bool) -> Phases {
    let mut phases = Phases::default();
    let started = start(fixture, "A", &mut phases);
    phases.run("first_read", || started.head());
    let write = |index| admitted_or_capped(started.write(vec![activity(index, 200)]), at_cap);
    let mut admitted = phases.run("first_write", || write(0));
    for index in 1..=16 {
        admitted &= phases.run("steady_append", || write(index));
    }
    admitted &= phases.run("batch", || {
        let batch: Vec<Event> = (100..100 + MAX_EVENT_BATCH)
            .map(|index| activity(index, 200))
            .collect();
        admitted_or_capped(started.write(batch), at_cap)
    });
    // Below the cap every write is admitted; at the cap the 64-event batch
    // cannot fit in what is left after a refused 32 KiB event.
    assert_eq!(admitted, !at_cap, "{}", phases.summary());
    let head = phases.run("read_after_writes", || started.head());
    phases.run("rolled_back_write", || {
        let mut conflicting = activity(200, 200);
        conflicting.id = started.read(|tx| {
            Ok(tx.query_row(
                "SELECT id FROM events ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )?)
        })?;
        let result = started.write(vec![activity(201, 200), conflicting]);
        anyhow::ensure!(
            result
                .as_ref()
                .is_err_and(|error| error.is::<EventIdConflict>()
                    || (at_cap && ordinary_budget_refusal(error))),
            "the conflicting write was not refused"
        );
        Ok(())
    });
    let after = phases.run("read_after_rollback", || started.head());
    assert_eq!(after, head, "{}", phases.summary());
    // After a transient suspension: catalog, quota (one record header per
    // event) and witness, not the chain while nothing has changed.
    started
        .store
        .supervision_lease
        .suspended
        .store(true, Ordering::Release);
    phases.run("recovery", || started.head());
    // Reported only: one full content check, as the opener runs it. Before
    // this lot, the startup epoch ran it five times and the first checked
    // transaction once more.
    phases.run("full_content_check", || {
        let db = started.store.db.lock().unwrap();
        let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)?;
        super::review_startup::verify_store_contents(&tx, "A", false)
    });
    // Reported only: an empty capacity cache rescans every retained event.
    // The opener pays it outside any epoch; a retention reset pays it in the
    // next checked transaction.
    phases.run("cold_capacity_scan", || {
        let db = started.store.db.lock().unwrap();
        let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)?;
        let prepared = super::capacity::Cache::default().prepare(&tx)?;
        anyhow::ensure!(prepared.head == after, "cold capacity scan head");
        Ok(())
    });
    drop(started);
    // The product opener of the whole union, both tenants, at this size.
    phases.run("union_startup", || {
        HumanOwnedStartupBundle::open_native_sqlite(fixture.owned_request().0)
    });
    phases
}

/// Every phase held under an epoch: its CPU time within its margin and its
/// content checks exactly those expected. The opening's checks are exact too.
fn assert_bounded(test: &str, phases: &Phases, filled: &BulkyFill, fill_checks: Checks) {
    let report = format!(
        "{test} fill events={} max_batch={:.3}s/{:.3}s checks={fill_checks:?}; {}",
        filled.events,
        filled.max_batch_seconds,
        filled.max_batch_cpu_seconds,
        phases.summary()
    );
    publish_report(&report);
    assert!(
        filled.max_batch_cpu_seconds < EPOCH_COMPOSITE_SECONDS && fill_checks == NONE,
        "Error stage=fill_bound {report}"
    );
    for phase in &phases.0 {
        let (bound, expected) = match phase.name {
            "owner" | "preflight" | "open" | "wall_floor" | "union_startup"
            | "full_content_check" | "cold_capacity_scan" => continue,
            "startup_epoch" | "batch" => (EPOCH_COMPOSITE_SECONDS, NONE),
            "recovery" => (EPOCH_PHASE_SECONDS, QUOTA_ONLY),
            _ => (EPOCH_PHASE_SECONDS, NONE),
        };
        assert!(
            phase.cpu_seconds < bound && phase.checks == expected,
            "Error stage={} cpu_bound={bound}s {report}",
            phase.name
        );
    }
    assert_eq!(
        ["preflight", "open", "wall_floor", "union_startup"].map(|name| phases.checks(name)),
        [FULL, FULL, NONE, [4, 4, 4]],
        "Error stage=opening_checks {report}"
    );
}

#[test]
fn owned_phases_stay_bounded_on_a_native_store_holding_64_mib_of_events() {
    let fixture = NativeFixture::new_owned_local();
    let opened = fixture.open();
    let checks = content_check_probe::counts();
    let filled = opened.fill_bulky("A", Some(64 * 1024 * 1024));
    let fill_checks = checks_since(checks);
    assert!(
        !filled.refused && filled.events >= 2048,
        "{}",
        filled.events
    );
    drop(opened);
    let phases = measure_owned_phases(&fixture, false);
    assert_bounded("64mib", &phases, &filled, fill_checks);
}

#[test]
fn owned_phases_stay_bounded_on_a_native_store_at_its_ordinary_byte_cap() {
    let fixture = NativeFixture::new_owned_local();
    let opened = fixture.open();
    let checks = content_check_probe::counts();
    let filled = opened.fill_bulky("A", None);
    let fill_checks = checks_since(checks);
    // About 160 MiB: the byte budget of a 256 MiB Store binds before its
    // 6,250-event ordinary budget.
    assert!(
        filled.refused && filled.events > 4_000 && filled.events < 6_000,
        "{}",
        filled.events
    );
    drop(opened);
    let phases = measure_owned_phases(&fixture, true);
    assert_bounded("cap", &phases, &filled, fill_checks);
}
