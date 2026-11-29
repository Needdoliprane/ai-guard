//! Scale of a native owned Store15 under the owned epochs (lot store-scale).
//!
//! An owned epoch bounds every phase held under it to two seconds. Such a
//! phase must therefore cost what changed since this connection last verified
//! its Store, never the size of the Store. The full content check (quota,
//! every chain link, every control projection) runs when the Store opens,
//! outside any epoch, and again whenever another connection, or an unchecked
//! change of this one, has touched the database.
//!
//! Ordinary events are written by the test-only fixture seeder: fixture setup,
//! never evidence of native event ingestion (R7).
use super::*;
use crate::human_authority::{
    OwnedHumanSources, OwnedSourceToken,
    native_fixture::{NativeFixture, NativeOpened},
    startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle},
};
use std::time::Instant;

/// The epoch itself bounds each phase held under it to two seconds of wall
/// time: an expiry refuses the phase and fails the test. The margin is
/// checked on the CPU time of the test thread, which measures the work done
/// under the epoch whatever the host's load: a quarter of the bound for one
/// checked transaction, in a debug test build.
const EPOCH_PHASE_SECONDS: f64 = 0.5;
/// Half of the bound for one epoch that holds several transactions: the four
/// of the startup incarnation, or a 64-event batch of 2 MiB.
const EPOCH_COMPOSITE_SECONDS: f64 = 1.0;
const BULKY_PADDING: usize = 32 * 1024;

/// CPU time of this thread, so that a report separates work from waiting on a
/// loaded host.
fn thread_cpu_seconds() -> f64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid clock identifier and a writable timespec.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) };
    assert_eq!(result, 0, "thread CPU clock");
    now.tv_sec as f64 + now.tv_nsec as f64 / 1e9
}

fn activity(index: usize, padding: usize) -> Event {
    let mut event = Event::new("command.requested");
    event.agent_id = Some(format!("agent-{}", index % 2));
    event.sandbox_id = Some("sandbox-1".into());
    event.data = serde_json::json!({"index": index, "padding": "x".repeat(padding)});
    event
}

/// One measured phase: its wall and CPU times and the whole-chain checks it ran.
#[derive(Debug)]
struct Phase {
    name: &'static str,
    seconds: f64,
    cpu_seconds: f64,
    chain_checks: u64,
}

#[derive(Debug, Default)]
struct Phases(Vec<Phase>);

impl Phases {
    /// A failure names its phase, time and checks first, on the line that the
    /// lane receipt captures, then the phases measured before it.
    fn run<T>(&mut self, name: &'static str, work: impl FnOnce() -> anyhow::Result<T>) -> T {
        let checks = chain_check_probe::count();
        let cpu = thread_cpu_seconds();
        let started = Instant::now();
        let result = work();
        let phase = Phase {
            name,
            seconds: started.elapsed().as_secs_f64(),
            cpu_seconds: thread_cpu_seconds() - cpu,
            chain_checks: chain_check_probe::count() - checks,
        };
        match result {
            Ok(value) => {
                self.0.push(phase);
                value
            }
            Err(error) => panic!(
                "Error stage={name} seconds={:.3} cpu={:.3} chain_checks={}: {error:#}; before: {}",
                phase.seconds,
                phase.cpu_seconds,
                phase.chain_checks,
                self.summary()
            ),
        }
    }

    fn get(&self, name: &str) -> &Phase {
        self.0
            .iter()
            .rev()
            .find(|phase| phase.name == name)
            .unwrap_or_else(|| panic!("phase {name} was not measured"))
    }

    fn checks(&self, name: &str) -> u64 {
        self.get(name).chain_checks
    }

    /// `name=wall/cpu/checks`; consecutive repeats of one phase are merged
    /// into their count, their largest times and their total checks.
    fn summary(&self) -> String {
        let mut parts: Vec<(&str, usize, f64, f64, u64)> = Vec::new();
        for phase in &self.0 {
            match parts.last_mut() {
                Some((name, count, wall, cpu, checks)) if *name == phase.name => {
                    *count += 1;
                    *wall = wall.max(phase.seconds);
                    *cpu = cpu.max(phase.cpu_seconds);
                    *checks += phase.chain_checks;
                }
                _ => parts.push((
                    phase.name,
                    1,
                    phase.seconds,
                    phase.cpu_seconds,
                    phase.chain_checks,
                )),
            }
        }
        parts
            .iter()
            .map(|(name, count, wall, cpu, checks)| {
                let repeated = if *count > 1 {
                    format!("x{count}max")
                } else {
                    String::new()
                };
                format!("{name}{repeated}={wall:.3}s/{cpu:.3}s/{checks}")
            })
            .collect::<Vec<_>>()
            .join(" ")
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

/// The owned startup of one tenant source, with the calls and order of
/// `HumanOwnedStartupBundle::open_owned`: preflight, opener and durable wall
/// floor outside any epoch, then one write epoch for the incarnation CAS and
/// the retained authority.
fn start(fixture: &NativeFixture, tenant: &str, phases: &mut Phases) -> Started {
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
    phases.run("preflight", || {
        Store::preflight_native_review_startup(&source, None)
    });
    let mut startup = phases.run("open", || {
        Store::open_review_startup_with_origin(&path, tenant, redactor, max_events, &source, true)
    });
    startup
        .configure_owned_read_policies(capacity, workload, retention)
        .unwrap();
    phases.run("wall_floor", || startup.durable_wall_floor());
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
    println!("store-scale small {}", phases.summary());
    // The opening checks the chain on the union preflight, the read-only
    // probe and the writer. Nothing held under an epoch checks it again.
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
        [1, 2, 0, 0, 0, 0, 0],
        "{}",
        phases.summary()
    );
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
    let checks = chain_check_probe::count();
    assert_eq!(started.head().unwrap(), before);
    let appended = started.write(vec![activity(4, 200)]).unwrap();
    assert_eq!(appended[0].seq, before.0 + 1);
    assert_eq!(chain_check_probe::count() - checks, 0);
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
    let checks = chain_check_probe::count();
    assert!(started.head().is_err());
    assert_eq!(chain_check_probe::count() - checks, 1);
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
    let checks = chain_check_probe::count();
    assert!(started.head().is_err());
    assert_eq!(chain_check_probe::count() - checks, 1);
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
    let checks = chain_check_probe::count();
    assert_eq!(started.head().unwrap().0, before[0].seq);
    assert_eq!(chain_check_probe::count() - checks, 0);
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
    let checks = chain_check_probe::count();
    assert!(started.head().is_err());
    assert_eq!(chain_check_probe::count() - checks, 1);
    assert!(!started.store.permanently_healthy());
}

/// The seeding of one large tenant under the product's write epochs.
struct Filled {
    events: usize,
    refused: bool,
    max_batch_seconds: f64,
    max_batch_cpu_seconds: f64,
    chain_checks: u64,
}

/// Seed bulky events in 64-event batches until `bytes` are written or the
/// ordinary budget refuses, then single events until it refuses again. Every
/// refusal must be a capacity refusal; every batch runs under its own epoch.
fn fill(opened: &NativeOpened, bytes: Option<u64>) -> Filled {
    let mut filled = Filled {
        events: 0,
        refused: false,
        max_batch_seconds: 0.0,
        max_batch_cpu_seconds: 0.0,
        chain_checks: 0,
    };
    let checks = chain_check_probe::count();
    for size in [MAX_EVENT_BATCH, 1] {
        loop {
            if bytes.is_some_and(|bytes| (filled.events * BULKY_PADDING) as u64 >= bytes) {
                filled.chain_checks = chain_check_probe::count() - checks;
                return filled;
            }
            let batch: Vec<Event> = (filled.events..filled.events + size)
                .map(|index| activity(index, BULKY_PADDING))
                .collect();
            let cpu = thread_cpu_seconds();
            let started = Instant::now();
            let result = opened.write("A", |store, epoch, source| {
                store.seed_fixture_events_scoped(epoch, source, batch)
            });
            let seconds = started.elapsed().as_secs_f64();
            filled.max_batch_seconds = filled.max_batch_seconds.max(seconds);
            filled.max_batch_cpu_seconds =
                filled.max_batch_cpu_seconds.max(thread_cpu_seconds() - cpu);
            match result {
                Ok(stored) => filled.events += stored.len(),
                Err(error) => {
                    let message = format!("{error:#}");
                    assert!(
                        message.contains("audit capacity"),
                        "Error stage=fill events={} (~{} MiB) batch={size} seconds={seconds:.3}: {message}",
                        filled.events,
                        filled.events * BULKY_PADDING / (1024 * 1024)
                    );
                    filled.refused = true;
                    break;
                }
            }
        }
    }
    filled.chain_checks = chain_check_probe::count() - checks;
    filled
}

/// At the cap, the remaining ordinary bytes admit a few small events, then the
/// same checked transaction refuses and rolls back; both are measured.
fn admitted_or_capped<T>(result: anyhow::Result<T>, at_cap: bool) -> anyhow::Result<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(error) if at_cap && format!("{error:#}").contains("audit capacity") => Ok(false),
        Err(error) => Err(error),
    }
}

/// Start the large tenant again and measure every phase held under an epoch:
/// the startup incarnation, the first checked read and write, steady appends,
/// a 64-event batch and a rolled-back write. None may check the whole chain.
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
                    || (at_cap && format!("{error:#}").contains("audit capacity"))),
            "the conflicting write was not refused"
        );
        Ok(())
    });
    let after = phases.run("read_after_rollback", || started.head());
    assert_eq!(after, head, "{}", phases.summary());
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

fn assert_bounded(phases: &Phases, filled: &Filled) {
    let report = format!(
        "fill events={} max_batch={:.3}s/{:.3}s/{}; {}",
        filled.events,
        filled.max_batch_seconds,
        filled.max_batch_cpu_seconds,
        filled.chain_checks,
        phases.summary()
    );
    println!("store-scale {report}");
    assert!(
        filled.max_batch_cpu_seconds < EPOCH_COMPOSITE_SECONDS && filled.chain_checks == 0,
        "Error stage=fill_bound {report}"
    );
    for phase in &phases.0 {
        let epoch_bound = !matches!(
            phase.name,
            "owner"
                | "preflight"
                | "open"
                | "wall_floor"
                | "union_startup"
                | "full_content_check"
                | "cold_capacity_scan"
        );
        if epoch_bound {
            let bound = if matches!(phase.name, "startup_epoch" | "batch") {
                EPOCH_COMPOSITE_SECONDS
            } else {
                EPOCH_PHASE_SECONDS
            };
            assert!(
                phase.cpu_seconds < bound && phase.chain_checks == 0,
                "Error stage={} cpu_bound={bound}s {report}",
                phase.name
            );
        }
    }
    assert_eq!(
        ["preflight", "open", "wall_floor"].map(|name| phases.checks(name)),
        [1, 2, 0],
        "Error stage=opening_checks {report}"
    );
}

#[test]
fn owned_phases_stay_bounded_on_a_native_store_holding_64_mib_of_events() {
    let fixture = NativeFixture::new_owned_local();
    let opened = fixture.open();
    let filled = fill(&opened, Some(64 * 1024 * 1024));
    assert!(
        !filled.refused && filled.events >= 2048,
        "{}",
        filled.events
    );
    drop(opened);
    let phases = measure_owned_phases(&fixture, false);
    assert_bounded(&phases, &filled);
}

#[test]
fn owned_phases_stay_bounded_on_a_native_store_at_its_ordinary_byte_cap() {
    let fixture = NativeFixture::new_owned_local();
    let opened = fixture.open();
    let filled = fill(&opened, None);
    // About 160 MiB: the byte budget of a 256 MiB Store binds before its
    // 6,250-event ordinary budget.
    assert!(
        filled.refused && filled.events > 4_000 && filled.events < 6_000,
        "{}",
        filled.events
    );
    drop(opened);
    let phases = measure_owned_phases(&fixture, true);
    assert_bounded(&phases, &filled);
}
