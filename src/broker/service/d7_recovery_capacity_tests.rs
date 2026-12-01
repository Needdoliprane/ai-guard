//! SOURCE ONLY / NOT_RUN. Current real journal + real native recovery transport.
//! The unavailable runtime fixture proves no container stop or deadline run-on.
//! These are inverted regressions, not the historical print-only audit probes.
use super::*;
use crate::broker::enforcer::EnforcerError;

const ROOT17: &str = "AI_GUARD_TEST_D7_RECOVERY_ROOT";
const SLOTS17: &str = "AI_GUARD_TEST_D7_RECOVERY_SLOTS";
const OWNERS17: &str = "AI_GUARD_TEST_D7_RECOVERY_OWNERS";

#[test]
#[ignore = "owned native recovery fixture child; only its parent may invoke it"]
fn d7_native_recovery_capacity_child() {
    let path = std::env::var_os(ROOT17).expect("private recovery root");
    let slots = match std::env::var(SLOTS17).as_deref() {
        Ok("1") => 1,
        Ok("2") => 2,
        _ => panic!("capacity witness must use exactly one or two slots"),
    };
    let owners: u32 = std::env::var(OWNERS17).unwrap().parse().unwrap();
    assert!(owners <= 2);
    let root = Directory::open_existing(Path::new(&path)).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(
            crate::broker::enforcer::run_internal_recovery_enforcer_with_budget(
                &root, slots, owners,
            ),
        )
        .unwrap();
}

// Four named parents can each retain at most one owned child and one setup
// observer. A retained slot cannot be entered again and create new resources.
#[derive(Default)]
struct NativeWork17 {
    child: Option<std::process::Child>,
    setup_observer: Option<std::thread::JoinHandle<SetupObservation>>,
    retained_report: Option<Arc<StopRecoveryReportV1>>,
    child_pid: Option<u32>,
    observed_exit: Option<std::process::ExitStatus>,
    kill_error: Option<std::io::Error>,
    wait_error: Option<std::io::Error>,
    stage: &'static str,
    first_cause: Option<String>,
    last_cause: Option<String>,
    role_path: Option<PathBuf>,
    journal_path: Option<PathBuf>,
}
enum NativeCase17 {
    Vacant,
    Running,
    Retained(Box<NativeWork17>),
}
static NATIVE_CASES17: std::sync::Mutex<[NativeCase17; 8]> = std::sync::Mutex::new([
    NativeCase17::Vacant,
    NativeCase17::Vacant,
    NativeCase17::Vacant,
    NativeCase17::Vacant,
    NativeCase17::Vacant,
    NativeCase17::Vacant,
    NativeCase17::Vacant,
    NativeCase17::Vacant,
]);
struct NativeGuard17 {
    index: usize,
    work: Option<Box<NativeWork17>>,
}
impl NativeGuard17 {
    fn new(index: usize) -> Self {
        let mut slots = NATIVE_CASES17.lock().unwrap_or_else(|p| p.into_inner());
        match &slots[index] {
            NativeCase17::Vacant => {}
            NativeCase17::Running => panic!("D7 case already has a running owner"),
            NativeCase17::Retained(work) => panic!(
                "D7 case retains native ownership: pid={:?} stage={} first={:?} last={:?}; do not repeat",
                work.child_pid, work.stage, work.first_cause, work.last_cause
            ),
        }
        slots[index] = NativeCase17::Running;
        Self {
            index,
            work: Some(Box::new(NativeWork17 {
                stage: "before fixture",
                ..Default::default()
            })),
        }
    }
    fn work(&mut self) -> &mut NativeWork17 {
        self.work.as_mut().expect("owned D7 case slot")
    }
    fn cause(&mut self, cause: String) {
        let work = self.work();
        if work.first_cause.is_none() {
            work.first_cause = Some(cause.clone());
        }
        work.last_cause = Some(cause);
    }
    fn spawn_child(&mut self, root: &Directory, slots: u32, owners: u32) {
        assert!(slots == 1 || slots == 2);
        self.work().role_path = Some(root.path().into());
        self.work().stage = "spawn attributed native child";
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "broker::service::server::cancel_retry_tests::recovery_multi_arm_tests::d7_recovery_capacity_tests::d7_native_recovery_capacity_child",
            "--ignored",
        ]).env_clear().env(ROOT17, root.path()).env(SLOTS17, slots.to_string()).env(OWNERS17, owners.to_string())
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        match command.spawn() {
            Ok(child) => {
                self.work().child_pid = Some(child.id());
                // Install the actual handle before any wait or endpoint read.
                self.work().child = Some(child);
            }
            Err(error) => {
                self.cause(format!("spawn: {error}"));
                panic!("D7 child spawn failed");
            }
        }
    }
    async fn observe_endpoint(&mut self, root: &Directory) {
        self.work().stage = "observe owned child endpoint";
        let expires = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            match self.work().child.as_mut().unwrap().try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => {
                    self.work().observed_exit = Some(status);
                    self.cause(format!("owned child exited before endpoint: {status}"));
                    panic!("D7 endpoint prerequisite failed");
                }
                Err(error) => {
                    self.cause(format!("endpoint try_wait: {error}"));
                    self.work().wait_error = Some(error);
                    panic!("D7 child status is unknown");
                }
            }
            match crate::broker::discovery::load_endpoint(root) {
                Ok(Some(_)) => return,
                Ok(None) | Err(crate::broker::local_ipc::IpcError::UnsafeFilesystem) => {}
                Err(error) => panic!("owned D7 endpoint read failed: {error:?}"),
            }
            assert!(
                std::time::Instant::now() < expires,
                "owned D7 endpoint prerequisite failed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    async fn close_child_observed(&mut self) {
        self.work().stage = "observe attributed child termination";
        let first = self.work().child.as_mut().unwrap().try_wait();
        let already_exited = match first {
            Ok(Some(status)) => Some(status),
            Ok(None) => None,
            Err(error) => {
                self.cause(format!("termination try_wait: {error}"));
                self.work().wait_error = Some(error);
                panic!("D7 termination status unknown; child/root retained");
            }
        };
        if let Some(status) = already_exited {
            self.work().observed_exit = Some(status);
        } else {
            // Only the still-owned Child handle from spawn is addressed. No
            // process search, reused PID input or unrelated signal is accepted.
            if let Err(error) = self.work().child.as_mut().unwrap().kill() {
                self.cause(format!("attributed child kill: {error}"));
                self.work().kill_error = Some(error);
            }
            let expires = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                match self.work().child.as_mut().unwrap().try_wait() {
                    Ok(Some(status)) => {
                        self.work().observed_exit = Some(status);
                        break;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        self.cause(format!("termination wait: {error}"));
                        self.work().wait_error = Some(error);
                        panic!("D7 child wait failed; handle/root retained");
                    }
                }
                if std::time::Instant::now() >= expires {
                    self.cause(
                        "owned child still has no ExitStatus after termination observation budget"
                            .into(),
                    );
                    panic!("D7 child termination unproved; handle/root retained");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        // A failed kill can race an already-exited child. A real ExitStatus,
        // obtained by try_wait on THIS handle, is the required positive fact.
        assert!(self.work().observed_exit.is_some());
        let work = self.work();
        eprintln!(
            "D7 owned child termination observed: pid={:?} status={:?} kill_error={:?}",
            work.child_pid, work.observed_exit, work.kill_error
        );
        drop(self.work().child.take()); // Already reaped, not Drop-as-join.
    }
    fn complete(mut self) {
        let work = self.work.as_ref().unwrap();
        assert!(
            work.child.is_none()
                && work.setup_observer.is_none()
                && work.retained_report.is_none()
                && work.observed_exit.is_some()
        );
        drop(self.work.take());
        let mut slots = NATIVE_CASES17.lock().unwrap_or_else(|p| p.into_inner());
        slots[self.index] = NativeCase17::Vacant;
    }
}
impl Drop for NativeGuard17 {
    fn drop(&mut self) {
        if let Some(work) = self.work.take() {
            // No kill/wait or file release in Drop. Preserve native handles,
            // original cause and fixture paths even on cancellation/unwind.
            let diagnostic = format!(
                "D7 harness resources retained: case={} pid={:?} stage={} role={:?} journal={:?} first={:?} last={:?}\n",
                self.index,
                work.child_pid,
                work.stage,
                work.role_path,
                work.journal_path,
                work.first_cause,
                work.last_cause
            );
            let mut slots = NATIVE_CASES17.lock().unwrap_or_else(|p| p.into_inner());
            slots[self.index] = NativeCase17::Retained(work);
            drop(slots);
            // A failed diagnostic write cannot drop the retained owners.
            let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), diagnostic.as_bytes());
        }
    }
}

async fn setup_guarded17(
    owned: ObservationFixture,
    command: Uuid,
    native: &mut NativeGuard17,
) -> (ObservationFixture, CancelStopProjectionV1) {
    // The future owns the preserving guard even if it is dropped before its
    // first poll. No plain Fixture is passed across a fallible await.
    native.work().stage = "append original Cancel once with guarded fixture";
    let started = std::time::Instant::now();
    let result = owned
        .fixture()
        .writer
        .stops()
        .append_cancel(CancelInputV1::new(owned.fixture().operation, command).unwrap())
        .await;
    match result {
        Ok(projection) => {
            validate_confirmed_setup(owned.fixture(), command, &projection).unwrap();
            (owned, projection)
        }
        Err(CompletionFailure::Unknown {
            error: crate::broker::journal::JournalError::Io,
        }) => {
            native.cause(format!(
                "append_cancel original Unknown(Io); elapsed_ms={}",
                started.elapsed().as_millis()
            ));
            native.work().stage = "one confirming setup read, no mutation retry";
            let observed_started = std::time::Instant::now();
            let worker = std::thread::Builder::new()
                .name("d7-setup-observer".into())
                .spawn(move || {
                    let operation = owned.fixture().operation;
                    let result = owned
                        .fixture()
                        .journal
                        .cancel_stop_projection(operation, command)
                        .and_then(|projection| {
                            if let Some(projection) = &projection {
                                projection.revalidate()?;
                            }
                            Ok(projection)
                        });
                    SetupObservation {
                        fixture: owned,
                        result,
                        elapsed: observed_started.elapsed(),
                    }
                });
            let worker = match worker {
                Ok(worker) => worker,
                Err(error) => {
                    native.cause(format!("setup observer spawn: {error}"));
                    panic!("D7 confirming read not started");
                }
            };
            native.work().setup_observer = Some(worker);
            loop {
                if native.work().setup_observer.as_ref().unwrap().is_finished() {
                    break;
                }
                if observed_started.elapsed() >= SETUP_OBSERVATION_BUDGET {
                    native.cause(
                        "setup observer not terminal at unchanged observation budget".into(),
                    );
                    panic!("D7 setup remains unknown; same observer and fixture retained");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let observed = match native.work().setup_observer.take().unwrap().join() {
                Ok(observed) => observed,
                Err(_) => {
                    native.cause("setup observer joined with panic; original fixture guard preserved its path".into());
                    panic!("D7 confirming read panicked");
                }
            };
            // The returned preserving guard is installed before elapsed/result
            // checks that may refuse. It owns the SAME original fixture.
            let SetupObservation {
                fixture: owned,
                result,
                elapsed,
            } = observed;
            assert!(
                elapsed <= SETUP_OBSERVATION_BUDGET,
                "D7 setup completed after its budget"
            );
            let projection = match result {
                Ok(Some(projection)) => projection,
                Ok(None) => {
                    native.cause("same journal confirmed no Cancel projection".into());
                    panic!("D7 setup projection absent");
                }
                Err(error) => {
                    native.cause(format!("same journal confirming read: {error:?}"));
                    panic!("D7 confirming read failed");
                }
            };
            validate_confirmed_setup(owned.fixture(), command, &projection).unwrap();
            (owned, projection)
        }
        Err(failure) => {
            native.cause(format!(
                "original append_cancel failure: {:?}",
                failure.error()
            ));
            panic!("D7 setup append failed; original fixture retained");
        }
    }
}

async fn close_guarded_report17(
    owned: ObservationFixture,
    native: &mut NativeGuard17,
) -> (RetainedTemp17, Arc<StopRecoveryReportV1>, Uuid) {
    // owned already preserves on cancellation before first poll. Between this
    // destructure and the guard below there is no fallible call or await.
    let Fixture {
        _temp,
        service,
        jobs,
        journal,
        writer,
        operation,
        ..
    } = owned.into_fixture();
    let temporary = RetainedTemp17(Some(_temp));
    native.work().stage = "close original senders, acquire same existing report lease";
    let scope = writer.scope().clone();
    let root = service.root.clone();
    let material = Arc::clone(&service.material);
    drop((service, jobs, journal, writer));
    let expires = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match super::super::super::recover_existing_profile(&root, scope.clone(), &material) {
            Ok((Some(report), false)) => return (temporary, report, operation),
            Ok((Some(report), true)) => {
                native.work().retained_report = Some(report);
                native.cause(
                    "same existing report is incomplete; its acquired owner retained".into(),
                );
                panic!("D7 report prerequisite incomplete");
            }
            Ok((None, partial)) => {
                native.cause(format!(
                    "same journal returned no report; partial={partial}"
                ));
                panic!("D7 report prerequisite absent");
            }
            Err(error) => {
                native.cause(format!("same existing report lease/read: {error:?}"));
                if std::time::Instant::now() >= expires {
                    panic!(
                        "D7 existing lease not reacquired in unchanged3s budget; files/backend retained"
                    );
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn client17(root: &Directory, slots: u32, owners: u32) -> EnforcerStopClient {
    let client = EnforcerStopClient::connect_or_spawn_for_recovery_with_budget(
        root,
        &std::env::current_exe().unwrap(),
        slots,
        owners,
    )
    .await
    .unwrap();
    let epoch = crate::broker::discovery::load_endpoint(root)
        .unwrap()
        .unwrap()
        .epoch();
    let expires = std::time::Instant::now() + Duration::from_secs(3);
    while client.observed_watch_epoch() != Some(epoch) {
        assert!(
            std::time::Instant::now() < expires,
            "current Watch epoch not observed"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    client
}

// A failed observer preserves its fixture files while any retained proof/client
// can still own their native anchors. Weak extinction is not a guardian join.
struct RetainedTemp17(Option<tempfile::TempDir>);
impl Drop for RetainedTemp17 {
    fn drop(&mut self) {
        if let Some(temporary) = self.0.take() {
            let _preserved = temporary.keep();
        }
    }
}
impl RetainedTemp17 {
    fn observed(mut self) {
        drop(self.0.take());
    }
}

#[derive(Debug)]
struct ArmObservation17 {
    cancel_observed: bool,
    query_conflict: bool,
}
#[derive(Debug)]
struct Observation17 {
    transport_call_ok: bool,
    reported_confirmations: Option<usize>,
    partial: Option<bool>,
    capacity_error: bool,
    native_slot_count: usize,
    arms: Vec<ArmObservation17>,
    owned_active: usize,
    recovery_incomplete: bool,
    recovery_attempts: u64,
    recovery_attempt_failures: u64,
}

async fn observe17(slots: u32, owners: u32, cancel_projection: bool) -> Observation17 {
    assert!(
        EnforcerStopClient::take_created_clients_for_test().is_extinct(),
        "D7 test thread already has an unrelated live STOP client"
    );
    let index = match (slots, owners, cancel_projection) {
        (1, 2, false) => 0,
        (2, 0, false) => 1,
        (1, 2, true) => 2,
        (1, 1, false) => 3,
        (1, 0, false) => 4,
        _ => panic!("unknown D7 parent case"),
    };
    let mut native = NativeGuard17::new(index);
    let fixture = ObservationFixture(Some(Fixture::with_manual_arm_count(2)));
    native.work().journal_path = Some(fixture.fixture()._temp.path().into());
    let command = Uuid::new_v4();
    let (fixture, projection) = setup_guarded17(fixture, command, &mut native).await;
    let (fixture_owner, report_owner, projection_owner, targets, job) = if cancel_projection {
        let targets = target_bindings(projection.scope(), projection.stops());
        assert!(
            projection
                .stops()
                .iter()
                .all(|target| target.retirement().is_none())
        );
        (
            Some(fixture),
            None,
            Some(Arc::new(projection)),
            targets,
            None,
        )
    } else {
        drop(projection);
        let (temporary, report, operation) = close_guarded_report17(fixture, &mut native).await;
        assert!(!report.incomplete());
        assert_eq!(report.jobs().len(), 1);
        let recovered = &report.jobs()[0];
        assert_eq!(recovered.operation_id(), operation);
        assert!(recovered.retirements().is_empty());
        assert!(
            recovered
                .stops()
                .iter()
                .all(|target| target.retirement().is_none())
        );
        let targets = target_bindings(report.scope(), recovered.stops());
        let jobs = ProfileJobs::new();
        let job = jobs.job(operation).unwrap();
        job.remember_cancel_ids(recovered.cancel_command_ids())
            .unwrap();
        (None, Some((temporary, report)), None, targets, Some(job))
    };
    let (temporary, root) = recovery_role_fixture();
    let role_temp = RetainedTemp17(Some(temporary));
    // Uses only the sandbox's existing TMPDIR; a long UDS path is an explicit
    // prerequisite refusal, never a re-root into another writable namespace.
    native.spawn_child(&root, slots, owners);
    native.observe_endpoint(&root).await;
    let client = client17(&root, slots, owners).await;
    let client_owners = EnforcerStopClient::take_created_clients_for_test();
    let (transport_call_ok, reported_confirmations, partial, capacity_error) =
        if let Some(projection) = &projection_owner {
            let result = tokio::time::timeout(
                Duration::from_secs(20),
                client.deliver_projection(Arc::clone(projection), 1),
            )
            .await
            .expect("D7 projection observation did not finish within budget");
            (
                result.is_ok(),
                None,
                None,
                result == Err(EnforcerError::Capacity),
            )
        } else {
            let report = &report_owner.as_ref().unwrap().1;
            let (count, partial) = tokio::time::timeout(
                Duration::from_secs(20),
                super::super::super::restore_recovered_job(
                    None,
                    Some(client.clone()),
                    Arc::clone(report),
                    0,
                    job.unwrap(),
                ),
            )
            .await
            .expect("D7 report observation did not finish within budget");
            (!partial, Some(count), Some(partial), false)
        };
    let mut arms = Vec::new();
    for target in &targets {
        let delivered = wait_for_cancel_without_business_retry(
            &client,
            &target.arm,
            &target.registration_hash,
            command,
        )
        .await;
        let query = client
            .query_stop(&target.arm, &target.registration_hash)
            .await;
        let query_conflict = matches!(&query, Err(EnforcerError::Conflict));
        assert!(
            query.is_ok() || query_conflict,
            "D7 query failed before a meaningful capacity observation"
        );
        let cancel_observed = delivered
            && query.as_ref().is_ok_and(|slot| {
                slot.arm_id() == target.arm
                    && slot.registration_hash() == target.registration_hash
                    && slot.cancel_command_id() == Some(command)
            });
        arms.push(ArmObservation17 {
            cancel_observed,
            query_conflict,
        });
    }
    let status = client.status().await.unwrap();
    assert!(status.transport_healthy());
    assert_eq!(
        serde_json::to_value(&status).unwrap()["max_slots"],
        json!(slots),
        "the fixture or product changed the requested native capacity"
    );
    assert_eq!(status.max_recovery_stop_owners(), owners);
    assert!(status.recovery_fenced());
    let native_slot_count = status.slot_count();
    assert!(
        native_slot_count <= (slots + owners.saturating_sub(1)) as usize,
        "D7 cannot be green by silently increasing S or W"
    );
    drop(client);
    let expires = std::time::Instant::now() + Duration::from_secs(5);
    while !client_owners.is_extinct() && std::time::Instant::now() < expires {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        client_owners.is_extinct(),
        "D7 observer still owns a client/proof; native fixture files are preserved"
    );
    native.close_child_observed().await;
    drop(projection_owner);
    // Projection setup still has its original writer. Reacquire its SAME lease
    // under a preserving guard before deleting that fixture, too.
    let report_owner = if let Some(fixture) = fixture_owner {
        let (temporary, report, _) = close_guarded_report17(fixture, &mut native).await;
        Some((temporary, report))
    } else {
        report_owner
    };
    if let Some((temporary, report)) = report_owner {
        drop(report);
        temporary.observed();
    }
    assert!(native.work().observed_exit.is_some() && native.work().child.is_none());
    drop(root);
    role_temp.observed();
    native.complete();
    Observation17 {
        transport_call_ok,
        reported_confirmations,
        partial,
        capacity_error,
        native_slot_count,
        arms,
        owned_active: status.owned_active(),
        recovery_incomplete: status.recovery_incomplete(),
        recovery_attempts: status.recovery_attempts(),
        recovery_attempt_failures: status.recovery_attempt_failures(),
    }
}

fn require_coverage17(observed: Observation17) {
    // A Conflict and missing Cancel are separately observable facts on the
    // CURRENT baseline. They are not an agreed future overflow architecture.
    // This unavailable-engine fixture cannot produce a genuine stop/retirement
    // proof. If a later design adds such a proof, extend the oracle using that
    // real authority rather than demanding two simultaneous table entries.
    assert_eq!(observed.arms.len(), 2);
    assert_eq!(observed.owned_active, 2);
    assert!(!observed.recovery_incomplete);
    assert!(
        observed.arms.iter().all(|arm| arm.cancel_observed),
        "an ACK remains without confirmed STOP/Cancel coverage: {observed:?}"
    );
    assert!(
        observed.transport_call_ok,
        "recovery still reports lost coverage: {observed:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn d7_one_slot_report_leaves_no_ack_without_stop_cancel_coverage() {
    require_coverage17(observe17(1, 2, false).await);
}
#[tokio::test(flavor = "current_thread")]
async fn d7_two_slot_report_is_a_separate_capacity_control() {
    let observed = observe17(2, 0, false).await;
    assert_eq!(observed.reported_confirmations, Some(2));
    assert_eq!(observed.partial, Some(false));
    assert_eq!(observed.native_slot_count, 2);
    assert!(!observed.capacity_error && observed.arms.iter().all(|arm| !arm.query_conflict));
    require_coverage17(observed);
}
#[tokio::test(flavor = "current_thread")]
async fn d7_one_slot_cancel_projection_leaves_no_ack_without_coverage() {
    require_coverage17(observe17(1, 2, true).await);
}

#[tokio::test(flavor = "current_thread")]
async fn d7_reserved_catchup_attempts_surplus_without_active_coverage_ack() {
    let observed = observe17(1, 1, false).await;
    assert_eq!(observed.native_slot_count, 1);
    assert_eq!(observed.owned_active, 1);
    assert_eq!(observed.reported_confirmations, Some(1));
    assert_eq!(observed.partial, Some(true));
    assert!(observed.recovery_incomplete);
    assert_eq!(
        observed
            .arms
            .iter()
            .filter(|arm| arm.cancel_observed)
            .count(),
        1
    );
    assert_eq!(
        observed
            .arms
            .iter()
            .filter(|arm| arm.query_conflict)
            .count(),
        1
    );
    // This fixture's runtime is deliberately unavailable: reopening is a real
    // attempted call and unknown/error, never an observed stopped container.
    assert!(
        observed.recovery_attempts > 0,
        "surplus was only queued: {observed:?}"
    );
    assert!(
        observed.recovery_attempt_failures > 0,
        "unavailable runtime must remain unknown: {observed:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn d7_single_job_liveness_priority_gives_bounded_slot_to_live_arm_over_completed_arm() {
    // Fixture::with_manual_arm_count(2) has Arm 0 = gateway-acked terminal Import
    // (observed_terminal=true) and Arm 1 = LIVE ImportVerification (observed_terminal=false).
    // With max_slots=1 and owners=0, liveness priority MUST give the single slot
    // and Cancel delivery to the LIVE Arm (index 1) rather than the completed Arm (index 0).
    let observed = observe17(1, 0, false).await;
    assert_eq!(observed.native_slot_count, 1);
    assert_eq!(observed.owned_active, 1);
    assert_eq!(observed.reported_confirmations, Some(1));
    assert_eq!(observed.arms.len(), 2);
    assert!(
        observed.arms[1].cancel_observed && !observed.arms[1].query_conflict,
        "live Arm (index 1) must win the single bounded recovery slot and receive Cancel: {observed:?}"
    );
    assert!(
        observed.arms[0].query_conflict && !observed.arms[0].cancel_observed,
        "already-completed Arm (index 0) must yield to the live Arm under max_slots=1: {observed:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn d7_multi_job_liveness_priority_restores_live_job_ahead_of_completed_jobs() {
    assert!(
        EnforcerStopClient::take_created_clients_for_test().is_extinct(),
        "D7 multi-job test thread already has an unrelated live STOP client"
    );
    let mut native = NativeGuard17::new(5);
    let (fixture, completed_ops) = Fixture::with_liveness_priority_jobs();
    let live_op = fixture.operation;
    let registry = Arc::clone(&fixture.service.registry);
    let root_path = fixture.service.root.path().to_path_buf();
    let profile = registry.data.profiles[0].clone();
    assert!(
        completed_ops[0] < completed_ops[1] && completed_ops[1] < live_op,
        "completed job UUIDs must sort strictly before the live job UUID"
    );
    native.work().journal_path = Some(fixture._temp.path().into());
    let live_cancel = Uuid::new_v4();
    let projection = fixture
        .writer
        .stops()
        .append_cancel(CancelInputV1::new(live_op, live_cancel).unwrap())
        .await
        .expect("append Cancel to live job");
    assert_eq!(projection.stops().len(), 1);
    assert!(!projection.stops()[0].observed_terminal());
    drop(projection);

    let (temporary, report, _) =
        close_guarded_report17(ObservationFixture(Some(fixture)), &mut native).await;
    assert!(!report.incomplete());
    assert_eq!(report.jobs().len(), 3);
    // StopRecoveryReaderV1::scan() MUST prioritize the live job ahead of the
    // two lower-UUID completed jobs.
    assert_eq!(report.jobs()[0].operation_id(), live_op);
    assert!(report.jobs()[0].has_live_stops());
    assert_eq!(report.jobs()[0].stops().len(), 1);
    assert!(!report.jobs()[0].stops()[0].observed_terminal());
    assert_eq!(report.jobs()[1].operation_id(), completed_ops[0]);
    assert!(!report.jobs()[1].has_live_stops());
    assert!(report.jobs()[1].stops()[0].observed_terminal());
    assert_eq!(report.jobs()[2].operation_id(), completed_ops[1]);
    assert!(!report.jobs()[2].has_live_stops());
    assert!(report.jobs()[2].stops()[0].observed_terminal());

    let live_target = &report.jobs()[0].stops()[0];
    let (_, live_hash) = recovery_registration(report.scope(), live_target);
    let live_arm = live_target.arm().operation_id.clone();
    let completed_targets: Vec<(String, String)> = report.jobs()[1..]
        .iter()
        .map(|job| {
            let target = &job.stops()[0];
            let (_, hash) = recovery_registration(report.scope(), target);
            (target.arm().operation_id.clone(), hash)
        })
        .collect();

    let (role_tmp, root) = recovery_role_fixture();
    let role_temp = RetainedTemp17(Some(role_tmp));
    // Strictly 1 slot and 0 overflow owners for 3 total unretired Arms (2 completed + 1 live).
    native.spawn_child(&root, 1, 0);
    native.observe_endpoint(&root).await;
    let client = client17(&root, 1, 0).await;
    let client_owners = EnforcerStopClient::take_created_clients_for_test();

    // Exercise the REAL production Service::restore_profile_targets two-stage
    // multi-job barrier (LiveOnly across all jobs before ObservedTerminalOnly).
    let recovery_jobs = Arc::new(ProfileJobs::new());
    let recovery_service = Service {
        full_owners: FullOwners::new(1).unwrap(),
        cold_owners: retained_audit::ColdOwners::new(1).unwrap(),
        registry,
        root: Directory::open_existing(&root_path).unwrap(),
        material: Arc::new(Material {
            literals: Vec::new(),
            files: Vec::new(),
            parents: Vec::new(),
            exclusions: FsExclusions::new(),
            complete: true,
        }),
        profiles: BTreeMap::from([(profile.id.clone(), Arc::clone(&recovery_jobs))]),
        enforcer: None,
        stop_enforcer: Some(client.clone()),
        blocking: Arc::new(Semaphore::new(1)),
        preparation: Arc::new(Semaphore::new(1)),
        execution: Arc::new(Semaphore::new(1)),
        stopping: Arc::new(AtomicBool::new(false)),
        fenced: Arc::new(AtomicBool::new(false)),
    };
    let (restored, partial) = tokio::time::timeout(
        Duration::from_secs(20),
        recovery_service.restore_profile_targets(
            &profile,
            &report,
            super::super::super::RestorePass::All,
        ),
    )
    .await
    .expect("D7 Service::restore_profile_targets timed out")
    .expect("D7 Service::restore_profile_targets failed");
    assert_eq!(
        restored, 1,
        "Service::restore_profile_targets must restore the live job into the sole slot"
    );
    assert!(
        partial,
        "overflowing 2 completed jobs against max_slots=1 must remain explicitly partial"
    );

    let delivered =
        wait_for_cancel_without_business_retry(&client, &live_arm, &live_hash, live_cancel).await;
    let live_slot = client
        .query_stop(&live_arm, &live_hash)
        .await
        .expect("live job stop actor must occupy the bounded slot");
    assert!(
        delivered && live_slot.cancel_command_id() == Some(live_cancel),
        "live job must receive Cancel delivery without starvation by completed jobs"
    );
    for (arm_id, hash) in &completed_targets {
        assert_eq!(
            client.query_stop(arm_id, hash).await.err(),
            Some(EnforcerError::Conflict),
            "completed job Arm {arm_id} must not displace the live job from the single slot"
        );
    }

    let status = client.status().await.unwrap();
    assert_eq!(status.slot_count(), 1);
    drop(recovery_service);
    drop(client);
    let expires = std::time::Instant::now() + Duration::from_secs(5);
    while !client_owners.is_extinct() && std::time::Instant::now() < expires {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client_owners.is_extinct());
    native.close_child_observed().await;
    drop(report);
    temporary.observed();
    drop(root);
    role_temp.observed();
    native.complete();
}

#[tokio::test(flavor = "current_thread")]
async fn d7_claim_blocks_observed_terminal_while_live_unacknowledged_across_epoch_restart() {
    assert!(
        EnforcerStopClient::take_created_clients_for_test().is_extinct(),
        "D7 epoch-restart test thread already has an unrelated live STOP client"
    );
    let mut native = NativeGuard17::new(6);
    let fixture = ObservationFixture(Some(Fixture::with_manual_arm_count(2)));
    native.work().journal_path = Some(fixture.fixture()._temp.path().into());
    let command = Uuid::new_v4();
    let (fixture, projection) = setup_guarded17(fixture, command, &mut native).await;
    drop(projection);
    let (temporary, report, _) = close_guarded_report17(fixture, &mut native).await;
    assert_eq!(report.jobs().len(), 1);
    assert_eq!(report.jobs()[0].stops().len(), 2);
    assert!(report.jobs()[0].stops()[0].observed_terminal());
    assert!(!report.jobs()[0].stops()[1].observed_terminal());

    let term_target = &report.jobs()[0].stops()[0];
    let (_, term_hash) = recovery_registration(report.scope(), term_target);
    let term_arm = term_target.arm().operation_id.clone();
    let live_target = &report.jobs()[0].stops()[1];
    let (_, live_hash) = recovery_registration(report.scope(), live_target);
    let live_arm = live_target.arm().operation_id.clone();

    let (role_tmp, root) = recovery_role_fixture();
    let role_temp = RetainedTemp17(Some(role_tmp));
    // Epoch 1: max_slots=1, owners=0. Retain both Arm 0 (terminal) and Arm 1 (live).
    native.spawn_child(&root, 1, 0);
    native.observe_endpoint(&root).await;
    let epoch1 = crate::broker::discovery::load_endpoint(&root)
        .unwrap()
        .expect("epoch 1 endpoint")
        .epoch();
    let client = client17(&root, 1, 0).await;
    let client_owners = EnforcerStopClient::take_created_clients_for_test();
    let (restored1, partial1) = tokio::time::timeout(
        Duration::from_secs(20),
        client.restore_report_job_pass_liveness(
            Arc::clone(&report),
            0,
            0,
            None,
            crate::broker::enforcer::RestoreLiveness::All,
        ),
    )
    .await
    .expect("epoch 1 restore timed out");
    assert_eq!(restored1, 1);
    assert!(partial1);
    assert!(
        wait_for_cancel_without_business_retry(&client, &live_arm, &live_hash, command).await,
        "live Arm must hold slot 1 in epoch 1"
    );

    // Crash Epoch 1 enforcer and start a fresh Epoch 2 enforcer (still max_slots=1, owners=0).
    native.close_child_observed().await;
    native.work().observed_exit = None;
    native.spawn_child(&root, 1, 0);
    let expires = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        match crate::broker::discovery::load_endpoint(&root) {
            Ok(Some(ep)) if ep.epoch() != epoch1 => break,
            Ok(_) | Err(crate::broker::local_ipc::IpcError::UnsafeFilesystem) => {}
            Err(error) => panic!("epoch 2 endpoint read failed: {error:?}"),
        }
        assert!(
            std::time::Instant::now() < expires,
            "epoch 2 endpoint never published"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Immediately drive an ObservedTerminalOnly foreground batch against Epoch 2
    // BEFORE the live Arm is re-acknowledged for Epoch 2. EnforcerStopClient::claim
    // MUST block the terminal Arm while live is pending so the live Arm always wins
    // the sole slot on Epoch 2 without stalling or being displaced.
    let (term_restored, term_partial) = tokio::time::timeout(
        Duration::from_secs(10),
        client.restore_report_job_pass_liveness(
            Arc::clone(&report),
            0,
            0,
            None,
            crate::broker::enforcer::RestoreLiveness::ObservedTerminalOnly,
        ),
    )
    .await
    .expect("ObservedTerminalOnly must return promptly when live is pending");
    assert_eq!(
        term_restored, 0,
        "terminal Arm must not steal the sole slot on Epoch 2 while live Arm is unacknowledged"
    );
    assert!(term_partial);

    // Live Arm wins Epoch 2 (via monitor_recovery or explicit LiveOnly) and gets Cancel.
    let (live_restored2, live_partial2) = tokio::time::timeout(
        Duration::from_secs(20),
        client.restore_report_job_pass_liveness(
            Arc::clone(&report),
            0,
            0,
            None,
            crate::broker::enforcer::RestoreLiveness::LiveOnly,
        ),
    )
    .await
    .expect("Epoch 2 LiveOnly restore timed out");
    assert_eq!(live_restored2, 1);
    assert!(!live_partial2);
    assert!(
        wait_for_cancel_without_business_retry(&client, &live_arm, &live_hash, command).await,
        "live Arm must reclaim slot 1 and receive Cancel in Epoch 2"
    );
    assert_eq!(
        client.query_stop(&term_arm, &term_hash).await.err(),
        Some(EnforcerError::Conflict),
        "terminal Arm must not occupy Epoch 2's sole slot ahead of live Arm"
    );

    drop(client);
    let expires = std::time::Instant::now() + Duration::from_secs(5);
    while !client_owners.is_extinct() && std::time::Instant::now() < expires {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client_owners.is_extinct());
    native.close_child_observed().await;
    drop(report);
    temporary.observed();
    drop(root);
    role_temp.observed();
    native.complete();
}

#[tokio::test(flavor = "current_thread")]
async fn d7_multi_profile_restore_stops_prioritizes_profile_b_live_ahead_of_profile_a_terminal() {
    assert!(
        EnforcerStopClient::take_created_clients_for_test().is_extinct(),
        "D7 multi-profile test thread already has an unrelated live STOP client"
    );
    let mut native = NativeGuard17::new(7);
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let base = temp.path().canonicalize().unwrap();
    for name in [
        "root",
        "root/journals",
        "root/journals/profile_a",
        "root/journals/profile_b",
        "config-a",
        "config-b",
        "sources",
        "exports",
    ] {
        fs::create_dir(base.join(name)).unwrap();
        fs::set_permissions(base.join(name), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let installation = Uuid::from_u128(0x44444444444444448444444444444444);
    let gateway = "http://127.0.0.1:8787";
    let store_a = Store::open(&base.join("audit-a.sqlite"), Redactor::new(vec![]), 1000).unwrap();
    store_a
        .migrate_control_v3(&base.join("migration-a.sqlite"))
        .unwrap();
    let ns_a = Uuid::parse_str(
        store_a
            .supervision_state()
            .unwrap()
            .control_namespace_uuid
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    let store_b = Store::open(&base.join("audit-b.sqlite"), Redactor::new(vec![]), 1000).unwrap();
    store_b
        .migrate_control_v3(&base.join("migration-b.sqlite"))
        .unwrap();
    let ns_b = Uuid::parse_str(
        store_b
            .supervision_state()
            .unwrap()
            .control_namespace_uuid
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    let scope_a =
        JournalScopeV1::new(installation, "tenant-profile-a", gateway, ns_a, "profile_a").unwrap();
    let scope_b =
        JournalScopeV1::new(installation, "tenant-profile-b", gateway, ns_b, "profile_b").unwrap();

    let manual_path = base.join("manual-multi-profile.env");
    fs::write(&manual_path, b"FIXTURE_KEY=synthetic-multi-profile-123\n").unwrap();
    fs::set_permissions(&manual_path, fs::Permissions::from_mode(0o600)).unwrap();

    let make_plan = |op: Uuid| {
        let session = Uuid::new_v4();
        let mut p = plan(op);
        p["session"] = json!(session);
        p["options"]["gateway"] = json!(gateway);
        p["options"]["secret_env_file"] = json!(&manual_path);
        p["options"]["profile"] = json!("observe");
        p["options"]["network"] = json!("bridge");
        p["request"]["profile"] = json!("observe");
        p["request"]["request_id"] = json!(Uuid::new_v4().to_string());
        p["request"]["sandbox_id"] = json!(session.to_string());
        p["request"]["agent_id"] = json!(format!("generic-{session}"));
        p["request"]["session_id"] = json!(session.to_string());
        p["request"]["correlation_id"] = json!(Uuid::new_v4().to_string());
        p["request"]["trace_id"] = json!(Uuid::new_v4().to_string());
        p
    };

    // Profile A: 0 live jobs, 1 unretired ObservedTerminal Arm.
    let term_op = Uuid::from_u128(0x00000000000040008000000000000010);
    {
        let journal_a = Journal::open(
            &Directory::open_existing(&base.join("root/journals/profile_a")).unwrap(),
            scope_a.clone(),
            &FsExclusions::new(),
            JournalLimitsV1::default(),
            ControlSecrets::new(Vec::new()).unwrap(),
        )
        .unwrap();
        let p = make_plan(term_op);
        let intent = ExecutionIntentV1::from_plan_bytes(&serde_json::to_vec(&p).unwrap()).unwrap();
        let source = PrivateFile::open(&manual_path, 64 * 1024).unwrap();
        let ReserveResult::New(ticket) = journal_a
            .reserve(term_op, br#"{"profile_a_terminal":true}"#)
            .unwrap()
        else {
            panic!("fresh profile A reservation required");
        };
        let accepted = journal_a
            .accept(
                ticket,
                &intent,
                BindingInputs::Manual { source: &source },
                &CheckpointPayloadV1::initial(&intent).unwrap(),
            )
            .unwrap();
        prepare_manual_arm_mode(
            &journal_a,
            &store_a,
            &intent,
            p,
            accepted.head(),
            accepted.binding_manifest(),
            1,
            true,
        );
    }

    // Profile B: 2 completed jobs plus 1 LIVE Arm with durable Cancel.
    let live_op = Uuid::from_u128(0x00000000000040008000000000000020);
    let live_cancel = Uuid::new_v4();
    {
        let journal_b = Journal::open(
            &Directory::open_existing(&base.join("root/journals/profile_b")).unwrap(),
            scope_b.clone(),
            &FsExclusions::new(),
            JournalLimitsV1::default(),
            ControlSecrets::new(Vec::new()).unwrap(),
        )
        .unwrap();
        for extra_op in [
            Uuid::from_u128(0x00000000000040008000000000000011),
            Uuid::from_u128(0x00000000000040008000000000000012),
        ] {
            let p = make_plan(extra_op);
            let intent =
                ExecutionIntentV1::from_plan_bytes(&serde_json::to_vec(&p).unwrap()).unwrap();
            let source = PrivateFile::open(&manual_path, 64 * 1024).unwrap();
            let ReserveResult::New(ticket) = journal_b
                .reserve(extra_op, br#"{"profile_b_completed":true}"#)
                .unwrap()
            else {
                panic!("fresh profile B completed reservation required");
            };
            let accepted = journal_b
                .accept(
                    ticket,
                    &intent,
                    BindingInputs::Manual { source: &source },
                    &CheckpointPayloadV1::initial(&intent).unwrap(),
                )
                .unwrap();
            prepare_manual_arm_mode(
                &journal_b,
                &store_b,
                &intent,
                p,
                accepted.head(),
                accepted.binding_manifest(),
                1,
                true,
            );
        }
        let p = make_plan(live_op);
        let intent = ExecutionIntentV1::from_plan_bytes(&serde_json::to_vec(&p).unwrap()).unwrap();
        let source = PrivateFile::open(&manual_path, 64 * 1024).unwrap();
        let ReserveResult::New(ticket) = journal_b
            .reserve(live_op, br#"{"profile_b_live":true}"#)
            .unwrap()
        else {
            panic!("fresh profile B live reservation required");
        };
        let accepted = journal_b
            .accept(
                ticket,
                &intent,
                BindingInputs::Manual { source: &source },
                &CheckpointPayloadV1::initial(&intent).unwrap(),
            )
            .unwrap();
        prepare_manual_arm_mode(
            &journal_b,
            &store_b,
            &intent,
            p,
            accepted.head(),
            accepted.binding_manifest(),
            1,
            false,
        );
        let stops_b = crate::broker::journal::recovery::StopJournal::from_full(&journal_b);
        let projection = stops_b.append_cancel(live_op, live_cancel).unwrap();
        assert_eq!(projection.stops().len(), 1);
        assert!(!projection.stops()[0].observed_terminal());
    }

    // Read expected arm identities once and release both journal leases before
    // invoking production Service::restore_stops().
    let root_dir = Directory::open_existing(&base.join("root")).unwrap();
    let empty_material = Arc::new(Material {
        literals: Vec::new(),
        files: Vec::new(),
        parents: Vec::new(),
        exclusions: FsExclusions::new(),
        complete: true,
    });
    let (term_arm, term_hash) = {
        let (report_a, incomplete_a) = super::super::super::recover_existing_profile(
            &root_dir,
            scope_a.clone(),
            &empty_material,
        )
        .unwrap();
        assert!(!incomplete_a);
        let report_a = report_a.unwrap();
        let target = &report_a.jobs()[0].stops()[0];
        assert!(target.observed_terminal());
        let (_, hash) = recovery_registration(report_a.scope(), target);
        (target.arm().operation_id.clone(), hash)
    };
    let (live_arm, live_hash) = {
        let (report_b, incomplete_b) = super::super::super::recover_existing_profile(
            &root_dir,
            scope_b.clone(),
            &empty_material,
        )
        .unwrap();
        assert!(!incomplete_b);
        let report_b = report_b.unwrap();
        let live_job = report_b
            .jobs()
            .iter()
            .find(|job| job.operation_id() == live_op)
            .expect("profile B live job");
        let target = &live_job.stops()[0];
        assert!(!target.observed_terminal());
        let (_, hash) = recovery_registration(report_b.scope(), target);
        (target.arm().operation_id.clone(), hash)
    };

    // Configure strict 1-slot capacity with 0 recovery stop owners so Profile A
    // and Profile B contend for a single enforcer slot.
    let config_path = base.join("multi-profile-registry.json");
    fs::write(
        &config_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "installation_id": installation,
            "root": base.join("root"),
            "max_enforcer_slots": 1,
            "max_recovery_stop_owners": 0,
            "profiles": [
                {
                    "id": "profile_a",
                    "gateway": gateway,
                    "tenant_id": "tenant-profile-a",
                    "control_namespace_uuid": ns_a,
                    "config_dir": base.join("config-a"),
                    "runner_token_file": base.join("config-a/never-read.token"),
                    "runtime": "docker",
                    "runtime_program": "/usr/bin/false",
                    "runtime_endpoint": "unix:///never-used",
                    "image": "never-used:test",
                    "policy_profile": "observe",
                    "network": "bridge",
                    "allow_rootful_runtime": false,
                    "max_timeout_seconds": 30,
                    "allow_capture_output": false,
                    "managed_clients": false,
                    "source_roots": [base.join("sources")],
                    "export_roots": [base.join("exports")]
                },
                {
                    "id": "profile_b",
                    "gateway": gateway,
                    "tenant_id": "tenant-profile-b",
                    "control_namespace_uuid": ns_b,
                    "config_dir": base.join("config-b"),
                    "runner_token_file": base.join("config-b/never-read.token"),
                    "runtime": "docker",
                    "runtime_program": "/usr/bin/false",
                    "runtime_endpoint": "unix:///never-used",
                    "image": "never-used:test",
                    "policy_profile": "observe",
                    "network": "bridge",
                    "allow_rootful_runtime": false,
                    "max_timeout_seconds": 30,
                    "allow_capture_output": false,
                    "managed_clients": false,
                    "source_roots": [base.join("sources")],
                    "export_roots": [base.join("exports")]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
    let registry = Arc::new(Registry::load(&config_path).unwrap());
    assert_eq!(registry.data.max_recovery_stop_owners, 0);

    let (role_tmp, role_root) = recovery_role_fixture();
    let role_temp = RetainedTemp17(Some(role_tmp));
    native.work().journal_path = Some(base.clone());
    native.spawn_child(&role_root, 1, 0);
    native.observe_endpoint(&role_root).await;
    let client = client17(&role_root, 1, 0).await;
    let client_owners = EnforcerStopClient::take_created_clients_for_test();

    let jobs_a = Arc::new(ProfileJobs::new());
    let jobs_b = Arc::new(ProfileJobs::new());
    let recovery_service = Service {
        full_owners: FullOwners::new(1).unwrap(),
        cold_owners: retained_audit::ColdOwners::new(1).unwrap(),
        registry,
        root: root_dir,
        material: empty_material,
        profiles: BTreeMap::from([
            ("profile_a".to_owned(), Arc::clone(&jobs_a)),
            ("profile_b".to_owned(), Arc::clone(&jobs_b)),
        ]),
        enforcer: None,
        stop_enforcer: Some(client.clone()),
        blocking: Arc::new(Semaphore::new(4)),
        preparation: Arc::new(Semaphore::new(2)),
        execution: Arc::new(Semaphore::new(1)),
        stopping: Arc::new(AtomicBool::new(false)),
        fenced: Arc::new(AtomicBool::new(false)),
    };
    tokio::time::timeout(Duration::from_secs(20), recovery_service.restore_stops())
        .await
        .expect("multi-profile Service::restore_stops timed out");

    let delivered =
        wait_for_cancel_without_business_retry(&client, &live_arm, &live_hash, live_cancel).await;
    let live_slot = client.query_stop(&live_arm, &live_hash).await.expect(
        "Profile B live Arm must win the sole enforcer slot ahead of Profile A terminal Arm",
    );
    assert!(
        delivered && live_slot.cancel_command_id() == Some(live_cancel),
        "Profile B live Arm must receive durable Cancel without starvation by Profile A"
    );
    assert_eq!(
        client.query_stop(&term_arm, &term_hash).await.err(),
        Some(EnforcerError::Conflict),
        "Profile A ObservedTerminal Arm must not occupy the sole slot ahead of Profile B live Arm"
    );
    assert!(jobs_a.writer.get().is_some());
    assert!(jobs_b.writer.get().is_some());

    let status = client.status().await.unwrap();
    assert_eq!(status.slot_count(), 1);
    drop(recovery_service);
    drop(jobs_a);
    drop(jobs_b);
    drop(client);
    let expires = std::time::Instant::now() + Duration::from_secs(5);
    while !client_owners.is_extinct() && std::time::Instant::now() < expires {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client_owners.is_extinct());
    native.close_child_observed().await;
    drop(role_root);
    role_temp.observed();
    drop(temp);
    native.complete();
}
