//! One synthetic job uses the real service, journal, Store and both Unix
//! transports. The runtime executable and terminal sample belong to the fixture.
use super::{cancel_retry_tests::cold_audit_tests, owned_ipc_peer::OwnedIpcPeer, *};
use crate::{
    broker::{discovery::load_endpoint, enforcer::retirement::test_support::ProspectiveFixture},
    control::{QuotaPolicyV1, WorkerStateV1},
    runner::broker::ColdRecoverySeed,
};
use anyhow::Context;
use futures_util::FutureExt;
use std::{io::Read, os::unix::net::UnixStream as StdStream, panic::AssertUnwindSafe, sync::Mutex};
use tokio::io::AsyncReadExt;

fn already_written_stop_ack(mut socket: StdStream) -> Result<ReplyEnvelopeV1> {
    // Tokio's socket remains nonblocking after into_std. A partial write
    // fails immediately on this exact query, without waiting for the service.
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix)?;
    let size = u32::from_be_bytes(prefix) as usize;
    ensure!((1..=2048).contains(&size));
    let mut body = vec![0; size];
    socket.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

static DIAGNOSTIC: Mutex<Option<(Uuid, StdStream)>> = Mutex::new(None);

struct Capture(Uuid);

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = take_diagnostic_output(self.0);
    }
}

fn capture_diagnostic(operation: Uuid) -> Result<(UnixStream, Capture)> {
    let (reader, writer) = StdStream::pair()?;
    reader.set_nonblocking(true)?;
    let reader = UnixStream::from_std(reader)?;
    let mut slot = DIAGNOSTIC.lock().unwrap();
    ensure!(slot.is_none());
    *slot = Some((operation, writer));
    Ok((reader, Capture(operation)))
}

pub(super) fn take_diagnostic_output(operation: Uuid) -> Option<StdStream> {
    let mut slot = DIAGNOSTIC.lock().unwrap();
    if slot.as_ref()?.0 != operation {
        return None;
    }
    slot.take().map(|(_, writer)| writer)
}

async fn acknowledged_on_first_query(
    peer: &OwnedIpcPeer,
    original: &ProspectiveFixture,
    scope: &JournalScopeV1,
    fixture_runner: &str,
    operation: Uuid,
    command: Uuid,
) -> Result<(u64, String, String)> {
    let role = Directory::open_existing(&peer.root)?
        .persistent_child("broker", false)?
        .context("missing leased service")?;
    let endpoint = load_endpoint(&role)?.context("missing service endpoint")?;
    let endpoints = role
        .persistent_child("endpoints", false)?
        .context("missing endpoint directory")?;
    let socket = endpoint.connect_checked(&endpoints).await?.into_std()?;
    let mut request = UnixStream::from_std(socket.try_clone()?)?;
    let (send, receive) = oneshot::channel();
    original.on_missing_worker_sample(operation, move || {
        // Read the complete, already queued ACK inside the first authenticated
        // query, while the original guardian still lacks a current sample.
        let _ = send.send(already_written_stop_ack(socket));
    })?;
    let envelope = EnvelopeV1 {
        version: 1,
        profile_id: scope.profile_id().to_owned(),
        credential: fixture_runner.into(),
        request: BrokerCommandV1::Cancel {
            operation_id: operation,
            command_id: command,
        },
    };
    write_frame(&mut request, &envelope, FRAME_BYTES, WRITE_TIMEOUT).await?;
    let ack = tokio::time::timeout(Duration::from_secs(60), receive).await???;
    let BrokerReplyV1::CommandAcknowledged {
        operation_id,
        command_id,
        revision,
        checkpoint_hash,
        input_hash,
    } = ack.reply
    else {
        anyhow::bail!("missing written STOP acknowledgement");
    };
    ensure!(ack.version == 1 && operation_id == operation && command_id == command);
    Ok((revision, checkpoint_hash, input_hash))
}

async fn read_diagnostic(
    owners: &FullOwners,
    operation: Uuid,
    revision: u64,
    output: UnixStream,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let mut bytes = Vec::new();
    tokio::time::timeout_at(deadline, output.take(257).read_to_end(&mut bytes)).await??;
    ensure!(bytes.len() <= 256 && bytes.last() == Some(&b'\n'));
    let expected = json!({
        "version": 1, "component": "broker", "event": "worker_terminal_observed",
        "source": "full3_guardian", "operation_id": operation,
        "source_head_revision": revision, "native_start": "unknown",
    });
    ensure!(serde_json::from_slice::<Value>(&bytes)? == expected);
    // The output writer can close before the observation task returns. Reap
    // its actual completed handle before admitting a second STOP observation.
    tokio::time::timeout_at(deadline, async {
        loop {
            match owners.observations.try_reserve() {
                Ok(slot) => {
                    drop(slot);
                    return Ok(());
                }
                Err(retained_audit::OwnerError::Busy) => tokio::task::yield_now().await,
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full3_stop_ack_precedes_original_guardian_query_and_diagnostic() -> Result<()> {
    let (seed, original) = ColdRecoverySeed::running_with_original_full3_for_stop3().await;
    let operation = seed.operation_id;
    let command = seed.cancel_id;
    let store = seed.store();
    let policy = QuotaPolicyV1::default();
    let calls = seed.root().join("calls");
    let verified = AssertUnwindSafe(async {
        let worker = store
            .worker(&seed.worker_id)?
            .context("missing Running Worker")?;
        let quota = store.worker_quota(&policy)?;
        let usage = store.worker_usage()?;
        let audit_head = store.head()?;
        let before = std::fs::read_to_string(&calls)?;
        ensure!(worker.state == WorkerStateV1::Running && worker.quota_held);
        ensure!(quota.held_workers == 1 && usage.is_empty());
        ensure!(before.lines().any(|call| call.starts_with("inspect ")));
        ensure!(before.lines().all(|call| {
            call == "info" || call == "image inspect" || call.starts_with("inspect ")
        }));
        let started = chrono::DateTime::parse_from_rfc3339(
            worker
                .observed_started_at
                .as_deref()
                .context("missing Running start time")?,
        )?;
        let (epoch, deadline) = original.worker_anchor(operation)?;
        let (service, jobs) = cold_audit_tests::service_with_stop_client(
            seed.root(),
            seed.config(),
            &seed.journal_root,
            seed.scope(),
            original.stop_client().await?,
        );
        let mut owned_peer = None;
        let checked = AssertUnwindSafe(async {
            let serving = Arc::clone(&service);
            let peer = owned_peer.insert(
                OwnedIpcPeer::start(move |stream| {
                    let serving = Arc::clone(&serving);
                    async move {
                        Box::pin(serving.connection(stream)).await;
                        Ok(())
                    }
                })
                .await?,
            );
            let writer = jobs.writer.get().context("missing STOP capability")?;
            ensure!(writer.is_stop_only() && writer.full().is_none());
            let (output, capture) = capture_diagnostic(operation)?;
            let (revision, hash, input) = acknowledged_on_first_query(
                peer,
                &original,
                seed.scope(),
                seed.fixture_runner(),
                operation,
                command,
            )
            .await?;
            original.supply_worker_sample(operation, command, started)?;
            read_diagnostic(&service.full_owners, operation, revision, output).await?;
            drop(capture);
            let source = writer
                .stops()
                .cancel_stop_projection(operation, command)
                .await?
                .context("missing confirmed STOP")?;
            let receipt = source.receipt();
            ensure!(receipt.head().revision() == revision && receipt.head().hash() == hash);
            ensure!(receipt.input_hash() == input && receipt.command_id() == command);
            let arms = source.stops();
            ensure!(
                arms.len() == 3
                    && arms.iter().all(|target| {
                        target
                            .full3_registration_binding()
                            .is_some_and(|binding| binding.original_epoch() == epoch)
                    })
            );
            let worker_arm = arms
                .iter()
                .find(|target| {
                    matches!(&target.arm().subject, crate::control::ArmSubjectV1::Worker)
                })
                .context("missing Worker Arm")?;
            ensure!(worker_arm.arm().deadline_ns_decimal == deadline);
            drop(source);

            // The next real STOP invalidates the previous sample. Close the
            // service with its new observation owner waiting for this guardian.
            let (next_revision, _, _) = acknowledged_on_first_query(
                peer,
                &original,
                seed.scope(),
                seed.fixture_runner(),
                operation,
                Uuid::new_v4(),
            )
            .await?;
            ensure!(next_revision > revision);
            ensure!(matches!(
                service.full_owners.observations.try_reserve(),
                Err(retained_audit::OwnerError::Busy)
            ));
            Ok::<_, anyhow::Error>(())
        })
        .catch_unwind()
        .await;
        let disconnected = match owned_peer {
            Some(peer) => peer.finish().await,
            None => Ok(()),
        };
        let (presence, _) = watch::channel(false);
        let shutdown = tokio::time::timeout(
            Duration::from_secs(15),
            service.shutdown(
                tokio::spawn(std::future::pending()),
                &presence,
                &mut JoinSet::new(),
                &mut JoinSet::new(),
            ),
        )
        .await;
        let closed = matches!(
            service.full_owners.observations.try_reserve(),
            Err(retained_audit::OwnerError::Closed)
        );
        drop(jobs);
        drop(service);
        let mut checked = checked.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        let shutdown = shutdown
            .context("service shutdown exceeded 15 seconds")
            .and_then(|result| result);
        for outcome in [disconnected, shutdown] {
            if let Err(close_error) = outcome {
                checked = Err(match checked {
                    Ok(()) => close_error,
                    Err(check_error) => {
                        check_error.context(format!("fixture cleanup also failed: {close_error:#}"))
                    }
                });
            }
        }
        checked?;
        ensure!(closed && original.worker_anchor(operation)? == (epoch, deadline));
        seed.check_journal_handoff().await;
        Ok::<_, anyhow::Error>((worker, quota, usage, audit_head, before))
    })
    .catch_unwind()
    .await;
    original.finish().await;
    let (worker, quota, usage, audit_head, before) =
        verified.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    ensure!(
        canonical(&store.worker(&seed.worker_id)?.context("missing Worker")?)?
            == canonical(&worker)?
    );
    ensure!(canonical(&store.worker_quota(&policy)?)? == canonical(&quota)?);
    ensure!(store.worker_usage()? == usage);
    ensure!(store.head()? == audit_head);
    ensure!(std::fs::read_to_string(calls)? == before);
    Ok(())
}

#[test]
fn validate_worker_terminal_observation_rejects_mismatched_and_non_terminal_observations() {
    use crate::{
        control::{
            DecisionPhaseV1, DecisionReceiptV1, LaunchSpecV1, NetworkV1, RestartPolicyV1,
            RuntimeInspectionV1, RuntimeKindV1, RuntimeObservationV1, RuntimeStatusV1,
            SecurityPresetV1, WorkerAttemptV1, WorkerV1,
        },
        model::CommandSpec,
        runtime::{
            ContainerObservation, CpuQuota, ObservedAllocation, ProcessObservation, RuntimeKind,
        },
    };

    let operation_id = Uuid::new_v4().to_string();
    let container_id = "a".repeat(64);
    let image_id = format!("sha256:{}", "b".repeat(64));
    let config_fp = "c".repeat(64);
    let started_at = chrono::DateTime::parse_from_rfc3339("2026-11-30T01:00:00Z").unwrap();
    let finished_at = started_at + chrono::Duration::seconds(2);
    let observed_at = (finished_at + chrono::Duration::seconds(1)).with_timezone(&chrono::Utc);

    let inspection = RuntimeInspectionV1 {
        authority_id: Uuid::new_v4().to_string(),
        runtime_kind: RuntimeKindV1::Docker,
        container_id: container_id.clone(),
        stable_name: "aiguard-w-test".into(),
        volume_name: "aiguard-v-test".into(),
        image_id: image_id.clone(),
        spec_hash: "d".repeat(64),
        cpu_millis: 1000,
        memory_bytes: 512 * 1024 * 1024,
        pids_limit: 128,
        network: NetworkV1::None,
        security_preset: SecurityPresetV1::FixedSandboxV2,
        restart_policy: RestartPolicyV1::No,
    };
    let worker = WorkerV1 {
        worker_id: Uuid::new_v4().to_string(),
        admission_operation_id: operation_id.clone(),
        request_id: Uuid::new_v4().to_string(),
        receipt: DecisionReceiptV1 {
            version: 1,
            request_id: Uuid::new_v4().to_string(),
            request_hash: "e".repeat(64),
            phase: DecisionPhaseV1::Initial,
            audit_seq: 1,
            audit_hash: "f".repeat(64),
        },
        launch: LaunchSpecV1 {
            conversation: None,
            version: 1,
            session_id: Uuid::new_v4().to_string(),
            command: CommandSpec {
                argv: vec!["echo".into(), "ok".into()],
                cwd: "/workspace".into(),
            },
            profile: "default".into(),
            runtime_kind: RuntimeKindV1::Docker,
            authority_id: inspection.authority_id.clone(),
            image_ref: "example/test@sha256:0000".into(),
            image_id: image_id.clone(),
            network: NetworkV1::None,
            cpu_millis: 1000,
            memory_bytes: 512 * 1024 * 1024,
            pids_limit: 128,
            timeout_seconds: 60,
            security_preset: SecurityPresetV1::FixedSandboxV2,
            restart_policy: RestartPolicyV1::No,
            workspace_manifest_digest: "1".repeat(64),
            workspace_import_policy_version: 1,
            provider: "custom".into(),
            capture_output: false,
            credential_binding_id: None,
            credential_names: Vec::new(),
            provider_resolution: None,
            egress: None,
        },
        spec_hash: inspection.spec_hash.clone(),
        policy_hash: "2".repeat(64),
        state: WorkerStateV1::Running,
        quota_held: true,
        revision: 4,
        attempt: WorkerAttemptV1 {
            attempt_id: Uuid::new_v4().to_string(),
            stable_name: inspection.stable_name.clone(),
            volume_name: inspection.volume_name.clone(),
            container_id: Some(container_id.clone()),
            created_inspection: Some(inspection.clone()),
            create_operation_id: Some(Uuid::new_v4().to_string()),
            start_operation_id: Some(Uuid::new_v4().to_string()),
            start_emitter_id: Some(Uuid::new_v4().to_string()),
        },
        observed_started_at: Some(started_at.to_rfc3339()),
        allocation_inconsistent: false,
        last_observation: Some(RuntimeObservationV1 {
            inspection,
            observed_at: started_at.to_rfc3339(),
            status: RuntimeStatusV1::Running,
            running: Some(true),
            started_at: Some(started_at.to_rfc3339()),
            finished_at: None,
            exit_code: None,
            oom_killed: Some(false),
            restart_count: Some(0),
        }),
        unknown_reason: None,
        cleanup_removed: None,
        cleanup_error: None,
    };
    let created = ContainerObservation {
        id: Some(container_id.clone()),
        name: worker.attempt.stable_name.clone(),
        image_id: Some(image_id),
        restart_count: Some(0),
        process: ProcessObservation {
            status: Some("created".into()),
            running: Some(false),
            started_at: None,
            finished_at: None,
            exit_code: None,
            oom_killed: Some(false),
        },
        allocation: ObservedAllocation {
            cpu: Some(CpuQuota {
                quota: 100_000,
                period: 100_000,
            }),
            memory_bytes: Some(512 * 1024 * 1024),
            pids_limit: Some(128),
        },
        configuration_fingerprint: Some(config_fp),
        configuration_fingerprint_version: Some(1),
        observed_at: started_at.with_timezone(&chrono::Utc),
        diagnostics: Vec::new(),
    };
    let terminal = ContainerObservation {
        process: ProcessObservation {
            status: Some("exited".into()),
            running: Some(false),
            started_at: Some(started_at),
            finished_at: Some(finished_at),
            exit_code: Some(0),
            oom_killed: Some(false),
        },
        observed_at,
        ..created.clone()
    };

    // Positive controls: Docker exited and Podman stopped both pass.
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &terminal,
        ),
        Ok(())
    );
    let mut podman_stopped = terminal.clone();
    podman_stopped.process.status = Some("stopped".into());
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Podman,
            &container_id,
            &created,
            &podman_stopped,
        ),
        Ok(())
    );
    // Docker rejects Podman's "stopped" status as non-terminal.
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &podman_stopped,
        ),
        Err(BrokerErrorCodeV1::NeedsReconciliation)
    );

    // NeedsReconciliation on missing started_at/finished_at/exit_code or running=true.
    let mut missing_start = terminal.clone();
    missing_start.process.started_at = None;
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &missing_start,
        ),
        Err(BrokerErrorCodeV1::NeedsReconciliation)
    );
    let mut missing_finish = terminal.clone();
    missing_finish.process.finished_at = None;
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &missing_finish,
        ),
        Err(BrokerErrorCodeV1::NeedsReconciliation)
    );
    let mut missing_exit = terminal.clone();
    missing_exit.process.exit_code = None;
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &missing_exit,
        ),
        Err(BrokerErrorCodeV1::NeedsReconciliation)
    );
    let mut still_running = terminal.clone();
    still_running.process.status = Some("running".into());
    still_running.process.running = Some(true);
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &still_running,
        ),
        Err(BrokerErrorCodeV1::NeedsReconciliation)
    );

    // Conflict on mismatched admission_operation_id or container_id.
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &Uuid::new_v4().to_string(),
            RuntimeKind::Docker,
            &container_id,
            &created,
            &terminal,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &"9".repeat(64),
            &created,
            &terminal,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );

    // Conflict when claim_observation != claimed_start.
    let mut mismatched_claim = worker.clone();
    mismatched_claim
        .last_observation
        .as_mut()
        .unwrap()
        .started_at = Some((started_at + chrono::Duration::seconds(1)).to_rfc3339());
    assert_eq!(
        validate_worker_terminal_observation(
            &mismatched_claim,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &terminal,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );

    // Conflict when observed.process.started_at != worker.observed_started_at.
    let mut changed_start = terminal.clone();
    changed_start.process.started_at = Some(started_at + chrono::Duration::seconds(1));
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &changed_start,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );

    // Conflict on identity, configuration fingerprint, allocation, or timestamp inversions.
    let mut changed_cid = terminal.clone();
    changed_cid.id = Some("9".repeat(64));
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &changed_cid,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    let mut changed_cfg = terminal.clone();
    changed_cfg.configuration_fingerprint = Some("8".repeat(64));
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &changed_cfg,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    let mut changed_alloc = terminal.clone();
    changed_alloc.allocation.memory_bytes = Some(512 * 1024 * 1024 + 1);
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &changed_alloc,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    let mut reversed_time = terminal.clone();
    reversed_time.process.finished_at = Some(started_at - chrono::Duration::seconds(1));
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &reversed_time,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    let mut observed_before_finish = terminal.clone();
    observed_before_finish.observed_at =
        (finished_at - chrono::Duration::seconds(1)).with_timezone(&chrono::Utc);
    assert_eq!(
        validate_worker_terminal_observation(
            &worker,
            &operation_id,
            RuntimeKind::Docker,
            &container_id,
            &created,
            &observed_before_finish,
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
}

/// M80 G09-A regression: `StopRecoveryReportV1::unobserved_full3_workers()` MUST surface
/// an unretired post-StartClaim worker even when ZERO local `Cancel` commands were recorded
/// (deadline kill while broker was SIGKILLed), so `--enforcer-full3-existing` automatically
/// observes the container exit and publishes `WorkerTransitionV1::Observe` to release quota.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m80_g09a_unobserved_full3_workers_includes_deadline_worker_without_cancel() -> Result<()> {
    let (seed, _original) = ColdRecoverySeed::running_with_original_full3_for_stop3().await;
    let journal_dir = Directory::open_existing(&seed.journal_root)?;
    let report = crate::broker::journal::recovery::StopRecoveryReaderV1::open_existing(
        &journal_dir,
        seed.scope().clone(),
        &FsExclusions::new(),
        crate::broker::journal::JournalLimitsV1::default(),
        crate::broker::journal::ControlSecrets::new(Vec::new())?,
    )?
    .expect("running Full3 seed must expose existing recovery journal")
    .scan();
    assert!(
        report
            .jobs()
            .iter()
            .all(|job| job.cancel_command_ids().is_empty()),
        "seed represents SIGKILL before any cancel command"
    );
    let unobserved = report.unobserved_full3_workers();
    assert_eq!(unobserved.len(), 1);
    assert_eq!(unobserved[0].operation_id, seed.operation_id);
    assert_eq!(unobserved[0].worker.worker_id, seed.worker_id);
    assert!(unobserved[0].worker.quota_held);
    assert_eq!(
        unobserved[0].worker.attempt.container_id.as_deref(),
        Some(unobserved[0].owned.handle.id())
    );
    Ok(())
}
