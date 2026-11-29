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
