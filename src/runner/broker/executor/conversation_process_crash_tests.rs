//! The parent keeps the control ledger, peer and byte counter alive. Only the
//! subprocess owns the original journal lease and makes production write calls.
use super::*;
use crate::broker::local_ipc::{read_frame, write_frame};
use anyhow::{Context, ensure};
use std::{
    io,
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::PathBuf,
    pin::Pin,
    process::Stdio,
    task::{Context as TaskContext, Poll, ready},
};
use tokio::{
    io::AsyncWrite,
    net::{UnixListener, UnixStream, unix::OwnedWriteHalf},
    process::Command,
    task::JoinSet,
};

const CHILD: &str =
    "runner::broker::executor::conversation::tests::process_crash::crash_owner_subprocess";
const ROOT_ENV: &str = "AIGUARD_TEST_CONVERSATION_CRASH_DIRECTORY";
const CAP: u32 = 65_536;
const RPC: u64 = 11;
const PREFIX: usize = 8;
const WAIT: Duration = Duration::from_secs(30);

/// Forward the real client's bounded exchange to the fixture that stays in the
/// parent. The existing Transport is the only implementation of control state.
struct Bridge(PathBuf);
type Call = (String, String, Vec<u8>, (u64, u64, u64));
impl OwnedExecutionTransport for Bridge {
    fn send<'a>(
        &'a self,
        method: reqwest::Method,
        path: &'a str,
        body: Option<Vec<u8>>,
        bounds: (u64, u64, u64),
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>)>> {
        Box::pin(async move {
            let mut socket = UnixStream::connect(&self.0).await?;
            let call: Call = (
                method.to_string(),
                path.to_owned(),
                body.context("missing conversation request")?,
                bounds,
            );
            write_frame(&mut socket, &call, CAP, WAIT).await?;
            Ok(read_frame(&mut socket, CAP, WAIT).await?)
        })
    }
}

/// Force backpressure at one known byte offset; the permitted prefix is
/// written by the actual Unix socket and counted independently by the parent.
struct Input {
    real: OwnedWriteHalf,
    remaining: usize,
}
impl AsyncWrite for Input {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.remaining == 0 {
            return Poll::Pending;
        }
        let allowed = bytes.len().min(self.remaining);
        let count = ready!(Pin::new(&mut self.real).poll_write(cx, &bytes[..allowed]))?;
        self.remaining -= count;
        Poll::Ready(Ok(count))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.real).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.real).poll_shutdown(cx)
    }
}

/// Only the parent may select this explicitly scoped subprocess entry.
#[tokio::test]
#[ignore = "subprocess of the SIGKILL boundary test"]
async fn crash_owner_subprocess() -> Result<()> {
    let directory = PathBuf::from(std::env::var_os(ROOT_ENV).context("missing parent scope")?);
    let (record, queued, partial): (Record, ConversationReceiptV2, bool) =
        serde_json::from_slice(&std::fs::read(directory.join("case.json"))?)?;
    let root = Directory::open_or_create(&directory.join("control"))?;
    let owner = owner_with_transport(
        record.destination.clone(),
        root,
        Arc::new(Bridge(directory.join("r"))),
    );
    let mut journal = Journal::acquire(owner.root.clone(), record, true)
        .await?
        .context("fresh journal unavailable")?;
    let (response, real) = UnixStream::connect(directory.join("w")).await?.into_split();
    let mut pipes = ConversationPipes::new(
        Input {
            real,
            remaining: if partial { PREFIX } else { usize::MAX },
        },
        response,
    );
    let (_live, stop) = watch::channel(false);
    let fence = WriteFence {
        cancel: owner.cancel.clone(),
        generation: 0,
        stop,
    };
    // A natural return, even after an error, fails the parent's signal oracle.
    owner
        .drive_turn(
            &mut journal,
            &mut pipes,
            &fence,
            queued,
            RPC,
            Instant::now() + WAIT,
        )
        .await?;
    anyhow::bail!("parent did not interrupt the retained owner")
}

async fn control_until_cut(
    listener: UnixListener,
    central: Arc<Transport>,
    at: Boundary,
) -> Result<UnixStream> {
    loop {
        let (mut socket, _) = listener.accept().await?;
        let (method, path, body, bounds): Call = read_frame(&mut socket, CAP, WAIT).await?;
        if (at == Boundary::BeforeReserve && path.ends_with("conversation-reserve"))
            || (at == Boundary::BeforeWrite && path.ends_with("conversation-state"))
        {
            return Ok(socket);
        }
        let ack = at == Boundary::AfterAck
            && path.ends_with("conversation-observe")
            && matches!(
                serde_json::from_slice::<ConversationObserveV2>(&body)?.observation,
                ConversationObservationV2::Acknowledged { .. }
            );
        let result = central
            .send(
                reqwest::Method::from_bytes(method.as_bytes())?,
                &path,
                Some(body),
                bounds,
            )
            .await?;
        if ack {
            return Ok(socket);
        }
        write_frame(&mut socket, &result, CAP, WAIT).await?;
    }
}

async fn exercise(at: Boundary) -> Result<()> {
    let f = Fixture::new(Cut::Complete);
    let directory = f._dir.path().canonicalize()?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let control = UnixListener::bind(directory.join("r"))?;
    let worker = UnixListener::bind(directory.join("w"))?;
    let queued = f.central.0.lock().unwrap().receipt(Uuid::new_v4());
    std::fs::write(
        directory.join("case.json"),
        serde_json::to_vec(&(&f.record, queued, at == Boundary::Partial))?,
    )?;
    let mut process = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", CHILD, "--test-threads=1"])
        .env_clear()
        .env("TMPDIR", &directory)
        .env(ROOT_ENV, &directory)
        .current_dir(&directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut service = JoinSet::new();
    service.spawn(control_until_cut(control, f.central.clone(), at));
    let (socket, _) = timeout(WAIT, worker.accept()).await??;
    let (read, mut respond) = socket.into_split();
    let mut read = BufReader::new(read);
    let mut bytes = Vec::new();
    let turn = Uuid::new_v4();
    let peer = async {
        if at == Boundary::Partial {
            bytes.resize(PREFIX, 0);
            read.read_exact(&mut bytes).await?;
            return Ok::<(), anyhow::Error>(());
        }
        if at == Boundary::AfterAck {
            (&mut read)
                .take(u64::from(CAP) + 1)
                .read_until(b'\n', &mut bytes)
                .await?;
            let (message, intent) = {
                let ledger = f.central.0.lock().unwrap();
                (
                    ledger.message,
                    ledger.intent.context("peer frame arrived before intent")?,
                )
            };
            ensure!(
                bytes == peer::turn(message, intent, RPC, SAMPLE)?.as_bytes(),
                "peer received a divergent turn"
            );
            respond
                .write_all(format!("ACK {message} {intent} {RPC} {turn}\n").as_bytes())
                .await?;
        }
        std::future::pending().await
    };
    // Preserve the withheld socket until the process is reaped. The owner
    // must die at the established boundary, without encountering a prior EOF.
    let boundary = timeout(WAIT, async {
        tokio::select! {
            response = service.join_next() => {
                let held = response.context("control stopped")???;
                ensure!(at != Boundary::Partial, "control stopped before the byte witness");
                Ok::<_, anyhow::Error>(Some(held))
            }
            result = peer => {
                result?;
                ensure!(at == Boundary::Partial, "unexpected peer boundary");
                Ok(None)
            }
        }
    })
    .await;
    if matches!(&boundary, Ok(Ok(_))) {
        ensure!(
            f.journal(false).await.is_none(),
            "live child lost its exclusive journal"
        );
    }
    process.start_kill()?;
    let status = timeout(WAIT, process.wait()).await??;
    ensure!(
        status.signal() == Some(libc::SIGKILL),
        "child did not exit from the requested SIGKILL"
    );
    drop(boundary??);
    drop(service);
    // EOF on the independently held peer is the final byte count.
    timeout(WAIT, read.take(u64::from(CAP) + 1).read_to_end(&mut bytes)).await??;
    check_recovery(&f, at, &bytes, turn).await?;
    let central = f.central.0.lock().unwrap();
    // Closed counters from the surviving parent are safe to capture as proof.
    println!(
        "conversation_process_witness {}",
        serde_json::json!({
            "boundary": format!("{at:?}"),
            "signal": status.signal(),
            "bytes_read_before_eof": bytes.len(),
            "complete_frames": bytes.iter().filter(|byte| **byte == b'\n').count(),
            "reservations": central.reserves,
            "distinct_observations": central.observations.len(),
        })
    );
    Ok(())
}

async fn check_recovery(f: &Fixture, at: Boundary, bytes: &[u8], turn: Uuid) -> Result<()> {
    let (message, intent) = {
        let central = f.central.0.lock().unwrap();
        (central.message, central.intent)
    };
    let expected = match at {
        Boundary::BeforeReserve | Boundary::BeforeWrite => Vec::new(),
        Boundary::Partial | Boundary::AfterAck => {
            let mut frame = peer::turn(
                message,
                intent.context("missing committed intent")?,
                RPC,
                SAMPLE,
            )?
            .into_bytes();
            if at == Boundary::Partial {
                frame.truncate(PREFIX);
            }
            frame
        }
    };
    ensure!(
        bytes == expected,
        "unexpected bytes on original worker channel"
    );
    let mut reopened = f
        .journal(false)
        .await
        .context("dead child still owns the journal")?;
    let retained = reopened
        .record
        .reservation
        .as_ref()
        .context("missing local reservation")?;
    ensure!(
        retained.message == message
            && retained.writing == (at != Boundary::BeforeReserve)
            && intent.is_none_or(|id| id == retained.intent),
        "wrong durable pre-write boundary"
    );
    f.owner.finish_lost_channel(&mut reopened).await?;
    drop(reopened);
    ensure!(f.journal(false).await.is_none(), "unclean second recovery");
    let central = f.central.0.lock().unwrap();
    ensure!(
        central.reserves == usize::from(at != Boundary::BeforeReserve)
            && central.closed == Some(ConversationCloseReasonV2::ChannelLost),
        "recovery changed emission authority"
    );
    let facts = match at {
        Boundary::BeforeReserve => Vec::new(),
        Boundary::BeforeWrite | Boundary::Partial => {
            vec![ConversationObservationV2::DeliveryUncertain]
        }
        Boundary::AfterAck => vec![
            ConversationObservationV2::FrameWritten {
                rpc_id: RPC,
                frame_hash: hex::encode(Sha256::digest(bytes)),
            },
            ConversationObservationV2::Acknowledged {
                rpc_id: RPC,
                turn_id: turn.to_string(),
            },
        ],
    };
    ensure!(
        central
            .observations
            .iter()
            .map(|o| &o.observation)
            .eq(&facts),
        "recovery did not preserve the exact peer observations"
    );
    Ok(())
}

#[tokio::test]
async fn sigkill_releases_the_original_journal_at_four_observed_boundaries() -> Result<()> {
    for at in [
        Boundary::BeforeReserve,
        Boundary::BeforeWrite,
        Boundary::Partial,
        Boundary::AfterAck,
    ] {
        exercise(at)
            .await
            .with_context(|| format!("owned conversation interruption at {at:?}"))?;
    }
    Ok(())
}
