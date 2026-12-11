//! Broker side of one protocol v3 session after the attach bracket (G11, K4).
//!
//! One call drives the whole order of `session_protocol` for the session
//! mode: Handoff and archive, `imported`, `start`, `started`, the business
//! stdin and its close, the provider output, an optional broker Stop and the
//! declared `exited`. The caller has already taken the egress stream of the
//! channel (G05 owner or nothing): egress bytes never pass through here.
//!
//! Everything the worker sends is **declared**. The report keeps the
//! declared end apart from the broker's own windows and from a lost stream;
//! the observed container end is read from Kubernetes by the driver, never
//! from this report. Output bytes go to the caller's sink as they arrive and
//! only their counts are kept: no output is buffered or logged here.
use super::session_protocol::{
    ArchiveEndV3, BrokerControlV3, ExitedV3, HandoffV3, ImportedV3, RefusalV3, ResizeV3,
    SessionChannelV3, SessionEventsV3, SessionProtocolError, SessionSenderV3, StopReasonV3,
    WorkerControlV3, WorkerEventV3,
};
use std::{path::Path, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

/// Where the provider output goes. Called in arrival order; the run never
/// keeps the bytes.
pub(crate) trait SessionOutputV2 {
    fn stdout(&mut self, bytes: &[u8]);
    fn stderr(&mut self, bytes: &[u8]);
}

/// Broker windows for the declared steps before the provider runs. The
/// session deadline itself is the enforcer's armed deadline and the attach
/// relay's `session_until`, not a value of this run.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionRunWaitsV2 {
    pub(crate) import: Duration,
    pub(crate) start: Duration,
    /// After `exited`, the wait for the worker to end its stream.
    pub(crate) end: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionRunPhaseV2 {
    Handoff,
    Import,
    Start,
    Running,
}

/// How the run ended, by provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionRunEndV2 {
    /// Declared by the worker: the provider ended (`exited`).
    Exited(ExitedV3),
    /// Declared by the worker: a closed refusal before the provider ran.
    Refused(RefusalV3),
    /// The broker's own window for this phase elapsed.
    Deadline(SessionRunPhaseV2),
    /// The stream failed or ended without the expected message. `protocol`
    /// distinguishes a refused frame from an I/O end.
    Lost {
        phase: SessionRunPhaseV2,
        protocol: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionRunReportV2 {
    /// The declared import result, checked by the channel against the
    /// profile commitment.
    pub(crate) imported: Option<ImportedV3>,
    pub(crate) started: bool,
    pub(crate) stop_sent: Option<StopReasonV3>,
    pub(crate) end: SessionRunEndV2,
    /// After `exited`, the worker also ended its stream cleanly.
    pub(crate) stream_ended: bool,
    pub(crate) stdout_bytes: u64,
    pub(crate) stderr_bytes: u64,
}

struct Run<'a> {
    sender: SessionSenderV3,
    events: SessionEventsV3,
    output: &'a mut dyn SessionOutputV2,
    stop: &'a mut watch::Receiver<Option<StopReasonV3>>,
    report: SessionRunReportV2,
}

fn lost(phase: SessionRunPhaseV2, error: SessionProtocolError) -> SessionRunEndV2 {
    SessionRunEndV2::Lost {
        phase,
        protocol: matches!(
            error,
            SessionProtocolError::Protocol
                | SessionProtocolError::Mismatch
                | SessionProtocolError::FrameSize
        ),
    }
}

/// Runs one session to its end. `stdin` is the business standard input,
/// closed after it is sent (non-interactive transports only). `stop`
/// carries a broker Stop request; it is sent at most once.
pub(crate) async fn run_session(
    mut channel: SessionChannelV3,
    handoff: HandoffV3,
    archive: &[u8],
    stdin: &[u8],
    output: &mut dyn SessionOutputV2,
    stop: &mut watch::Receiver<Option<StopReasonV3>>,
    waits: SessionRunWaitsV2,
) -> SessionRunReportV2 {
    // The egress stream belongs to its owner; an untaken one is closed here
    // so that no egress byte waits on this run.
    drop(channel.take_egress());
    let (sender, events, _) = channel.split();
    let mut run = Run {
        sender,
        events,
        output,
        stop,
        report: SessionRunReportV2 {
            imported: None,
            started: false,
            stop_sent: None,
            end: SessionRunEndV2::Lost {
                phase: SessionRunPhaseV2::Handoff,
                protocol: false,
            },
            stream_ended: false,
            stdout_bytes: 0,
            stderr_bytes: 0,
        },
    };
    let end = run.drive(handoff, archive, stdin, waits).await;
    run.report.end = end;
    run.sender.close().await;
    run.report
}

/// Live interactive channels forwarded over protocol v3 while a PTY session runs.
pub(crate) struct InteractiveInputV3 {
    pub(crate) stdin: mpsc::Receiver<Vec<u8>>,
    pub(crate) resize: mpsc::Receiver<ResizeV3>,
}

/// Runs one interactive PTY session, streaming stdin chunks and terminal resize
/// events until EOF or `exited`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_session_interactive(
    mut channel: SessionChannelV3,
    handoff: HandoffV3,
    archive: &[u8],
    interactive: InteractiveInputV3,
    output: &mut dyn SessionOutputV2,
    stop: &mut watch::Receiver<Option<StopReasonV3>>,
    waits: SessionRunWaitsV2,
) -> SessionRunReportV2 {
    drop(channel.take_egress());
    let (sender, events, _) = channel.split();
    let mut run = Run {
        sender,
        events,
        output,
        stop,
        report: SessionRunReportV2 {
            imported: None,
            started: false,
            stop_sent: None,
            end: SessionRunEndV2::Lost {
                phase: SessionRunPhaseV2::Handoff,
                protocol: false,
            },
            stream_ended: false,
            stdout_bytes: 0,
            stderr_bytes: 0,
        },
    };
    let end = run
        .drive_interactive(handoff, archive, interactive, waits)
        .await;
    run.report.end = end;
    run.sender.close().await;
    run.report
}

/// Outcome of one protocol v3 workspace export Pod run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionExportReportV2 {
    pub(crate) archive_end: Option<ArchiveEndV3>,
    pub(crate) exported_files: usize,
    pub(crate) exported_bytes: u64,
    pub(crate) manifest_sha256: Option<String>,
    pub(crate) end: SessionExportEndV2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionExportEndV2 {
    Complete,
    Refused(RefusalV3),
    Deadline,
    Lost { protocol: bool },
    InvalidArchive,
    DestinationFailed,
}

/// Drives a protocol v3 ExportPod, verifies archive SHA-256 and `scan_workspace_archive`,
/// and extracts into a brand-new exclusive destination directory (never overwriting an
/// existing directory or following symlinks).
pub(crate) async fn run_export(
    mut channel: SessionChannelV3,
    destination: &Path,
    stop: &mut watch::Receiver<Option<StopReasonV3>>,
    waits: SessionRunWaitsV2,
) -> SessionExportReportV2 {
    drop(channel.take_egress());
    let (mut sender, mut events, _) = channel.split();
    let mut report = SessionExportReportV2 {
        archive_end: None,
        exported_files: 0,
        exported_bytes: 0,
        manifest_sha256: None,
        end: SessionExportEndV2::Lost { protocol: false },
    };
    if let Err(error) = sender.send_control(BrokerControlV3::Start).await {
        report.end = SessionExportEndV2::Lost {
            protocol: matches!(
                error,
                SessionProtocolError::Protocol
                    | SessionProtocolError::Mismatch
                    | SessionProtocolError::FrameSize
            ),
        };
        sender.close().await;
        return report;
    }
    let max_archive = crate::workspace::Limits::default().max_archive_bytes();
    let mut archive = Vec::new();
    let deadline = Instant::now() + waits.import;
    let mut stop_sent = false;
    let mut requester = true;
    loop {
        let listen_stop = requester && !stop_sent;
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                report.end = SessionExportEndV2::Deadline;
                sender.close().await;
                return report;
            }
            changed = stop.changed(), if listen_stop => match changed {
                Err(_) => requester = false,
                Ok(()) => {
                    if let Some(reason) = *stop.borrow_and_update() {
                        let _ = sender.send_control(BrokerControlV3::Stop(reason)).await;
                        stop_sent = true;
                    }
                }
            },
            event = events.next() => match event {
                Ok(Some(WorkerEventV3::Archive(chunk))) => {
                    if archive.len().saturating_add(chunk.len()) > max_archive {
                        report.end = SessionExportEndV2::InvalidArchive;
                        sender.close().await;
                        return report;
                    }
                    archive.extend_from_slice(&chunk);
                }
                Ok(Some(WorkerEventV3::Control(WorkerControlV3::ArchiveEnd(end)))) => {
                    report.archive_end = Some(end);
                    break;
                }
                Ok(Some(WorkerEventV3::Control(WorkerControlV3::Refused(reason)))) => {
                    report.end = SessionExportEndV2::Refused(reason);
                    sender.close().await;
                    return report;
                }
                Ok(Some(_)) => {
                    report.end = SessionExportEndV2::Lost { protocol: true };
                    sender.close().await;
                    return report;
                }
                Ok(None) => {
                    report.end = SessionExportEndV2::Lost { protocol: false };
                    sender.close().await;
                    return report;
                }
                Err(error) => {
                    report.end = SessionExportEndV2::Lost {
                        protocol: matches!(
                            error,
                            SessionProtocolError::Protocol
                                | SessionProtocolError::Mismatch
                                | SessionProtocolError::FrameSize
                        ),
                    };
                    sender.close().await;
                    return report;
                }
            }
        }
    }
    let _ = tokio::time::timeout(waits.end, events.next()).await;
    sender.close().await;

    let dest = destination.to_path_buf();
    let extracted = tokio::task::spawn_blocking(move || extract_export_archive(&archive, &dest))
        .await
        .unwrap_or(Err(SessionExportEndV2::DestinationFailed));
    match extracted {
        Ok((files, bytes, manifest_sha256)) => {
            report.exported_files = files;
            report.exported_bytes = bytes;
            report.manifest_sha256 = Some(manifest_sha256);
            report.end = SessionExportEndV2::Complete;
        }
        Err(end) => {
            report.end = end;
        }
    }
    report
}

fn extract_export_archive(
    archive: &[u8],
    destination: &Path,
) -> Result<(usize, u64, String), SessionExportEndV2> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let manifest =
        crate::workspace::scan_workspace_archive(archive, crate::workspace::Limits::default())
            .map_err(|_| SessionExportEndV2::InvalidArchive)?;
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|_| SessionExportEndV2::InvalidArchive)?;
    let manifest_sha256 = hex::encode(Sha256::digest(&manifest_bytes));

    // Destination MUST be brand-new (never overwrite the original project).
    if destination.exists() || destination.symlink_metadata().is_ok() {
        return Err(SessionExportEndV2::DestinationFailed);
    }
    std::fs::create_dir(destination).map_err(|_| SessionExportEndV2::DestinationFailed)?;
    let mut files = 0_usize;
    let mut bytes = 0_u64;
    let mut entries = tar::Archive::new(archive);
    for entry in entries
        .entries()
        .map_err(|_| SessionExportEndV2::InvalidArchive)?
    {
        let mut entry = entry.map_err(|_| SessionExportEndV2::InvalidArchive)?;
        let rel = entry
            .path()
            .map_err(|_| SessionExportEndV2::InvalidArchive)
            .and_then(|p| {
                crate::workspace::validate_relative_path(&p)
                    .map_err(|_| SessionExportEndV2::InvalidArchive)
            })?;
        let target = destination.join(&rel);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            std::fs::create_dir_all(&target).map_err(|_| SessionExportEndV2::DestinationFailed)?;
            continue;
        }
        if !kind.is_file() {
            return Err(SessionExportEndV2::InvalidArchive);
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|_| SessionExportEndV2::DestinationFailed)?;
        }
        let key = rel.to_str().ok_or(SessionExportEndV2::InvalidArchive)?;
        let fp = manifest
            .get(key)
            .ok_or(SessionExportEndV2::InvalidArchive)?;
        let mode = match fp.mode {
            Some(m @ (0o644 | 0o755)) => m,
            _ => return Err(SessionExportEndV2::InvalidArchive),
        };
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)
            .map_err(|_| SessionExportEndV2::DestinationFailed)?;
        let mut buf = [0_u8; 16 * 1024];
        let mut written = 0_u64;
        let mut hasher = Sha256::new();
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|_| SessionExportEndV2::InvalidArchive)?;
            if n == 0 {
                break;
            }
            written += n as u64;
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])
                .map_err(|_| SessionExportEndV2::DestinationFailed)?;
        }
        if written != fp.bytes || hex::encode(hasher.finalize()) != fp.sha256 {
            return Err(SessionExportEndV2::InvalidArchive);
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|_| SessionExportEndV2::DestinationFailed)?;
        files += 1;
        bytes += written;
    }
    Ok((files, bytes, manifest_sha256))
}

impl Run<'_> {
    async fn drive_interactive(
        &mut self,
        handoff: HandoffV3,
        archive: &[u8],
        mut interactive: InteractiveInputV3,
        waits: SessionRunWaitsV2,
    ) -> SessionRunEndV2 {
        use SessionRunPhaseV2::*;
        if let Err(error) = self
            .sender
            .send_control(BrokerControlV3::Handoff(Box::new(handoff)))
            .await
        {
            return lost(Handoff, error);
        }
        if let Err(error) = self.sender.send_archive(archive).await {
            return lost(Handoff, error);
        }
        match self.control(Import, Instant::now() + waits.import).await {
            Ok(WorkerControlV3::Imported(imported)) => self.report.imported = Some(imported),
            Ok(WorkerControlV3::Refused(reason)) => return SessionRunEndV2::Refused(reason),
            Ok(_) => {
                return SessionRunEndV2::Lost {
                    phase: Import,
                    protocol: true,
                };
            }
            Err(end) => return end,
        }
        let requested = *self.stop.borrow_and_update();
        if let Some(reason) = requested {
            return self.stop_before_start(reason, waits).await;
        }
        if let Err(error) = self.sender.send_control(BrokerControlV3::Start).await {
            return lost(Start, error);
        }
        match self.control(Start, Instant::now() + waits.start).await {
            Ok(WorkerControlV3::Started) => self.report.started = true,
            Ok(WorkerControlV3::Refused(reason)) => return SessionRunEndV2::Refused(reason),
            Ok(_) => {
                return SessionRunEndV2::Lost {
                    phase: Start,
                    protocol: true,
                };
            }
            Err(end) => return end,
        }
        let mut requester = true;
        let mut stdin_open = true;
        let mut resize_open = true;
        let exited = loop {
            let listen_stop = requester && self.report.stop_sent.is_none();
            tokio::select! {
                biased;
                changed = self.stop.changed(), if listen_stop => match changed {
                    Err(_) => requester = false,
                    Ok(()) => {
                        if let Some(reason) = *self.stop.borrow_and_update() {
                            if let Err(error) = self.sender.send_control(BrokerControlV3::Stop(reason)).await {
                                return lost(Running, error);
                            }
                            self.report.stop_sent = Some(reason);
                        }
                    }
                },
                resize = interactive.resize.recv(), if resize_open => match resize {
                    Some(size) if size.valid() => {
                        let _ = self.sender.send_control(BrokerControlV3::Resize(size)).await;
                    }
                    Some(_) => {}
                    None => resize_open = false,
                },
                chunk = interactive.stdin.recv(), if stdin_open => match chunk {
                    Some(bytes) if !bytes.is_empty() => {
                        if let Err(error) = self.sender.send_stdin(&bytes).await {
                            return lost(Running, error);
                        }
                    }
                    Some(_) => {}
                    None => {
                        stdin_open = false;
                        let _ = self.sender.send_control(BrokerControlV3::StdinClose).await;
                    }
                },
                event = self.events.next() => {
                    if let Some(end) = self.output_event(event) {
                        match end {
                            Ok(exited) => break exited,
                            Err(run_end) => return run_end,
                        }
                    }
                }
            }
        };
        self.report.stream_ended = self.until_end(Instant::now() + waits.end).await;
        SessionRunEndV2::Exited(exited)
    }

    async fn drive(
        &mut self,
        handoff: HandoffV3,
        archive: &[u8],
        stdin: &[u8],
        waits: SessionRunWaitsV2,
    ) -> SessionRunEndV2 {
        use SessionRunPhaseV2::*;
        if let Err(error) = self
            .sender
            .send_control(BrokerControlV3::Handoff(Box::new(handoff)))
            .await
        {
            return lost(Handoff, error);
        }
        if let Err(error) = self.sender.send_archive(archive).await {
            return lost(Handoff, error);
        }
        match self.control(Import, Instant::now() + waits.import).await {
            Ok(WorkerControlV3::Imported(imported)) => self.report.imported = Some(imported),
            Ok(WorkerControlV3::Refused(reason)) => return SessionRunEndV2::Refused(reason),
            Ok(_) => {
                return SessionRunEndV2::Lost {
                    phase: Import,
                    protocol: true,
                };
            }
            Err(end) => return end,
        }
        // A Stop requested before Start is answered by a `stopped` refusal.
        // Copied out: the watch guard is never held across an await.
        let requested = *self.stop.borrow_and_update();
        if let Some(reason) = requested {
            return self.stop_before_start(reason, waits).await;
        }
        if let Err(error) = self.sender.send_control(BrokerControlV3::Start).await {
            return lost(Start, error);
        }
        match self.control(Start, Instant::now() + waits.start).await {
            Ok(WorkerControlV3::Started) => self.report.started = true,
            Ok(WorkerControlV3::Refused(reason)) => return SessionRunEndV2::Refused(reason),
            Ok(_) => {
                return SessionRunEndV2::Lost {
                    phase: Start,
                    protocol: true,
                };
            }
            Err(end) => return end,
        }
        if !stdin.is_empty()
            && let Err(error) = self.sender.send_stdin(stdin).await
        {
            return lost(Running, error);
        }
        if let Err(error) = self.sender.send_control(BrokerControlV3::StdinClose).await {
            return lost(Running, error);
        }
        let exited = match self.running().await {
            Ok(exited) => exited,
            Err(end) => return end,
        };
        self.report.stream_ended = self.until_end(Instant::now() + waits.end).await;
        SessionRunEndV2::Exited(exited)
    }

    async fn stop_before_start(
        &mut self,
        reason: StopReasonV3,
        waits: SessionRunWaitsV2,
    ) -> SessionRunEndV2 {
        if let Err(error) = self
            .sender
            .send_control(BrokerControlV3::Stop(reason))
            .await
        {
            return lost(SessionRunPhaseV2::Start, error);
        }
        self.report.stop_sent = Some(reason);
        match self
            .control(SessionRunPhaseV2::Start, Instant::now() + waits.start)
            .await
        {
            Ok(WorkerControlV3::Refused(refusal)) => SessionRunEndV2::Refused(refusal),
            Ok(_) => SessionRunEndV2::Lost {
                phase: SessionRunPhaseV2::Start,
                protocol: true,
            },
            Err(end) => end,
        }
    }

    /// The next control message before `until`. Output before it is a
    /// protocol refusal, never forwarded.
    async fn control(
        &mut self,
        phase: SessionRunPhaseV2,
        until: Instant,
    ) -> Result<WorkerControlV3, SessionRunEndV2> {
        match tokio::time::timeout_at(until, self.events.next()).await {
            Err(_) => Err(SessionRunEndV2::Deadline(phase)),
            Ok(Err(error)) => Err(lost(phase, error)),
            Ok(Ok(None)) => Err(SessionRunEndV2::Lost {
                phase,
                protocol: false,
            }),
            Ok(Ok(Some(WorkerEventV3::Control(message)))) => Ok(message),
            Ok(Ok(Some(_))) => Err(SessionRunEndV2::Lost {
                phase,
                protocol: true,
            }),
        }
    }

    /// Output until `exited`. A Stop request is sent at most once, and it is
    /// polled before the output, so that a flood of output never delays it;
    /// once its requester is gone, output is still read until `exited`.
    async fn running(&mut self) -> Result<ExitedV3, SessionRunEndV2> {
        let mut requester = true;
        loop {
            let listen = requester && self.report.stop_sent.is_none();
            tokio::select! {
                biased;
                changed = self.stop.changed(), if listen => match changed {
                    Err(_) => requester = false,
                    Ok(()) => {
                        let requested = *self.stop.borrow_and_update();
                        if let Some(reason) = requested {
                            if let Err(error) =
                                self.sender.send_control(BrokerControlV3::Stop(reason)).await
                            {
                                return Err(lost(SessionRunPhaseV2::Running, error));
                            }
                            self.report.stop_sent = Some(reason);
                        }
                    }
                },
                event = self.events.next() => {
                    if let Some(end) = self.output_event(event) {
                        return end;
                    }
                }
            }
        }
    }

    /// One event while the provider runs: `None` to continue.
    fn output_event(
        &mut self,
        event: Result<Option<WorkerEventV3>, SessionProtocolError>,
    ) -> Option<Result<ExitedV3, SessionRunEndV2>> {
        use SessionRunPhaseV2::Running;
        match event {
            Err(error) => Some(Err(lost(Running, error))),
            Ok(None) => Some(Err(SessionRunEndV2::Lost {
                phase: Running,
                protocol: false,
            })),
            Ok(Some(WorkerEventV3::Stdout(bytes))) => {
                self.report.stdout_bytes += bytes.len() as u64;
                self.output.stdout(&bytes);
                None
            }
            Ok(Some(WorkerEventV3::Stderr(bytes))) => {
                self.report.stderr_bytes += bytes.len() as u64;
                self.output.stderr(&bytes);
                None
            }
            Ok(Some(WorkerEventV3::Control(WorkerControlV3::Exited(exited)))) => Some(Ok(exited)),
            Ok(Some(_)) => Some(Err(SessionRunEndV2::Lost {
                phase: Running,
                protocol: true,
            })),
        }
    }

    /// `true` when the worker ends its stream cleanly before `until`.
    async fn until_end(&mut self, until: Instant) -> bool {
        matches!(
            tokio::time::timeout_at(until, self.events.next()).await,
            Ok(Ok(None))
        )
    }
}

#[cfg(test)]
#[path = "session_run_tests.rs"]
mod tests;
