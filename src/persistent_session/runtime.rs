//! Hardened Docker / Podman container runtime driver for persistent sessions.
//!
//! Uses exclusively structured argv (`std::process::Command`, never a host shell),
//! enforces `--pull=never`, non-root (`uid != 0`), read-only rootfs, `cap_drop=ALL`,
//! `no-new-privileges`, bounded CPU/RAM/PIDs, dedicated named workspace volume,
//! verified `Internal == true` networks, streaming bounded snapshots (`0o600`),
//! and verified container destruction (`docker rm -f` + `docker inspect`).

use super::{
    MAX_EXEC_OUTPUT_BYTES, PersistentEgressModeV1, PersistentSessionCreateRequestV1,
    PersistentSessionError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Hard streaming cap on workspace snapshot archives (64 MiB).
pub const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
/// Hard wall-clock timeout on workspace snapshot archives (30 seconds).
pub const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerEngineKind {
    Docker,
    Podman,
}

impl ContainerEngineKind {
    pub const fn default_program(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

pub struct RawExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

pub trait PersistentContainerRuntime: Send + Sync {
    fn create_volume(
        &self,
        volume_name: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError>;

    /// Verify fail-closed that `network_name` exists and is configured as `Internal == true`
    /// in the container engine before attaching any persistent session container.
    fn verify_internal_network(&self, network_name: &str) -> Result<(), PersistentSessionError>;

    fn start_container(
        &self,
        container_name: &str,
        volume_name: &str,
        req: &PersistentSessionCreateRequestV1,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError>;

    fn exec_in_container(
        &self,
        container_name: &str,
        user_uid: u32,
        user_gid: u32,
        argv: &[String],
        workdir: &str,
        timeout_secs: u64,
    ) -> Result<RawExecOutput, PersistentSessionError>;

    fn snapshot_workspace(
        &self,
        container_name: &str,
        user_uid: u32,
        user_gid: u32,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentSessionError>;

    fn is_container_running(&self, container_name: &str) -> Result<bool, PersistentSessionError>;

    /// Confirm whether `container_name` still exists in the engine (running or stopped).
    fn container_exists(&self, container_name: &str) -> Result<bool, PersistentSessionError>;

    /// Forcibly remove `container_name`, check command exit status, AND verify container
    /// absence via `container_exists` before returning `Ok(())`.
    fn force_remove_container(&self, container_name: &str) -> Result<(), PersistentSessionError>;

    fn remove_volume(&self, volume_name: &str) -> Result<(), PersistentSessionError>;
}

/// Real CLI runtime backed by `docker` or `podman` (zero host shell interpolation).
pub struct CliContainerRuntime {
    program: PathBuf,
    max_snapshot_bytes: u64,
    snapshot_timeout: Duration,
}

impl CliContainerRuntime {
    pub fn new(engine: ContainerEngineKind) -> Self {
        Self {
            program: PathBuf::from(engine.default_program()),
            max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
            snapshot_timeout: Duration::from_secs(DEFAULT_SNAPSHOT_TIMEOUT_SECS),
        }
    }

    pub fn with_program(program: PathBuf) -> Self {
        Self {
            program,
            max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
            snapshot_timeout: Duration::from_secs(DEFAULT_SNAPSHOT_TIMEOUT_SECS),
        }
    }

    /// Override snapshot byte cap and wall-clock timeout (clamped to never exceed production bounds).
    pub fn with_snapshot_limits(mut self, max_bytes: u64, timeout: Duration) -> Self {
        self.max_snapshot_bytes = max_bytes.clamp(1, MAX_SNAPSHOT_BYTES);
        self.snapshot_timeout = timeout.clamp(Duration::from_millis(100), Duration::from_secs(120));
        self
    }

    /// Build the exact hardened `run -d ...` argv (exposed for deterministic inspection & tests).
    pub fn build_start_args(
        container_name: &str,
        volume_name: &str,
        req: &PersistentSessionCreateRequestV1,
        labels: &BTreeMap<String, String>,
    ) -> Vec<String> {
        let h = &req.hardening;
        let cpus_str = format!("{:.3}", f64::from(h.cpus_millicores) / 1000.0);
        let mut args = vec![
            "run".to_owned(),
            "-d".to_owned(),
            "--pull=never".to_owned(),
            "--init".to_owned(),
            "--name".to_owned(),
            container_name.to_owned(),
            "--user".to_owned(),
            format!("{}:{}", h.user_uid, h.user_gid),
            "--read-only".to_owned(),
            "--cap-drop=ALL".to_owned(),
            "--security-opt=no-new-privileges:true".to_owned(),
            "--pids-limit".to_owned(),
            h.pids_limit.to_string(),
            "--memory".to_owned(),
            format!("{}m", h.memory_mb),
            "--memory-swap".to_owned(),
            format!("{}m", h.memory_mb),
            "--cpus".to_owned(),
            cpus_str,
            "--tmpfs".to_owned(),
            format!(
                "/tmp:rw,nosuid,nodev,noexec,size={}m,mode=1777",
                h.tmpfs_size_mb
            ),
            "--mount".to_owned(),
            format!("type=volume,source={volume_name},target=/workspace"),
            "--workdir".to_owned(),
            "/workspace".to_owned(),
        ];

        match &req.egress {
            PersistentEgressModeV1::None => {
                args.push("--network".to_owned());
                args.push("none".to_owned());
            }
            PersistentEgressModeV1::ControlledInternal {
                network_name,
                public_ca_volume,
                egress_proxy_url,
            } => {
                args.push("--network".to_owned());
                args.push(network_name.clone());
                if let Some(ca_vol) = public_ca_volume {
                    args.push("--mount".to_owned());
                    args.push(format!(
                        "type=volume,source={ca_vol},target=/run/ai-guard-ca,readonly"
                    ));
                }
                if let Some(proxy) = egress_proxy_url {
                    args.push("-e".to_owned());
                    args.push(format!("HTTP_PROXY={proxy}"));
                    args.push("-e".to_owned());
                    args.push(format!("HTTPS_PROXY={proxy}"));
                    args.push("-e".to_owned());
                    args.push("NO_PROXY=127.0.0.1,localhost".to_owned());
                }
            }
        }

        if let Some(creds_vol) = &req.guard_creds_volume {
            args.push("--mount".to_owned());
            args.push(format!(
                "type=volume,source={creds_vol},target=/run/guard-creds,readonly"
            ));
        }

        for (k, v) in labels {
            args.push("--label".to_owned());
            args.push(format!("{k}={v}"));
        }
        for (k, v) in &req.env {
            args.push("-e".to_owned());
            args.push(format!("{k}={v}"));
        }
        // Override image entrypoint cleanly to keep the persistent container idle & responsive to `exec`.
        args.push("--entrypoint".to_owned());
        args.push("sleep".to_owned());
        args.push(req.image_ref.clone());
        args.push("infinity".to_owned());
        args
    }

    /// Build the exact structured `exec` argv honoring configured non-root `user_uid:user_gid`.
    pub fn build_exec_args(
        container_name: &str,
        user_uid: u32,
        user_gid: u32,
        argv: &[String],
        workdir: &str,
    ) -> Vec<String> {
        let mut args = vec![
            "exec".to_owned(),
            "-u".to_owned(),
            format!("{user_uid}:{user_gid}"),
            "-w".to_owned(),
            workdir.to_owned(),
            container_name.to_owned(),
        ];
        args.extend(argv.iter().cloned());
        args
    }

    /// Build the exact structured snapshot `exec ... tar` argv honoring configured `user_uid:user_gid`.
    pub fn build_snapshot_args(container_name: &str, user_uid: u32, user_gid: u32) -> Vec<String> {
        vec![
            "exec".to_owned(),
            "-u".to_owned(),
            format!("{user_uid}:{user_gid}"),
            container_name.to_owned(),
            "tar".to_owned(),
            "-czf".to_owned(),
            "-".to_owned(),
            "-C".to_owned(),
            "/workspace".to_owned(),
            ".".to_owned(),
        ]
    }
}

impl PersistentContainerRuntime for CliContainerRuntime {
    fn create_volume(
        &self,
        volume_name: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        let mut args = vec!["volume".to_owned(), "create".to_owned()];
        for (k, v) in labels {
            args.push("--label".to_owned());
            args.push(format!("{k}={v}"));
        }
        args.push(volume_name.to_owned());
        let out = run_bounded(&self.program, &args, Duration::from_secs(30))?;
        if out.exit_code != 0 {
            return Err(PersistentSessionError::Runtime(format!(
                "volume create failed (rc={}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    fn verify_internal_network(&self, network_name: &str) -> Result<(), PersistentSessionError> {
        let args = vec![
            "network".to_owned(),
            "inspect".to_owned(),
            "--format".to_owned(),
            "{{.Internal}}".to_owned(),
            network_name.to_owned(),
        ];
        let out = run_bounded(&self.program, &args, Duration::from_secs(15))?;
        if out.exit_code != 0 {
            return Err(PersistentSessionError::Runtime(format!(
                "network inspect failed for `{network_name}` (rc={}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        let internal_flag = out.stdout.trim();
        if internal_flag != "true" {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "network `{network_name}` is not internal (docker network inspect Internal=`{internal_flag}`); refusing attachment fail-closed"
            )));
        }
        Ok(())
    }

    fn start_container(
        &self,
        container_name: &str,
        volume_name: &str,
        req: &PersistentSessionCreateRequestV1,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        let args = Self::build_start_args(container_name, volume_name, req, labels);
        let out = run_bounded(&self.program, &args, Duration::from_secs(60))?;
        if out.exit_code != 0 {
            return Err(PersistentSessionError::Runtime(format!(
                "container start failed (rc={}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    fn exec_in_container(
        &self,
        container_name: &str,
        user_uid: u32,
        user_gid: u32,
        argv: &[String],
        workdir: &str,
        timeout_secs: u64,
    ) -> Result<RawExecOutput, PersistentSessionError> {
        if user_uid == 0 || user_gid == 0 {
            return Err(PersistentSessionError::InvalidConfig(
                "exec_in_container refuses root uid/gid (0)".into(),
            ));
        }
        let args = Self::build_exec_args(container_name, user_uid, user_gid, argv, workdir);
        run_bounded(&self.program, &args, Duration::from_secs(timeout_secs))
    }

    fn snapshot_workspace(
        &self,
        container_name: &str,
        user_uid: u32,
        user_gid: u32,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentSessionError> {
        if user_uid == 0 || user_gid == 0 {
            return Err(PersistentSessionError::InvalidConfig(
                "snapshot_workspace refuses root uid/gid (0)".into(),
            ));
        }
        let parent_dir = output_path.parent().ok_or_else(|| {
            PersistentSessionError::Runtime("snapshot output_path has no parent directory".into())
        })?;
        let tmp_name = format!(".ckpt-tmp-{}.tar.gz", Uuid::new_v4().simple());
        let tmp_path = parent_dir.join(tmp_name);

        let args = Self::build_snapshot_args(container_name, user_uid, user_gid);
        let mut cmd = Command::new(&self.program);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Put snapshot process in its own process group so timeout/cap kill terminates
            // both the CLI process and any grandchild holding stdout/stderr open.
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| PersistentSessionError::Runtime(format!("spawn tar snapshot: {e}")))?;

        let Some(stdout_pipe) = child.stdout.take() else {
            kill_child_process_group(&mut child);
            return Err(PersistentSessionError::Runtime(
                "failed to capture snapshot stdout pipe".into(),
            ));
        };
        let mut stderr_pipe = child.stderr.take();

        let max_bytes = self.max_snapshot_bytes;
        let timeout = self.snapshot_timeout;
        let exceeded = Arc::new(AtomicBool::new(false));
        let exceeded_writer = Arc::clone(&exceeded);
        let tmp_path_writer = tmp_path.clone();

        let stdout_handle = std::thread::spawn(move || -> Result<(String, u64), String> {
            let mut file = create_private_file_atomic(&tmp_path_writer)
                .map_err(|e| format!("create private snapshot temp file: {e}"))?;
            let mut limited = stdout_pipe.take(max_bytes.saturating_add(1));
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 16 * 1024];
            let mut total: u64 = 0;

            loop {
                match limited.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let next_total = total.saturating_add(n as u64);
                        if next_total > max_bytes {
                            exceeded_writer.store(true, Ordering::SeqCst);
                            return Err(format!(
                                "workspace snapshot exceeds {max_bytes} byte limit"
                            ));
                        }
                        file.write_all(&buf[..n])
                            .map_err(|e| format!("write snapshot temp file: {e}"))?;
                        hasher.update(&buf[..n]);
                        total = next_total;
                    }
                    Err(e) => return Err(format!("read snapshot stream: {e}")),
                }
            }
            file.sync_all()
                .map_err(|e| format!("fsync snapshot temp file: {e}"))?;
            let digest = hex::encode(hasher.finalize());
            Ok((format!("sha256:{digest}"), total))
        });

        let stderr_handle = std::thread::spawn(move || read_bounded_stream(&mut stderr_pipe));

        let deadline = Instant::now() + timeout;
        let status = loop {
            if exceeded.load(Ordering::SeqCst) {
                kill_child_process_group(&mut child);
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                let _ = std::fs::remove_file(&tmp_path);
                return Err(PersistentSessionError::Runtime(format!(
                    "workspace snapshot exceeds {max_bytes} byte limit"
                )));
            }
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        kill_child_process_group(&mut child);
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(PersistentSessionError::Runtime(format!(
                            "workspace snapshot timed out after {}ms",
                            timeout.as_millis()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    kill_child_process_group(&mut child);
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(PersistentSessionError::Runtime(format!(
                        "snapshot wait error: {e}"
                    )));
                }
            }
        };

        let stdout_result = stdout_handle.join().map_err(|_| {
            PersistentSessionError::Runtime("snapshot reader thread panicked".into())
        })?;
        let (stderr_text, _) = stderr_handle
            .join()
            .unwrap_or_else(|_| (String::new(), false));

        if exceeded.load(Ordering::SeqCst) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PersistentSessionError::Runtime(format!(
                "workspace snapshot exceeds {max_bytes} byte limit"
            )));
        }

        let (digest, total_bytes) = match stdout_result {
            Ok(pair) => pair,
            Err(msg) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(PersistentSessionError::Runtime(msg));
            }
        };

        if !status.success() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PersistentSessionError::Runtime(format!(
                "workspace snapshot failed (rc={}): {}",
                status.code().unwrap_or(-1),
                stderr_text.trim()
            )));
        }

        if let Err(e) = std::fs::rename(&tmp_path, output_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PersistentSessionError::Runtime(format!(
                "commit private snapshot archive: {e}"
            )));
        }
        Ok((digest, total_bytes))
    }

    fn is_container_running(&self, container_name: &str) -> Result<bool, PersistentSessionError> {
        let args = vec![
            "inspect".to_owned(),
            "-f".to_owned(),
            "{{.State.Running}}".to_owned(),
            container_name.to_owned(),
        ];
        let out = run_bounded(&self.program, &args, Duration::from_secs(15))?;
        if out.exit_code != 0 {
            if is_container_not_found_stderr(&out.stderr) {
                return Ok(false);
            }
            return Err(PersistentSessionError::Runtime(format!(
                "container inspect failed (rc={}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(out.stdout.trim() == "true")
    }

    fn container_exists(&self, container_name: &str) -> Result<bool, PersistentSessionError> {
        let args = vec![
            "inspect".to_owned(),
            "-f".to_owned(),
            "{{.Id}}".to_owned(),
            container_name.to_owned(),
        ];
        let out = run_bounded(&self.program, &args, Duration::from_secs(15))?;
        if out.exit_code == 0 {
            return Ok(true);
        }
        if is_container_not_found_stderr(&out.stderr) {
            return Ok(false);
        }
        Err(PersistentSessionError::Runtime(format!(
            "container existence inspect failed for `{container_name}` (rc={}): {}",
            out.exit_code,
            out.stderr.trim()
        )))
    }

    fn force_remove_container(&self, container_name: &str) -> Result<(), PersistentSessionError> {
        let args = vec!["rm".to_owned(), "-f".to_owned(), container_name.to_owned()];
        let out = run_bounded(&self.program, &args, Duration::from_secs(30))?;
        if out.exit_code != 0 && !is_container_not_found_stderr(&out.stderr) {
            return Err(PersistentSessionError::Runtime(format!(
                "force remove container `{container_name}` failed (rc={}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        // Always confirm container absence via `inspect` before reporting destruction complete.
        if self.container_exists(container_name)? {
            return Err(PersistentSessionError::Runtime(format!(
                "container `{container_name}` still exists after `rm -f`"
            )));
        }
        Ok(())
    }

    fn remove_volume(&self, volume_name: &str) -> Result<(), PersistentSessionError> {
        let args = vec![
            "volume".to_owned(),
            "rm".to_owned(),
            "-f".to_owned(),
            volume_name.to_owned(),
        ];
        let out = run_bounded(&self.program, &args, Duration::from_secs(30))?;
        if out.exit_code != 0 && !is_volume_not_found_stderr(&out.stderr) {
            return Err(PersistentSessionError::Runtime(format!(
                "remove volume `{volume_name}` failed (rc={}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(())
    }
}

fn is_container_not_found_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such container")
        || lower.contains("no such object")
        || lower.contains("no container with name or id")
        || lower.contains("container not found")
        || lower.contains("no container found")
}

fn is_volume_not_found_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such volume")
        || lower.contains("no volume with name")
        || lower.contains("volume not found")
}

fn kill_child_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        if let Ok(pgid) = i32::try_from(child.id())
            && pgid > 0
        {
            // SAFETY: child was spawned with `process_group(0)`, so `-pgid` targets only
            // this snapshot child and its descendants, never the parent control plane.
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn create_private_file_atomic(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_file_atomic(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn run_bounded(
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<RawExecOutput, PersistentSessionError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| {
        PersistentSessionError::Runtime(format!("spawn {}: {e}", program.display()))
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || read_bounded_stream(&mut stdout_pipe));
    let stderr_handle = std::thread::spawn(move || read_bounded_stream(&mut stderr_pipe));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child_process_group(&mut child);
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(PersistentSessionError::Runtime(format!(
                        "command timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                kill_child_process_group(&mut child);
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(PersistentSessionError::Runtime(format!("wait error: {e}")));
            }
        }
    };

    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .unwrap_or_else(|_| (String::new(), true));
    let (stderr, stderr_truncated) = stderr_handle
        .join()
        .unwrap_or_else(|_| (String::new(), true));

    Ok(RawExecOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

fn read_bounded_stream<R: std::io::Read>(pipe: &mut Option<R>) -> (String, bool) {
    let Some(reader) = pipe.as_mut() else {
        return (String::new(), true);
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < MAX_EXEC_OUTPUT_BYTES {
                    let keep = n.min(MAX_EXEC_OUTPUT_BYTES - buf.len());
                    buf.extend_from_slice(&chunk[..keep]);
                    if keep < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                truncated = true;
                break;
            }
        }
    }
    (String::from_utf8_lossy(&buf).into_owned(), truncated)
}

#[test]
fn session_output_retries_interruptions_and_marks_incomplete_reads() {
    use std::io::{Error, ErrorKind};
    struct Fault(Option<ErrorKind>);
    impl Read for Fault {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            match self.0.take() {
                Some(kind) => Err(Error::from(kind)),
                None => Ok(0),
            }
        }
    }
    let read = |kind| {
        let reader = b"abc"
            .as_slice()
            .chain(Fault(Some(kind)))
            .chain(b"def".as_slice());
        read_bounded_stream(&mut Some(reader))
    };
    assert_eq!(read(ErrorKind::Interrupted), ("abcdef".into(), false));
    assert_eq!(read(ErrorKind::BrokenPipe), ("abc".into(), true));
    assert_eq!(
        read_bounded_stream::<&[u8]>(&mut None),
        (String::new(), true)
    );
    for extra in [0, 1] {
        let bytes = vec![b'x'; MAX_EXEC_OUTPUT_BYTES + extra];
        let (output, truncated) = read_bounded_stream(&mut Some(bytes.as_slice()));
        assert_eq!(output.len(), MAX_EXEC_OUTPUT_BYTES);
        assert_eq!(truncated, extra == 1);
    }
}
