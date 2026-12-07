//! Hardened Docker / Podman container runtime driver for persistent sessions.
//!
//! Uses exclusively structured argv (`std::process::Command`, never a host shell),
//! enforces non-root, read-only rootfs, `cap_drop=ALL`, `no-new-privileges`,
//! bounded CPU/RAM/PIDs, dedicated named workspace volume, and bounded output.

use super::{
    MAX_EXEC_OUTPUT_BYTES, PersistentEgressModeV1, PersistentSessionCreateRequestV1,
    PersistentSessionError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
        argv: &[String],
        workdir: &str,
        timeout_secs: u64,
    ) -> Result<RawExecOutput, PersistentSessionError>;

    fn snapshot_workspace(
        &self,
        container_name: &str,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentSessionError>;

    fn is_container_running(&self, container_name: &str) -> Result<bool, PersistentSessionError>;

    fn force_remove_container(&self, container_name: &str) -> Result<(), PersistentSessionError>;

    fn remove_volume(&self, volume_name: &str) -> Result<(), PersistentSessionError>;
}

/// Real CLI runtime backed by `docker` or `podman` (zero host shell interpolation).
pub struct CliContainerRuntime {
    program: PathBuf,
}

impl CliContainerRuntime {
    pub fn new(engine: ContainerEngineKind) -> Self {
        Self {
            program: PathBuf::from(engine.default_program()),
        }
    }

    pub fn with_program(program: PathBuf) -> Self {
        Self { program }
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
        argv: &[String],
        workdir: &str,
        timeout_secs: u64,
    ) -> Result<RawExecOutput, PersistentSessionError> {
        let mut args = vec![
            "exec".to_owned(),
            "-u".to_owned(),
            "1000:1000".to_owned(),
            "-w".to_owned(),
            workdir.to_owned(),
            container_name.to_owned(),
        ];
        args.extend(argv.iter().cloned());
        run_bounded(&self.program, &args, Duration::from_secs(timeout_secs))
    }

    fn snapshot_workspace(
        &self,
        container_name: &str,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentSessionError> {
        let args = vec![
            "exec".to_owned(),
            "-u".to_owned(),
            "1000:1000".to_owned(),
            container_name.to_owned(),
            "tar".to_owned(),
            "-czf".to_owned(),
            "-".to_owned(),
            "-C".to_owned(),
            "/workspace".to_owned(),
            ".".to_owned(),
        ];
        let output = Command::new(&self.program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| PersistentSessionError::Runtime(format!("spawn tar snapshot: {e}")))?;
        if !output.status.success() {
            return Err(PersistentSessionError::Runtime(format!(
                "workspace snapshot failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        // Limit snapshot size to 64 MiB to prevent disk exhaustion.
        if output.stdout.len() > 64 * 1024 * 1024 {
            return Err(PersistentSessionError::Runtime(
                "workspace snapshot exceeds 64 MiB limit".into(),
            ));
        }
        let mut file = std::fs::File::create(output_path)
            .map_err(|e| PersistentSessionError::Runtime(format!("create snapshot file: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(output_path, std::fs::Permissions::from_mode(0o600));
        }
        file.write_all(&output.stdout)
            .map_err(|e| PersistentSessionError::Runtime(format!("write snapshot: {e}")))?;
        file.sync_all()
            .map_err(|e| PersistentSessionError::Runtime(format!("fsync snapshot: {e}")))?;
        let digest = hex::encode(Sha256::digest(&output.stdout));
        Ok((format!("sha256:{digest}"), output.stdout.len() as u64))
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
            return Ok(false);
        }
        Ok(out.stdout.trim() == "true")
    }

    fn force_remove_container(&self, container_name: &str) -> Result<(), PersistentSessionError> {
        let args = vec!["rm".to_owned(), "-f".to_owned(), container_name.to_owned()];
        let _ = run_bounded(&self.program, &args, Duration::from_secs(30))?;
        Ok(())
    }

    fn remove_volume(&self, volume_name: &str) -> Result<(), PersistentSessionError> {
        let args = vec![
            "volume".to_owned(),
            "rm".to_owned(),
            "-f".to_owned(),
            volume_name.to_owned(),
        ];
        let _ = run_bounded(&self.program, &args, Duration::from_secs(30))?;
        Ok(())
    }
}

fn run_bounded(
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<RawExecOutput, PersistentSessionError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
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
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PersistentSessionError::Runtime(format!(
                        "command timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(PersistentSessionError::Runtime(format!("wait error: {e}")));
            }
        }
    };

    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .unwrap_or_else(|_| (String::new(), false));
    let (stderr, stderr_truncated) = stderr_handle
        .join()
        .unwrap_or_else(|_| (String::new(), false));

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
        return (String::new(), false);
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
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&buf).into_owned(), truncated)
}
