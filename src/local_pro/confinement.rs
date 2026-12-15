//! Multi-backend confinement planner, preflight checker, and non-interactive executor
//! for `Hector Local Pro` (`DockerRootless`, `PodmanRootless`, `MacosSeatbelt`, `LinuxBubblewrap`).
//!
//! Fail-closed invariant:
//! If the configured confinement backend is unavailable, execution is ALWAYS refused —
//! `Hector Local Pro` NEVER falls back to unconfined host execution!

use crate::local_pro::{
    bubblewrap::{BubblewrapPlanV1, check_bubblewrap_availability, generate_bubblewrap_plan},
    config::{
        HECTOR_LOCAL_PRO_SCHEMA_VERSION, LocalProBackendV1, ResourceLimitsV1,
        ValidatedLocalProConfig,
    },
    egress::{TwoChannelEgressSummaryV1, build_zero_secret_environment, summarize_egress},
    seatbelt::{SeatbeltProfileV1, check_seatbelt_availability, generate_seatbelt_profile},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

const MAX_COMMAND_ARGS: usize = 128;
const MAX_COMMAND_TOTAL_BYTES: usize = 64 * 1024;
const MAX_CAPTURED_OUTPUT_BYTES: usize = 1024 * 1024;

/// Backend preflight availability report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendAvailabilityV1 {
    pub backend: LocalProBackendV1,
    pub available: bool,
    pub program_path: Option<String>,
    pub detail: String,
}

/// Hardened non-interactive rootless container execution plan (`DockerRootless` / `PodmanRootless`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerConfinementPlanV1 {
    pub engine_kind: String,
    pub engine_program: String,
    pub image: String,
    pub user: String,
    pub network_mode: String,
    pub read_only_rootfs: bool,
    pub cap_drop_all: bool,
    pub no_new_privileges: bool,
    pub host_home_mounted: bool,
    pub argv: Vec<String>,
}

/// Backend-specific confinement details inside `ConfinementPlanV1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfinementBackendPlanV1 {
    MacosSeatbelt(SeatbeltProfileV1),
    LinuxBubblewrap(BubblewrapPlanV1),
    Container(ContainerConfinementPlanV1),
}

/// Complete, auditable, secret-free confinement plan produced by `agentsandbox local-pro plan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfinementPlanV1 {
    pub schema_version: u32,
    pub profile: String,
    pub backend: LocalProBackendV1,
    pub allow_external: bool,
    pub non_interactive: bool,
    pub inbound_ports_opened: u16,
    pub workspace_root: String,
    pub private_temp_dir: String,
    pub limits: ResourceLimitsV1,
    pub egress: TwoChannelEgressSummaryV1,
    pub scrubbed_ambient_secret_keys: Vec<String>,
    pub child_env_keys: Vec<String>,
    pub command: Vec<String>,
    pub plan_sha256: String,
    pub backend_plan: ConfinementBackendPlanV1,
    #[serde(skip)]
    pub(crate) child_env: BTreeMap<String, String>,
}

/// Outcome of a confined non-interactive execution (`agentsandbox local-pro run`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProRunOutcomeV1 {
    pub schema_version: u32,
    pub profile: String,
    pub backend: LocalProBackendV1,
    pub allow_external: bool,
    pub non_interactive: bool,
    pub plan_sha256: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub scrubbed_ambient_secret_keys: Vec<String>,
}

/// Validate command argv (program and args strictly separated, bounded, no NUL).
pub fn validate_command(command: &[String]) -> Result<()> {
    ensure!(
        !command.is_empty() && !command[0].trim().is_empty(),
        "command must contain at least a non-empty executable"
    );
    ensure!(
        command.len() <= MAX_COMMAND_ARGS,
        "command exceeds maximum argument count ({MAX_COMMAND_ARGS})"
    );
    let mut total_bytes = 0usize;
    for arg in command {
        ensure!(
            !arg.contains('\0'),
            "command arguments must not contain NUL bytes"
        );
        total_bytes = total_bytes.saturating_add(arg.len());
        ensure!(
            total_bytes <= MAX_COMMAND_TOTAL_BYTES,
            "command exceeds maximum total length ({MAX_COMMAND_TOTAL_BYTES} bytes)"
        );
    }
    Ok(())
}

/// Check availability of the configured confinement backend (fail-closed).
pub fn check_backend_availability(validated: &ValidatedLocalProConfig) -> BackendAvailabilityV1 {
    match validated.config.backend {
        LocalProBackendV1::MacosSeatbelt => check_seatbelt_availability(),
        LocalProBackendV1::LinuxBubblewrap => check_bubblewrap_availability(
            validated
                .config
                .bubblewrap
                .as_ref()
                .and_then(|b| b.bwrap_program.as_deref()),
        ),
        LocalProBackendV1::DockerRootless => check_container_backend_availability(
            LocalProBackendV1::DockerRootless,
            "docker",
            validated
                .config
                .container
                .as_ref()
                .and_then(|c| c.runtime_program.as_deref()),
        ),
        LocalProBackendV1::PodmanRootless => check_container_backend_availability(
            LocalProBackendV1::PodmanRootless,
            "podman",
            validated
                .config
                .container
                .as_ref()
                .and_then(|c| c.runtime_program.as_deref()),
        ),
    }
}

fn check_container_backend_availability(
    backend: LocalProBackendV1,
    engine_name: &str,
    program_override: Option<&Path>,
) -> BackendAvailabilityV1 {
    let resolved = match resolve_engine_program(engine_name, program_override) {
        Some(p) => p,
        None => {
            return BackendAvailabilityV1 {
                backend,
                available: false,
                program_path: program_override.map(|p| p.to_string_lossy().into_owned()),
                detail: format!("{engine_name} binary not found in approved locations"),
            };
        }
    };
    let program_str = resolved.to_string_lossy().into_owned();

    // Verify the engine is reachable and operating in rootless mode (fail-closed if rootful or daemon down).
    let args: &[&str] = match backend {
        LocalProBackendV1::DockerRootless => &["info", "--format", "{{json .SecurityOptions}}"],
        LocalProBackendV1::PodmanRootless => &["info", "--format", "{{.Host.Security.Rootless}}"],
        _ => unreachable!(),
    };
    let output = std::process::Command::new(&resolved)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let is_rootless = match backend {
                LocalProBackendV1::DockerRootless => stdout.contains("name=rootless"),
                LocalProBackendV1::PodmanRootless => stdout.trim().eq_ignore_ascii_case("true"),
                _ => false,
            };
            if is_rootless {
                BackendAvailabilityV1 {
                    backend,
                    available: true,
                    program_path: Some(program_str),
                    detail: format!("{engine_name} rootless engine verified"),
                }
            } else {
                BackendAvailabilityV1 {
                    backend,
                    available: false,
                    program_path: Some(program_str),
                    detail: format!(
                        "{engine_name} daemon is NOT rootless (refused fail-closed for {})",
                        backend.as_str()
                    ),
                }
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            let summary = err.lines().next().unwrap_or("daemon probe failed");
            BackendAvailabilityV1 {
                backend,
                available: false,
                program_path: Some(program_str),
                detail: format!("{engine_name} rootless preflight failed: {summary}"),
            }
        }
        Err(err) => BackendAvailabilityV1 {
            backend,
            available: false,
            program_path: Some(program_str),
            detail: format!("failed to probe {engine_name}: {err}"),
        },
    }
}

fn resolve_engine_program(engine_name: &str, override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path {
        return is_executable_file(p).then(|| p.to_owned());
    }
    let search_dirs = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"];
    for dir in search_dirs {
        let candidate = Path::new(dir).join(engine_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Generate a hardened non-interactive container plan (`DockerRootless` or `PodmanRootless`).
pub fn generate_container_plan(
    validated: &ValidatedLocalProConfig,
    child_env: &BTreeMap<String, String>,
    command: &[String],
) -> Result<ContainerConfinementPlanV1> {
    let opts = validated
        .config
        .container
        .as_ref()
        .context("container options required")?;
    let (engine_kind, default_bin) = match validated.config.backend {
        LocalProBackendV1::DockerRootless => ("docker_rootless", "docker"),
        LocalProBackendV1::PodmanRootless => ("podman_rootless", "podman"),
        _ => bail!("generate_container_plan called for non-container backend"),
    };
    let engine_program = opts
        .runtime_program
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| {
            resolve_engine_program(default_bin, None).map(|p| p.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| format!("/usr/bin/{default_bin}"));

    let network_mode = opts
        .loopback_egress_network
        .clone()
        .unwrap_or_else(|| "none".to_owned());
    let limits = &validated.config.limits;
    let workspace = validated.workspace_root.to_string_lossy().into_owned();

    let mut argv = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--interactive=false".to_owned(),
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges:true".to_owned(),
        format!("--network={network_mode}"),
        format!("--pids-limit={}", limits.pids_limit),
        format!("--memory={}m", limits.memory_mb),
        format!("--memory-swap={}m", limits.memory_mb),
    ];
    if let Some(cpus) = limits.cpu_cores {
        argv.push(format!("--cpus={cpus}"));
    }
    argv.push(format!(
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={}m",
        limits.tmpfs_mb
    ));
    argv.push(format!(
        "--mount=type=bind,source={workspace},target=/workspace"
    ));
    argv.push("--workdir=/workspace".to_owned());
    argv.push(format!("--user={}", opts.user));
    argv.push("--label=ai-guard.profile=hector-local-pro-v1".to_owned());
    argv.push("--label=ai-guard.allow-external=false".to_owned());
    argv.push(format!(
        "--label=ai-guard.tenant-id={}",
        validated.config.worker_identity.tenant_id
    ));

    for (k, v) in child_env {
        argv.push("-e".to_owned());
        argv.push(format!("{k}={v}"));
    }

    argv.push(opts.image.clone());
    argv.extend(command.iter().cloned());

    Ok(ContainerConfinementPlanV1 {
        engine_kind: engine_kind.to_owned(),
        engine_program,
        image: opts.image.clone(),
        user: opts.user.clone(),
        network_mode,
        read_only_rootfs: true,
        cap_drop_all: true,
        no_new_privileges: true,
        host_home_mounted: false,
        argv,
    })
}

/// Build a deterministic, secret-free `ConfinementPlanV1` without mutating host state.
pub fn plan_confined_execution(
    validated: &ValidatedLocalProConfig,
    command: &[String],
) -> Result<ConfinementPlanV1> {
    let ambient_keys: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    plan_confined_execution_with_ambient_keys(validated, command, ambient_keys)
}

/// Pure testable variant accepting explicit ambient env key names.
pub fn plan_confined_execution_with_ambient_keys<I, K>(
    validated: &ValidatedLocalProConfig,
    command: &[String],
    ambient_keys: I,
) -> Result<ConfinementPlanV1>
where
    I: IntoIterator<Item = K>,
    K: AsRef<str>,
{
    validate_command(command)?;

    let (home_override, tmp_override) = match validated.config.backend {
        LocalProBackendV1::MacosSeatbelt => {
            let tmp = validated.private_temp_dir.to_string_lossy().into_owned();
            (tmp.clone(), tmp)
        }
        LocalProBackendV1::DockerRootless
        | LocalProBackendV1::PodmanRootless
        | LocalProBackendV1::LinuxBubblewrap => ("/tmp".to_owned(), "/tmp".to_owned()),
    };

    let zero_secret =
        build_zero_secret_environment(validated, ambient_keys, &home_override, &tmp_override)?;

    let backend_plan = match validated.config.backend {
        LocalProBackendV1::MacosSeatbelt => {
            ConfinementBackendPlanV1::MacosSeatbelt(generate_seatbelt_profile(validated)?)
        }
        LocalProBackendV1::LinuxBubblewrap => ConfinementBackendPlanV1::LinuxBubblewrap(
            generate_bubblewrap_plan(validated, &zero_secret.env, command)?,
        ),
        LocalProBackendV1::DockerRootless | LocalProBackendV1::PodmanRootless => {
            ConfinementBackendPlanV1::Container(generate_container_plan(
                validated,
                &zero_secret.env,
                command,
            )?)
        }
    };

    let egress = summarize_egress(validated);
    let child_env_keys: Vec<String> = zero_secret.env.keys().cloned().collect();

    let mut plan = ConfinementPlanV1 {
        schema_version: HECTOR_LOCAL_PRO_SCHEMA_VERSION,
        profile: "hector_local_pro_v1".to_owned(),
        backend: validated.config.backend,
        allow_external: false,
        non_interactive: true,
        inbound_ports_opened: 0,
        workspace_root: validated.workspace_root.to_string_lossy().into_owned(),
        private_temp_dir: validated.private_temp_dir.to_string_lossy().into_owned(),
        limits: validated.config.limits.clone(),
        egress,
        scrubbed_ambient_secret_keys: zero_secret.scrubbed_ambient_keys,
        child_env_keys,
        command: command.to_vec(),
        plan_sha256: String::new(),
        backend_plan,
        child_env: zero_secret.env,
    };

    let canonical_bytes = serde_json::to_vec(&plan).context("serialize confinement plan")?;
    plan.plan_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&canonical_bytes)));
    Ok(plan)
}

/// Execute `command` non-interactively under the configured confinement backend.
/// Fails closed if the backend is unavailable — NEVER falls back to unconfined host execution!
pub async fn run_confined_execution(
    validated: &ValidatedLocalProConfig,
    command: &[String],
) -> Result<LocalProRunOutcomeV1> {
    let availability = check_backend_availability(validated);
    ensure!(
        availability.available,
        "refused fail-closed: backend '{}' is unavailable ({}); never falling back to unconfined host execution",
        availability.backend.as_str(),
        availability.detail
    );

    let plan = plan_confined_execution(validated, command)?;
    let deadline = Duration::from_secs(validated.config.limits.timeout_seconds);

    match &plan.backend_plan {
        ConfinementBackendPlanV1::MacosSeatbelt(profile) => {
            run_macos_seatbelt(validated, &plan, profile, deadline).await
        }
        ConfinementBackendPlanV1::LinuxBubblewrap(bw_plan) => {
            run_linux_bubblewrap(&plan, bw_plan, deadline).await
        }
        ConfinementBackendPlanV1::Container(container_plan) => {
            run_rootless_container(&plan, container_plan, deadline).await
        }
    }
}

async fn run_macos_seatbelt(
    validated: &ValidatedLocalProConfig,
    plan: &ConfinementPlanV1,
    profile: &SeatbeltProfileV1,
    deadline: Duration,
) -> Result<LocalProRunOutcomeV1> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (validated, plan, profile, deadline);
        bail!("refused fail-closed: macos_seatbelt execution is only supported on macOS");
    }

    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        // Place the SBPL policy in a dedicated host-only 0700 temp directory OUTSIDE
        // `validated.private_temp_dir` (which is writable by the worker) so a concurrent
        // worker process cannot overwrite the profile before `sandbox-exec` parses it.
        let policy_dir = tempfile::Builder::new()
            .prefix(".hector-local-pro-sbpl-")
            .tempdir()
            .context("failed to create host-only Seatbelt profile directory")?;
        std::fs::set_permissions(policy_dir.path(), std::fs::Permissions::from_mode(0o700))
            .context("failed to set 0700 permissions on host-only Seatbelt directory")?;
        let mut profile_file = tempfile::Builder::new()
            .prefix("policy-")
            .suffix(".sb")
            .tempfile_in(policy_dir.path())
            .context("failed to create private Seatbelt profile file")?;
        std::fs::set_permissions(profile_file.path(), std::fs::Permissions::from_mode(0o600))
            .context("failed to set 0600 permissions on Seatbelt profile")?;
        profile_file
            .write_all(profile.sbpl.as_bytes())
            .context("failed to write Seatbelt profile")?;
        profile_file.flush()?;
        let profile_path = profile_file.path().to_owned();

        let mut cmd = Command::new(&profile.sandbox_exec_path);
        cmd.arg("-f")
            .arg(&profile_path)
            .arg("--")
            .args(&plan.command)
            .current_dir(&validated.workspace_root)
            .env_clear()
            .envs(&plan.child_env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Isolate the sandboxed worker in its own process group so a timeout kills
        // forked grandchildren too (`killpg`).
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let outcome = spawn_and_collect_bounded(cmd, plan, deadline, true, || {}).await;
        drop(profile_file);
        drop(policy_dir);
        outcome
    }
}

async fn run_linux_bubblewrap(
    plan: &ConfinementPlanV1,
    bw_plan: &BubblewrapPlanV1,
    deadline: Duration,
) -> Result<LocalProRunOutcomeV1> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (plan, bw_plan, deadline);
        bail!("refused fail-closed: linux_bubblewrap execution is only supported on Linux");
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::os::fd::FromRawFd;

        // Create an anonymous O_CLOEXEC pipe to feed the compiled seccomp-BPF bytecode on seccomp_fd.
        let mut pipe_fds = [0i32; 2];
        let rc = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) };
        ensure!(rc == 0, "failed to create seccomp pipe");
        let read_fd = pipe_fds[0];
        let write_fd = pipe_fds[1];
        let mut writer = unsafe { std::fs::File::from_raw_fd(write_fd) };
        let write_res = writer.write_all(&bw_plan.seccomp_filter.bytecode);
        drop(writer);
        if let Err(err) = write_res {
            unsafe {
                libc::close(read_fd);
            }
            return Err(err).context("failed to write seccomp-BPF filter to pipe");
        }
        let target_fd = bw_plan.seccomp_fd as i32;

        let mut cmd = Command::new(&bw_plan.bwrap_program);
        cmd.args(&bw_plan.argv)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        unsafe {
            cmd.pre_exec(move || {
                if read_fd != target_fd {
                    if libc::dup2(read_fd, target_fd) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::close(read_fd);
                }
                let flags = libc::fcntl(target_fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(target_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
        // Close the parent's copy of `read_fd` immediately after spawn (whether spawn succeeds or fails).
        let mut read_fd_slot = Some(read_fd);
        let outcome = spawn_and_collect_bounded(cmd, plan, deadline, false, || {
            if let Some(fd) = read_fd_slot.take() {
                unsafe {
                    libc::close(fd);
                }
            }
        })
        .await;
        if let Some(fd) = read_fd_slot.take() {
            unsafe {
                libc::close(fd);
            }
        }
        outcome
    }
}

async fn run_rootless_container(
    plan: &ConfinementPlanV1,
    container_plan: &ContainerConfinementPlanV1,
    deadline: Duration,
) -> Result<LocalProRunOutcomeV1> {
    if container_plan.network_mode != "none" {
        ensure_internal_network(container_plan).await?;
    }
    let mut cmd = engine_cli_command(&container_plan.engine_program);
    cmd.args(&container_plan.argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    spawn_and_collect_bounded(cmd, plan, deadline, false, || {}).await
}

/// Host docker/podman CLI with a cleared environment that keeps only the client socket
/// discovery vars (never passed into the container; container env is set exclusively via
/// explicit `-e` flags), so every engine call targets the same daemon.
fn engine_cli_command(engine_program: &str) -> Command {
    let mut cmd = Command::new(engine_program);
    cmd.env_clear();
    for host_var in [
        "HOME",
        "XDG_RUNTIME_DIR",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "CONTAINER_HOST",
    ] {
        if let Ok(val) = std::env::var(host_var) {
            cmd.env(host_var, val);
        }
    }
    cmd
}

/// `loopback_egress_network` must be an engine network without external gateway
/// (`network inspect` reports `Internal=true`); anything else is refused fail-closed.
async fn ensure_internal_network(container_plan: &ContainerConfinementPlanV1) -> Result<()> {
    let network = container_plan.network_mode.as_str();
    let mut cmd = engine_cli_command(&container_plan.engine_program);
    cmd.args(["network", "inspect", "--format", "{{.Internal}}", network])
        .kill_on_drop(true);
    let out = timeout(Duration::from_secs(15), cmd.output())
        .await
        .context("refused fail-closed: container network inspect timed out")?
        .context("failed to run container network inspect")?;
    let internal = String::from_utf8_lossy(&out.stdout);
    ensure!(
        out.status.success() && internal.trim() == "true",
        "refused fail-closed: container network '{network}' is not internal (network inspect Internal='{}'); loopback egress requires an internal network",
        internal.trim()
    );
    Ok(())
}

async fn spawn_and_collect_bounded<F: FnOnce()>(
    mut cmd: Command,
    plan: &ConfinementPlanV1,
    deadline: Duration,
    kill_process_group: bool,
    after_spawn: F,
) -> Result<LocalProRunOutcomeV1> {
    let spawn_res = cmd.spawn();
    after_spawn();
    let mut child = spawn_res.context("failed to spawn confined Local Pro process")?;
    let child_pid = child.id();
    let stdout_pipe = child
        .stdout
        .take()
        .context("confined child stdout unavailable")?;
    let stderr_pipe = child
        .stderr
        .take()
        .context("confined child stderr unavailable")?;

    let mut stdout_task = tokio::spawn(read_bounded_stream(stdout_pipe, MAX_CAPTURED_OUTPUT_BYTES));
    let mut stderr_task = tokio::spawn(read_bounded_stream(stderr_pipe, MAX_CAPTURED_OUTPUT_BYTES));

    let (exit_code, timed_out) = match timeout(deadline, child.wait()).await {
        Ok(status_res) => {
            let status = status_res.context("failed waiting for confined child")?;
            (status.code(), false)
        }
        Err(_) => {
            #[cfg(unix)]
            if kill_process_group
                && let Some(pid) = child_pid
                && let Ok(pgid) = i32::try_from(pid)
            {
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
            (None, true)
        }
    };
    #[cfg(not(unix))]
    let _ = (kill_process_group, child_pid);

    let drain_grace = if timed_out {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(2)
    };
    let (stdout_bytes, stdout_truncated) = match timeout(drain_grace, &mut stdout_task).await {
        Ok(joined) => joined.context("stdout collector task failed")??,
        Err(_) => {
            stdout_task.abort();
            (Vec::new(), true)
        }
    };
    let (stderr_bytes, stderr_truncated) = match timeout(drain_grace, &mut stderr_task).await {
        Ok(joined) => joined.context("stderr collector task failed")??,
        Err(_) => {
            stderr_task.abort();
            (Vec::new(), true)
        }
    };

    Ok(LocalProRunOutcomeV1 {
        schema_version: HECTOR_LOCAL_PRO_SCHEMA_VERSION,
        profile: plan.profile.clone(),
        backend: plan.backend,
        allow_external: false,
        non_interactive: true,
        plan_sha256: plan.plan_sha256.clone(),
        exit_code,
        timed_out,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        stdout_truncated,
        stderr_truncated,
        scrubbed_ambient_secret_keys: plan.scrubbed_ambient_secret_keys.clone(),
    })
}

async fn read_bounded_stream<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(buf.len());
        if remaining > 0 {
            let take = remaining.min(n);
            buf.extend_from_slice(&chunk[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((buf, truncated))
}
