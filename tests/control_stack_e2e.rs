//! Real Docker Compose rehearsal on a fresh project and private configuration.
#![cfg(unix)]

#[path = "support/resource_names.rs"]
mod resource_names;

use agentsandbox::runtime::{Runtime, RuntimeKind};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    net::TcpListener,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::process::Command;

const COMPOSE: &str = include_str!("../deploy/docker/compose.yaml");
// Port adaptation (G01 reconciliation, 2026-11-25): the integration Compose
// parameterizes the control image; match that declaration instead of the
// literal image line of the 2026-11-18 snapshot. Still exactly three services.
const DEFAULT_IMAGE: &str = "    image: ${AI_GUARD_CONTROL_IMAGE:-agentsandbox-control:local}\n";

struct Stack {
    runtime: Runtime,
    endpoint: String,
    name: String,
    work_dir: PathBuf,
    proof_file: PathBuf,
    owned_project: AtomicBool,
    gateway_port: u16,
    dashboard_port: u16,
    allow_rootful: bool,
}

impl Stack {
    async fn read_engine(&self, args: &[&str]) -> Result<String> {
        let arguments = ["--host", &self.endpoint]
            .into_iter()
            .chain(args.iter().copied())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let output = self
            .runtime
            .cli(&arguments, Duration::from_secs(15))
            .await?;
        ensure!(
            !output.truncated,
            "Docker inventory exceeded its response bound"
        );
        Ok(String::from_utf8(output.bytes)?.trim().to_owned())
    }

    async fn project_resources(&self, args: &[&str]) -> Result<Vec<String>> {
        let label = format!("label=com.docker.compose.project={}", self.name);
        let argv = [args, &["--filter", &label, "--quiet"]].concat();
        let inventory = self.read_engine(&argv).await?;
        let mut rows: Vec<_> = inventory.lines().map(str::to_owned).collect();
        rows.sort_unstable();
        Ok(rows)
    }

    fn cli(&self, operation: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
        command
            .arg(operation)
            .arg("--config-dir")
            .arg(self.work_dir.join("config"))
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }

    async fn compose_action(&self, action: &str, initialize_new: bool) -> Result<String> {
        let mut command = self.cli(action);
        command
            .args(["--runtime", "docker", "--runtime-endpoint", &self.endpoint])
            .args(["--stack-name", &self.name, "--source"])
            .arg(self.work_dir.join("source"))
            .arg("--runtime-program")
            .arg(&self.runtime.invocation().approved_entry);
        if action == "up" {
            command.args(["--gateway-port", &self.gateway_port.to_string()]);
            command.args(["--dashboard-port", &self.dashboard_port.to_string()]);
            if initialize_new {
                command.args([
                    "--initialize-new",
                    "--initial-operator-name",
                    "Control stack operator",
                    "--initial-operator-organization",
                    "Local Docker validation",
                ]);
            }
            if self.allow_rootful {
                command.arg("--allow-rootful-runtime");
            }
        }
        cli_output(command, action).await
    }

    async fn audit_head(&self) -> Result<Value> {
        let mut command = self.cli("verify-audit");
        let origin = format!("http://127.0.0.1:{}", self.gateway_port);
        command
            .arg("--credential-file")
            .arg(self.work_dir.join("config/native-local/credential"));
        command.args(["--gateway", &origin]);
        let output = cli_output(command, "verify-audit").await?;
        let audit: Value =
            serde_json::from_str(&output).context("invalid audit verification JSON")?;
        ensure!(
            audit["valid"] == true,
            "audit verification did not report valid=true"
        );
        let count = audit["event_count"]
            .as_u64()
            .context("missing audit count")?;
        let head = audit["head_hash"].as_str().context("missing audit head")?;
        ensure!(
            count > 0 && hex_digest(head),
            "no durable audit head was observed"
        );
        Ok(json!({"valid": true, "event_count": count, "head_hash": head}))
    }

    /// Read one event hash from a stopped, retained Docker volume through a
    /// disposable container with a read-only volume mount. The database copy
    /// stays inside the private TempDir; only sequence/hash/size are returned.
    async fn audit_hash_at(
        &self,
        volume: &str,
        image_id: &str,
        sequence: u64,
    ) -> Result<(String, u64)> {
        ensure!(
            volume.starts_with(&format!("{}_", self.name))
                && volume
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
            "audit inspection was given a volume outside the test project"
        );
        let helper_name = resource_names::prefix_name(&format!(
            "c5-audit-reader-{}",
            uuid::Uuid::new_v4().simple()
        ))?;
        let helper_project_label = format!("com.ai-guard.test-project={}", self.name);
        let mount = format!("type=volume,source={volume},target=/data,readonly");
        let create_args = [
            "run",
            "--detach",
            "--name",
            helper_name.as_str(),
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--label",
            "com.ai-guard.test=control-stack-audit-prefix",
            "--label",
            helper_project_label.as_str(),
            "--pids-limit",
            "32",
            "--memory",
            "128m",
            "--mount",
            mount.as_str(),
            "--entrypoint",
            "/bin/sh",
            image_id,
            "-c",
            "sleep 300",
        ];
        let helper_id = self.read_engine(&create_args).await?;
        ensure!(
            helper_id.len() >= 12 && helper_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "runtime returned an invalid audit-reader container ID"
        );

        let read_result: Result<(String, u64)> = async {
            let helper_paths = self
                .read_engine(&[
                    "container",
                    "exec",
                    &helper_id,
                    "/bin/sh",
                    "-c",
                    "find /data -type f -name 'events.sqlite*' -print",
                ])
                .await?;
            let paths: Vec<_> = helper_paths.lines().map(str::trim).collect();
            ensure!(!paths.is_empty(), "retained audit database was not found");
            ensure!(
                !paths.iter().any(|path| path.ends_with("events.sqlite-wal")),
                "stopped audit database still has an uncheckpointed WAL"
            );

            let mut database = None;
            for source in paths {
                ensure!(
                    source.starts_with("/data/")
                        && !source.contains("/../")
                        && !source.contains('\n')
                        && !source.contains('\r'),
                    "audit database inspection returned an invalid path"
                );
                let filename = Path::new(source)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .context("audit database filename is not UTF-8")?;
                ensure!(
                    matches!(
                        filename,
                        "events.sqlite" | "events.sqlite-wal" | "events.sqlite-shm"
                    ),
                    "audit database inspection returned an unexpected file"
                );
                let destination = self.work_dir.join(filename);
                let engine_source = format!("{helper_id}:{source}");
                self.read_engine(&[
                    "container",
                    "cp",
                    engine_source.as_str(),
                    destination
                        .to_str()
                        .context("private audit-copy path is not UTF-8")?,
                ])
                .await?;
                if filename == "events.sqlite" {
                    database = Some(destination);
                }
            }
            let database = database.context("retained audit database file is missing")?;
            let database_size = fs::metadata(&database)?.len();
            let database_uri = sqlite_immutable_uri(&database)?;
            let connection = Connection::open_with_flags(
                &database_uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
            .context("open copied audit database immutable and read-only")?;
            let sqlite_integrity: String =
                connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
            ensure!(
                sqlite_integrity == "ok",
                "copied audit database failed SQLite integrity check"
            );
            let sequence =
                i64::try_from(sequence).context("audit sequence exceeds SQLite range")?;
            let hash: String = connection.query_row(
                "SELECT hash FROM events WHERE seq = ?1",
                [sequence],
                |row| row.get(0),
            )?;
            ensure!(hex_digest(&hash), "retained audit event hash is invalid");
            Ok((hash, database_size))
        }
        .await;

        // The helper is an owned test resource; remove only its captured ID.
        let cleanup = self
            .read_engine(&["container", "rm", "--force", &helper_id])
            .await;
        match (read_result, cleanup) {
            (Ok(result), Ok(_)) => Ok(result),
            (Err(error), Ok(_)) => Err(error),
            (Ok(_), Err(error)) => {
                Err(error.context("remove read-only audit inspection container"))
            }
            (Err(error), Err(cleanup_error)) => Err(error.context(format!(
                "read-only audit inspection cleanup failed: {cleanup_error}"
            ))),
        }
    }

    /// Close only resources in the fresh project whose empty preflight this
    /// test recorded. Verify engine labels and attachment state before removing
    /// its reserved audit volume.
    async fn cleanup_owned_resources(&self) -> Result<Value> {
        if !self.owned_project.load(Ordering::Acquire) {
            return Ok(json!({"status": "not_needed", "project_was_reserved": false}));
        }

        let helper_label = format!("label=com.ai-guard.test-project={}", self.name);
        let helper_ids = self
            .read_engine(&[
                "container",
                "ls",
                "--all",
                "--filter",
                helper_label.as_str(),
                "--quiet",
            ])
            .await?;
        for id in helper_ids
            .lines()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            let labels: Value = serde_json::from_str(
                &self
                    .read_engine(&[
                        "container",
                        "inspect",
                        "--format",
                        "{{json .Config.Labels}}",
                        id,
                    ])
                    .await?,
            )?;
            ensure!(
                labels["com.ai-guard.test"] == "control-stack-audit-prefix"
                    && labels["com.ai-guard.test-project"] == self.name,
                "refuse cleanup of an unowned audit inspection container"
            );
            self.read_engine(&["container", "rm", "--force", id])
                .await?;
        }

        let container_query = ["container", "ls", "--all"];
        if !self.project_resources(&container_query).await?.is_empty() {
            self.compose_action("down", false)
                .await
                .context("stop the test-owned control project")?;
        }
        ensure!(
            self.project_resources(&container_query).await?.is_empty(),
            "test-owned Compose containers remain after cleanup"
        );

        let network_label = format!("label=com.docker.compose.project={}", self.name);
        let network_inventory = self
            .read_engine(&[
                "network",
                "ls",
                "--filter",
                network_label.as_str(),
                "--format",
                "{{.Name}}",
            ])
            .await?;
        let networks: Vec<_> = network_inventory
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        for network in networks {
            let expected_control = format!("{}_control", self.name);
            let expected_publication = format!("{}_publication", self.name);
            ensure!(
                network == expected_control || network == expected_publication,
                "refuse cleanup of an unexpected project network"
            );
            let labels: Value = serde_json::from_str(
                &self
                    .read_engine(&[
                        "network",
                        "inspect",
                        "--format",
                        "{{json .Labels}}",
                        network,
                    ])
                    .await?,
            )?;
            ensure!(
                labels["com.docker.compose.project"] == self.name,
                "refuse cleanup of a network with another Compose owner"
            );
            let attached = self
                .read_engine(&[
                    "network",
                    "inspect",
                    "--format",
                    "{{len .Containers}}",
                    network,
                ])
                .await?;
            ensure!(
                attached == "0",
                "refuse cleanup of a test network with attached containers"
            );
            self.read_engine(&["network", "rm", network]).await?;
        }

        let volumes = self.project_resources(&["volume", "ls"]).await?;
        ensure!(
            volumes.len() <= 1,
            "refuse cleanup when the test project has unexpected volumes"
        );
        let mut volume_removed = false;
        if let Some(volume) = volumes.first() {
            ensure!(
                volume == &format!("{}_audit_data", self.name),
                "refuse cleanup of a volume outside the reserved audit volume"
            );
            let labels: Value = serde_json::from_str(
                &self
                    .read_engine(&["volume", "inspect", "--format", "{{json .Labels}}", volume])
                    .await?,
            )?;
            ensure!(
                labels["com.docker.compose.project"] == self.name
                    && labels["com.docker.compose.volume"] == "audit_data",
                "refuse cleanup of a volume with another Compose owner"
            );
            let attached = self
                .read_engine(&[
                    "container",
                    "ls",
                    "--all",
                    "--filter",
                    &format!("volume={volume}"),
                    "--quiet",
                ])
                .await?;
            ensure!(
                attached.is_empty(),
                "refuse cleanup of the audit volume while a container is attached"
            );
            self.read_engine(&["volume", "rm", volume]).await?;
            volume_removed = true;
        }
        ensure!(
            self.project_resources(&["network", "ls"]).await?.is_empty()
                && self.project_resources(&["volume", "ls"]).await?.is_empty(),
            "test project resources remain after targeted cleanup"
        );
        Ok(json!({
            "status": "PASS",
            "project_was_reserved": true,
            "containers_absent": true,
            "networks_absent": true,
            "audit_volume_removed": volume_removed,
        }))
    }

    async fn exercise(&self, image: &str, report: &mut Value) -> Result<()> {
        report["stage"] = json!("preflight");
        for args in [
            ["container", "ls", "--all"].as_slice(),
            &["volume", "ls"],
            &["network", "ls"],
        ] {
            ensure!(
                self.project_resources(args).await?.is_empty(),
                "test project is already in use"
            );
        }
        self.owned_project.store(true, Ordering::Release);
        let image_id = self
            .read_engine(&["image", "inspect", "--format", "{{.Id}}", image])
            .await?;
        ensure!(
            image_id.strip_prefix("sha256:").is_some_and(hex_digest),
            "invalid control image ID"
        );
        report["control_image_id"] = json!(image_id);
        ensure!(
            COMPOSE.matches(DEFAULT_IMAGE).count() == 4,
            "expected the inactive native initializer plus three control service image declarations"
        );
        let compose_dir = self.work_dir.join("source/deploy/docker");
        fs::create_dir_all(&compose_dir)?;
        // The shipped service already has `pull_policy: never`; replace only
        // the image line so no duplicate YAML key is introduced.
        let image_declaration = format!("    image: \"{image}\"\n");
        fs::write(
            compose_dir.join("compose.yaml"),
            COMPOSE.replace(DEFAULT_IMAGE, &image_declaration),
        )?;

        let mut retained_volume: Option<Vec<String>> = None;
        let mut original_head: Option<Value> = None;
        let container_query = ["container", "ls", "--all"];
        let volume_query = ["volume", "ls"];
        for phase in ["initial", "restarted"] {
            report["stage"] = json!(format!("{phase} up"));
            eprintln!("C5 stage {phase} up");
            let output = self.compose_action("up", phase == "initial").await?;
            ensure!(
                output
                    .lines()
                    .any(|line| line == format!("Gateway: http://127.0.0.1:{}", self.gateway_port)),
                "up did not announce the expected gateway"
            );
            ensure!(
                output
                    .lines()
                    .any(|line| line
                        == format!("Dashboard: http://127.0.0.1:{}", self.dashboard_port)),
                "up did not announce the expected dashboard"
            );

            report["stage"] = json!(format!("{phase} audit"));
            let containers = self.project_resources(&container_query).await?;
            ensure!(
                containers.len() == 3,
                "expected three control services in the test project"
            );
            for id in containers {
                let actual_id = self
                    .read_engine(&["container", "inspect", "--format", "{{.Image}}", &id])
                    .await?;
                ensure!(
                    actual_id == image_id,
                    "a control service used a different image"
                );
            }
            let volumes = self.project_resources(&volume_query).await?;
            ensure!(
                volumes.len() == 1,
                "expected one private project audit volume"
            );
            let head = self.audit_head().await?;
            report[phase] = json!({"audit": head, "volumes": volumes});
            let mut prefix_expectation = None;
            if let (Some(before), Some(original)) = (&original_head, &retained_volume) {
                let previous_count = before["event_count"]
                    .as_u64()
                    .context("initial audit count is missing")?;
                let current_count = head["event_count"]
                    .as_u64()
                    .context("restarted audit count is missing")?;
                ensure!(
                    current_count >= previous_count,
                    "the durable audit event count regressed after restart"
                );
                if current_count == previous_count {
                    ensure!(
                        head["head_hash"] == before["head_hash"],
                        "the audit head changed without a new event"
                    );
                }
                ensure!(
                    &volumes == original,
                    "the project did not reuse its audit volume"
                );
                let initial_hash = before["head_hash"]
                    .as_str()
                    .context("initial audit hash is missing")?;
                let restarted_hash = head["head_hash"]
                    .as_str()
                    .context("restarted audit hash is missing")?
                    .to_owned();
                prefix_expectation = Some((
                    previous_count,
                    initial_hash.to_owned(),
                    current_count,
                    restarted_hash,
                ));
            } else {
                original_head = Some(head);
                retained_volume = Some(volumes.clone());
            }

            report["stage"] = json!(format!("{phase} down"));
            eprintln!("C5 stage {phase} down");
            self.compose_action("down", false).await?;
            ensure!(
                self.project_resources(&container_query).await?.is_empty(),
                "down left control containers in the project"
            );
            ensure!(
                volumes == self.project_resources(&volume_query).await?,
                "down did not retain the audit volume"
            );
            if let Some((sequence, initial_hash, restarted_count, restarted_hash)) =
                prefix_expectation
            {
                let retained_volume = volumes
                    .first()
                    .context("retained audit volume is missing after down")?;
                report["stage"] = json!("restarted audit prefix");
                let (retained_hash, database_size) = self
                    .audit_hash_at(retained_volume, &image_id, sequence)
                    .await?;
                ensure!(
                    retained_hash == initial_hash,
                    "the initial audit head is not the retained chain prefix"
                );
                report["audit_prefix_check"] = json!({
                    "sequence": sequence,
                    "hash": retained_hash,
                    "matches_initial_head": true,
                    "sqlite_integrity": "ok",
                    "database_size_bytes": database_size,
                    "restarted_event_count": restarted_count,
                    "restarted_head_hash": restarted_hash,
                });
            }
        }
        report["stage"] = json!("complete");
        Ok(())
    }
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn sqlite_immutable_uri(path: &Path) -> Result<String> {
    use std::fmt::Write as _;
    let path = path.to_str().context("private SQLite path is not UTF-8")?;
    let mut encoded = String::from("file:");
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'.' | b'_' | b'-') {
            encoded.push(char::from(byte));
        } else {
            write!(&mut encoded, "%{byte:02X}")?;
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    Ok(encoded)
}

async fn cli_output(mut command: Command, stage: &str) -> Result<String> {
    let output = tokio::time::timeout(Duration::from_secs(300), command.output())
        .await
        .with_context(|| format!("CLI {stage} timed out"))??;
    ensure!(
        output.status.success(),
        "CLI {stage} failed ({})",
        output.status
    );
    String::from_utf8(output.stdout).context("CLI output is not UTF-8")
}

#[tokio::test]
#[ignore = "requires a real Docker engine, local control image and a sanitized proof file destination"]
async fn cli_restarts_a_dedicated_control_stack_without_losing_audit() -> Result<()> {
    let endpoint = std::env::var("AGENTSANDBOX_TEST_RUNTIME_ENDPOINT")
        .context("select a local Docker Unix endpoint")?;
    ensure!(
        endpoint.starts_with("unix:///") && !endpoint.chars().any(char::is_control),
        "an explicit local Docker Unix endpoint is required"
    );
    let image = std::env::var("AGENTSANDBOX_TEST_CONTROL_IMAGE")
        .context("select a locally built control image")?;
    ensure!(
        !image.is_empty()
            && !image.starts_with('-')
            && image
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/@".contains(&byte)),
        "invalid control image reference"
    );
    let proof_file = PathBuf::from(
        std::env::var_os("AGENTSANDBOX_TEST_PROOF_FILE")
            .context("select a new sanitized proof file")?,
    );
    ensure!(
        proof_file.is_absolute()
            && proof_file.file_name().is_some()
            && proof_file.parent().is_some_and(Path::is_dir),
        "the sanitized proof file must have an absolute path in an existing directory"
    );
    let private_work = tempfile::Builder::new()
        .prefix("ai-guard-control-stack-e2e-")
        .tempdir()
        .context("create private temporary stack work directory")?;
    let work_dir = private_work.path().canonicalize()?;
    ensure!(
        !proof_file.starts_with(&work_dir),
        "the sanitized proof file cannot be inside the private work directory"
    );
    let runtime = match std::env::var_os("AGENTSANDBOX_TEST_RUNTIME_PROGRAM") {
        Some(program) => Runtime::with_program(RuntimeKind::Docker, Path::new(&program))?,
        None => Runtime::new(RuntimeKind::Docker)?,
    };
    let gateway = TcpListener::bind("127.0.0.1:0")?;
    let dashboard = TcpListener::bind("127.0.0.1:0")?;
    let stack_name =
        resource_names::prefix_name(&format!("aigqa-{}", uuid::Uuid::new_v4().simple()))?;
    let stack = Stack {
        runtime,
        endpoint,
        name: stack_name,
        work_dir,
        proof_file,
        owned_project: AtomicBool::new(false),
        gateway_port: gateway.local_addr()?.port(),
        dashboard_port: dashboard.local_addr()?.port(),
        allow_rootful: std::env::var("AGENTSANDBOX_TEST_ALLOW_ROOTFUL").as_deref() == Ok("1"),
    };
    // Compose must own both binds. Concurrent use of either port fails the test.
    drop((gateway, dashboard));
    eprintln!("C5 control stack qualification started");
    let mut report = json!({
        "stack": stack.name,
        "gateway_port": stack.gateway_port,
        "dashboard_port": stack.dashboard_port,
        "control_image": image,
        "allow_rootful_runtime": stack.allow_rootful,
    });
    let exercise_result = stack.exercise(&image, &mut report).await;
    let cleanup_result = stack.cleanup_owned_resources().await;
    report["cleanup"] = match &cleanup_result {
        Ok(summary) => summary.clone(),
        Err(_) => json!({"status": "FAIL"}),
    };
    let outcome = match (exercise_result, cleanup_result) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(error), Ok(_)) => Err(error),
        (Ok(()), Err(error)) => Err(error.context("test-owned resource cleanup failed")),
        (Err(error), Err(cleanup_error)) => Err(error.context(format!(
            "test-owned resource cleanup also failed: {cleanup_error}"
        ))),
    };
    report["status"] = json!(if outcome.is_ok() { "PASS" } else { "FAIL" });
    let audit_summary = |phase: &str| {
        report[phase].get("audit").map(|audit| {
            json!({
                "valid": audit["valid"],
                "event_count": audit["event_count"],
                "head_sha256": audit["head_hash"],
            })
        })
    };
    let proof = json!({
        "schema_version": 1,
        "status": report["status"],
        "stage": report["stage"],
        "runtime": "docker",
        "allow_rootful_runtime": stack.allow_rootful,
        "control_image_sha256": report["control_image_id"],
        "initial_audit": audit_summary("initial"),
        "restarted_audit": audit_summary("restarted"),
        "audit_prefix_check": report["audit_prefix_check"],
        "cleanup": report["cleanup"],
    });
    let mut proof_output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stack.proof_file)
        .context("create sanitized control-stack proof file")?;
    proof_output.write_all(&serde_json::to_vec_pretty(&proof)?)?;
    proof_output.write_all(b"\n")?;
    drop(proof_output);
    outcome.with_context(|| format!("control stack test failed at stage {}", report["stage"]))
}
