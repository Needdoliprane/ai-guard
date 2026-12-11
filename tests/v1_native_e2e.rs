//! Native V1 end-to-end qualification tests using the real `agentsandbox`
//! binary, native owned SQLite Store15 sources, offline backup/enrollment/target
//! provisioning, owned HTTP control routes, all three Jev engines, and real
//! Docker/Podman worker execution. Zero Legacy paths, zero `--data`, zero
//! `runner`/`viewer` shared credentials.
#![cfg(unix)]

#[path = "support/resource_names.rs"]
mod resource_names;

use agentsandbox::{
    broker_registry::{
        owned_execution::{OwnedBrokerExecutionOperationV1, OwnedExecutionTargetV1},
        owned_reservation::{
            OWNED_RESERVATION_PROFILE_V1, OWNED_RESERVATION_VERSION_V1, OwnedReservationSubjectV1,
            OwnedSupervisedReservationRequestV1, OwnedSupervisedReservationResultV1,
        },
        owned_supervision::{OwnedBrokerIdentityViewV2, OwnedBrokerSelfViewV2},
    },
    control::{
        AdmissionV1, NetworkV1, RestartPolicyV1, RuntimeKindV1, SecurityPresetV1,
        SupervisedAdmissionV1, SupervisionProtocolV1, content_hash,
        session_control::{ProvisionSessionLaunchTargetV1, SessionLaunchTargetRecordV1},
        session_execution::{
            OwnedInitialDecisionRequestV1, OwnedInitialDecisionResultV1, OwnedLaunchMaterialV1,
            SessionExecutionTargetV1, SessionLaunchTemplateV1,
        },
    },
    identity::PrincipalRefV1,
    model::{CommandSpec, Outcome},
    policy::Policy,
    runtime::{ContainerPurpose, ContainerSpec, ManagedRuntime, NetworkMode, Runtime, RuntimeKind},
    workspace::{Limits, prepare_workspace},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    time::timeout,
};
use uuid::Uuid;

const CLI: &str = env!("CARGO_BIN_EXE_agentsandbox");
const TENANT: &str = "tenant-a";
const ORG: &str = "org-a";

fn resolve_cli_binary() -> Result<(PathBuf, Option<String>)> {
    use sha2::{Digest, Sha256};
    if let Some(override_path) = std::env::var_os("AGENTSANDBOX_TEST_AUDITED_EXPORT_CLI") {
        let path = PathBuf::from(override_path);
        let bytes =
            fs::read(&path).context("failed to read AGENTSANDBOX_TEST_AUDITED_EXPORT_CLI")?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if let Ok(expected) = std::env::var("AGENTSANDBOX_TEST_AUDITED_EXPORT_CLI_SHA256") {
            ensure!(
                actual == expected,
                "CLI sha256 mismatch: expected {expected}, got {actual}"
            );
        }
        return Ok((path, Some(actual)));
    }
    Ok((PathBuf::from(CLI), None))
}

fn private_tempdir() -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix("ai-guard-v1-e2e-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

async fn run_cli(args: &[String], phase: &str) -> Result<Output> {
    let (cli_bin, _) = resolve_cli_binary()?;
    let mut cmd = Command::new(cli_bin);
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .args(args);
    for key in ["HOME", "XDG_RUNTIME_DIR", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    let out = timeout(Duration::from_secs(45), cmd.output())
        .await
        .with_context(|| format!("{phase} timed out"))?
        .with_context(|| format!("failed to spawn {phase}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "{phase} failed with status {}: stderr={stderr} stdout={stdout}",
            out.status
        );
    }
    Ok(out)
}

async fn run_cli_json(args: &[String], phase: &str) -> Result<Value> {
    let out = run_cli(args, phase).await?;
    serde_json::from_slice(&out.stdout).with_context(|| format!("{phase} did not emit valid JSON"))
}

struct NativeInstallation {
    _root: tempfile::TempDir,
    root_path: PathBuf,
    tenants_file: PathBuf,
    manifest_file: PathBuf,
    control_revision: u64,
    operator_bearer: String,
    broker_id: Uuid,
    broker_bearer: String,
    authority_id: Uuid,
    operator_principal: PrincipalRefV1,
    policy_file: PathBuf,
}

struct RunningGateway {
    child: Child,
    origin: String,
}

impl RunningGateway {
    async fn start(
        install: &NativeInstallation,
        extra_args: &[String],
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        let (cli_bin, _) = resolve_cli_binary()?;
        let mut cmd = Command::new(cli_bin);
        cmd.env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", &install.root_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .args([
                "gateway",
                "--listen",
                "127.0.0.1:0",
                "--human-source-mode",
                "owned_sources",
                "--tenants-file",
            ])
            .arg(&install.tenants_file)
            .arg("--human-sources-manifest")
            .arg(&install.manifest_file)
            .args([
                "--human-control-config-revision",
                &install.control_revision.to_string(),
                "--policy",
            ])
            .arg(&install.policy_file)
            .args(extra_args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = cmd.spawn().context("spawn owned gateway")?;
        let mut stdout = BufReader::new(child.stdout.take().context("gateway stdout missing")?);
        let addr: std::net::SocketAddr = timeout(Duration::from_secs(20), async {
            let mut seen = Vec::new();
            loop {
                let mut line = String::new();
                let n = stdout.read_line(&mut line).await?;
                ensure!(
                    n > 0,
                    "owned gateway exited before reporting readiness; stdout={seen:?}"
                );
                if let Ok(v) = serde_json::from_str::<Value>(&line)
                    && v.get("message").and_then(Value::as_str) == Some("service.started")
                    && let Some(addr_str) = v.get("listen").and_then(Value::as_str)
                {
                    return Ok::<_, anyhow::Error>(addr_str.parse()?);
                }
                if let Some(rest) = line.strip_prefix("Gateway ") {
                    let parsed: std::net::SocketAddr = rest
                        .split_whitespace()
                        .next()
                        .with_context(|| format!("unexpected gateway readiness line: {line:?}"))?
                        .parse()?;
                    return Ok::<_, anyhow::Error>(parsed);
                }
                seen.push(line.trim().to_owned());
            }
        })
        .await??;
        ensure!(addr.ip().is_loopback(), "gateway must listen on loopback");
        tokio::spawn(async move {
            let mut line = String::new();
            while stdout.read_line(&mut line).await.unwrap_or(0) > 0 {
                line.clear();
            }
        });
        Ok(Self {
            child,
            origin: format!("http://{addr}"),
        })
    }

    async fn stop(mut self) -> Result<()> {
        if let Some(pid) = self.child.id() {
            // SAFETY: pid belongs to our direct child process that has not been reaped.
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        }
        let status = timeout(Duration::from_secs(10), self.child.wait())
            .await
            .context("owned gateway shutdown exceeded 10s")??;
        ensure!(
            status.success(),
            "owned gateway did not exit cleanly on SIGTERM: {status}"
        );
        Ok(())
    }
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(45))
        .build()?)
}

fn read_decision_event_jev(db_path: &Path, audit_seq: i64) -> Result<Value> {
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let (kind, payload): (String, String) = conn.query_row(
        "SELECT kind, payload FROM events WHERE seq = ?1",
        [audit_seq],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(
        kind == "security.decision",
        "expected security.decision at seq {audit_seq}, got {kind}"
    );
    let event: Value = serde_json::from_str(&payload)?;
    event
        .pointer("/data/jev")
        .cloned()
        .context("security.decision event omitted data.jev provenance")
}

impl NativeInstallation {
    async fn bootstrap(runtime_kind: &str, policy: Policy) -> Result<Self> {
        let root = private_tempdir()?;
        let root_path = root.path().canonicalize()?;
        let install_dir = root_path.join("installation");
        let init = run_cli_json(
            &[
                "human-sources".into(),
                "initialize-native".into(),
                "--output-dir".into(),
                install_dir.display().to_string(),
                "--tenant-id".into(),
                TENANT.into(),
                "--initial-operator-name".into(),
                "V1 Native Admin".into(),
                "--initial-operator-organization".into(),
                ORG.into(),
            ],
            "initialize-native",
        )
        .await?;
        ensure!(init["state"] == "initialized");
        let tenants_file = PathBuf::from(
            init["tenants_file"]
                .as_str()
                .context("tenants_file missing")?,
        );
        let manifest_file = PathBuf::from(
            init["human_sources_manifest"]
                .as_str()
                .context("manifest missing")?,
        );
        let control_revision = init["human_control_config_revision"]
            .as_u64()
            .context("control_revision missing")?;
        let cred_file = PathBuf::from(
            init["initial_operator"]["credential_file"]
                .as_str()
                .context("initial_operator.credential_file missing")?,
        );
        let operator_bearer = fs::read_to_string(&cred_file)?.trim().to_owned();

        // Create and verify a real offline backup before broker enrollment.
        let backup_dir = root_path.join("backup-1");
        let backup_created = run_cli_json(
            &[
                "audit-backup".into(),
                "create".into(),
                "--tenant-id".into(),
                TENANT.into(),
                "--tenants-file".into(),
                tenants_file.display().to_string(),
                "--human-sources-manifest".into(),
                manifest_file.display().to_string(),
                "--human-control-config-revision".into(),
                control_revision.to_string(),
                "--backup-dir".into(),
                backup_dir.display().to_string(),
                "--confirm-control-stopped".into(),
            ],
            "audit-backup create",
        )
        .await?;
        let backup_sha256 = backup_created["manifest"]["database_sha256"]
            .as_str()
            .context("backup database_sha256 missing")?
            .to_owned();
        let backup_verified = run_cli_json(
            &[
                "audit-backup".into(),
                "verify".into(),
                "--tenant-id".into(),
                TENANT.into(),
                "--backup-dir".into(),
                backup_dir.display().to_string(),
            ],
            "audit-backup verify",
        )
        .await?;
        ensure!(
            backup_verified["verdict"] == "verified",
            "offline backup verification failed: {backup_verified}"
        );

        // Enroll an owned broker using the verified backup.
        let authority_id = Uuid::new_v4();
        let plan_dir = root_path.join("broker-plan");
        let not_after = (chrono::Utc::now() + chrono::Duration::days(30))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let enrolled = run_cli_json(
            &[
                "human-sources".into(),
                "broker-identity".into(),
                "enroll".into(),
                "--confirm-control-stopped".into(),
                "--tenants-file".into(),
                tenants_file.display().to_string(),
                "--human-sources-manifest".into(),
                manifest_file.display().to_string(),
                "--human-control-config-revision".into(),
                control_revision.to_string(),
                "--backup-file".into(),
                backup_dir.join("tenant.sqlite").display().to_string(),
                "--backup-sha256".into(),
                backup_sha256,
                "--tenant-id".into(),
                TENANT.into(),
                "--new-broker".into(),
                "--authority-id".into(),
                authority_id.to_string(),
                "--runtime-kind".into(),
                runtime_kind.into(),
                "--lease-seconds".into(),
                "60".into(),
                "--grant-not-after".into(),
                not_after,
                "--gateway-origin".into(),
                "http://127.0.0.1:8787".into(),
                "--plan-dir".into(),
                plan_dir.display().to_string(),
            ],
            "broker-identity enroll",
        )
        .await?;
        let broker_id = Uuid::parse_str(
            enrolled["broker_id"]
                .as_str()
                .context("enrolled broker_id missing")?,
        )?;
        let broker_bearer = fs::read_to_string(plan_dir.join("bearer"))?
            .trim()
            .to_owned();

        let policy_file = root_path.join("policy.json");
        write_private_file(&policy_file, &serde_json::to_vec(&policy)?)?;

        let mut install = Self {
            _root: root,
            root_path,
            tenants_file,
            manifest_file,
            control_revision,
            operator_bearer,
            broker_id,
            broker_bearer,
            authority_id,
            operator_principal: PrincipalRefV1::HumanLocal {
                installation_id: Uuid::nil().to_string(),
                account_id: Uuid::nil().to_string(),
            },
            policy_file,
        };

        // Start once to read the committed principal identity from the real gateway.
        let gw = RunningGateway::start(&install, &[], &[]).await?;
        let client = http_client()?;
        let identity: Value = client
            .get(format!("{}/api/v1/human/identity", gw.origin))
            .bearer_auth(&install.operator_bearer)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        install.operator_principal = serde_json::from_value(identity["principal"].clone())?;
        gw.stop().await?;
        Ok(install)
    }

    fn db_path(&self) -> PathBuf {
        self.root_path.join("installation/events.sqlite")
    }

    async fn provision_target(
        &self,
        name: &str,
        argv: Vec<String>,
        runtime_kind: RuntimeKindV1,
        image_ref: &str,
        image_id: &str,
    ) -> Result<Uuid> {
        self.provision_target_with_provider(name, argv, runtime_kind, image_ref, image_id, None)
            .await
    }

    async fn provision_target_with_provider(
        &self,
        name: &str,
        argv: Vec<String>,
        runtime_kind: RuntimeKindV1,
        image_ref: &str,
        image_id: &str,
        provider_resolution: Option<agentsandbox::provider::ProviderResolutionV1>,
    ) -> Result<Uuid> {
        let target_id = Uuid::new_v4();
        let (profile, network, provider) = match &provider_resolution {
            Some(resolution) => (
                "observe".to_owned(),
                NetworkV1::Bridge,
                resolution.provider_name().to_owned(),
            ),
            None => ("strict".to_owned(), NetworkV1::None, "generic".to_owned()),
        };
        let command = ProvisionSessionLaunchTargetV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            expected_revision: 0,
            target: SessionLaunchTargetRecordV1 {
                display_name: None,
                version: 2,
                launch_target_id: target_id,
                revision: 1,
                tenant_id: TENANT.into(),
                organization_scope: ORG.into(),
                active: true,
                launchers: vec![self.operator_principal.clone()],
                execution: Some(SessionExecutionTargetV1 {
                    version: 1,
                    broker_id: self.broker_id,
                    broker_profile_id: "local".into(),
                    source_identity_hash: "c".repeat(64),
                    template: SessionLaunchTemplateV1 {
                        conversation: None,
                        version: 1,
                        command: CommandSpec {
                            argv,
                            cwd: "/workspace".into(),
                        },
                        profile,
                        runtime_kind,
                        image_ref: image_ref.into(),
                        image_id: image_id.into(),
                        network,
                        cpu_millis: 2000,
                        memory_bytes: 1_073_741_824,
                        pids_limit: 256,
                        timeout_seconds: 120,
                        security_preset: SecurityPresetV1::FixedSandboxV2,
                        restart_policy: RestartPolicyV1::No,
                        workspace_import_policy_version: 1,
                        provider,
                        capture_output: false,
                        egress: None,
                        provider_resolution,
                    },
                }),
            },
        };
        let target_file = self.root_path.join(format!("target-{name}.json"));
        write_private_file(&target_file, &serde_json::to_vec(&command)?)?;
        run_cli_json(
            &[
                "human-sources".into(),
                "provision-session-target".into(),
                "--confirm-control-stopped".into(),
                "--tenants-file".into(),
                self.tenants_file.display().to_string(),
                "--human-sources-manifest".into(),
                self.manifest_file.display().to_string(),
                "--human-control-config-revision".into(),
                self.control_revision.to_string(),
                "--target-file".into(),
                target_file.display().to_string(),
            ],
            "provision-session-target",
        )
        .await?;
        Ok(target_id)
    }
}

async fn human_contexts(
    client: &reqwest::Client,
    origin: &str,
    bearer: &str,
) -> Result<(String, String)> {
    let id: Value = client
        .get(format!("{origin}/api/v1/human/identity"))
        .bearer_auth(bearer)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let contexts = id["contexts"].as_array().context("contexts array")?;
    let personal = contexts
        .iter()
        .find(|c| c["mode"] == "personal")
        .and_then(|c| c["id"].as_str())
        .context("personal context missing")?
        .to_owned();
    let admin = contexts
        .iter()
        .find(|c| c["mode"] == "administration")
        .and_then(|c| c["id"].as_str())
        .context("administration context missing")?
        .to_owned();
    Ok((personal, admin))
}

async fn prepare_and_launch(
    client: &reqwest::Client,
    origin: &str,
    bearer: &str,
    personal_ctx: &str,
    target_id: Uuid,
) -> Result<Uuid> {
    Ok(
        prepare_and_launch_receipt(client, origin, bearer, personal_ctx, target_id)
            .await?
            .operation_id,
    )
}

async fn prepare_and_launch_receipt(
    client: &reqwest::Client,
    origin: &str,
    bearer: &str,
    personal_ctx: &str,
    target_id: Uuid,
) -> Result<agentsandbox::control::session_control::SessionLaunchReceiptV1> {
    let post_retry = |url: String, body: Value, label: &'static str| async move {
        for attempt in 0..8 {
            let res = client
                .post(&url)
                .bearer_auth(bearer)
                .header("x-aiguard-context", personal_ctx)
                .json(&body)
                .send()
                .await?;
            let status = res.status();
            let payload: Value = res.json().await?;
            if status == reqwest::StatusCode::OK {
                return Ok(payload);
            }
            if status == reqwest::StatusCode::SERVICE_UNAVAILABLE
                && payload["error"]["retry_action"].as_str() == Some("retry")
                && attempt + 1 < 8
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            bail!("{label} failed: {status} {payload}");
        }
        bail!("{label} exhausted retries");
    };
    let prepare_op = Uuid::new_v4();
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let prep = post_retry(
        format!("{origin}/api/v1/human/owned/sessions/prepare"),
        json!({
            "version": 1,
            "operation_id": prepare_op,
            "launch_target_id": target_id,
            "expected_target_revision": 1,
            "expires_at": expires_at,
        }),
        "prepare",
    )
    .await?;

    let launch_op = Uuid::new_v4();
    let launch = post_retry(
        format!("{origin}/api/v1/human/owned/sessions/launch"),
        json!({
            "version": 1,
            "operation_id": launch_op,
            "launch_target_id": target_id,
            "expected_target_revision": 1,
            "preparation_operation_id": prepare_op,
            "preparation_input_hash": prep["input_hash"],
        }),
        "launch",
    )
    .await?;
    Ok(serde_json::from_value(launch)?)
}

async fn broker_decide(
    client: &reqwest::Client,
    origin: &str,
    broker_bearer: &str,
    launch_op: Uuid,
) -> Result<(OwnedLaunchMaterialV1, String, OwnedInitialDecisionResultV1)> {
    let mat_path =
        OwnedExecutionTargetV1::launch(OwnedBrokerExecutionOperationV1::LaunchMaterial, launch_op)?
            .path();
    let mat_res = client
        .get(format!("{origin}/control{mat_path}"))
        .bearer_auth(broker_bearer)
        .send()
        .await?;
    let status = mat_res.status();
    let mat_text = mat_res.text().await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "material failed: {status} {mat_text}"
    );
    let material: OwnedLaunchMaterialV1 = serde_json::from_str(&mat_text)?;
    let material_hash = material.material_hash()?;

    let dec_path = OwnedExecutionTargetV1::launch(
        OwnedBrokerExecutionOperationV1::InitialDecision,
        launch_op,
    )?
    .path();
    let dec_res = client
        .post(format!("{origin}/control{dec_path}"))
        .bearer_auth(broker_bearer)
        .json(&OwnedInitialDecisionRequestV1 {
            version: 1,
            material_hash: material_hash.clone(),
        })
        .send()
        .await?;
    let status = dec_res.status();
    let dec_text = dec_res.text().await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "decision failed: {status} {dec_text}"
    );
    let decision: OwnedInitialDecisionResultV1 = serde_json::from_str(&dec_text)?;
    Ok((material, material_hash, decision))
}

#[allow(clippy::too_many_arguments)]
async fn broker_reserve(
    client: &reqwest::Client,
    origin: &str,
    broker_bearer: &str,
    launch_op: Uuid,
    material: &OwnedLaunchMaterialV1,
    material_hash: &str,
    decision: &OwnedInitialDecisionResultV1,
    workspace_digest: &str,
) -> Result<OwnedSupervisedReservationResultV1> {
    let id_view: OwnedBrokerIdentityViewV2 = client
        .get(format!("{origin}/control/api/v1/owned/brokers/identity"))
        .bearer_auth(broker_bearer)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let self_view: OwnedBrokerSelfViewV2 = client
        .get(format!("{origin}/control/api/v1/owned/brokers/self"))
        .bearer_auth(broker_bearer)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let authority_id = Uuid::parse_str(
        &self_view
            .view
            .broker
            .authorities
            .first()
            .context("broker authority missing")?
            .authority_id,
    )?;
    let launch_spec = material.execution.template.launch_spec(
        material.session_id,
        authority_id,
        workspace_digest,
    )?;
    let compact = Uuid::new_v4().simple().to_string();
    let intent_hash = format!("{compact}{compact}");
    let req = OwnedSupervisedReservationRequestV1 {
        version: OWNED_RESERVATION_VERSION_V1,
        profile: OWNED_RESERVATION_PROFILE_V1.into(),
        subject: OwnedReservationSubjectV1::from_engaged(&id_view.subject),
        admission: SupervisedAdmissionV1 {
            version: 1,
            protocol: SupervisionProtocolV1::BrokerSupervisionV1,
            intent_hash,
            admission: AdmissionV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                decision_request: material.decision_request()?,
                receipt: decision.receipt.clone(),
                launch: launch_spec,
            },
        },
        launch_operation_id: Some(launch_op),
        launch_material_hash: Some(material_hash.into()),
    };
    let reserve_path =
        OwnedExecutionTargetV1::broker(OwnedBrokerExecutionOperationV1::SupervisedReservation)?
            .path();
    let res = client
        .post(format!("{origin}/control{reserve_path}"))
        .bearer_auth(broker_bearer)
        .json(&req)
        .send()
        .await?;
    let status = res.status();
    let body = res.text().await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "reserve failed: {status} {body}"
    );
    let reserved: OwnedSupervisedReservationResultV1 = serde_json::from_str(&body)?;
    reserved.verify_for(&req)?;
    Ok(reserved)
}

#[tokio::test]
async fn owned_native_rust_rules_decision_backup_and_cold_restart_e2e() -> Result<()> {
    let policy = Policy {
        allowed_argv: vec![
            vec!["/usr/bin/id".into()],
            vec!["/bin/sh".into(), "-c".into(), "echo review-required".into()],
        ],
        ..Policy::default()
    };
    let install = NativeInstallation::bootstrap("docker", policy).await?;
    let fake_image = format!("sha256:{}", "a".repeat(64));
    let allow_target = install
        .provision_target(
            "allow",
            vec!["/usr/bin/id".into()],
            RuntimeKindV1::Docker,
            "agentsandbox-worker:local",
            &fake_image,
        )
        .await?;
    let review_target = install
        .provision_target(
            "review",
            vec!["/bin/sh".into(), "-c".into(), "echo review-required".into()],
            RuntimeKindV1::Docker,
            "agentsandbox-worker:local",
            &fake_image,
        )
        .await?;

    let jev_args = vec!["--jev-backend".into(), "rust-rules".into()];
    let gw = RunningGateway::start(&install, &jev_args, &[]).await?;
    let client = http_client()?;
    let (personal, admin) = human_contexts(&client, &gw.origin, &install.operator_bearer).await?;

    let allow_launch = prepare_and_launch(
        &client,
        &gw.origin,
        &install.operator_bearer,
        &personal,
        allow_target,
    )
    .await?;
    let review_launch = prepare_and_launch(
        &client,
        &gw.origin,
        &install.operator_bearer,
        &personal,
        review_target,
    )
    .await?;

    let (allow_mat, allow_hash, allow_dec) =
        broker_decide(&client, &gw.origin, &install.broker_bearer, allow_launch).await?;
    assert_eq!(allow_dec.decision.outcome, Outcome::Allow);
    assert!(!allow_dec.replayed);

    let (_rev_mat, _rev_hash, rev_dec) =
        broker_decide(&client, &gw.origin, &install.broker_bearer, review_launch).await?;
    assert_eq!(rev_dec.decision.outcome, Outcome::Deny);
    assert_eq!(rev_dec.decision.rule, "rust_rules_review_fail_closed");
    assert!(!rev_dec.replayed);

    let reserved = broker_reserve(
        &client,
        &gw.origin,
        &install.broker_bearer,
        allow_launch,
        &allow_mat,
        &allow_hash,
        &allow_dec,
        &"b".repeat(64),
    )
    .await?;
    assert!(reserved.admission.accepted);
    let worker_id = reserved
        .admission
        .worker
        .as_ref()
        .context("reserved worker missing")?
        .worker_id
        .clone();

    // Operator reads owned brokers & owned workers via the real owned HTTP API.
    let brokers: Value = client
        .get(format!("{}/api/v1/human/owned/brokers", gw.origin))
        .bearer_auth(&install.operator_bearer)
        .header("x-aiguard-context", &admin)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(brokers["items"].as_array().map(Vec::len), Some(1));

    let workers: Value = client
        .get(format!("{}/api/v1/human/workers", gw.origin))
        .bearer_auth(&install.operator_bearer)
        .header("x-aiguard-context", &admin)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(
        workers["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|w| w["worker_id"] == worker_id))
    );

    // Stop gateway cleanly, verify durable Jev provenance in Store15, then cold-restart.
    gw.stop().await?;
    let jev_allow = read_decision_event_jev(&install.db_path(), allow_dec.receipt.audit_seq)?;
    assert_eq!(jev_allow["backend"], "rust_rules");
    assert_eq!(jev_allow["outcome"], "allow");
    assert_eq!(jev_allow["status"], "evaluated");
    let jev_rev = read_decision_event_jev(&install.db_path(), rev_dec.receipt.audit_seq)?;
    assert_eq!(jev_rev["backend"], "rust_rules");
    assert_eq!(jev_rev["outcome"], "review");
    assert_eq!(jev_rev["status"], "evaluated");

    let gw2 = RunningGateway::start(&install, &jev_args, &[]).await?;
    let (_, _, replayed_allow) =
        broker_decide(&client, &gw2.origin, &install.broker_bearer, allow_launch).await?;
    assert!(replayed_allow.replayed);
    assert_eq!(
        serde_json::to_value(&replayed_allow.receipt)?,
        serde_json::to_value(&allow_dec.receipt)?
    );
    let (_, admin2) = human_contexts(&client, &gw2.origin, &install.operator_bearer).await?;
    let workers2: Value = client
        .get(format!("{}/api/v1/human/workers", gw2.origin))
        .bearer_auth(&install.operator_bearer)
        .header("x-aiguard-context", &admin2)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(
        workers2["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|w| w["worker_id"] == worker_id))
    );
    gw2.stop().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires containerized local OpenAI-compatible model (AI_GUARD_TEST_JEV_LOCAL_URL & AI_GUARD_TEST_JEV_LOCAL_MODEL)"]
async fn owned_native_jev_local_openai_e2e() -> Result<()> {
    let url = std::env::var("AI_GUARD_TEST_JEV_LOCAL_URL")
        .context("set AI_GUARD_TEST_JEV_LOCAL_URL explicitly")?;
    let model = std::env::var("AI_GUARD_TEST_JEV_LOCAL_MODEL")
        .context("set AI_GUARD_TEST_JEV_LOCAL_MODEL explicitly")?;
    let install = NativeInstallation::bootstrap("docker", Policy::default()).await?;
    let target = install
        .provision_target(
            "local-ai",
            vec!["/usr/bin/id".into()],
            RuntimeKindV1::Docker,
            "agentsandbox-worker:local",
            &format!("sha256:{}", "a".repeat(64)),
        )
        .await?;
    let jev_args = vec![
        "--jev-backend".into(),
        "local-openai".into(),
        "--jev-local-url".into(),
        url.clone(),
        "--jev-allow-local-http".into(),
        "--jev-local-model".into(),
        model.clone(),
        "--jev-local-timeout-seconds".into(),
        "12".into(),
    ];
    let gw = RunningGateway::start(&install, &jev_args, &[]).await?;
    let client = http_client()?;
    // Measure model endpoint readiness (/health) separately from decision generation time.
    let health_url = format!(
        "{}/health",
        url.split("/v1/")
            .next()
            .unwrap_or(&url)
            .trim_end_matches('/')
    );
    let ready_start = std::time::Instant::now();
    let health = client.get(&health_url).send().await?;
    ensure!(
        health.status().is_success(),
        "local model /health not ready before decision: {} ({health_url})",
        health.status()
    );
    let readiness_ms = ready_start.elapsed().as_millis();

    let (personal, _) = human_contexts(&client, &gw.origin, &install.operator_bearer).await?;
    let launch_op = prepare_and_launch(
        &client,
        &gw.origin,
        &install.operator_bearer,
        &personal,
        target,
    )
    .await?;
    let gen_start = std::time::Instant::now();
    let (_, _, dec) = broker_decide(&client, &gw.origin, &install.broker_bearer, launch_op).await?;
    let generation_ms = gen_start.elapsed().as_millis();
    gw.stop().await?;

    let jev = read_decision_event_jev(&install.db_path(), dec.receipt.audit_seq)?;
    println!(
        "v1_native_jev_local_openai readiness_ms={readiness_ms} generation_ms={generation_ms} decision={:?} jev={}",
        dec.decision.outcome, jev
    );
    assert_eq!(jev["backend"], "local_openai");
    assert_eq!(jev["requested_model"], model);
    assert_eq!(
        jev["status"], "evaluated",
        "expected local model evaluation, got {jev}"
    );
    assert!(
        generation_ms < 12_000,
        "local model decision exceeded 12s published timeout: {generation_ms}ms"
    );

    // Cold restart proves exact replay without contacting the model again.
    let gw2 = RunningGateway::start(&install, &jev_args, &[]).await?;
    let (_, _, replayed) =
        broker_decide(&client, &gw2.origin, &install.broker_bearer, launch_op).await?;
    assert!(replayed.replayed);
    assert_eq!(
        serde_json::to_value(&replayed.receipt)?,
        serde_json::to_value(&dec.receipt)?
    );
    gw2.stop().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires private 0600 TypeSafe Jev key file in AI_GUARD_TEST_JEV_KEY_FILE"]
async fn owned_native_jev_typesafe_live_e2e() -> Result<()> {
    let key_file = PathBuf::from(
        std::env::var_os("AI_GUARD_TEST_JEV_KEY_FILE")
            .context("set AI_GUARD_TEST_JEV_KEY_FILE explicitly")?,
    );
    let secret = fs::read_to_string(&key_file)?.trim().to_owned();
    ensure!(secret.len() >= 16, "Jev key file looks empty");
    let install = NativeInstallation::bootstrap("docker", Policy::default()).await?;
    let target = install
        .provision_target(
            "typesafe",
            vec!["/usr/bin/id".into()],
            RuntimeKindV1::Docker,
            "agentsandbox-worker:local",
            &format!("sha256:{}", "a".repeat(64)),
        )
        .await?;
    let jev_args = vec![
        "--jev-backend".into(),
        "typesafe".into(),
        "--jev-url".into(),
        "https://api.typesafe.ai/v1/systemone".into(),
        "--jev-model".into(),
        "jev-latest".into(),
        "--jev-key-file".into(),
        key_file.display().to_string(),
        "--jev-min-confidence".into(),
        "0.85".into(),
    ];
    let gw = RunningGateway::start(&install, &jev_args, &[]).await?;
    let client = http_client()?;
    let (personal, _) = human_contexts(&client, &gw.origin, &install.operator_bearer).await?;
    let launch_op = prepare_and_launch(
        &client,
        &gw.origin,
        &install.operator_bearer,
        &personal,
        target,
    )
    .await?;
    let (_, _, dec) = broker_decide(&client, &gw.origin, &install.broker_bearer, launch_op).await?;
    let serialized = serde_json::to_string(&dec)?;
    ensure!(
        !serialized.contains(&secret),
        "Jev secret leaked into decision response"
    );
    gw.stop().await?;

    let jev = read_decision_event_jev(&install.db_path(), dec.receipt.audit_seq)?;
    println!(
        "v1_native_jev_typesafe decision={:?} backend={} requested_model={} returned_model={} status={}",
        dec.decision.outcome, jev["backend"], jev["requested_model"], jev["model"], jev["status"]
    );
    assert_eq!(jev["backend"], "typesafe");
    assert_eq!(jev["requested_model"], "jev-latest");
    assert_eq!(jev["status"], "evaluated");
    assert!(
        jev["model"].as_str().is_some_and(|m| !m.is_empty()),
        "returned Jev model must be recorded: {jev}"
    );

    // Verify secret never appears in SQLite Store15 bytes.
    let db_bytes = fs::read(install.db_path())?;
    ensure!(
        !db_bytes
            .windows(secret.len())
            .any(|w| w == secret.as_bytes()),
        "Jev secret leaked into Store15 SQLite"
    );

    // Cold restart proves exact replay without issuing another TypeSafe API call.
    let gw2 = RunningGateway::start(&install, &jev_args, &[]).await?;
    let (_, _, replayed) =
        broker_decide(&client, &gw2.origin, &install.broker_bearer, launch_op).await?;
    assert!(replayed.replayed);
    assert_eq!(
        serde_json::to_value(&replayed.receipt)?,
        serde_json::to_value(&dec.receipt)?
    );
    gw2.stop().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires explicit Docker or Podman engine env vars and built worker image"]
async fn owned_native_real_engine_execution_and_audit_e2e() -> Result<()> {
    let runtime_kind_str =
        std::env::var("AGENTSANDBOX_TEST_RUNTIME").context("set AGENTSANDBOX_TEST_RUNTIME")?;
    let (runtime_kind, control_kind) = match runtime_kind_str.as_str() {
        "docker" => (RuntimeKind::Docker, RuntimeKindV1::Docker),
        "podman" => (RuntimeKind::Podman, RuntimeKindV1::Podman),
        other => bail!("unsupported AGENTSANDBOX_TEST_RUNTIME={other}"),
    };
    let program = PathBuf::from(
        std::env::var_os("AGENTSANDBOX_TEST_RUNTIME_PROGRAM")
            .context("set AGENTSANDBOX_TEST_RUNTIME_PROGRAM")?,
    );
    let endpoint = std::env::var("AGENTSANDBOX_TEST_RUNTIME_ENDPOINT")
        .context("set AGENTSANDBOX_TEST_RUNTIME_ENDPOINT")?;
    let image = std::env::var("AGENTSANDBOX_TEST_IMAGE").context("set AGENTSANDBOX_TEST_IMAGE")?;
    let allow_rootful = std::env::var("AGENTSANDBOX_TEST_ALLOW_ROOTFUL").as_deref() == Ok("1");
    if let (_, Some(cli_sha)) = resolve_cli_binary()? {
        println!(
            "{}",
            json!({
                "stage": "cli_selection",
                "sha256": cli_sha,
            })
        );
    }

    // 1. Verify CLI doctor on the real engine.
    let mut doctor_args = vec![
        "doctor".into(),
        "--runtime".into(),
        runtime_kind_str.clone(),
        "--runtime-program".into(),
        program.display().to_string(),
        "--runtime-endpoint".into(),
        endpoint.clone(),
    ];
    if allow_rootful {
        doctor_args.push("--allow-rootful-runtime".into());
    }
    let doctor_out = run_cli(&doctor_args, "doctor").await?;
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    println!(
        "v1_native_real_engine doctor={}",
        doctor_stdout.lines().next().unwrap_or("")
    );

    // 2. Bootstrap native Store15 + broker + target pinned to the real image.
    let argv = vec![
        "/bin/sh".into(),
        "-c".into(),
        "id -u && echo v1-native-e2e-ok > /workspace/created-by-worker.txt".into(),
    ];
    let policy = Policy {
        allowed_argv: vec![argv.clone()],
        ..Policy::default()
    };
    let install = NativeInstallation::bootstrap(&runtime_kind_str, policy).await?;
    let target = install
        .provision_target("real-engine", argv.clone(), control_kind, &image, &image)
        .await?;

    let rules_catalog = install.root_path.join("jev-rules.json");
    write_private_file(
        &rules_catalog,
        &serde_json::to_vec(&json!({
            "version": 1,
            "allow_argv": [argv],
            "deny_argv": []
        }))?,
    )?;
    let jev_args = vec![
        "--jev-backend".into(),
        "rust-rules".into(),
        "--jev-rules-catalog".into(),
        rules_catalog.display().to_string(),
    ];
    let gw = RunningGateway::start(&install, &jev_args, &[]).await?;
    let client = http_client()?;
    let (personal, admin) = human_contexts(&client, &gw.origin, &install.operator_bearer).await?;

    // 3. Human prepares & launches; broker fetches material, decides, and reserves.
    let launch_op = prepare_and_launch(
        &client,
        &gw.origin,
        &install.operator_bearer,
        &personal,
        target,
    )
    .await?;
    let (material, material_hash, decision) =
        broker_decide(&client, &gw.origin, &install.broker_bearer, launch_op).await?;
    assert_eq!(decision.decision.outcome, Outcome::Allow);

    // 4. Prepare filtered workspace snapshot (excluding .env) and reserve worker.
    let source = install.root_path.join("project");
    fs::create_dir(&source)?;
    fs::write(source.join("original.txt"), b"original-untouched\n")?;
    fs::write(source.join(".env"), b"SECRET_EXCLUDED=never-copied\n")?;
    let prepared = prepare_workspace(&source, Limits::default())?;
    ensure!(
        !prepared.manifest.contains_key(".env"),
        ".env must be excluded from filtered workspace copy"
    );
    let workspace_digest = content_hash("ai-guard:workspace-manifest:v1", &prepared.manifest)?;
    let reserved = broker_reserve(
        &client,
        &gw.origin,
        &install.broker_bearer,
        launch_op,
        &material,
        &material_hash,
        &decision,
        &workspace_digest,
    )
    .await?;
    assert!(reserved.admission.accepted);
    let worker_id = reserved
        .admission
        .worker
        .as_ref()
        .context("reserved worker missing")?
        .worker_id
        .clone();

    // 5. Execute the confined container on the real Docker or Podman engine.
    let runtime = Runtime::with_program(runtime_kind, &program)?;
    let managed = match runtime_kind {
        RuntimeKind::Docker => {
            ManagedRuntime::connect_docker_with_runtime(
                install.authority_id,
                &endpoint,
                runtime.clone(),
            )
            .await?
        }
        RuntimeKind::Podman => {
            ManagedRuntime::bootstrap_podman_with_runtime(
                install.authority_id,
                &endpoint,
                runtime.clone(),
            )
            .await?
        }
    };
    let session = material.session_id;
    let volume = resource_names::prefix_name(&agentsandbox::runtime::volume_name(session))?;
    managed
        .create_named_volume(
            &volume,
            &[("agentsandbox.v1_e2e".into(), session.to_string())],
        )
        .await?;

    let exec_result: Result<()> = async {
        // Import filtered archive into the isolated session volume.
        let import_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Import,
            &image,
            vec![
                "/bin/tar".into(),
                "-xf".into(),
                "-".into(),
                "-C".into(),
                "/workspace".into(),
            ],
            NetworkMode::None,
        )?
        .with_managed_names(
            &resource_names::prefix_name(&format!("aig-imp-{}", session.simple()))?,
            &volume,
        )?;
        let import_file = fs::File::open(prepared.archive.path())?;
        let imported = managed
            .execute_retained(
                &import_spec,
                Some(import_file),
                Duration::from_secs(30),
                16 * 1024,
                |_| async { Ok(agentsandbox::runtime::StartDirective::EmitOnce) },
                |_| async { Ok(()) },
            )
            .await?;
        ensure!(
            imported.result().exit_code == Some(0),
            "workspace import failed: {:?}",
            imported.result().exit_code
        );
        managed.cleanup(&imported).await?;

        // Run the authorized command in confined net=none worker.
        let run_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Run,
            &image,
            argv.clone(),
            NetworkMode::None,
        )?
        .with_managed_names(
            &resource_names::prefix_name(&format!("aig-run-{}", session.simple()))?,
            &volume,
        )?;
        let ran = managed
            .execute_retained(
                &run_spec,
                None,
                Duration::from_secs(30),
                16 * 1024,
                |_| async { Ok(agentsandbox::runtime::StartDirective::EmitOnce) },
                |_| async { Ok(()) },
            )
            .await?;
        ensure!(
            ran.result().exit_code == Some(0),
            "confined worker run failed: {:?}",
            ran.result().exit_code
        );
        let stdout = String::from_utf8_lossy(&ran.result().stdout.bytes);
        ensure!(stdout.trim() == "1000", "expected UID 1000, got {stdout:?}");
        managed.cleanup(&ran).await?;

        // Export mutated workspace to a brand-new destination; original untouched.
        let export_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Export,
            &image,
            vec![
                "/bin/tar".into(),
                "-cf".into(),
                "-".into(),
                "-C".into(),
                "/workspace".into(),
                ".".into(),
            ],
            NetworkMode::None,
        )?
        .with_managed_names(
            &resource_names::prefix_name(&format!("aig-exp-{}", session.simple()))?,
            &volume,
        )?;
        let exported = managed
            .execute_retained(
                &export_spec,
                None,
                Duration::from_secs(30),
                1024 * 1024,
                |_| async { Ok(agentsandbox::runtime::StartDirective::EmitOnce) },
                |_| async { Ok(()) },
            )
            .await?;
        ensure!(
            exported.result().exit_code == Some(0),
            "workspace export failed: {:?}",
            exported.result().exit_code
        );
        let destination = install.root_path.join("exported");
        let _manifest = agentsandbox::workspace::extract_workspace_checking_secrets(
            &*exported.result().stdout.bytes,
            &destination,
            &source,
            Limits::default(),
            &[
                install.operator_bearer.clone(),
                install.broker_bearer.clone(),
            ],
        )?;
        managed.cleanup(&exported).await?;

        ensure!(
            fs::read_to_string(destination.join("created-by-worker.txt"))?.trim()
                == "v1-native-e2e-ok",
            "exported file missing expected worker output"
        );
        ensure!(
            !destination.join(".env").exists(),
            ".env leaked into export"
        );
        ensure!(
            !source.join("created-by-worker.txt").exists(),
            "original project directory was mutated"
        );
        Ok(())
    }
    .await;

    // Explicitly remove ONLY this test's exact session volume.
    let mut rm_args = match runtime_kind {
        RuntimeKind::Docker => vec!["--host".into(), endpoint.clone()],
        RuntimeKind::Podman if endpoint == "local" => vec!["--remote=false".into()],
        RuntimeKind::Podman => vec!["--remote".into(), "--url".into(), endpoint.clone()],
    };
    rm_args.extend(["volume".into(), "rm".into(), volume.clone()]);
    let _ = runtime.cli(&rm_args, Duration::from_secs(15)).await;
    exec_result?;

    // 6. Verify human reads, Store15 provenance & cold gateway restart durability.
    let workers: Value = client
        .get(format!("{}/api/v1/human/workers", gw.origin))
        .bearer_auth(&install.operator_bearer)
        .header("x-aiguard-context", &admin)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(
        workers["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|w| w["worker_id"] == worker_id))
    );
    gw.stop().await?;

    let jev = read_decision_event_jev(&install.db_path(), decision.receipt.audit_seq)?;
    assert_eq!(jev["backend"], "rust_rules");
    assert_eq!(jev["outcome"], "allow");
    assert_eq!(jev["configuration"]["source"], "private_file");

    let gw2 = RunningGateway::start(&install, &jev_args, &[]).await?;
    let (_, _, replayed) =
        broker_decide(&client, &gw2.origin, &install.broker_bearer, launch_op).await?;
    assert!(replayed.replayed);
    assert_eq!(
        serde_json::to_value(&replayed.receipt)?,
        serde_json::to_value(&decision.receipt)?
    );
    gw2.stop().await?;
    let rootless = doctor_stdout.contains("rootless=true");
    println!(
        "{}",
        json!({
            "status": "PASS",
            "runtime": runtime_kind_str,
            "rootless": rootless,
            "image_id": image,
            "worker_id": worker_id,
            "attempt_id": reserved.admission.worker.as_ref().map(|w| w.attempt.attempt_id.as_str()).unwrap_or(""),
            "container_id": format!("aig-run-{}", session.simple()),
            "authority_id": install.authority_id.to_string(),
            "work_volume": volume,
        })
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires explicit Docker/Podman worker image with provider CLI and private 0600 single-key file in AI_GUARD_TEST_PROVIDER_KEY_FILE"]
async fn owned_native_provider_api_execution_and_export_e2e() -> Result<()> {
    let runtime_kind_str =
        std::env::var("AGENTSANDBOX_TEST_RUNTIME").context("set AGENTSANDBOX_TEST_RUNTIME")?;
    let (runtime_kind, control_kind) = match runtime_kind_str.as_str() {
        "docker" => (RuntimeKind::Docker, RuntimeKindV1::Docker),
        "podman" => (RuntimeKind::Podman, RuntimeKindV1::Podman),
        other => bail!("unsupported AGENTSANDBOX_TEST_RUNTIME={other}"),
    };
    let program = PathBuf::from(
        std::env::var_os("AGENTSANDBOX_TEST_RUNTIME_PROGRAM")
            .context("set AGENTSANDBOX_TEST_RUNTIME_PROGRAM")?,
    );
    let endpoint = std::env::var("AGENTSANDBOX_TEST_RUNTIME_ENDPOINT")
        .context("set AGENTSANDBOX_TEST_RUNTIME_ENDPOINT")?;
    let image = std::env::var("AGENTSANDBOX_TEST_IMAGE").context("set AGENTSANDBOX_TEST_IMAGE")?;
    let client_arg = std::env::var("AI_GUARD_TEST_PROVIDER_CLIENT")
        .context("set AI_GUARD_TEST_PROVIDER_CLIENT (codex|claude-code)")?;
    let (client_kind, client_json, activity_client) = match client_arg.as_str() {
        "codex" => (
            agentsandbox::provider::ClientKind::Codex,
            "codex",
            agentsandbox::activity_channel::wire::ClientV1::Codex,
        ),
        "claude-code" => (
            agentsandbox::provider::ClientKind::ClaudeCode,
            "claude_code",
            agentsandbox::activity_channel::wire::ClientV1::ClaudeCode,
        ),
        other => bail!("unsupported AI_GUARD_TEST_PROVIDER_CLIENT={other}"),
    };
    let model = std::env::var("AI_GUARD_TEST_PROVIDER_MODEL")
        .context("set AI_GUARD_TEST_PROVIDER_MODEL")?;
    ensure!(
        !(client_arg == "claude-code" && model == "haiku"),
        "ambiguous Claude alias 'haiku' is forbidden; pass explicit claude-haiku-5-5"
    );
    let key_file = PathBuf::from(
        std::env::var_os("AI_GUARD_TEST_PROVIDER_KEY_FILE")
            .context("set AI_GUARD_TEST_PROVIDER_KEY_FILE explicitly")?,
    );
    let secret = fs::read_to_string(&key_file)?.trim().to_owned();
    ensure!(secret.len() >= 16, "provider key file looks empty");

    let prompt = "Create /workspace/provider-e2e-ok.txt containing exactly V1-PROVIDER-OK followed by a newline, and nothing else. Do not modify any other file.";
    let argv = vec![
        agentsandbox::provider::BOOTSTRAP_PROGRAM.into(),
        "exec".into(),
        "--client".into(),
        client_arg.clone(),
        "--auth-mode".into(),
        "api".into(),
        "--transport".into(),
        "batch".into(),
        "--preset-version".into(),
        "1".into(),
        "--model".into(),
        model.clone(),
        "--prompt".into(),
        prompt.into(),
    ];
    ensure!(
        !argv.iter().any(|arg| arg.contains(&secret)),
        "provider secret must never appear in argv"
    );

    let policy = Policy {
        allowed_argv: vec![argv.clone()],
        ..Policy::default()
    };
    let install = NativeInstallation::bootstrap(&runtime_kind_str, policy).await?;
    let resolution = agentsandbox::provider::ProviderResolutionV1 {
        version: 1,
        client: client_kind,
        auth_mode: agentsandbox::provider::AuthMode::Api,
        transport: agentsandbox::provider::ClientTransport::Batch,
        profile_id: format!("v1-e2e-{client_arg}"),
        profile_revision: 1,
        model: Some(model.clone()),
        credential_binding_id: Uuid::new_v4(),
        credential_names: vec![agentsandbox::provider::BOOTSTRAP_ENV.to_owned()],
        invocation_preset_version: 1,
        provenance: agentsandbox::provider::ProviderChoiceProvenanceV1 {
            client: agentsandbox::provider::ChoiceSource::Cli,
            auth_mode: agentsandbox::provider::ChoiceSource::Cli,
            profile: agentsandbox::provider::ChoiceSource::Cli,
            model: agentsandbox::provider::ChoiceSource::Cli,
        },
    };
    let target = install
        .provision_target_with_provider(
            &format!("provider-{client_arg}"),
            argv.clone(),
            control_kind,
            &image,
            &image,
            Some(resolution),
        )
        .await?;

    let rules_catalog = install.root_path.join("jev-rules-provider.json");
    write_private_file(
        &rules_catalog,
        &serde_json::to_vec(&json!({
            "version": 1,
            "allow_argv": [argv],
            "deny_argv": []
        }))?,
    )?;
    let jev_args = vec![
        "--jev-backend".into(),
        "rust-rules".into(),
        "--jev-rules-catalog".into(),
        rules_catalog.display().to_string(),
    ];
    let gw = RunningGateway::start(&install, &jev_args, &[]).await?;
    let client = http_client()?;
    let (personal, admin) = human_contexts(&client, &gw.origin, &install.operator_bearer).await?;

    let launch_op = prepare_and_launch(
        &client,
        &gw.origin,
        &install.operator_bearer,
        &personal,
        target,
    )
    .await?;
    let (material, material_hash, decision) =
        broker_decide(&client, &gw.origin, &install.broker_bearer, launch_op).await?;
    assert_eq!(decision.decision.outcome, Outcome::Allow);

    // Filtered workspace copy: .env MUST be excluded before import.
    let source = install.root_path.join("project");
    fs::create_dir(&source)?;
    fs::write(source.join("original.txt"), b"original-untouched\n")?;
    fs::write(
        source.join(".env"),
        b"CANARY_ENV_EXCLUDED=never-in-worker\n",
    )?;
    let prepared = prepare_workspace(&source, Limits::default())?;
    ensure!(
        !prepared.manifest.contains_key(".env"),
        ".env must be excluded from filtered workspace copy"
    );
    let workspace_digest = content_hash("ai-guard:workspace-manifest:v1", &prepared.manifest)?;
    let reserved = broker_reserve(
        &client,
        &gw.origin,
        &install.broker_bearer,
        launch_op,
        &material,
        &material_hash,
        &decision,
        &workspace_digest,
    )
    .await?;
    assert!(reserved.admission.accepted);
    let worker_id = reserved
        .admission
        .worker
        .as_ref()
        .context("reserved worker missing")?
        .worker_id
        .clone();

    // Private 0600 single-key bootstrap handoff file (never full .env).
    let bootstrap_env_file = install.root_path.join("provider-bootstrap.env");
    let payload = json!({
        "version": 1,
        "client": client_json,
        "auth_mode": "api",
        "secret": secret,
    });
    write_private_file(
        &bootstrap_env_file,
        format!("{}={}\n", agentsandbox::provider::BOOTSTRAP_ENV, payload).as_bytes(),
    )?;

    let runtime = Runtime::with_program(runtime_kind, &program)?;
    let managed = match runtime_kind {
        RuntimeKind::Docker => {
            ManagedRuntime::connect_docker_with_runtime(
                install.authority_id,
                &endpoint,
                runtime.clone(),
            )
            .await?
        }
        RuntimeKind::Podman => {
            ManagedRuntime::bootstrap_podman_with_runtime(
                install.authority_id,
                &endpoint,
                runtime.clone(),
            )
            .await?
        }
    };
    let session = material.session_id;
    let volume = agentsandbox::runtime::volume_name(session);
    managed
        .create_named_volume(
            &volume,
            &[("agentsandbox.v1_provider_e2e".into(), session.to_string())],
        )
        .await?;

    let exec_result: Result<Vec<String>> = async {
        // 1. Import filtered workspace into isolated volume.
        let import_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Import,
            &image,
            vec![
                "/bin/tar".into(),
                "-xf".into(),
                "-".into(),
                "-C".into(),
                "/workspace".into(),
            ],
            NetworkMode::None,
        )?
        .with_managed_names(&format!("aig-pimp-{}", session.simple()), &volume)?;
        let import_file = fs::File::open(prepared.archive.path())?;
        let imported = managed
            .execute_retained(
                &import_spec,
                Some(import_file),
                Duration::from_secs(30),
                16 * 1024,
                |_| async { Ok(agentsandbox::runtime::StartDirective::EmitOnce) },
                |_| async { Ok(()) },
            )
            .await?;
        ensure!(
            imported.result().exit_code == Some(0),
            "workspace import failed: {:?}",
            imported.result().exit_code
        );
        managed.cleanup(&imported).await?;

        // 2. Run confined provider container with private single-key handoff and
        // live mandatory activity channel so fail-closed managed hooks are recorded.
        let run_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Run,
            &image,
            argv.clone(),
            NetworkMode::Bridge,
        )?
        .with_managed_names(&format!("aig-prun-{}", session.simple()), &volume)?
        .with_secret_env_file(&bootstrap_env_file)?;
        let run_outcome = run_prearmed_with_activity(
            &managed,
            &install.root_path,
            &run_spec,
            Duration::from_secs(120),
            512 * 1024,
            Some(activity_client),
        )
        .await?;
        ensure!(
            !run_outcome.stdout.contains(&secret) && !run_outcome.stderr.contains(&secret),
            "provider secret leaked into container stdout/stderr"
        );
        let redact = |text: &str| {
            text.replace(&secret, "[REDACTED]")
                .lines()
                .rev()
                .take(15)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        };
        ensure!(
            run_outcome.exit_code == Some(0),
            "provider {client_arg} ({model}) failed with exit={:?}, hooks={:?}, losses={:?}, stderr_tail={}, stdout_tail={}",
            run_outcome.exit_code,
            run_outcome.hooks,
            run_outcome.losses,
            redact(&run_outcome.stderr),
            redact(&run_outcome.stdout),
        );
        ensure!(
            !run_outcome.hooks.is_empty(),
            "provider {client_arg} ({model}) produced zero recorded activity hooks (stderr_tail={}, stdout_tail={})",
            redact(&run_outcome.stderr),
            redact(&run_outcome.stdout),
        );

        // 3. Export mutated workspace to a brand-new destination; original untouched.
        let export_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Export,
            &image,
            vec![
                "/bin/tar".into(),
                "-cf".into(),
                "-".into(),
                "-C".into(),
                "/workspace".into(),
                ".".into(),
            ],
            NetworkMode::None,
        )?
        .with_managed_names(&format!("aig-pexp-{}", session.simple()), &volume)?;
        let exported = managed
            .execute_retained(
                &export_spec,
                None,
                Duration::from_secs(30),
                2 * 1024 * 1024,
                |_| async { Ok(agentsandbox::runtime::StartDirective::EmitOnce) },
                |_| async { Ok(()) },
            )
            .await?;
        ensure!(
            exported.result().exit_code == Some(0),
            "workspace export failed: {:?}",
            exported.result().exit_code
        );
        let destination = install.root_path.join("exported");
        let _manifest = agentsandbox::workspace::extract_workspace_checking_secrets(
            &*exported.result().stdout.bytes,
            &destination,
            &source,
            Limits::default(),
            std::slice::from_ref(&secret),
        )?;
        managed.cleanup(&exported).await?;

        let created = fs::read_to_string(destination.join("provider-e2e-ok.txt")).with_context(
            || {
                format!(
                    "provider {client_arg} ({model}) did not create /workspace/provider-e2e-ok.txt (hooks={:?}, losses={:?}, stderr_tail={}, stdout_tail={})",
                    run_outcome.hooks,
                    run_outcome.losses,
                    redact(&run_outcome.stderr),
                    redact(&run_outcome.stdout),
                )
            },
        )?;
        ensure!(
            created.trim() == "V1-PROVIDER-OK",
            "unexpected exported file content: {created:?}"
        );
        ensure!(
            !created.contains(&secret),
            "provider secret leaked into exported file"
        );
        ensure!(
            !destination.join(".env").exists(),
            ".env leaked into export"
        );
        ensure!(
            !source.join("provider-e2e-ok.txt").exists(),
            "original project directory was mutated"
        );
        Ok(run_outcome.hooks)
    }
    .await;

    // Unconditionally remove ONLY our exact session volume + secret handoff file.
    let _ = fs::remove_file(&bootstrap_env_file);
    let mut rm_args = match runtime_kind {
        RuntimeKind::Docker => vec!["--host".into(), endpoint.clone()],
        RuntimeKind::Podman if endpoint == "local" => vec!["--remote=false".into()],
        RuntimeKind::Podman => vec!["--remote".into(), "--url".into(), endpoint.clone()],
    };
    rm_args.extend(["volume".into(), "rm".into(), volume.clone()]);
    let _ = runtime.cli(&rm_args, Duration::from_secs(15)).await;
    let recorded_hooks = exec_result?;

    // Verify human workers visibility & Store15 SQLite hygiene (zero secret bytes).
    let workers: Value = client
        .get(format!("{}/api/v1/human/workers", gw.origin))
        .bearer_auth(&install.operator_bearer)
        .header("x-aiguard-context", &admin)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(
        workers["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|w| w["worker_id"] == worker_id))
    );
    gw.stop().await?;

    let db_bytes = fs::read(install.db_path())?;
    ensure!(
        !db_bytes
            .windows(secret.len())
            .any(|w| w == secret.as_bytes()),
        "provider secret leaked into Store15 SQLite"
    );
    println!(
        "v1_native_provider_api PASS client={client_arg} model={model} runtime={runtime_kind_str} worker_id={worker_id} hooks={recorded_hooks:?}"
    );
    Ok(())
}

struct AllowSpawnGuard;

impl agentsandbox::runtime::BeforeSpawnGuard for AllowSpawnGuard {
    fn check_before_spawn(self: Box<Self>, _target: &str) -> Result<()> {
        Ok(())
    }
}

struct PrearmedActivityOutcome {
    exit_code: Option<u32>,
    stdout: String,
    stderr: String,
    hooks: Vec<String>,
    losses: Vec<String>,
}

async fn run_prearmed_with_activity(
    managed_raw: &ManagedRuntime,
    profile_root: &Path,
    run_spec: &ContainerSpec,
    timeout: Duration,
    stdout_limit: usize,
    activity_client: Option<agentsandbox::activity_channel::wire::ClientV1>,
) -> Result<PrearmedActivityOutcome> {
    use agentsandbox::{
        activity_channel::wire::{HelperFrameV1, StatusV1},
        control_fs::Directory,
        runtime::{
            ContainerHandle, ManagedPrearmedOutcome, OwnedContainerSnapshot, PrearmedStartControl,
            PrearmedStartDirective,
            launch_profile::{DockerLaunchProfileBindingV1, RetainedDockerLaunchProfile},
        },
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let (managed, profile_binding) = if managed_raw.binding().kind == RuntimeKind::Docker {
        let profile_dir = profile_root.join(format!("launch-profile-{}", Uuid::new_v4().simple()));
        fs::create_dir(&profile_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile_dir, fs::Permissions::from_mode(0o700))?;
        }
        let dir = Directory::open_existing(&profile_dir.canonicalize()?)?;
        let invocation_fp = managed_raw
            .binding()
            .invocation_fingerprint()
            .context("Docker managed runtime missing invocation fingerprint")?;
        let binding = DockerLaunchProfileBindingV1::new(
            &"1".repeat(64),
            run_spec.operation_id(),
            &"2".repeat(64),
            &managed_raw.binding().endpoint,
            &invocation_fp,
        )?;
        let retained = RetainedDockerLaunchProfile::create(&dir, &binding)?;
        let bound = managed_raw.clone().bind_docker_launch_profile(retained)?;
        (bound, Some(binding))
    } else {
        (managed_raw.clone(), None)
    };

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let timer = tokio::spawn({
        let stop_tx = stop_tx.clone();
        async move {
            tokio::time::sleep(timeout).await;
            let _ = stop_tx.send(true);
        }
    });

    let created_handle: Arc<Mutex<Option<ContainerHandle>>> = Arc::new(Mutex::new(None));
    let attached = Arc::new(AtomicBool::new(false));
    let hooks: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let losses: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let pump_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(None));

    let created_handle_on_create = Arc::clone(&created_handle);
    let created_handle_on_start = Arc::clone(&created_handle);
    let managed_for_hook = managed.clone();
    let spec_for_hook = run_spec.clone();
    let hooks_for_pump = Arc::clone(&hooks);
    let losses_for_pump = Arc::clone(&losses);
    let pump_slot = Arc::clone(&pump_handle);
    let attached_for_start = Arc::clone(&attached);

    let outcome = managed
        .execute_prearmed_retained(
            run_spec,
            None,
            stdout_limit,
            move |created| async move {
                *created_handle_on_create.lock().unwrap() = Some(created.handle.clone());
                let mut control =
                    PrearmedStartControl::new(Box::new(AllowSpawnGuard), stop_rx.clone());
                if let Some(binding) = profile_binding {
                    control = control.with_docker_launch_profile(binding);
                }
                Ok(PrearmedStartDirective::EmitOnce(control))
            },
            move |observation| {
                let created_handle_on_start = Arc::clone(&created_handle_on_start);
                let managed_for_hook = managed_for_hook.clone();
                let spec_for_hook = spec_for_hook.clone();
                let hooks_for_pump = Arc::clone(&hooks_for_pump);
                let losses_for_pump = Arc::clone(&losses_for_pump);
                let pump_slot = Arc::clone(&pump_slot);
                let attached_for_start = Arc::clone(&attached_for_start);
                async move {
                    let Some(client) = activity_client else {
                        return Ok(());
                    };
                    if observation.process.running != Some(true) {
                        return Ok(());
                    }
                    if attached_for_start.swap(true, Ordering::SeqCst) {
                        return Ok(());
                    }
                    let handle = created_handle_on_start
                        .lock()
                        .unwrap()
                        .clone()
                        .context("on_started fired before on_created recorded handle")?;
                    let snapshot = OwnedContainerSnapshot {
                        handle,
                        observation,
                    };
                    let mut transport = managed_for_hook
                        .open_activity_channel(snapshot, &spec_for_hook, client)
                        .await
                        .map_err(|e| anyhow::anyhow!("open_activity_channel failed: {e}"))?;
                    transport
                        .handshake()
                        .await
                        .map_err(|e| anyhow::anyhow!("activity channel handshake failed: {e}"))?;
                    let task = tokio::spawn(async move {
                        while let Ok(Some(frame)) = transport.next_frame().await {
                            match frame {
                                HelperFrameV1::Hook(hook) => {
                                    hooks_for_pump
                                        .lock()
                                        .unwrap()
                                        .push(hook.submit.event.as_str().to_owned());
                                    if transport
                                        .acknowledge(hook.seq, StatusV1::Recorded)
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                HelperFrameV1::Loss(loss) => {
                                    losses_for_pump
                                        .lock()
                                        .unwrap()
                                        .push(format!("{:?}:{}", loss.reason, loss.count));
                                }
                                _ => {}
                            }
                        }
                        let _ = transport.close_and_join().await;
                    });
                    *pump_slot.lock().unwrap() = Some(task);
                    Ok(())
                }
            },
        )
        .await;
    timer.abort();

    let executed = match outcome? {
        ManagedPrearmedOutcome::Executed(executed) => executed,
        ManagedPrearmedOutcome::Abandoned { .. } => {
            bail!("prearmed worker execution was unexpectedly abandoned")
        }
    };
    let task = pump_handle.lock().unwrap().take();
    if let Some(task) = task {
        let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    }
    let exit_code = executed.terminal().process.exit_code;
    let stdout = String::from_utf8_lossy(&executed.result().stdout.bytes).into_owned();
    let stderr = String::from_utf8_lossy(&executed.result().stderr.bytes).into_owned();
    managed
        .cleanup_terminal(executed.handle(), executed.terminal())
        .await?;

    Ok(PrearmedActivityOutcome {
        exit_code,
        stdout,
        stderr,
        hooks: hooks.lock().unwrap().clone(),
        losses: losses.lock().unwrap().clone(),
    })
}

#[tokio::test]
#[ignore = "requires local agentsandbox-worker:local image; zero network / zero API cost"]
async fn owned_native_activity_channel_records_and_gates_offline_e2e() -> Result<()> {
    let runtime_kind_str =
        std::env::var("AGENTSANDBOX_TEST_RUNTIME").context("set AGENTSANDBOX_TEST_RUNTIME")?;
    let runtime_kind = match runtime_kind_str.as_str() {
        "docker" => RuntimeKind::Docker,
        "podman" => RuntimeKind::Podman,
        other => bail!("unsupported AGENTSANDBOX_TEST_RUNTIME={other}"),
    };
    let program = PathBuf::from(
        std::env::var_os("AGENTSANDBOX_TEST_RUNTIME_PROGRAM")
            .context("set AGENTSANDBOX_TEST_RUNTIME_PROGRAM")?,
    );
    let endpoint = std::env::var("AGENTSANDBOX_TEST_RUNTIME_ENDPOINT")
        .context("set AGENTSANDBOX_TEST_RUNTIME_ENDPOINT")?;
    let image = std::env::var("AGENTSANDBOX_TEST_IMAGE").context("set AGENTSANDBOX_TEST_IMAGE")?;

    let root = tempfile::Builder::new().prefix("aig-act-e2e-").tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
    }
    let runtime = Runtime::with_program(runtime_kind, &program)?;
    let authority_id = Uuid::new_v4();
    let managed = match runtime_kind {
        RuntimeKind::Docker => {
            ManagedRuntime::connect_docker_with_runtime(authority_id, &endpoint, runtime.clone())
                .await?
        }
        RuntimeKind::Podman => {
            ManagedRuntime::bootstrap_podman_with_runtime(authority_id, &endpoint, runtime.clone())
                .await?
        }
    };
    let session = Uuid::new_v4();
    let volume = resource_names::prefix_name(&agentsandbox::runtime::volume_name(session))?;
    managed
        .create_named_volume(
            &volume,
            &[("agentsandbox.v1_activity_e2e".into(), session.to_string())],
        )
        .await?;

    let check = async {
        // 1. Without activity channel attached, mandatory PreToolUse gate MUST fail closed (exit 2).
        let blocked_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Run,
            &image,
            vec![
                "/usr/local/bin/ai-guard-activity".into(),
                "hook-v1".into(),
                "codex".into(),
                "PreToolUse".into(),
            ],
            NetworkMode::None,
        )?
        .with_managed_names(
            &resource_names::prefix_name(&format!("aig-actb-{}", session.simple()))?,
            &volume,
        )?;
        let blocked = run_prearmed_with_activity(
            &managed,
            root.path(),
            &blocked_spec,
            Duration::from_secs(30),
            64 * 1024,
            None,
        )
        .await?;
        ensure!(
            blocked.exit_code == Some(2),
            "expected fail-closed exit 2 without activity channel, got {:?} stderr={:?}",
            blocked.exit_code,
            blocked.stderr
        );
        ensure!(
            blocked
                .stderr
                .contains("ai-guard: activity audit unavailable; action blocked"),
            "missing fail-closed stderr marker: {:?}",
            blocked.stderr
        );

        // 2. With activity channel attached, PreToolUse MUST be recorded and acknowledged (exit 0).
        let allowed_spec = ContainerSpec::new(
            session,
            ContainerPurpose::Run,
            &image,
            vec![
                "/usr/local/bin/ai-guard-activity".into(),
                "hook-v1".into(),
                "codex".into(),
                "PreToolUse".into(),
            ],
            NetworkMode::None,
        )?
        .with_managed_names(
            &resource_names::prefix_name(&format!("aig-acta-{}", session.simple()))?,
            &volume,
        )?;
        let allowed = run_prearmed_with_activity(
            &managed,
            root.path(),
            &allowed_spec,
            Duration::from_secs(30),
            64 * 1024,
            Some(agentsandbox::activity_channel::wire::ClientV1::Codex),
        )
        .await?;
        ensure!(
            allowed.exit_code == Some(0),
            "expected exit 0 with live activity channel, got {:?} hooks={:?} losses={:?} stderr={:?}",
            allowed.exit_code,
            allowed.hooks,
            allowed.losses,
            allowed.stderr
        );
        ensure!(
            allowed.hooks == vec!["PreToolUse"],
            "expected recorded PreToolUse hook, got {:?}",
            allowed.hooks
        );
        ensure!(
            allowed.losses.is_empty(),
            "unexpected activity losses: {:?}",
            allowed.losses
        );
        println!(
            "v1_native_activity_channel_offline PASS runtime={runtime_kind_str} blocked_exit={:?} allowed_hooks={:?}",
            blocked.exit_code, allowed.hooks
        );
        Ok(())
    }
    .await;

    let mut rm_args = match runtime_kind {
        RuntimeKind::Docker => vec!["--host".into(), endpoint.clone()],
        RuntimeKind::Podman if endpoint == "local" => vec!["--remote=false".into()],
        RuntimeKind::Podman => vec!["--remote".into(), "--url".into(), endpoint.clone()],
    };
    rm_args.extend(["volume".into(), "rm".into(), volume.clone()]);
    let _ = runtime.cli(&rm_args, Duration::from_secs(15)).await;
    check
}

/// Blocker V1 end-to-end CLI proof on the real compiled `agentsandbox` binary,
/// real owned gateway, real owned `broker serve`, and real Docker engine
/// (`agentsandbox-worker:local`):
/// 1. User holding `LaunchSession` + `ReadMetadata` ONLY (no `Export`) launches
///    and runs a real confined Docker job, then runs `agentsandbox broker export`
///    -> MUST BE REFUSED with zero files published;
/// 2. Operator provisioned with `LaunchSession` + `Export` launches and runs a
///    real confined Docker job, then runs `agentsandbox broker export` -> MUST
///    SUCCEED, publish worker changes into the brand-new destination, exclude
///    `.env`, and leave the original directory untouched;
/// 3. Exact replay of `agentsandbox broker export` with the identical
///    `--command-id` and `--destination` (lost-reply recovery) -> MUST SUCCEED
///    idempotently with identical `manifest_digest` and `files`;
/// 4. Conflicting replay with the same `--command-id` and a different
///    `--destination` -> MUST BE REFUSED with zero files published;
/// 5. Original non-secret project files, modes, and SHA-256 digests stay
///    byte-for-byte identical; the synthetic `.env` fixture is excluded from
///    rereads and checked by its creation-time bytes plus inode/size/mtime/mode.
///    Every Docker container/volume created by the test is removed on exit
///    (live post-launch revocation at request/arm/claim for local and OIDC
///    principals is proven in
///    `owned_export_requires_current_export_capability_for_local_and_oidc_and_refuses_revocation`).
#[tokio::test]
#[ignore = "requires local Docker daemon and agentsandbox-worker:local image"]
async fn owned_native_cli_export_authority_and_replay_e2e() -> Result<()> {
    owned_cli_cases(&[CliCase::ExportGranted, CliCase::ExportDenied]).await
}

#[tokio::test]
#[ignore = "requires local Docker daemon and a pinned local worker image"]
async fn owned_native_full3_personal_stop_settles_original_attempt_e2e() -> Result<()> {
    owned_cli_cases(&[CliCase::PersonalStop]).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CliCase {
    ExportGranted,
    ExportDenied,
    PersonalStop,
}

async fn owned_cli_cases(cases: &[CliCase]) -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    let (cli_bin, _) = resolve_cli_binary()?;
    let (docker_bin, endpoint) = {
        let env_ep = std::env::var("AI_GUARD_TEST_RUNTIME_ENDPOINT").ok();
        let endpoint = env_ep.unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_default();
            let desktop = format!("{home}/.docker/run/docker.sock");
            if Path::new(&desktop).exists() {
                format!("unix://{desktop}")
            } else {
                "unix:///var/run/docker.sock".into()
            }
        });
        let bin = if Path::new("/Applications/Docker.app/Contents/Resources/bin/docker").exists() {
            "/Applications/Docker.app/Contents/Resources/bin/docker".to_owned()
        } else {
            "/usr/local/bin/docker".to_owned()
        };
        (bin, endpoint)
    };
    let image = std::env::var("AI_GUARD_TEST_WORKER_IMAGE")
        .unwrap_or_else(|_| "agentsandbox-worker:local".into());
    let image_inspect = Command::new(&docker_bin)
        .args([
            "--host", &endpoint, "image", "inspect", "--format", "{{.Id}}", &image,
        ])
        .output()
        .await
        .context("docker image inspect failed")?;
    ensure!(
        image_inspect.status.success(),
        "worker image {image} not available on {endpoint}: {}",
        String::from_utf8_lossy(&image_inspect.stderr)
    );
    let image_id = String::from_utf8(image_inspect.stdout)?.trim().to_owned();

    let list_volumes = || {
        let docker_bin = docker_bin.clone();
        let endpoint = endpoint.clone();
        async move {
            let out = Command::new(&docker_bin)
                .args(["--host", &endpoint, "volume", "ls", "-q"])
                .output()
                .await
                .context("docker volume ls")?;
            ensure!(out.status.success(), "docker volume ls failed");
            Ok::<BTreeSet<String>, anyhow::Error>(
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )
        }
    };
    let pre_volumes = list_volumes().await?;
    let owned_namespace_prefixes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    let run_case = |case: CliCase| {
        let grant_export = case != CliCase::ExportDenied;
        let cli_bin = cli_bin.clone();
        let docker_bin = docker_bin.clone();
        let endpoint = endpoint.clone();
        let image = image.clone();
        let image_id = image_id.clone();
        let owned_namespace_prefixes = owned_namespace_prefixes.clone();
        async move {
            // Keep the native Full3 role socket below Darwin's sockaddr_un limit.
            let root = tempfile::Builder::new()
                .prefix("v1-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()?;
            let root_path = root.path().canonicalize()?;
            let install_dir = root_path.join("installation");
            let worker_argv = match case {
                CliCase::PersonalStop => vec!["/bin/sleep".into(), "450".into()],
                CliCase::ExportGranted | CliCase::ExportDenied => vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "printf 'CLI-EXPORT-OK\\n' > /workspace/exported-by-worker.txt".into(),
                ],
            };
            let worker_timeout = if case == CliCase::PersonalStop {
                600
            } else {
                120
            };
            let policy = Policy {
                allowed_argv: vec![worker_argv.clone()],
                ..Policy::default()
            };
            let policy_file = root_path.join("policy.json");
            write_private_file(&policy_file, &serde_json::to_vec(&policy)?)?;
            let rules_catalog = root_path.join("jev-rules.json");
            write_private_file(
                &rules_catalog,
                &serde_json::to_vec(&json!({
                    "version": 1,
                    "allow_argv": [worker_argv],
                    "deny_argv": []
                }))?,
            )?;

            // 1. Initialize native installation (without or with `export`).
            let mut init_args = vec![
                "human-sources".into(),
                "initialize-native".into(),
                "--output-dir".into(),
                install_dir.display().to_string(),
                "--tenant-id".into(),
                TENANT.into(),
                "--initial-operator-name".into(),
                if grant_export {
                    "V1 Export Authorized".into()
                } else {
                    "V1 Launch Only".into()
                },
                "--initial-operator-organization".into(),
                ORG.into(),
            ];
            if grant_export {
                init_args.push("--initial-operator-capabilities".into());
                init_args.push(
                    "read-metadata,read-content,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,read-memberships,read-configuration,launch-session,send-session-message,stop-session,settle-execution,export".into(),
                );
            }
            let init = run_cli_json(&init_args, "initialize-native").await?;
            let tenants_file =
                PathBuf::from(init["tenants_file"].as_str().context("tenants_file")?);
            let manifest_file = PathBuf::from(
                init["human_sources_manifest"]
                    .as_str()
                    .context("manifest")?,
            );
            let control_revision = init["human_control_config_revision"]
                .as_u64()
                .context("control_revision")?;
            let operator_bearer = fs::read_to_string(
                init["initial_operator"]["credential_file"]
                    .as_str()
                    .context("operator credential_file")?,
            )?
            .trim()
            .to_owned();

            // Reserve a loopback address for the gateway so broker enrollment binds exact origin.
            let probe_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let gw_addr = probe_listener.local_addr()?;
            drop(probe_listener);
            let gw_origin = format!("http://{gw_addr}");

            // 2. Offline backup + verify + enroll owned broker for exact gateway origin.
            let backup_dir = root_path.join("backup-1");
            let backup_created = run_cli_json(
                &[
                    "audit-backup".into(),
                    "create".into(),
                    "--tenant-id".into(),
                    TENANT.into(),
                    "--tenants-file".into(),
                    tenants_file.display().to_string(),
                    "--human-sources-manifest".into(),
                    manifest_file.display().to_string(),
                    "--human-control-config-revision".into(),
                    control_revision.to_string(),
                    "--backup-dir".into(),
                    backup_dir.display().to_string(),
                    "--confirm-control-stopped".into(),
                ],
                "audit-backup create",
            )
            .await?;
            let backup_sha256 = backup_created["manifest"]["database_sha256"]
                .as_str()
                .context("backup_sha256")?
                .to_owned();
            let backup_verified = run_cli_json(
                &[
                    "audit-backup".into(),
                    "verify".into(),
                    "--tenant-id".into(),
                    TENANT.into(),
                    "--backup-dir".into(),
                    backup_dir.display().to_string(),
                ],
                "audit-backup verify",
            )
            .await?;
            ensure!(backup_verified["verdict"] == "verified");

            let authority_id = Uuid::new_v4();
            let plan_dir = root_path.join("broker-plan");
            let not_after = (chrono::Utc::now() + chrono::Duration::days(30))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let enrolled = run_cli_json(
                &[
                    "human-sources".into(),
                    "broker-identity".into(),
                    "enroll".into(),
                    "--confirm-control-stopped".into(),
                    "--tenants-file".into(),
                    tenants_file.display().to_string(),
                    "--human-sources-manifest".into(),
                    manifest_file.display().to_string(),
                    "--human-control-config-revision".into(),
                    control_revision.to_string(),
                    "--backup-file".into(),
                    backup_dir.join("tenant.sqlite").display().to_string(),
                    "--backup-sha256".into(),
                    backup_sha256,
                    "--tenant-id".into(),
                    TENANT.into(),
                    "--new-broker".into(),
                    "--authority-id".into(),
                    authority_id.to_string(),
                    "--runtime-kind".into(),
                    "docker".into(),
                    "--lease-seconds".into(),
                    "60".into(),
                    "--grant-not-after".into(),
                    not_after,
                    "--gateway-origin".into(),
                    gw_origin.clone(),
                    "--plan-dir".into(),
                    plan_dir.display().to_string(),
                ],
                "broker-identity enroll",
            )
            .await?;
            let broker_id = Uuid::parse_str(enrolled["broker_id"].as_str().context("broker_id")?)?;
            let enrollment_file = plan_dir.join("enrollment.json");
            let bearer_file = plan_dir.join("bearer");
            let enrollment_json: Value = serde_json::from_slice(&fs::read(&enrollment_file)?)?;
            let installation_id = enrollment_json["subject"]["installation_id"]
                .as_str()
                .context("enrollment subject.installation_id")?
                .to_owned();
            let control_namespace_uuid = enrollment_json["subject"]["control_namespace_uuid"]
                .as_str()
                .context("enrollment subject.control_namespace_uuid")?
                .to_owned();
            let ns_parsed =
                Uuid::parse_str(&control_namespace_uuid).context("parse control_namespace_uuid")?;
            owned_namespace_prefixes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(format!("aig-{}-", ns_parsed.simple()));

            // 3. Read operator principal once via real gateway, then stop gateway for target provisioning.
            let spawn_gateway = |listen: String| {
                let mut cmd = Command::new(&cli_bin);
                cmd.env_clear()
                    .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                    .env("HOME", &root_path)
                    .env("TMPDIR", std::env::temp_dir())
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .args([
                        "gateway",
                        "--listen",
                        &listen,
                        "--human-source-mode",
                        "owned_sources",
                        "--tenants-file",
                    ])
                    .arg(&tenants_file)
                    .arg("--human-sources-manifest")
                    .arg(&manifest_file)
                    .args([
                        "--human-control-config-revision",
                        &control_revision.to_string(),
                        "--policy",
                    ])
                    .arg(&policy_file)
                    .args(["--jev-backend", "rust-rules", "--jev-rules-catalog"])
                    .arg(&rules_catalog);
                cmd
            };
            let start_gateway = |listen: String| async move {
                let mut cmd = spawn_gateway(listen);
                cmd.stdout(Stdio::piped()).stderr(Stdio::null());
                let mut child = cmd.spawn().context("spawn gateway")?;
                let mut stdout = BufReader::new(child.stdout.take().context("stdout")?);
                let addr: std::net::SocketAddr = timeout(Duration::from_secs(20), async {
                    let mut seen = Vec::new();
                    loop {
                        let mut line = String::new();
                        let n = stdout.read_line(&mut line).await?;
                        ensure!(n > 0, "gateway exited early: {seen:?}");
                        if let Ok(v) = serde_json::from_str::<Value>(&line)
                            && v.get("message").and_then(Value::as_str) == Some("service.started")
                            && let Some(addr_str) = v.get("listen").and_then(Value::as_str)
                        {
                            return Ok::<_, anyhow::Error>(addr_str.parse()?);
                        }
                        if let Some(rest) = line.strip_prefix("Gateway ") {
                            return Ok::<_, anyhow::Error>(
                                rest.split_whitespace().next().unwrap().parse()?,
                            );
                        }
                        seen.push(line.trim().to_owned());
                    }
                })
                .await??;
                tokio::spawn(async move {
                    let mut line = String::new();
                    while stdout.read_line(&mut line).await.unwrap_or(0) > 0 {
                        line.clear();
                    }
                });
                Ok::<_, anyhow::Error>(RunningGateway {
                    child,
                    origin: format!("http://{addr}"),
                })
            };

            let client = http_client()?;
            let operator_principal: PrincipalRefV1 = {
                let gw = start_gateway("127.0.0.1:0".into()).await?;
                let id_val: Value = client
                    .get(format!("{}/api/v1/human/identity", gw.origin))
                    .bearer_auth(&operator_bearer)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                let principal: PrincipalRefV1 =
                    serde_json::from_value(id_val["principal"].clone())?;
                gw.stop().await?;
                principal
            };

            // 4. Prepare private source project, exports root, broker config & presence.
            let sources_root = root_path.join("sources");
            let source_proj = sources_root.join("project");
            let exports_root = root_path.join("exports");
            let broker_root = root_path.join("broker-root");
            let broker_cfg_dir = root_path.join("broker-config");
            let presence_state = root_path.join("presence-state");
            for d in [
                &sources_root,
                &source_proj,
                &exports_root,
                &broker_root,
                &broker_cfg_dir,
                &presence_state,
            ] {
                fs::create_dir_all(d)?;
                fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
            }
            write_private_file(&source_proj.join("README.md"), b"original-readme\n")?;
            write_private_file(&source_proj.join("app.txt"), b"original-app-content\n")?;
            const ENV_FIXTURE_BYTES: &[u8] = b"SECRET_CANARY=never-export-me-778899\n";
            let env_path = source_proj.join(".env");
            let env_identity = if case == CliCase::PersonalStop {
                None
            } else {
                write_private_file(&env_path, ENV_FIXTURE_BYTES)?;
                let env_created = fs::symlink_metadata(&env_path)?;
                ensure!(
                    env_created.file_type().is_file(),
                    "synthetic .env must be a regular file"
                );
                Some((
                    env_created.dev(),
                    env_created.ino(),
                    env_created.len(),
                    env_created.mtime(),
                    env_created.mtime_nsec(),
                    env_created.permissions().mode() & 0o7777,
                ))
            };
            let env_known_sha256 = hex::encode(Sha256::digest(ENV_FIXTURE_BYTES));
            let snapshot_tree = |dir: &Path| -> Result<Vec<(String, u32, String)>> {
                let mut entries = Vec::new();
                for entry in fs::read_dir(dir)? {
                    let entry = entry?;
                    let name = entry.file_name();
                    if name.as_os_str() == std::ffi::OsStr::new(".env") {
                        continue;
                    }
                    let meta = fs::symlink_metadata(entry.path())?;
                    let bytes = fs::read(entry.path())?;
                    entries.push((
                        name.to_string_lossy().into_owned(),
                        meta.permissions().mode() & 0o7777,
                        hex::encode(Sha256::digest(&bytes)),
                    ));
                }
                entries.sort();
                Ok(entries)
            };
            let original_snapshot = snapshot_tree(&source_proj)?;

            let target_id = Uuid::new_v4();
            let presence_file = broker_cfg_dir.join("presence.json");
            write_private_file(
                &presence_file,
                &serde_json::to_vec(&json!({
                    "profile": "broker_supervision_owned_v2",
                    "version": 2,
                    "enrollment_file": enrollment_file,
                    "bearer_file": bearer_file,
                    "interval_seconds": 15,
                    "heartbeat_journal": {
                        "state_dir": presence_state,
                        "max_operations": 64,
                        "max_state_bytes": 1_048_576
                    }
                }))?,
            )?;
            let registry_file = broker_cfg_dir.join("registry.json");
            write_private_file(
                &registry_file,
                &serde_json::to_vec(&json!({
                    "version": 2,
                    "installation_id": installation_id,
                    "root": broker_root,
                    "max_enforcer_slots": 8,
                    "profiles": [{
                        "id": "local",
                        "gateway": gw_origin,
                        "tenant_id": TENANT,
                        "control_namespace_uuid": control_namespace_uuid,
                        "config_dir": broker_cfg_dir,
                        "owned_execution": true,
                        "runner_token_file": null,
                        "launch_sources": [{
                            "launch_target_id": target_id,
                            "source": source_proj,
                        }],
                        "runtime": "docker",
                        "runtime_program": docker_bin,
                        "runtime_endpoint": endpoint,
                        "image": image,
                        "policy_profile": "strict",
                        "network": "none",
                        "allow_rootful_runtime": true,
                        "max_timeout_seconds": worker_timeout,
                        "allow_capture_output": false,
                        "managed_clients": false,
                        "providers_file": null,
                        "manual_credential_file": null,
                        "source_roots": [sources_root],
                        "export_roots": [exports_root],
                        "prearmed_start_profile": {"version": 1, "mode": "docker_minimal"},
                        "presence_file": presence_file
                    }],
                    "additional_control_secret_files": []
                }))?,
            )?;

            // Compute exact source_identity_hash using the real CLI!
            let src_id_json = run_cli_json(
                &[
                    "broker".into(),
                    "source-identity".into(),
                    "--broker-config".into(),
                    registry_file.display().to_string(),
                    "--profile".into(),
                    "local".into(),
                    "--launch-target-id".into(),
                    target_id.to_string(),
                ],
                "broker source-identity",
            )
            .await?;
            let source_identity_hash = src_id_json["source_identity_hash"]
                .as_str()
                .context("source_identity_hash")?
                .to_owned();

            // Provision launch target offline for operator_principal.
            let target_cmd = ProvisionSessionLaunchTargetV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
                expected_revision: 0,
                target: SessionLaunchTargetRecordV1 {
                    display_name: None,
                    version: 2,
                    launch_target_id: target_id,
                    revision: 1,
                    tenant_id: TENANT.into(),
                    organization_scope: ORG.into(),
                    active: true,
                    launchers: vec![operator_principal],
                    execution: Some(SessionExecutionTargetV1 {
                        version: 1,
                        broker_id,
                        broker_profile_id: "local".into(),
                        source_identity_hash,
                        template: SessionLaunchTemplateV1 {
                            conversation: None,
                            version: 1,
                            command: CommandSpec {
                                argv: worker_argv,
                                cwd: "/workspace".into(),
                            },
                            profile: "strict".into(),
                            runtime_kind: RuntimeKindV1::Docker,
                            image_ref: image,
                            image_id,
                            network: NetworkV1::None,
                            security_preset: SecurityPresetV1::FixedSandboxV2,
                            cpu_millis: 2000,
                            memory_bytes: 1_073_741_824,
                            pids_limit: 256,
                            timeout_seconds: worker_timeout,
                            restart_policy: RestartPolicyV1::No,
                            workspace_import_policy_version: 1,
                            capture_output: false,
                            egress: None,
                            provider: "generic".into(),
                            provider_resolution: None,
                        },
                    }),
                },
            };
            let target_file = root_path.join("launch-target.json");
            write_private_file(&target_file, &serde_json::to_vec(&target_cmd)?)?;
            run_cli_json(
                &[
                    "human-sources".into(),
                    "provision-session-target".into(),
                    "--confirm-control-stopped".into(),
                    "--tenants-file".into(),
                    tenants_file.display().to_string(),
                    "--human-sources-manifest".into(),
                    manifest_file.display().to_string(),
                    "--human-control-config-revision".into(),
                    control_revision.to_string(),
                    "--target-file".into(),
                    target_file.display().to_string(),
                ],
                "provision-session-target",
            )
            .await?;

            // 5. Start real owned gateway AND real owned `broker serve`.
            let mut gw = start_gateway(if case == CliCase::PersonalStop {
                "127.0.0.1:0".to_owned()
            } else {
                gw_addr.to_string()
            })
            .await?;
            let reply_cut = if case == CliCase::PersonalStop {
                let cut = owned_post_stop::ReplyCut::start(gw_addr, gw.origin.clone()).await?;
                gw.origin = gw_origin.clone();
                Some(cut)
            } else {
                None
            };
            let mut broker_child = Command::new(&cli_bin)
                .args(["broker", "serve", "--config"])
                .arg(&registry_file)
                .args(["--enforcer-full3-new", "guard"])
                .env_clear()
                .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                .env("HOME", &root_path)
                .env("TMPDIR", &root_path)
                .current_dir(&root_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .kill_on_drop(true)
                .spawn()
                .context("spawn broker serve")?;

            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let mut guardian = None;
            let test_result: Result<()> = async {
                let (personal_ctx, admin_ctx) =
                    human_contexts(&client, &gw.origin, &operator_bearer).await?;
                let hb_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                loop {
                    let resp = client
                        .get(format!("{}/api/v1/human/owned/brokers", gw.origin))
                        .bearer_auth(&operator_bearer)
                        .header("x-aiguard-context", &admin_ctx)
                        .send()
                        .await?;
                    let status = resp.status();
                    let text = resp.text().await?;
                    if status.is_success() {
                        let page: Value = serde_json::from_str(&text)?;
                        let ready = page["items"].as_array().is_some_and(|items| {
                            items.iter().any(|item| {
                                item["broker_id"].as_str() == Some(&broker_id.to_string())
                                    && item["heartbeat"]["revision"]
                                        .as_str()
                                        .and_then(|s| s.parse::<u64>().ok())
                                        .is_some_and(|r| r >= 1)
                            })
                        });
                        if ready {
                            break;
                        }
                    }
                    if let Some(code) = broker_child.try_wait()? {
                        bail!("broker serve exited early before heartbeat: {code} ({status} {text})");
                    }
                    ensure!(
                        tokio::time::Instant::now() < hb_deadline,
                        "timed out waiting for broker heartbeat ({status} {text})"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }

                if case == CliCase::PersonalStop {
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    {
                        guardian = Some(owned_post_stop_guardian::NativeGuardian::capture(
                            &broker_root,
                            Uuid::parse_str(&installation_id)?,
                            broker_child.id().context("missing fixture broker")?,
                            &cli_bin,
                        ).await?);
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                    bail!("Full3 test guardian custody unavailable on this host");
                }
                let run_broker_cli = |args: Vec<String>| {
                    let cli_bin = cli_bin.clone();
                    let root_path = root_path.clone();
                    async move {
                        let mut cmd = Command::new(&cli_bin);
                        cmd.env_clear()
                            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                            .env("HOME", &root_path)
                            .env("TMPDIR", &root_path)
                            .stdin(Stdio::null())
                            .kill_on_drop(true)
                            .args(&args);
                        timeout(Duration::from_secs(360), cmd.output())
                            .await
                            .context("broker CLI timed out")?
                            .context("spawn broker CLI")
                    }
                };

                // Launch session via real HTTP API, execute via real `broker execute-launch`!
                let launch = prepare_and_launch_receipt(
                    &client,
                    &gw.origin,
                    &operator_bearer,
                    &personal_ctx,
                    target_id,
                )
                .await?;
                let exec_out = run_broker_cli(vec![
                    "broker".into(),
                    "execute-launch".into(),
                    "--broker-config".into(),
                    registry_file.display().to_string(),
                    "--profile".into(),
                    "local".into(),
                    "--launch-operation-id".into(),
                    launch.operation_id.to_string(),
                ])
                .await?;
                ensure!(
                    exec_out.status.success(),
                    "broker execute-launch failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&exec_out.stdout),
                    String::from_utf8_lossy(&exec_out.stderr)
                );
                let accepted: Value = serde_json::from_slice(&exec_out.stdout)?;
                let job_op = accepted["accepted"]["operation_id"]
                    .as_str()
                    .with_context(|| format!("execute-launch operation_id missing: {accepted}"))?
                    .to_owned();
                if let Some(cut) = &reply_cut {
                    return cut.verify(
                        &client,
                        &gw.origin,
                        &operator_bearer,
                        &launch,
                        &install_dir.join("events.sqlite"),
                    ).await;
                }
                let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
                let mut last_seen_rev: Option<(u64, String)> = None;
                loop {
                    let st = run_broker_cli(vec![
                        "broker".into(),
                        "status".into(),
                        "--broker-config".into(),
                        registry_file.display().to_string(),
                        "--profile".into(),
                        "local".into(),
                        "--operation-id".into(),
                        job_op.clone(),
                    ])
                    .await?;
                    if st.status.success() {
                        let st_body: Value = serde_json::from_slice(&st.stdout)?;
                        let st_obj = &st_body["status"]["status"];
                        let rev = st_obj["head_revision"].as_u64().unwrap_or(0);
                        let ws = st_obj["worker_state"].as_str().unwrap_or("none").to_owned();
                        let running = st_obj["executor_task_running"].as_bool().unwrap_or(false);
                        if last_seen_rev.as_ref().map(|(_, s)| s.as_str()) != Some(ws.as_str()) {
                            eprintln!(
                                "v1_native_cli_export_authority(grant_export={grant_export}) rev={rev} worker_state={ws} running={running}"
                            );
                        }
                        last_seen_rev = Some((rev, ws.clone()));
                        if !st_obj["executor_error"].is_null() && !running {
                            let mut revs = Vec::new();
                            let jbase = broker_root.join("journals/local/broker-journal-v1");
                            if let Ok(scopes) = fs::read_dir(&jbase) {
                                for s in scopes.flatten() {
                                    if let Ok(entries) =
                                        fs::read_dir(s.path().join("jobs").join(&job_op))
                                    {
                                        for e in entries.flatten() {
                                            let n = e.file_name().to_string_lossy().into_owned();
                                            if n.starts_with("rev-") {
                                                revs.push((n, e.path()));
                                            }
                                        }
                                    }
                                }
                            }
                            revs.sort_by(|a, b| a.0.cmp(&b.0));
                            let tail = revs
                                .last()
                                .and_then(|(n, p)| {
                                    fs::read_to_string(p).ok().map(|s| {
                                        let len = s.len();
                                        format!(
                                            "{n} (total={}, bytes={len}): {}",
                                            revs.len(),
                                            utf8_tail(&s, 2400)
                                        )
                                    })
                                })
                                .unwrap_or_default();
                            bail!("broker executor stopped with error: {st_body} tail={tail}");
                        }
                        if ws == "terminal" && !running {
                            let res = run_broker_cli(vec![
                                "broker".into(),
                                "result".into(),
                                "--broker-config".into(),
                                registry_file.display().to_string(),
                                "--profile".into(),
                                "local".into(),
                                "--operation-id".into(),
                                job_op.clone(),
                            ])
                            .await?;
                            ensure!(
                                res.status.success(),
                                "broker result failed after terminal status: stdout={} stderr={}",
                                String::from_utf8_lossy(&res.stdout),
                                String::from_utf8_lossy(&res.stderr)
                            );
                            let body: Value = serde_json::from_slice(&res.stdout)?;
                            let outcome = &body["result"]["result"]["outcome"];
                            ensure!(
                                outcome["state"] == "terminal"
                                    && outcome["result"]["exit_code"] == 0,
                                "unexpected terminal job result: {body} status={st_body}"
                            );
                            break;
                        }
                        if !running && ws != "none" && ws != "terminal" {
                            let res = run_broker_cli(vec![
                                "broker".into(),
                                "result".into(),
                                "--broker-config".into(),
                                registry_file.display().to_string(),
                                "--profile".into(),
                                "local".into(),
                                "--operation-id".into(),
                                job_op.clone(),
                            ])
                            .await?;
                            let body_text = String::from_utf8_lossy(&res.stdout).into_owned();
                            if body_text.contains("\"refused\"")
                                || body_text.contains("\"cancelled\"")
                                || body_text.contains("\"ambiguous\"")
                            {
                                bail!("job ended non-terminal: {body_text} status={st_body}");
                            }
                        }
                        if tokio::time::Instant::now() >= deadline {
                            bail!("timed out waiting for terminal job {job_op}: status={st_body}");
                        }
                    } else {
                        let st_err = format!(
                            "exit={} stdout={} stderr={}",
                            st.status,
                            String::from_utf8_lossy(&st.stdout).trim(),
                            String::from_utf8_lossy(&st.stderr).trim()
                        );
                        if !st_err.contains("unavailable") || tokio::time::Instant::now() >= deadline
                        {
                            let child_exit = broker_child.try_wait().ok().flatten();
                            let mut revs = Vec::new();
                            let jbase = broker_root.join("journals/local/broker-journal-v1");
                            if let Ok(scopes) = fs::read_dir(&jbase) {
                                for s in scopes.flatten() {
                                    if let Ok(entries) =
                                        fs::read_dir(s.path().join("jobs").join(&job_op))
                                    {
                                        for e in entries.flatten() {
                                            let n = e.file_name().to_string_lossy().into_owned();
                                            if n.starts_with("rev-") {
                                                revs.push((n, e.path()));
                                            }
                                        }
                                    }
                                }
                            }
                            revs.sort_by(|a, b| a.0.cmp(&b.0));
                            let tail = revs
                                .last()
                                .and_then(|(n, p)| {
                                    fs::read_to_string(p).ok().map(|s| {
                                        let len = s.len();
                                        format!(
                                            "{n} (total={}, bytes={len}): {}",
                                            revs.len(),
                                            utf8_tail(&s, 2400)
                                        )
                                    })
                                })
                                .unwrap_or_default();
                            bail!("broker status failed for job {job_op}: status_err={st_err} broker_exit={child_exit:?} tail={tail}");
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }

                if !grant_export {
                    // CASE 1: LaunchSession WITHOUT Export -> broker export MUST BE REFUSED.
                    let denied_dest = exports_root.join("denied-no-export");
                    let denied_out = run_broker_cli(vec![
                        "broker".into(),
                        "export".into(),
                        "--broker-config".into(),
                        registry_file.display().to_string(),
                        "--profile".into(),
                        "local".into(),
                        "--operation-id".into(),
                        job_op,
                        "--command-id".into(),
                        Uuid::new_v4().to_string(),
                        "--destination".into(),
                        denied_dest.display().to_string(),
                    ])
                    .await?;
                    ensure!(
                        !denied_out.status.success(),
                        "broker export MUST fail with LaunchSession alone (without Export): stdout={} stderr={}",
                        String::from_utf8_lossy(&denied_out.stdout),
                        String::from_utf8_lossy(&denied_out.stderr)
                    );
                    ensure!(
                        !denied_dest.exists(),
                        "refused export must not create destination"
                    );
                    ensure!(
                        fs::read_dir(&exports_root)?.count() == 0,
                        "refused export must leave exports_root empty"
                    );
                    println!(
                        "v1_native_cli_export_authority(no-export) REFUSED_OK stderr={}",
                        String::from_utf8_lossy(&denied_out.stderr).trim()
                    );
                } else {
                    // CASE 2: LaunchSession + Export -> broker export MUST SUCCEED.
                    let ok_cmd = Uuid::new_v4();
                    let ok_dest = exports_root.join("allowed-with-export");
                    let ok_out = run_broker_cli(vec![
                        "broker".into(),
                        "export".into(),
                        "--broker-config".into(),
                        registry_file.display().to_string(),
                        "--profile".into(),
                        "local".into(),
                        "--operation-id".into(),
                        job_op.clone(),
                        "--command-id".into(),
                        ok_cmd.to_string(),
                        "--destination".into(),
                        ok_dest.display().to_string(),
                    ])
                    .await?;
                    ensure!(
                        ok_out.status.success(),
                        "authorized broker export failed: dest_exists={} stdout={} stderr={}",
                        ok_dest.exists(),
                        String::from_utf8_lossy(&ok_out.stdout),
                        String::from_utf8_lossy(&ok_out.stderr)
                    );
                    let ok_reply: Value = serde_json::from_slice(&ok_out.stdout)?;
                    let ok_ack = &ok_reply["export_acknowledged"];
                    ensure!(
                        ok_ack["manifest_digest"].is_string()
                            && ok_ack["files"].as_u64().is_some_and(|n| n >= 1),
                        "unexpected export acknowledgement: {ok_reply}"
                    );
                    ensure!(
                        fs::read_to_string(ok_dest.join("exported-by-worker.txt"))?
                            == "CLI-EXPORT-OK\n",
                        "exported file missing expected worker content"
                    );
                    ensure!(!ok_dest.join(".env").exists(), ".env leaked into export");

                    // CASE 3: Lost-reply exact replay with identical command-id & destination -> SUCCEEDS.
                    let replay_out = run_broker_cli(vec![
                        "broker".into(),
                        "export".into(),
                        "--broker-config".into(),
                        registry_file.display().to_string(),
                        "--profile".into(),
                        "local".into(),
                        "--operation-id".into(),
                        job_op.clone(),
                        "--command-id".into(),
                        ok_cmd.to_string(),
                        "--destination".into(),
                        ok_dest.display().to_string(),
                    ])
                    .await?;
                    ensure!(
                        replay_out.status.success(),
                        "exact export replay failed: stdout={} stderr={}",
                        String::from_utf8_lossy(&replay_out.stdout),
                        String::from_utf8_lossy(&replay_out.stderr)
                    );
                    let replay_reply: Value = serde_json::from_slice(&replay_out.stdout)?;
                    let replay_ack = &replay_reply["export_acknowledged"];
                    ensure!(
                        replay_ack["manifest_digest"] == ok_ack["manifest_digest"]
                            && replay_ack["files"] == ok_ack["files"],
                        "replay reply diverged: first={ok_reply} replay={replay_reply}"
                    );

                    // CASE 4: Conflicting replay with same command-id & different destination -> REFUSED.
                    let conflict_dest = exports_root.join("conflict-destination");
                    let conflict_out = run_broker_cli(vec![
                        "broker".into(),
                        "export".into(),
                        "--broker-config".into(),
                        registry_file.display().to_string(),
                        "--profile".into(),
                        "local".into(),
                        "--operation-id".into(),
                        job_op,
                        "--command-id".into(),
                        ok_cmd.to_string(),
                        "--destination".into(),
                        conflict_dest.display().to_string(),
                    ])
                    .await?;
                    ensure!(
                        !conflict_out.status.success(),
                        "conflicting export replay MUST fail: stdout={} stderr={}",
                        String::from_utf8_lossy(&conflict_out.stdout),
                        String::from_utf8_lossy(&conflict_out.stderr)
                    );
                    ensure!(
                        !conflict_dest.exists(),
                        "conflicting export must not create destination"
                    );
                    println!(
                        "v1_native_cli_export_authority(with-export) PASS manifest_digest={} files={}",
                        ok_ack["manifest_digest"], ok_ack["files"]
                    );
                }

                // CASE 5: Original project integrity byte-for-byte unchanged.
                ensure!(
                    snapshot_tree(&source_proj)? == original_snapshot,
                    "original source tree was modified during export lifecycle"
                );
                let env_final = fs::symlink_metadata(&env_path)?;
                ensure!(
                    env_final.file_type().is_file()
                        && Some((
                            env_final.dev(),
                            env_final.ino(),
                            env_final.len(),
                            env_final.mtime(),
                            env_final.mtime_nsec(),
                            env_final.permissions().mode() & 0o7777,
                        )) == env_identity
                        && env_known_sha256
                            == hex::encode(Sha256::digest(ENV_FIXTURE_BYTES)),
                    "synthetic .env identity or metadata changed; content remains known from its creation bytes"
                );
                Ok(())
            }
            .await;

            if let Some(pid) = broker_child.id() {
                // SAFETY: direct child process.
                let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
            }
            let waited = timeout(Duration::from_secs(15), broker_child.wait()).await;
            let broker_closed = if case == CliCase::PersonalStop && waited.is_err() {
                // A failed owner can retain the broker for recovery. This test holds
                // the direct Child and the captured kernel identity of its guardian.
                broker_child.kill().await
            } else {
                Ok(())
            };
            let _ = gw.stop().await;
            if case == CliCase::PersonalStop {
                let worker_removed = owned_post_stop::remove_fixture_worker(
                    &docker_bin,
                    &endpoint,
                    ns_parsed,
                    &install_dir.join("events.sqlite"),
                )
                .await;
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if let Some(guardian) = guardian {
                    guardian.close().await?;
                }
                broker_closed?;
                worker_removed?;
            }
            test_result
        }
    };

    let mut result = Ok(());
    for case in cases {
        result = run_case(*case).await;
        if result.is_err() {
            break;
        }
    }

    // Unconditionally clean up ONLY Docker volumes owned by this test's fresh control namespaces.
    let owned_prefixes = owned_namespace_prefixes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Ok(post_volumes) = list_volumes().await {
        for vol in volume_cleanup_candidates(&owned_prefixes, &pre_volumes, &post_volumes) {
            let _ = Command::new(&docker_bin)
                .args(["--host", &endpoint, "volume", "rm", vol])
                .output()
                .await;
        }
    }

    result
}

#[path = "support/native_post_stop.rs"]
mod owned_post_stop;
#[path = "support/native_post_stop_guardian.rs"]
mod owned_post_stop_guardian;

fn volume_cleanup_candidates<'a>(
    owned_namespace_prefixes: &[String],
    before: &'a std::collections::BTreeSet<String>,
    after: &'a std::collections::BTreeSet<String>,
) -> Vec<&'a String> {
    after
        .difference(before)
        .filter(|name| {
            owned_namespace_prefixes
                .iter()
                .any(|prefix| name.starts_with(prefix) && name.ends_with("-work"))
        })
        .collect()
}

#[test]
fn a_new_volume_from_another_process_is_never_selected_for_removal() {
    let owned = vec!["aig-11111111111141118111111111111111-".to_owned()];
    let before = std::collections::BTreeSet::from(["old".to_owned()]);
    let mut after = before.clone();
    after.insert("unrelated-job".to_owned());
    after.insert(
        "aig-22222222222242228222222222222222-33333333333343338333333333333333-work".to_owned(),
    );
    assert!(volume_cleanup_candidates(&owned, &before, &after).is_empty());
}

#[test]
fn a_volume_present_at_both_snapshots_is_preserved() {
    let existing = "aig-11111111111141118111111111111111-44444444444444448444444444444444-work";
    let owned = vec!["aig-11111111111141118111111111111111-".to_owned()];
    let before = std::collections::BTreeSet::from(["old".to_owned(), existing.to_owned()]);
    assert!(volume_cleanup_candidates(&owned, &before, &before).is_empty());
}

#[test]
fn an_owned_namespace_volume_created_by_this_test_is_selected_for_removal() {
    let owned = vec!["aig-11111111111141118111111111111111-".to_owned()];
    let created = "aig-11111111111141118111111111111111-55555555555545558555555555555555-work";
    let before = std::collections::BTreeSet::from(["old".to_owned()]);
    let mut after = before.clone();
    after.insert(created.to_owned());
    after.insert("third-party-volume".to_owned());
    assert_eq!(
        volume_cleanup_candidates(&owned, &before, &after),
        vec![&created.to_owned()]
    );
}

fn utf8_tail(text: &str, max_bytes: usize) -> &str {
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[test]
fn utf8_tail_bounds_ascii_and_never_panics_on_unicode_boundary() {
    assert_eq!(utf8_tail(&"x".repeat(2401), 2400).len(), 2400);
    let unicode = format!("é{}", "x".repeat(2399));
    let tail = utf8_tail(&unicode, 2400);
    assert!(tail.len() <= 2400);
    assert_eq!(tail, "x".repeat(2399));
}
