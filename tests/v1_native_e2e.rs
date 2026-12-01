//! Native V1 end-to-end qualification tests using the real `agentsandbox`
//! binary, native owned SQLite Store15 sources, offline backup/enrollment/target
//! provisioning, owned HTTP control routes, all three Jev engines, and real
//! Docker/Podman worker execution. Zero Legacy paths, zero `--data`, zero
//! `runner`/`viewer` shared credentials.
#![cfg(unix)]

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
    workspace::{Limits, extract_workspace, prepare_workspace},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, ChildStderr, Command},
    time::timeout,
};
use uuid::Uuid;

const CLI: &str = env!("CARGO_BIN_EXE_agentsandbox");
const TENANT: &str = "tenant-a";
const ORG: &str = "org-a";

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
    let mut cmd = Command::new(CLI);
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .args(args);
    for key in ["HOME", "XDG_RUNTIME_DIR"] {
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
    _stderr: BufReader<ChildStderr>,
    origin: String,
}

impl RunningGateway {
    async fn start(
        install: &NativeInstallation,
        extra_args: &[String],
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        let mut cmd = Command::new(CLI);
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
        let mut child = cmd.spawn().context("spawn owned gateway")?;
        let mut stderr = BufReader::new(child.stderr.take().context("gateway stderr missing")?);
        let addr: std::net::SocketAddr = timeout(Duration::from_secs(20), async {
            let mut seen = Vec::new();
            loop {
                let mut line = String::new();
                let n = stderr.read_line(&mut line).await?;
                ensure!(
                    n > 0,
                    "owned gateway exited before reporting readiness; stderr={seen:?}"
                );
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
        Ok(Self {
            child,
            _stderr: stderr,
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
        let target_id = Uuid::new_v4();
        let command = ProvisionSessionLaunchTargetV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            expected_revision: 0,
            target: SessionLaunchTargetRecordV1 {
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
                        version: 1,
                        command: CommandSpec {
                            argv,
                            cwd: "/workspace".into(),
                        },
                        profile: "strict".into(),
                        runtime_kind,
                        image_ref: image_ref.into(),
                        image_id: image_id.into(),
                        network: NetworkV1::None,
                        cpu_millis: 2000,
                        memory_bytes: 1_073_741_824,
                        pids_limit: 256,
                        timeout_seconds: 60,
                        security_preset: SecurityPresetV1::FixedSandboxV2,
                        restart_policy: RestartPolicyV1::No,
                        workspace_import_policy_version: 1,
                        provider: "generic".into(),
                        capture_output: false,
                        egress: None,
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
    let prepare_op = Uuid::new_v4();
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let prep_res = client
        .post(format!("{origin}/api/v1/human/owned/sessions/prepare"))
        .bearer_auth(bearer)
        .header("x-aiguard-context", personal_ctx)
        .json(&json!({
            "version": 1,
            "operation_id": prepare_op,
            "launch_target_id": target_id,
            "expected_target_revision": 1,
            "expires_at": expires_at,
        }))
        .send()
        .await?;
    let status = prep_res.status();
    let prep: Value = prep_res.json().await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "prepare failed: {status} {prep}"
    );

    let launch_op = Uuid::new_v4();
    let launch_res = client
        .post(format!("{origin}/api/v1/human/owned/sessions/launch"))
        .bearer_auth(bearer)
        .header("x-aiguard-context", personal_ctx)
        .json(&json!({
            "version": 1,
            "operation_id": launch_op,
            "launch_target_id": target_id,
            "expected_target_revision": 1,
            "preparation_operation_id": prepare_op,
            "preparation_input_hash": prep["input_hash"],
        }))
        .send()
        .await?;
    let status = launch_res.status();
    let launch: Value = launch_res.json().await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "launch failed: {status} {launch}"
    );
    Ok(launch_op)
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
        url,
        "--jev-allow-local-http".into(),
        "--jev-local-model".into(),
        model.clone(),
        "--jev-local-timeout-seconds".into(),
        "12".into(),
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
    gw.stop().await?;

    let jev = read_decision_event_jev(&install.db_path(), dec.receipt.audit_seq)?;
    println!(
        "v1_native_jev_local_openai decision={:?} jev={}",
        dec.decision.outcome, jev
    );
    assert_eq!(jev["backend"], "local_openai");
    assert_eq!(jev["requested_model"], model);
    assert_eq!(
        jev["status"], "evaluated",
        "expected local model evaluation, got {jev}"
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
    let volume = agentsandbox::runtime::volume_name(session);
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
        .with_managed_names(&format!("aig-imp-{}", session.simple()), &volume)?;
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
        .with_managed_names(&format!("aig-run-{}", session.simple()), &volume)?;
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
        .with_managed_names(&format!("aig-exp-{}", session.simple()), &volume)?;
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
        let _manifest = extract_workspace(
            &*exported.result().stdout.bytes,
            &destination,
            &source,
            Limits::default(),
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
    println!("v1_native_real_engine PASS runtime={runtime_kind_str} worker_id={worker_id}");
    Ok(())
}
