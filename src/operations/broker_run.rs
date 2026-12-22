use crate::{
    broker::service::{
        BrokerClient, BrokerClientSelection, RequestedExecutionV1, SubmitV1, encode_submit,
        protocol::{
            BrokerCommandV1, BrokerErrorCodeV1, BrokerReplyV1, JOB_RESULT_VERSION,
            JobResultOutcomeV1,
        },
    },
    control_fs::absolute_path,
    kubernetes_cli::{DoctorArgs, SessionRunArgs, execute_session_run},
    runner::{self, RunOptions},
    runtime::{
        RuntimeKind,
        kubernetes::{DEFAULT_MAX_CONCURRENT_ATTACH, MAX_CONFIGURABLE_ATTACH_SLOTS},
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{ArgGroup, Args, ValueEnum};
use std::{path::PathBuf, time::Duration};
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{Instant, MissedTickBehavior, interval, sleep_until, timeout_at},
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RunRuntimeKind {
    Docker,
    Podman,
    Kubernetes,
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("broker_source")
    .args(["broker_root", "broker_config", "broker_selection"])
    .conflicts_with_all([
        "config_dir", "gateway", "runtime", "runtime_program", "runtime_endpoint", "image",
        "profile", "network", "allow_rootful_runtime", "provider", "providers_file", "approve_hash",
        "interactive", "secret_env_file"
    ])))]
pub struct RunCommand {
    /// Execution runtime (`docker`, `podman`, or `kubernetes`).
    #[arg(long, value_enum, default_value = "docker")]
    runtime: RunRuntimeKind,
    #[command(flatten)]
    run: RunOptions,
    /// Explicit private Kubernetes session control config (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE")]
    k8s_control_file: Option<PathBuf>,
    /// Explicit private Kubernetes session journal directory (`--runtime kubernetes` only).
    #[arg(long, value_name = "DIR")]
    k8s_journal_dir: Option<PathBuf>,
    /// Explicit private KubernetesAuthorityV1 JSON file (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE")]
    k8s_authority_file: Option<PathBuf>,
    /// Explicit private Kubernetes CA bundle (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE")]
    k8s_ca_file: Option<PathBuf>,
    /// Explicit private Kubernetes Bearer token file (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE")]
    k8s_token_file: Option<PathBuf>,
    /// Explicit private Kubernetes mTLS client certificate chain (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE", requires = "k8s_client_key_file")]
    k8s_client_cert_file: Option<PathBuf>,
    /// Explicit private Kubernetes mTLS client key (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE", requires = "k8s_client_cert_file")]
    k8s_client_key_file: Option<PathBuf>,
    /// Explicit private KubernetesSessionActivationV2 JSON file (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE")]
    k8s_activation_file: Option<PathBuf>,
    /// Explicit private provider bootstrap JSON file (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE")]
    k8s_bootstrap_file: Option<PathBuf>,
    /// Pre-packed workspace archive matching the confirmed reservation (`--runtime kubernetes` only).
    #[arg(long, value_name = "FILE")]
    k8s_archive_file: Option<PathBuf>,
    /// Brand-new destination directory for post-session ExportPod extraction (`--runtime kubernetes` only).
    #[arg(long, value_name = "DIR")]
    k8s_export_dir: Option<PathBuf>,
    /// Optional qualified RuntimeClass `name:handler` verified fail-closed (`--runtime kubernetes` only).
    #[arg(long, value_name = "NAME:HANDLER")]
    k8s_runtime_class: Option<String>,
    /// Maximum concurrent streaming attach sessions (`--runtime kubernetes` only, default 100).
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_ATTACH as u16, value_parser = clap::value_parser!(u16).range(1..=(MAX_CONFIGURABLE_ATTACH_SLOTS as i64)))]
    k8s_max_concurrent_attach: u16,
    /// Use the already-running broker at this private root.
    #[arg(long, requires_all = ["broker_profile", "broker_token_file"])]
    broker_root: Option<PathBuf>,
    /// Resolve the broker root and credential from this absolute private broker registry path.
    #[arg(
        long,
        requires = "broker_profile",
        conflicts_with = "broker_token_file"
    )]
    broker_config: Option<PathBuf>,
    /// Use a private broker selection published by broker prepare-client.
    #[arg(long, env = "AGENTSANDBOX_BROKER_SELECTION", hide_env_values = true,
        conflicts_with_all = ["broker_profile", "broker_token_file"])]
    broker_selection: Option<PathBuf>,
    /// Select an operator-configured broker profile.
    #[arg(long, requires = "broker_source")]
    broker_profile: Option<String>,
    /// Private credential file for the selected broker profile.
    #[arg(long, requires = "broker_root")]
    broker_token_file: Option<PathBuf>,
    /// Reuse this operation ID with identical inputs after a lost reply.
    #[arg(long, requires = "broker_source")]
    operation_id: Option<Uuid>,
    /// Limit client waiting for a result after acceptance, in seconds (default 600).
    #[arg(long, requires = "broker_source", value_parser = clap::value_parser!(u64).range(1..=86_400))]
    broker_wait_seconds: Option<u64>,
    #[arg(skip)]
    explicit_timeout: bool,
}

impl RunCommand {
    pub fn set_explicit_timeout(&mut self, explicit: bool) {
        self.explicit_timeout = explicit;
    }

    pub(super) async fn execute(mut self) -> Result<()> {
        if self.runtime == RunRuntimeKind::Kubernetes {
            // CDX-GUARD-026: Fail closed when Docker/Podman-only options are supplied alongside
            // `--runtime kubernetes` instead of silently ignoring them.
            ensure!(
                self.broker_root.is_none()
                    && self.broker_config.is_none()
                    && self.broker_selection.is_none()
                    && self.run.secret_env_file.is_none()
                    && self.run.providers_file.is_none()
                    && self.run.client.is_none()
                    && self.run.prompt.is_none()
                    && self.run.approve_hash.is_none()
                    && !self.run.allow_rootful_runtime
                    && self.run.network == crate::runtime::NetworkMode::None,
                "--runtime kubernetes does not accept Docker/Podman-only options (--broker-*, --secret-env-file, --providers-file, --client, --prompt, --approve-hash, --allow-rootful-runtime, --network)"
            );
            let control_file = self.k8s_control_file.context(
                "--runtime kubernetes requires explicit --k8s-control-file (no ambient kubeconfig/env fallback)",
            )?;
            let journal_dir = self
                .k8s_journal_dir
                .context("--runtime kubernetes requires explicit --k8s-journal-dir")?;
            let authority_file = self
                .k8s_authority_file
                .context("--runtime kubernetes requires explicit --k8s-authority-file")?;
            let ca_file = self
                .k8s_ca_file
                .context("--runtime kubernetes requires explicit --k8s-ca-file")?;
            let activation_file = self
                .k8s_activation_file
                .context("--runtime kubernetes requires explicit --k8s-activation-file")?;
            let bootstrap_file = self
                .k8s_bootstrap_file
                .context("--runtime kubernetes requires explicit --k8s-bootstrap-file")?;
            let archive_file = self
                .k8s_archive_file
                .context("--runtime kubernetes requires explicit --k8s-archive-file")?;
            ensure!(
                self.k8s_token_file.is_some()
                    || (self.k8s_client_cert_file.is_some() && self.k8s_client_key_file.is_some()),
                "--runtime kubernetes requires explicit --k8s-token-file or --k8s-client-cert-file/--k8s-client-key-file"
            );
            let args = SessionRunArgs::from_run_command(
                control_file,
                journal_dir,
                DoctorArgs {
                    authority_file,
                    ca_file,
                    token_file: self.k8s_token_file,
                    client_cert_file: self.k8s_client_cert_file,
                    client_key_file: self.k8s_client_key_file,
                    max_concurrent_attach: self.k8s_max_concurrent_attach,
                },
                activation_file,
                bootstrap_file,
                archive_file,
                self.run.argv.clone(),
                self.run.interactive,
                self.k8s_export_dir,
                self.k8s_runtime_class,
                self.run.timeout,
            );
            execute_session_run(args)
                .await
                .map_err(|error| anyhow!("{error}"))?;
            return Ok(());
        }
        self.run.runtime = match self.runtime {
            RunRuntimeKind::Docker => RuntimeKind::Docker,
            RunRuntimeKind::Podman => RuntimeKind::Podman,
            RunRuntimeKind::Kubernetes => unreachable!(),
        };
        if self.broker_root.is_none()
            && self.broker_config.is_none()
            && self.broker_selection.is_none()
        {
            runner::validate_interactive_options(&self.run)?;
            bail!(
                "direct legacy `agentsandbox run` without a broker is removed in V1; submit executions through an owned broker using --broker-root, --broker-config, or --broker-selection"
            );
        }

        let operation_id = self.operation_id.unwrap_or_else(Uuid::new_v4);
        ensure!(
            !operation_id.is_nil(),
            "operation identities must not be nil"
        );
        let timeout_seconds = if self.explicit_timeout {
            ensure!(
                (1..=86_400).contains(&self.run.timeout),
                "broker run duration must be between 1 and 86400 seconds"
            );
            Some(u32::try_from(self.run.timeout).context("invalid broker run duration")?)
        } else {
            None
        };
        let project =
            absolute_path(&self.run.project).map_err(|_| anyhow!("invalid project path"))?;
        let capture_output = self.run.capture_output;
        let payload = encode_submit(&SubmitV1 {
            version: 1,
            operation_id,
            project,
            execution: execution(self.run)?,
            timeout_seconds,
            capture_output,
        })?;
        eprintln!("Operation: {}", operation_id.hyphenated());
        let client = match (
            self.broker_selection,
            self.broker_config,
            self.broker_root,
            self.broker_profile,
            self.broker_token_file,
        ) {
            (Some(selection), None, None, None, None) => {
                BrokerClientSelection::open(&selection)?.into_client()?
            }
            (None, Some(config), None, Some(profile), None) => {
                BrokerClient::open_from_config(&config, profile)?
            }
            (None, None, Some(root), Some(profile), Some(token_file)) => {
                BrokerClient::open(root, profile, &token_file)?
            }
            _ => bail!("invalid broker selection"),
        };
        let mut interrupt =
            signal(SignalKind::interrupt()).context("cannot install broker interrupt handler")?;
        match client.request(BrokerCommandV1::Submit { payload }).await? {
            BrokerReplyV1::Accepted {
                operation_id: accepted,
                provider_resolution,
                ..
            } if accepted == operation_id => {
                if let Some(resolution) = provider_resolution {
                    eprintln!(
                        "Resolved client: {} / {:?}",
                        resolution.provider_name(),
                        resolution.auth_mode
                    );
                }
            }
            reply @ BrokerReplyV1::Rejected {
                operation_id: rejected,
                ..
            } if rejected == operation_id => {
                println!("{}", serde_json::to_string_pretty(&reply)?);
                bail!("broker rejected the submission");
            }
            BrokerReplyV1::Error { code } => bail!("broker submission failed: {code}"),
            _ => bail!("unexpected broker submission reply; inspect the original operation"),
        }
        let deadline =
            Instant::now() + Duration::from_secs(self.broker_wait_seconds.unwrap_or(600));
        let mut ticks = interval(Duration::from_secs(1));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut cancellation_sent = false;
        let mut reported_unavailability = false;
        loop {
            let reply = tokio::select! {
                biased;
                _ = sleep_until(deadline) => bail!("broker result wait expired; inspect the original operation"),
                _ = interrupt.recv() => {
                    ensure!(!cancellation_sent, "wait interrupted; inspect the original operation and cancellation");
                    let command_id = Uuid::new_v4();
                    eprintln!("Command: {command_id}");
                    let command = BrokerCommandV1::Cancel { operation_id, command_id };
                    let reply = timeout_at(deadline, client.request(command)).await
                        .context("broker cancellation outcome is unknown; retry the same command identity")?
                        .context("broker cancellation outcome is unknown; retry the same command identity")?;
                    match reply {
                        BrokerReplyV1::CommandAcknowledged { operation_id: acknowledged_op,
                            command_id: acknowledged_command, .. }
                            if acknowledged_op == operation_id && acknowledged_command == command_id =>
                        {
                            cancellation_sent = true;
                        }
                        BrokerReplyV1::CancelAcknowledged {
                            operation_id: acknowledged_op,
                            command_id: acknowledged_command,
                            delivery_status,
                            ..
                        } if acknowledged_op == operation_id && acknowledged_command == command_id => {
                            if delivery_status
                                == crate::broker::service::protocol::CommandDeliveryStatusV1::NeedsReconciliation
                            {
                                eprintln!(
                                    "Broker cancellation was recorded durably; delivery awaits reconciliation."
                                );
                            }
                            cancellation_sent = true;
                        }
                        BrokerReplyV1::Error { code } => bail!("broker cancellation failed: {code}"),
                        _ => bail!("unexpected cancellation acknowledgement; inspect the original operation"),
                    }
                    continue;
                }
                reply = async {
                    ticks.tick().await;
                    client.request(BrokerCommandV1::Result { version: JOB_RESULT_VERSION, operation_id }).await
                } => reply.context("broker result unavailable; inspect the original operation")?,
            };
            let result = match reply {
                BrokerReplyV1::Result { result }
                    if result.version == JOB_RESULT_VERSION
                        && result.operation_id == operation_id =>
                {
                    result
                }
                BrokerReplyV1::Error {
                    code: BrokerErrorCodeV1::Unavailable,
                } => {
                    if !reported_unavailability {
                        eprintln!(
                            "Broker result is unavailable. Waiting for the original operation."
                        );
                        reported_unavailability = true;
                    }
                    continue;
                }
                BrokerReplyV1::Error { code } => bail!("broker result unavailable: {code}"),
                _ => bail!("unexpected broker result; inspect the original operation"),
            };
            let exit = match &result.outcome {
                JobResultOutcomeV1::Pending => continue,
                JobResultOutcomeV1::Terminal { result } if result.oom_killed == Some(true) => Err(
                    anyhow!("worker runtime reported an out-of-memory termination"),
                ),
                JobResultOutcomeV1::Terminal { result } if result.exit_code == 0 => Ok(()),
                JobResultOutcomeV1::Terminal { result } => {
                    Err(anyhow!("worker exited with code {}", result.exit_code))
                }
                JobResultOutcomeV1::Review { .. } => {
                    Err(anyhow!("broker job requires approval via broker approve"))
                }
                JobResultOutcomeV1::Refused { .. } => Err(anyhow!("broker job was refused")),
                JobResultOutcomeV1::Cancelled => Err(anyhow!("broker job was cancelled")),
                JobResultOutcomeV1::Ambiguous { reason } => {
                    Err(anyhow!("broker needs reconciliation: {reason}"))
                }
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
            return exit;
        }
    }
}

fn execution(options: RunOptions) -> Result<RequestedExecutionV1> {
    if let Some(client) = options.client {
        ensure!(
            options.argv.is_empty(),
            "managed client selection cannot also supply manual argv"
        );
        return Ok(RequestedExecutionV1::Client {
            client,
            auth_mode: options.auth_mode,
            client_profile: options.client_profile,
            prompt: options.prompt.context("managed client requires --prompt")?,
            model: options.model,
        });
    }
    ensure!(
        options.auth_mode.is_none()
            && options.client_profile.is_none()
            && options.prompt.is_none()
            && options.model.is_none(),
        "client options require --client"
    );
    ensure!(
        !options.argv.is_empty(),
        "provide a manual command after -- or select --client"
    );
    Ok(RequestedExecutionV1::Command { argv: options.argv })
}
