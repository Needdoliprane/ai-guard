//! Preparation and recovery data for the trusted broker. These values grant no
//! permission to decide, admit or execute a worker.

use super::{
    CheckpointPayloadV1, CredentialFile, FrozenProviderCredentialV1, PlanPreparation, RunOptions,
    RunPlan, choose_plan_prepared, prepare_manual_credentials, prepare_provider_credentials,
    validate_provider_plan,
};
use crate::{
    broker::{
        enforcer::CancelGeneration,
        intent::ExecutionIntentV1,
        journal::{AcceptedJobV1, BindingInputs, BindingKindV1, JournalError, JournalResult},
    },
    control::{ArmedStartClaimV1, EgressLaunchV1, WorkerV1},
    control_fs::{Directory, PrivateFile},
    model::DecisionRequest,
    runtime::ManagedRuntime,
};
use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

/// Control channel of one execution: owned broker binding or runner transport.
mod control_port;
pub(crate) use control_port::{
    ExecutionControlV1, OWNED_DECISION_MEMBERS_AVAILABLE, OwnedExecutionClient,
    OwnedExecutionRefusal, OwnedExecutionTransport,
};
mod executor;
pub(crate) use executor::{BatchExecutor, BatchOutcome, deliver_cancellation};
#[cfg(all(test, unix))]
mod native_launch_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) use executor::{
    ColdRecoverySeed, terminal_cleanup_jobs_for_test, terminal_pending_seed_for_cold_audit_test,
};

pub(crate) async fn create_import_volume(
    runtime: &ManagedRuntime,
    worker: &WorkerV1,
    cancel: &CancelGeneration,
    expected: u64,
) -> Result<()> {
    let namespace = worker
        .attempt
        .stable_name
        .strip_prefix("aig-")
        .and_then(|name| name.split('-').next())
        .context("worker namespace is missing")?;
    runtime
        .create_named_volume_for_generation(
            &worker.attempt.volume_name,
            &[
                (
                    "agentsandbox.authority".into(),
                    worker.launch.authority_id.clone(),
                ),
                ("agentsandbox.worker".into(), worker.worker_id.clone()),
                ("agentsandbox.namespace".into(), namespace.into()),
            ],
            cancel,
            expected,
        )
        .await
}

/// Live, single-use provenance from the executor's freshly acknowledged claim.
/// There is deliberately no public constructor, Clone or serde implementation.
/// Stored claim dispositions can never reconstruct this process-local value.
pub struct FreshStartPermission {
    arm_id: String,
    worker_id: String,
    attempt_id: String,
    control_namespace: String,
    subject_key: String,
    emitter_id: String,
    claim_operation_id: String,
    generation: u64,
}
impl fmt::Debug for FreshStartPermission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FreshStartPermission(<private consumed claim>)")
    }
}
impl FreshStartPermission {
    pub(crate) fn arm_id(&self) -> &str {
        &self.arm_id
    }
    pub(crate) fn worker_id(&self) -> &str {
        &self.worker_id
    }
    pub(crate) fn attempt_id(&self) -> &str {
        &self.attempt_id
    }
    pub(crate) fn control_namespace(&self) -> &str {
        &self.control_namespace
    }
    pub(crate) fn subject_key(&self) -> &str {
        &self.subject_key
    }
    pub(crate) fn emitter_id(&self) -> &str {
        &self.emitter_id
    }
    pub(crate) fn claim_operation_id(&self) -> &str {
        &self.claim_operation_id
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    pub(crate) fn into_consumed_claim(self) -> ConsumedStartClaim {
        ConsumedStartClaim {
            arm_id: self.arm_id,
            claim_operation_id: self.claim_operation_id,
            emitter_id: self.emitter_id,
            generation: self.generation,
        }
    }
}

/// Process-local identity retained after the worker spawn guard consumes its permit.
pub(crate) struct ConsumedStartClaim {
    arm_id: String,
    claim_operation_id: String,
    emitter_id: String,
    generation: u64,
}

impl ConsumedStartClaim {
    pub(crate) fn matches_worker(
        origin: Option<&Self>,
        claim: &ArmedStartClaimV1,
        generation: u64,
    ) -> bool {
        origin.is_some_and(|origin| {
            origin.arm_id == claim.arm_receipt.arm_id
                && origin.claim_operation_id == claim.operation_id
                && origin.emitter_id == claim.emitter_id
                && origin.generation == generation
        })
    }
}

#[cfg(test)]
#[test]
fn joined_worker_claim_requires_the_exact_consumed_origin() -> Result<()> {
    use crate::control::{ArmReceiptV1, HostClockMethodV1, HostClockSampleV1};

    let id = |value| Uuid::from_u128(value).to_string();
    let claim = ArmedStartClaimV1 {
        version: 1,
        operation_id: id(1),
        worker_id: id(2),
        attempt_id: id(3),
        expected_revision: 1,
        emitter_id: id(4),
        arm_receipt: ArmReceiptV1 {
            version: 1,
            arm_id: id(5),
            worker_id: id(2),
            attempt_id: id(3),
            input_hash: "a".repeat(64),
            control_namespace_uuid: id(6),
            audit_seq: 1,
            audit_hash: "b".repeat(64),
        },
        clock_check: HostClockSampleV1 {
            version: 1,
            method: HostClockMethodV1::LinuxBoottimeV1,
            boot_id: id(7),
            continuous_ns_decimal: "1".into(),
            observed_utc: None,
        },
    };
    claim.validate()?;
    let generation = 8;
    let permission = FreshStartPermission {
        arm_id: claim.arm_receipt.arm_id.clone(),
        worker_id: claim.worker_id.clone(),
        attempt_id: claim.attempt_id.clone(),
        control_namespace: claim.arm_receipt.control_namespace_uuid.clone(),
        subject_key: format!("worker:{}", claim.attempt_id),
        emitter_id: claim.emitter_id.clone(),
        claim_operation_id: claim.operation_id.clone(),
        generation,
    };
    let consumed = permission.into_consumed_claim();
    let matches = |claim: &ArmedStartClaimV1, generation| {
        ConsumedStartClaim::matches_worker(Some(&consumed), claim, generation)
    };
    assert!(matches(&claim, generation));
    assert!(!ConsumedStartClaim::matches_worker(
        None, &claim, generation
    ));
    assert!(!matches(&claim, generation + 1));
    let mut other = claim.clone();
    other.operation_id = id(9);
    assert!(!matches(&other, generation));
    let mut other = claim.clone();
    other.emitter_id = id(10);
    assert!(!matches(&other, generation));
    let mut other = claim;
    other.arm_receipt.arm_id = id(11);
    assert!(!matches(&other, generation));
    Ok(())
}

enum PreparedBinding {
    None,
    Manual(PrivateFile),
    Provider(PrivateFile),
}

/// An initial intention and the real retained sources required by Journal::accept.
/// Callers authenticate, select the profile and reserve the operation first.
pub struct PreparedSubmission {
    intent: ExecutionIntentV1,
    binding: PreparedBinding,
    config: Directory,
    launch: Option<crate::runtime::launch_profile::LaunchProfileSelection>,
}

impl fmt::Debug for PreparedSubmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedSubmission(<private>)")
    }
}

impl PreparedSubmission {
    pub(crate) fn select_minimal_docker_start_profile(
        &mut self,
        runtime: &crate::runtime::Runtime,
    ) -> Result<()> {
        ensure!(
            self.launch.is_none(),
            "broker start profile already selected"
        );
        let options = self.intent.initial_options().run_options();
        let endpoint = options
            .runtime_endpoint
            .as_deref()
            .ok_or_else(|| anyhow!("minimal Docker start profile requires an explicit endpoint"))?;
        self.launch = Some(
            crate::runtime::launch_profile::LaunchProfileSelection::from_runtime(
                runtime, endpoint,
            )?,
        );
        Ok(())
    }
    pub(crate) fn launch_selection(
        &self,
    ) -> Option<&crate::runtime::launch_profile::LaunchProfileSelection> {
        self.launch.as_ref()
    }
    pub fn intent(&self) -> &ExecutionIntentV1 {
        &self.intent
    }

    pub fn binding_inputs(&self) -> BindingInputs<'_> {
        match &self.binding {
            PreparedBinding::None => BindingInputs::None,
            PreparedBinding::Manual(source) => BindingInputs::Manual { source },
            PreparedBinding::Provider(source) => BindingInputs::Provider { source },
        }
    }

    pub fn initial_checkpoint(&self) -> JournalResult<CheckpointPayloadV1> {
        CheckpointPayloadV1::initial(&self.intent)
    }

    pub fn config(&self) -> &Directory {
        &self.config
    }
}

/// Resolve a new batch submission once. Never call this method during replay.
/// Public failures deliberately omit private paths, values and parser causes.
pub fn prepare_broker_submission(
    options: RunOptions,
    operation_id: Uuid,
    control_literals: &[String],
) -> Result<PreparedSubmission> {
    prepare_broker_submission_with_egress(
        options,
        operation_id,
        Uuid::new_v4(),
        control_literals,
        None,
    )
}

/// The broker service checks retained runtime availability before reserving a
/// fresh operation and calling this preparation with its selected profile.
/// The session UUID comes from the trusted caller and binds the intent and decision request.
pub(crate) fn prepare_broker_submission_with_egress(
    options: RunOptions,
    operation_id: Uuid,
    session_id: Uuid,
    control_literals: &[String],
    egress: Option<EgressLaunchV1>,
) -> Result<PreparedSubmission> {
    ensure!(
        !operation_id.is_nil(),
        "broker operation UUID must not be nil"
    );
    ensure!(!session_id.is_nil(), "broker session UUID must not be nil");
    ensure!(
        options.approve_hash.is_none(),
        "broker submission does not accept approve_hash"
    );
    ensure!(
        !options.interactive,
        "broker submission currently requires batch mode"
    );
    ensure!(
        control_literals.len() <= 64
            && control_literals
                .iter()
                .all(|value| !value.is_empty() && value.len() <= 4096)
            && control_literals.iter().map(String::len).sum::<usize>() <= 256 * 1024,
        "broker control literal context exceeds its bounds"
    );
    prepare_submission(options, operation_id, session_id, control_literals, egress)
        .map_err(|_| anyhow!("broker submission preparation failed"))
}

/// Prepare the immutable intent of one native owned launch. The operator's
/// broker profile must reproduce the launch template exactly (command, policy
/// profile, network `none`, and when selected, structured provider resolution
/// plus mediated P1/G05 broker egress); the decision request is then the one
/// derived from the launch material alone, the same the control plane derives
/// for the initial decision. Manual credential files and `network: bridge` are
/// always refused.
pub(crate) fn prepare_native_launch_submission(
    options: RunOptions,
    operation_id: Uuid,
    material: &crate::control::session_execution::OwnedLaunchMaterialV1,
    control_literals: &[String],
) -> Result<PreparedSubmission> {
    use crate::{
        control::NetworkV1,
        provider::{AuthPreference, ClientKind, ClientTransport},
        runtime::NetworkMode,
    };

    ensure!(
        !operation_id.is_nil()
            && options.approve_hash.is_none()
            && !options.interactive
            && options.secret_env_file.is_none()
            && options.network == NetworkMode::None,
        "native launch preparation requires the closed batch subset"
    );
    ensure!(
        control_literals.len() <= 64
            && control_literals
                .iter()
                .all(|value| !value.is_empty() && value.len() <= 4096)
            && control_literals.iter().map(String::len).sum::<usize>() <= 256 * 1024,
        "broker control literal context exceeds its bounds"
    );
    let request = material.decision_request()?;
    let material_hash = material.material_hash()?;
    let template = &material.execution.template;
    ensure!(
        template.network == NetworkV1::None,
        "native launch preparation refuses bridged worker networking"
    );
    match (&template.provider_resolution, &template.egress) {
        (None, maybe_egress)
            if maybe_egress.is_none()
                || (template.conversation.is_some()
                    && template.profile == "observe"
                    && options.profile == "observe") =>
        {
            ensure!(
                options.client.is_none()
                    && options.auth_mode.is_none()
                    && options.client_profile.is_none()
                    && options.providers_file.is_none()
                    && options.prompt.is_none()
                    && options.model.is_none(),
                "native launch preparation requires the closed batch subset"
            );
            let chosen = choose_plan_prepared(
                options,
                PlanPreparation::Broker {
                    operation_id,
                    session_id: material.session_id,
                    control_literals,
                    egress: maybe_egress.as_ref(),
                    provider_binding_id: None,
                },
            )
            .map_err(|_| anyhow!("native launch preparation failed"))?;
            let mut plan = chosen.plan;
            ensure!(
                plan.session == material.session_id
                    && plan.request.command == request.command
                    && plan.request.profile == request.profile
                    && plan.request.provider_resolution.is_none()
                    && plan.request.execution_mode.is_none()
                    && plan.credential_source.is_none()
                    && plan.provider_credential.is_none()
                    && chosen.provider_record.is_none(),
                "the broker profile does not reproduce the native launch template"
            );
            plan.request = request;
            validate_provider_plan(&plan, maybe_egress.as_ref())?;
            let intent = ExecutionIntentV1::from_projection(
                plan.version,
                plan.operation_id,
                plan.session,
                plan.options,
                plan.request,
                plan.provider_input,
                None,
                maybe_egress.clone(),
                Some(crate::broker::intent::OwnedLaunchCommitmentV1 {
                    conversation: template.conversation.clone(),
                    launch_operation_id: material.launch_operation_id,
                    material_hash,
                }),
            )?;
            Ok(PreparedSubmission {
                intent,
                binding: PreparedBinding::None,
                config: chosen.config,
                launch: None,
            })
        }
        (Some(expected_resolution), Some(expected_egress)) => {
            ensure!(
                template.profile == "observe"
                    && options.profile == "observe"
                    && expected_resolution.transport == ClientTransport::Batch,
                "native managed egress launch requires observe policy and mediated broker_proxy_v1"
            );
            let expected_client = match expected_resolution.client {
                ClientKind::Codex => "codex",
                ClientKind::ClaudeCode => "claude-code",
            };
            ensure!(
                options.providers_file.is_some()
                    && options.client.as_deref() == Some(expected_client)
                    && options.auth_mode
                        == Some(AuthPreference::from(expected_resolution.auth_mode))
                    && options.client_profile.as_deref()
                        == Some(expected_resolution.profile_id.as_str())
                    && options.model == expected_resolution.model
                    && options.prompt.is_some(),
                "the broker profile does not reproduce the native launch template"
            );
            let chosen = choose_plan_prepared(
                options,
                PlanPreparation::Broker {
                    operation_id,
                    session_id: material.session_id,
                    control_literals,
                    egress: Some(expected_egress),
                    provider_binding_id: Some(expected_resolution.credential_binding_id),
                },
            )
            .map_err(|_| anyhow!("native launch preparation failed"))?;
            let mut plan = chosen.plan;
            let actual_resolution = plan
                .request
                .provider_resolution
                .as_ref()
                .ok_or_else(|| anyhow!("native launch preparation failed"))?;
            let provider_record = chosen
                .provider_record
                .ok_or_else(|| anyhow!("native launch preparation failed"))?;
            let frozen = plan
                .provider_credential
                .as_ref()
                .ok_or_else(|| anyhow!("native launch preparation failed"))?;
            ensure!(
                plan.session == material.session_id
                    && plan.version == 3
                    && plan.request.command == request.command
                    && plan.request.profile == request.profile
                    && plan.options.provider == template.provider
                    && plan.request.execution_mode.is_none()
                    && plan.credential_source.is_none()
                    && actual_resolution.version == expected_resolution.version
                    && actual_resolution.client == expected_resolution.client
                    && actual_resolution.auth_mode == expected_resolution.auth_mode
                    && actual_resolution.transport == expected_resolution.transport
                    && actual_resolution.profile_id == expected_resolution.profile_id
                    && actual_resolution.profile_revision == expected_resolution.profile_revision
                    && actual_resolution.model == expected_resolution.model
                    && actual_resolution.credential_binding_id
                        == expected_resolution.credential_binding_id
                    && actual_resolution.credential_names == expected_resolution.credential_names
                    && actual_resolution.invocation_preset_version
                        == expected_resolution.invocation_preset_version
                    && frozen.binding_id == expected_resolution.credential_binding_id,
                "the broker profile does not reproduce the native launch template"
            );
            plan.request = request;
            validate_provider_plan(&plan, Some(expected_egress))?;
            let intent = ExecutionIntentV1::from_projection(
                plan.version,
                plan.operation_id,
                plan.session,
                plan.options,
                plan.request,
                plan.provider_input,
                plan.provider_credential
                    .map(|reference| (reference.binding_id, reference.file_name, reference.digest)),
                Some(expected_egress.clone()),
                Some(crate::broker::intent::OwnedLaunchCommitmentV1 {
                    conversation: template.conversation.clone(),
                    launch_operation_id: material.launch_operation_id,
                    material_hash,
                }),
            )?;
            Ok(PreparedSubmission {
                intent,
                binding: PreparedBinding::Provider(provider_record),
                config: chosen.config,
                launch: None,
            })
        }
        (Some(_), None) | (None, _) => Err(anyhow!(
            "owned mediated egress requires a managed or conversation launch with observe policy"
        )),
    }
}

/// The composition lot must establish a retained bootstrap before enabling this profile.
pub(crate) fn require_retained_egress_runtime(egress: Option<&EgressLaunchV1>) -> Result<()> {
    ensure!(
        egress.is_none(),
        "retained broker egress runtime is unavailable"
    );
    Ok(())
}

/// Preflight before granting a fresh source capability for an unprepared job.
/// Configuration metadata only; never reads project/provider contents or opens
/// the original credential source. Call on the service's blocking work queue.
pub(crate) fn require_fresh_source(job: &AcceptedJobV1) -> Result<()> {
    let state = BrokerRunState::from_job(job)
        .map_err(|_| anyhow!("broker source preparation is unavailable"))?;
    ensure!(
        state.plan.managed.is_none(),
        "broker job already has an immutable workspace"
    );
    super::managed::broker_require_new_archive(&state.options().config_dir, state.operation_id())
        .map_err(|_| anyhow!("broker immutable workspace requires reconciliation"))
}

fn prepare_submission(
    options: RunOptions,
    operation_id: Uuid,
    session_id: Uuid,
    control_literals: &[String],
    egress: Option<EgressLaunchV1>,
) -> Result<PreparedSubmission> {
    let chosen = choose_plan_prepared(
        options,
        PlanPreparation::Broker {
            operation_id,
            session_id,
            control_literals,
            egress: egress.as_ref(),
            provider_binding_id: None,
        },
    )?;
    let mut plan = chosen.plan;
    validate_provider_plan(&plan, egress.as_ref())?;
    let binding = match (plan.credential_source.take(), chosen.provider_record) {
        (None, None) => PreparedBinding::None,
        (Some(source), None) => {
            let material = prepare_manual_credentials(source.bytes())?;
            ensure!(
                !control_literals.iter().any(|literal| {
                    material
                        .bytes
                        .windows(literal.len())
                        .any(|bytes| bytes == literal.as_bytes())
                }),
                "control credential rejected from broker handoff"
            );
            PreparedBinding::Manual(source)
        }
        (None, Some(source)) => PreparedBinding::Provider(source),
        (Some(_), Some(_)) => return Err(anyhow!("conflicting broker bindings")),
    };
    let intent = ExecutionIntentV1::from_projection(
        plan.version,
        plan.operation_id,
        plan.session,
        plan.options,
        plan.request,
        plan.provider_input,
        plan.provider_credential
            .map(|reference| (reference.binding_id, reference.file_name, reference.digest)),
        egress,
        None,
    )?;
    Ok(PreparedSubmission {
        intent,
        binding,
        config: chosen.config,
        launch: None,
    })
}

/// Pure reconstruction of the current runner data, including approval state.
/// It does not resolve providers, inspect sources, or grant runtime authority.
pub struct BrokerRunState {
    // Drafts move through nested journal futures on the broker worker stack.
    plan: Box<RunPlan>,
}

impl fmt::Debug for BrokerRunState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrokerRunState(<private>)")
    }
}

impl BrokerRunState {
    pub fn from_job(job: &AcceptedJobV1) -> JournalResult<Self> {
        let intent = job.intent();
        intent.validate().map_err(|_| JournalError::InvalidInput)?;
        if job.operation_id() != intent.operation_id() {
            return Err(JournalError::Conflict);
        }
        let checkpoint = job.checkpoint();
        checkpoint.canonical_bytes()?;
        checkpoint.validate_request(intent)?;
        let plan = Box::new(RunPlan {
            version: intent.plan_version(),
            operation_id: intent.operation_id(),
            options: intent.initial_options().run_options(),
            request: checkpoint.0.current_request.clone(),
            session: intent.session(),
            managed: checkpoint.0.managed.clone(),
            provider_input: intent.provider_input().map(|input| input.run_options()),
            provider_credential: intent.provider_credential().map(|reference| {
                FrozenProviderCredentialV1 {
                    binding_id: reference.binding_id(),
                    file_name: reference.file_name().into(),
                    digest: reference.digest().into(),
                }
            }),
            credential_source: None,
        });
        validate_provider_plan(&plan, intent.egress()).map_err(|_| JournalError::Conflict)?;
        Ok(Self { plan })
    }

    pub fn operation_id(&self) -> Uuid {
        self.plan.operation_id
    }

    pub fn session(&self) -> Uuid {
        self.plan.session
    }

    pub fn request(&self) -> &DecisionRequest {
        &self.plan.request
    }

    pub fn options(&self) -> &RunOptions {
        &self.plan.options
    }
}

/// A minimal handoff snapshot backed exclusively by the job's durable binding.
/// Values are exposed only to trusted callers for handoff and redaction.
pub struct BrokerCredentials {
    credential: CredentialFile,
    config: Directory,
    handoff_sha: String,
}

impl fmt::Debug for BrokerCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrokerCredentials(<private>)")
    }
}

impl BrokerCredentials {
    pub fn path(&self) -> &Path {
        self.credential.file.path()
    }

    pub fn names(&self) -> &[String] {
        &self.credential.names
    }

    pub fn secrets(&self) -> &[String] {
        &self.credential.secrets
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_retained()
            .map_err(|_| anyhow!("broker credential binding validation failed"))
    }

    fn validate_retained(&self) -> Result<()> {
        self.config.revalidate()?;
        self.credential._source.persistent_revalidate()?;
        self.credential
            .file
            .private_file()
            .persistent_revalidate()?;
        ensure!(
            self.credential.file.digest() == self.handoff_sha,
            "broker handoff differs from its binding"
        );
        Ok(())
    }
}

/// Create a handoff from the retained durable binding, never the original source
/// path or legacy configuration. The supplied control root must match the intent.
pub fn credentials_from_job(
    job: &AcceptedJobV1,
    config: &Directory,
) -> Result<Option<BrokerCredentials>> {
    if job.intent().native_launch().is_none() {
        require_retained_egress_runtime(job.intent().egress())?;
    }
    credentials_from_binding(job, config)
        .map_err(|_| anyhow!("broker credential binding is unavailable or invalid"))
}

fn credentials_from_binding(
    job: &AcceptedJobV1,
    config: &Directory,
) -> Result<Option<BrokerCredentials>> {
    let options = job.intent().initial_options().run_options();
    ensure!(
        config.path() == options.config_dir,
        "broker configuration differs from its intention"
    );
    config.revalidate()?;
    let manifest = job.binding_manifest();
    if manifest.kind() == BindingKindV1::None {
        ensure!(
            job.binding_source().is_none()
                && options.secret_env_file.is_none()
                && job.intent().provider_credential().is_none(),
            "broker intention requires a credential binding"
        );
        return Ok(None);
    }
    let source = job
        .binding_source()
        .ok_or_else(|| anyhow!("broker credential binding is missing"))?;
    source.persistent_revalidate()?;
    ensure!(
        Some(source.digest()) == manifest.stored_sha()
            && source.bytes().len() as u64 == manifest.stored_bytes(),
        "broker stored binding differs from its manifest"
    );
    let material = match manifest.kind() {
        BindingKindV1::None => return Err(anyhow!("broker binding kind changed")),
        BindingKindV1::Manual => {
            ensure!(
                options.secret_env_file.is_some() && job.intent().provider_credential().is_none(),
                "broker manual binding conflicts with its intention"
            );
            prepare_manual_credentials(source.bytes())?
        }
        BindingKindV1::Provider => {
            let reference = job
                .intent()
                .provider_credential()
                .ok_or_else(|| anyhow!("broker provider reference is missing"))?;
            ensure!(
                options.secret_env_file.is_none()
                    && manifest.binding_id() == Some(reference.binding_id())
                    && manifest.file_name() == Some(reference.file_name())
                    && manifest.source_sha() == Some(source.digest())
                    && reference.digest() == source.digest(),
                "broker provider binding conflicts with its intention"
            );
            prepare_provider_credentials(source.bytes(), reference.binding_id())?
        }
    };
    let handoff_sha = hex::encode(Sha256::digest(&material.bytes));
    ensure!(
        manifest.names() == material.names && manifest.handoff_sha() == Some(handoff_sha.as_str()),
        "broker handoff differs from its manifest"
    );
    let file = config
        .child("credential-snapshots")?
        .snapshot(&material.bytes)?;
    let credentials = BrokerCredentials {
        credential: CredentialFile {
            file,
            _source: source.clone(),
            secrets: material.secrets,
            names: material.names,
        },
        config: config.clone(),
        handoff_sha,
    };
    credentials.validate_retained()?;
    Ok(Some(credentials))
}

/// Remove a staged `<config_dir>/sessions/<operation_id>.tar` archive using
/// anchored, no-follow directory checks so sensitive tar copies never linger
/// after import completion or failure. Returns `Ok(true)` if removed.
pub(crate) fn purge_staged_session_archive(config_dir: &Path, operation_id: Uuid) -> Result<bool> {
    ensure!(
        !operation_id.is_nil(),
        "session archive operation identity must not be nil"
    );
    let config = match Directory::open_existing(config_dir) {
        Ok(dir) => dir,
        Err(error) if is_not_found_error(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let sessions = match config.open_existing_child("sessions") {
        Ok(dir) => dir,
        Err(error) if is_not_found_error(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let archive_name = format!("{operation_id}.tar");
    if sessions
        .private_entry(std::ffi::OsStr::new(&archive_name))?
        .is_none()
    {
        // A previous unlink may have succeeded before synchronizing its parent failed.
        sessions.sync()?;
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let dir_fd = sessions.try_clone_file()?;
        let c_name = std::ffi::CString::new(archive_name.as_str())
            .context("invalid staged session archive name")?;
        // SAFETY: `dir_fd` owns a validated private directory FD opened with
        // O_NOFOLLOW|O_DIRECTORY and `c_name` is a single validated filename.
        let unlinked = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
        if unlinked < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                sessions.sync()?;
                return Ok(false);
            }
            return Err(err).context("failed to unlink staged session archive");
        }
        sessions.sync()?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let target = sessions.path().join(&archive_name);
        match std::fs::remove_file(&target) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err).context("failed to unlink staged session archive"),
        }
    }
}

fn is_not_found_error(error: &anyhow::Error) -> bool {
    error.chain().any(|source| {
        source
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// RAII cleanup guard ensuring `<config_dir>/sessions/<operation_id>.tar` is
/// unlinked immediately on import/execution failure, panic, or normal completion.
pub(crate) struct StagedSessionArchiveGuard {
    config_dir: PathBuf,
    operation_id: Uuid,
    armed: bool,
}

impl StagedSessionArchiveGuard {
    pub(crate) fn new(config_dir: PathBuf, operation_id: Uuid) -> Self {
        Self {
            config_dir,
            operation_id,
            armed: true,
        }
    }

    pub(crate) fn purge_now(&mut self) -> Result<bool> {
        let removed = purge_staged_session_archive(&self.config_dir, self.operation_id)?;
        self.armed = false;
        Ok(removed)
    }
}

impl Drop for StagedSessionArchiveGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = purge_staged_session_archive(&self.config_dir, self.operation_id);
        }
    }
}

#[cfg(all(test, unix))]
mod staged_archive_cleanup_tests {
    use super::*;
    use std::{fs, io::Write, os::unix::fs::PermissionsExt};

    #[test]
    fn staged_session_archive_retries_failed_purge_after_private_mode_is_restored() -> Result<()> {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let config_dir = temp.path().canonicalize()?.join("config");
        let sessions = Directory::open_or_create(&config_dir)?.child("sessions")?;
        let operation = Uuid::new_v4();
        let name = format!("{operation}.tar");
        let archive = sessions.path().join(&name);
        let file = sessions.create_private_entry(std::ffi::OsStr::new(&name))?;
        file.set_permissions(fs::Permissions::from_mode(0o400))?;
        drop(file);

        let mut guard = StagedSessionArchiveGuard::new(config_dir, operation);
        assert!(guard.purge_now().is_err());
        assert!(archive.try_exists()?);
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o600))?;
        drop(guard);
        assert!(
            !archive.try_exists()?,
            "a rejected first purge must leave the guard armed"
        );
        Ok(())
    }

    #[test]
    fn staged_session_archive_guard_purges_on_drop_and_after_successful_import() {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let config_dir = temp.path().canonicalize().unwrap().join("config");
        let config = Directory::open_or_create(&config_dir).unwrap();
        let sessions = config.child("sessions").unwrap();

        // (a) Drop / failure path: RAII guard unlinks `<config_dir>/sessions/<op>.tar`.
        let failed_op = Uuid::new_v4();
        let failed_name = format!("{failed_op}.tar");
        {
            let mut file = sessions
                .create_private_entry(std::ffi::OsStr::new(&failed_name))
                .unwrap();
            file.write_all(b"synthetic staged archive").unwrap();
            file.sync_all().unwrap();
            let _guard = StagedSessionArchiveGuard::new(config_dir.clone(), failed_op);
            assert!(sessions.path().join(&failed_name).exists());
        }
        assert!(
            !sessions.path().join(&failed_name).exists(),
            "RAII guard drop must unlink staged .tar archive on failure/abort"
        );

        // (b) Successful import path: explicit purge_now unlinks staged .tar immediately.
        let imported_op = Uuid::new_v4();
        let imported_name = format!("{imported_op}.tar");
        {
            let mut file = sessions
                .create_private_entry(std::ffi::OsStr::new(&imported_name))
                .unwrap();
            file.write_all(b"synthetic imported archive").unwrap();
            file.sync_all().unwrap();
        }
        let mut guard = StagedSessionArchiveGuard::new(config_dir.clone(), imported_op);
        assert!(guard.purge_now().unwrap());
        assert!(
            !sessions.path().join(&imported_name).exists(),
            "successful import cleanup must remove staged .tar from disk"
        );
        // Second purge is an idempotent no-op.
        assert!(!purge_staged_session_archive(&config_dir, imported_op).unwrap());
    }
}
