//! Native owned execution entry of the broker service (coordination decision
//! D1 of 29 November 2026). An owned execution profile never presents a
//! runner key: the local caller is the broker's own OS user, checked by the
//! private listener, and every control-plane exchange uses the broker's
//! enrolled owned binding. The launch command names one committed launch; the
//! only authority to run it is the launch material the gateway serves to the
//! broker that launch designates.
//!
//! Order of one launch: exact replay from the durable journal, material read,
//! binding to this broker and profile, reservation of a canonical document
//! carrying the material commitment, then the same preparation, acceptance
//! and deferred execution as every broker job. A failure after reservation
//! completes the same durable ticket as a rejection.

use super::*;
use crate::{
    broker::service::{OwnedProfileExecution, RequestedExecutionV1},
    broker_registry::owned_execution::{
        OwnedBrokerExecutionOperationV1 as Member, OwnedExecutionErrorCodeV1 as Remote,
        OwnedExecutionRemoteFailureV1, OwnedExecutionTargetV1,
    },
    broker_registry::owned_supervision::OwnedRemoteFailureV2,
    control::{
        RuntimeKindV1,
        session_execution::{
            MAX_LAUNCH_INBOX_PAGE, OwnedLaunchInboxPageV1, OwnedLaunchInboxRequestV1,
            OwnedLaunchMaterialV1,
        },
        session_stop::{
            MAX_STOP_INBOX_PAGE, OwnedStopInboxEntryV1, OwnedStopInboxPageV1,
            OwnedStopInboxRequestV1,
        },
    },
    runner::broker::{OwnedExecutionRefusal, prepare_native_launch_submission},
    runtime::{NetworkMode, RuntimeKind},
};
use serde::Serialize;

pub(super) use crate::broker::service::protocol::OWNED_ENVELOPE_VERSION;
const NATIVE_JOB_DOMAIN: &[u8] = b"ai-guard:owned-native-launch-job:v1";
const NATIVE_RESERVATION_KIND: &str = "owned_native_launch";

/// The broker job of one launch for this installation and profile. A replay
/// of the same launch reaches the same journal reservation, never a second
/// job or start.
pub(super) fn native_job_operation(installation: Uuid, profile: &str, launch: Uuid) -> Uuid {
    let digest = Sha256::new()
        .chain_update(NATIVE_JOB_DOMAIN)
        .chain_update([0])
        .chain_update(installation.as_bytes())
        .chain_update((profile.len() as u64).to_be_bytes())
        .chain_update(profile.as_bytes())
        .chain_update(launch.as_bytes())
        .finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// Closed reason an owned profile serves no execution channel at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnedChannelUnavailable {
    /// The admitted presence binding exposes no execution channel.
    PresenceChannel,
    /// The enrolled authority is not one canonical UUID of the profile runtime.
    EnrolledAuthority,
    /// The binding's tenant, namespace, origin or broker differ from the profile.
    ProfileBinding,
}

impl OwnedChannelUnavailable {
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::PresenceChannel => "presence_channel",
            Self::EnrolledAuthority => "enrolled_authority",
            Self::ProfileBinding => "profile_binding",
        }
    }
}

/// The owned execution channel of one owned execution profile, derived from
/// its admitted owned presence and bound to the operator profile it serves.
pub(super) fn owned_execution_channel(
    presence: &crate::broker::presence::owned::PreparedOwnedPresence,
    profile: &ControlProfileV1,
    literals: Vec<String>,
) -> Result<OwnedProfileExecution, OwnedChannelUnavailable> {
    let (client, origin, subject, authority) = presence
        .execution_channel()
        .map_err(|_| OwnedChannelUnavailable::PresenceChannel)?;
    crate::broker::service::enrolled_authority(profile, &authority)
        .map_err(|_| OwnedChannelUnavailable::EnrolledAuthority)?;
    let transport: Arc<dyn crate::runner::broker::OwnedExecutionTransport> = Arc::new(client);
    OwnedProfileExecution::new(profile, transport, &origin, &subject, &authority, literals)
        .map_err(|_| OwnedChannelUnavailable::ProfileBinding)
}

/// The exact reserved document of one native launch. Only its hash is
/// journaled; a different material for the same launch is a conflict.
#[derive(Serialize)]
struct NativeLaunchReservationV1<'a> {
    version: u32,
    kind: &'static str,
    operation_id: Uuid,
    launch_operation_id: Uuid,
    material_hash: String,
    submit: &'a SubmitV1,
}

/// Closed mapping of a material read refusal; no remote prose is kept.
pub(super) fn material_refusal(error: &anyhow::Error) -> BrokerErrorCodeV1 {
    let Some(OwnedExecutionRefusal(failure)) = error.downcast_ref::<OwnedExecutionRefusal>() else {
        return BrokerErrorCodeV1::Unavailable;
    };
    match failure {
        OwnedExecutionRemoteFailureV1::Execution(code) => match code {
            Remote::AuthenticationRequired | Remote::CredentialAmbiguous => {
                BrokerErrorCodeV1::Unauthorized
            }
            Remote::Forbidden | Remote::IdentityMismatch => BrokerErrorCodeV1::Forbidden,
            Remote::InvalidRequest => BrokerErrorCodeV1::InvalidInput,
            Remote::NotFound => BrokerErrorCodeV1::NotFound,
            Remote::LaunchClosed | Remote::OperationConflict | Remote::StateConflict => {
                BrokerErrorCodeV1::Conflict
            }
            Remote::ProtocolMismatch
            | Remote::FormatNotAdmitted
            | Remote::SupervisionInactive
            | Remote::SourceRebuildRequired
            | Remote::OperationNotAvailable => BrokerErrorCodeV1::IncompatibleControl,
            Remote::ClockUncertain
            | Remote::ExecutionUnavailable
            | Remote::AuditUnavailable
            | Remote::ResponseWithheld
            | Remote::ResponseUnpublishable => BrokerErrorCodeV1::Unavailable,
        },
        OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::GatewayCapacityBusy) => {
            BrokerErrorCodeV1::Busy
        }
        OwnedExecutionRemoteFailureV1::Transport(_) => BrokerErrorCodeV1::Unavailable,
        OwnedExecutionRemoteFailureV1::Unrecognized => BrokerErrorCodeV1::IncompatibleControl,
    }
}

/// The material designates this broker, this profile and this launch, and
/// the operator profile reproduces the values the broker supplies itself.
/// The control plane revalidates the complete prepared launch at admission.
pub(super) fn check_material(
    material: &OwnedLaunchMaterialV1,
    launch_operation_id: Uuid,
    broker_id: Uuid,
    profile: &ControlProfileV1,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), BrokerErrorCodeV1> {
    material
        .validate()
        .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
    if material.launch_operation_id != launch_operation_id
        || material.execution.broker_id != broker_id
        || material.execution.broker_profile_id != profile.id
        || material.control_namespace_uuid != profile.control_namespace_uuid
    {
        return Err(BrokerErrorCodeV1::Forbidden);
    }
    let expires = chrono::DateTime::parse_from_rfc3339(&material.expires_at)
        .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
    if expires.with_timezone(&chrono::Utc) <= now {
        return Err(BrokerErrorCodeV1::Conflict);
    }
    let template = &material.execution.template;
    let runtime = match profile.runtime {
        RuntimeKind::Docker => RuntimeKindV1::Docker,
        RuntimeKind::Podman => RuntimeKindV1::Podman,
    };
    if template.image_ref != profile.image
        || template.profile != profile.policy_profile
        || template.runtime_kind != runtime
        || profile.network != NetworkMode::None
        || template.timeout_seconds > profile.max_timeout_seconds
        || (template.capture_output && !profile.allow_capture_output)
    {
        return Err(BrokerErrorCodeV1::Conflict);
    }
    Ok(())
}

impl Service {
    /// Commands of an owned execution profile: the launch command, the
    /// read-only journal views and Cancel as the local emergency STOP.
    /// Approval, resume, export and the historical submission each arrive
    /// with their own native slice.
    pub(super) async fn owned_dispatch(
        self: &Arc<Self>,
        envelope: EnvelopeV1,
    ) -> Result<Response, BrokerErrorCodeV1> {
        let profile = self
            .registry
            .profile(&envelope.profile_id)
            .map_err(|_| BrokerErrorCodeV1::Unauthorized)?
            .clone();
        if !profile.owned_execution
            || envelope.version != OWNED_ENVELOPE_VERSION
            || !envelope.credential.is_empty()
        {
            return Err(BrokerErrorCodeV1::Unauthorized);
        }
        // Local emergency STOP (decision D4): stop-only, through the durable
        // STOP path, also while starts are fenced or the gateway is away.
        if let BrokerCommandV1::Cancel {
            operation_id,
            command_id,
        } = envelope.request
        {
            return self
                .local_emergency_stop(&profile, operation_id, command_id)
                .await;
        }
        let read_only = matches!(
            envelope.request,
            BrokerCommandV1::Status { .. }
                | BrokerCommandV1::Result { .. }
                | BrokerCommandV1::List { .. }
        );
        if !read_only && !matches!(envelope.request, BrokerCommandV1::ExecuteLaunch { .. }) {
            return Err(BrokerErrorCodeV1::Forbidden);
        }
        if matches!(
            &envelope.request,
            BrokerCommandV1::Result { version, operation_id }
                if *version != JOB_RESULT_VERSION || operation_id.is_nil()
        ) {
            return Err(BrokerErrorCodeV1::InvalidInput);
        }
        // Owned recovery is its own slice: a restricted service serves none.
        if self.recovery_only() {
            return Err(BrokerErrorCodeV1::NeedsReconciliation);
        }
        if read_only {
            self.validate_registry().await?;
        } else {
            self.validate_control().await?;
        }
        let owned = self
            .registry
            .owned_executions
            .get()
            .and_then(|channels| channels.get(&profile.id))
            .cloned()
            .ok_or(BrokerErrorCodeV1::Unavailable)?;
        let scope = owned
            .scope(&self.registry, &profile)
            .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
        let writer = if matches!(&envelope.request, BrokerCommandV1::Result { .. }) {
            if self.fenced.load(Ordering::SeqCst) || self.stopping.load(Ordering::SeqCst) {
                return Err(BrokerErrorCodeV1::NeedsReconciliation);
            }
            self.profile_writers(&profile.id, &scope, false)
                .await?
                .full()
                .ok_or(BrokerErrorCodeV1::NeedsReconciliation)?
        } else {
            self.writer(&profile.id, &scope).await?
        };
        let jobs = self.profile_jobs(&profile.id)?;
        if !read_only && self.stopping.load(Ordering::SeqCst) {
            return Err(BrokerErrorCodeV1::Unavailable);
        }
        match envelope.request {
            BrokerCommandV1::Status { operation_id } => {
                self.status_reply(&writer, &jobs, operation_id).await
            }
            BrokerCommandV1::Result { operation_id, .. } => {
                self.result_reply(&writer, &jobs, operation_id).await
            }
            BrokerCommandV1::List { after, limit } => {
                Self::list_reply(&writer, &jobs, after, limit).await
            }
            BrokerCommandV1::ExecuteLaunch {
                launch_operation_id,
            } => {
                self.execute_launch(profile, owned, writer, jobs, launch_operation_id)
                    .await
            }
            _ => Err(BrokerErrorCodeV1::Forbidden),
        }
    }

    /// The broker's local emergency STOP of an owned job. The private listener
    /// admitted only the broker's own OS user; the command records a durable
    /// cancellation before its delivery to the guardian, attributed to the
    /// trusted local control (declared) and reconciled with the central audit
    /// when the gateway returns. It never starts, exports or approves.
    async fn local_emergency_stop(
        self: &Arc<Self>,
        profile: &ControlProfileV1,
        operation: Uuid,
        command: Uuid,
    ) -> Result<Response, BrokerErrorCodeV1> {
        self.validate_registry().await?;
        let scope = JournalScopeV1::new(
            self.registry.data.installation_id,
            &profile.tenant_id,
            &profile.gateway,
            profile.control_namespace_uuid,
            &profile.id,
        )
        .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
        let jobs = self.profile_jobs(&profile.id)?;
        // The private listener admitted only this OS user; the origin comes
        // from this path, never from the command identifier the caller chose.
        let origin = crate::broker::lifecycle::CancelOriginV1::TrustedControlLocal {
            local_uid: crate::broker::local_ipc::effective_uid(),
        };
        let response = self
            .cancel_for_profile_from(profile, &scope, jobs, operation, command, Some(origin))
            .await?;
        write_bounded_broker_diagnostic(&json!({
            "version": 1,
            "component": "broker",
            "event": "local_emergency_stop",
            "actor": "trusted_control_local",
            "provenance": "declared",
            "operation_id": operation,
        }));
        Ok(response)
    }

    async fn execute_launch(
        self: &Arc<Self>,
        profile: ControlProfileV1,
        owned: Arc<OwnedProfileExecution>,
        writer: WriterClient,
        jobs: Arc<ProfileJobs>,
        launch_operation_id: Uuid,
    ) -> Result<Response, BrokerErrorCodeV1> {
        if launch_operation_id.is_nil() {
            return Err(BrokerErrorCodeV1::InvalidInput);
        }
        let operation = native_job_operation(
            self.registry.data.installation_id,
            &profile.id,
            launch_operation_id,
        );
        // Exact replay after a lost reply: the durable journal answers, with
        // no second material read, preparation or start.
        match writer
            .status(operation)
            .await
            .map_err(jobs::journal_error)?
        {
            Some(JournalStatusV1::Accepted(job)) => {
                return Ok(Response::reply(accepted(&job, true)));
            }
            Some(JournalStatusV1::Rejected(receipt)) => {
                return Ok(Response::reply(rejected(&receipt, true)));
            }
            Some(JournalStatusV1::ReservedInProcess) => return Err(BrokerErrorCodeV1::Busy),
            Some(JournalStatusV1::Interrupted) => return Err(BrokerErrorCodeV1::Interrupted),
            None => {}
        }
        let target = OwnedExecutionTargetV1::launch(Member::LaunchMaterial, launch_operation_id)
            .map_err(|_| BrokerErrorCodeV1::InvalidInput)?;
        let material: OwnedLaunchMaterialV1 = owned
            .client()
            .exchange(target, None)
            .await
            .map_err(|error| material_refusal(&error))?;
        check_material(
            &material,
            launch_operation_id,
            owned.broker_id(),
            &profile,
            chrono::Utc::now(),
        )?;
        let source_path = self
            .registry
            .native_launch_source(&profile.id, material.launch_target_id)
            .ok_or(BrokerErrorCodeV1::Forbidden)?
            .to_owned();
        let template = &material.execution.template;
        let submit = SubmitV1 {
            version: 1,
            operation_id: operation,
            project: source_path,
            execution: RequestedExecutionV1::Command {
                argv: template.command.argv.clone(),
            },
            timeout_seconds: Some(template.timeout_seconds),
            capture_output: template.capture_output,
        };
        let payload = {
            let reservation = NativeLaunchReservationV1 {
                version: 1,
                kind: NATIVE_RESERVATION_KIND,
                operation_id: operation,
                launch_operation_id,
                material_hash: material
                    .material_hash()
                    .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?,
                submit: &submit,
            };
            // A document this broker builds itself: failing to encode it is an
            // internal fault, never the caller's input.
            let document =
                serde_json::to_value(&reservation).map_err(|_| BrokerErrorCodeV1::Unavailable)?;
            self.material.screen(&document, "")?;
            serde_json::to_vec(&document).map_err(|_| BrokerErrorCodeV1::Unavailable)?
        };
        let job = jobs.job(operation)?;
        let preparation_generation = job.cancel.current();
        let owner = self.reserve_full_owner()?;
        let ticket = match writer
            .reserve_with_mode(operation, payload, ReservationMode::AllowNew(None))
            .await
            .map_err(jobs::journal_error)?
        {
            ReserveResult::Accepted(job) => return Ok(Response::reply(accepted(&job, true))),
            ReserveResult::Rejected(receipt) => {
                return Ok(Response::reply(rejected(&receipt, true)));
            }
            ReserveResult::InProgress => return Err(BrokerErrorCodeV1::Busy),
            ReserveResult::Interrupted => return Err(BrokerErrorCodeV1::Interrupted),
            ReserveResult::Absent => return Err(BrokerErrorCodeV1::IncompatibleControl),
            ReserveResult::New(ticket) => ticket,
        };
        // Until its decision member is wired, an owned launch can never pass
        // its Decision, and an accepted job would wait for a reconciliation
        // nothing can perform. The reservation is completed as a durable
        // rejection before the start gate, the source, any preparation or an
        // acceptance.
        if !crate::runner::broker::OWNED_DECISION_MEMBERS_AVAILABLE {
            job.result(Some(BrokerErrorCodeV1::IncompatibleControl));
            write_bounded_broker_diagnostic(&json!({
                "version": 1,
                "component": "broker",
                "event": "launch_admission_refused",
                "stage": "decision_member",
                "operation_id": operation,
                "reason_code": BrokerErrorCodeV1::IncompatibleControl,
            }));
            let receipt = complete_rejection(
                &writer,
                operation,
                ticket,
                &job,
                RejectionCodeV1::DecisionUnavailable,
            )
            .await?;
            return Ok(Response::reply(rejected(&receipt, false)));
        }
        let running = match job.enter() {
            Ok(running) => running,
            Err(error) => {
                job.result(Some(error));
                let code = if job.cancel.current() != preparation_generation {
                    RejectionCodeV1::CancelledBeforeAcceptance
                } else {
                    RejectionCodeV1::PreparationFailed
                };
                let receipt = complete_rejection(&writer, operation, ticket, &job, code).await?;
                return Ok(Response::reply(rejected(&receipt, false)));
            }
        };
        // Same classification as `submit`. Both entries keep their own copy
        // until the historical runner path is retired, which removes the
        // keyed `submit` and lets this sequence become the only one.
        let preparation = match Arc::clone(&self.preparation).acquire_owned().await {
            Ok(preparation) => preparation,
            Err(_) => {
                job.result(Some(BrokerErrorCodeV1::Unavailable));
                let code = if job.cancel.current() != preparation_generation {
                    RejectionCodeV1::CancelledBeforeAcceptance
                } else {
                    RejectionCodeV1::PreparationFailed
                };
                let receipt = complete_rejection(&writer, operation, ticket, &job, code).await?;
                return Ok(Response::reply(rejected(&receipt, false)));
            }
        };
        // Every failure after reservation completes the same durable ticket.
        let prepared = async {
            if let Err(code) = self.require_starts().await {
                write_bounded_broker_diagnostic(&json!({
                    "version": 1,
                    "component": "broker",
                    "event": "launch_admission_refused",
                    "stage": "start_gate",
                    "operation_id": operation,
                    "reason_code": code,
                }));
                return Err(code);
            }
            if job.cancel.current() != preparation_generation {
                return Err(BrokerErrorCodeV1::Interrupted);
            }
            self.validate_control().await?;
            let source_profile = profile.clone();
            let expected_identity = material.execution.source_identity_hash.clone();
            let (source, options) = self
                .filesystem(move || {
                    let source = Arc::new(AuthorizedSource::open(
                        &submit.project,
                        &source_profile.source_roots,
                    )?);
                    // The launch names its source only by this opaque
                    // identity; a moved or replaced directory is refused.
                    ensure!(
                        source.identity_hash()? == expected_identity,
                        "native launch source identity differs from its target"
                    );
                    let options = submit.options(&source_profile, &source)?;
                    Ok((source, options))
                })
                .await?;
            let literals = self.material.literals.clone();
            let launch = material.clone();
            let mut prepared = self
                .filesystem(move || {
                    prepare_native_launch_submission(options, operation, &launch, &literals)
                })
                .await?;
            if job.cancel.current() != preparation_generation {
                return Err(BrokerErrorCodeV1::Interrupted);
            }
            let start_profile = self.registry.start_profile(&profile.id);
            let context = self
                .context_from(
                    ContextAuthority::Owned(owned),
                    profile,
                    &job,
                    preparation_generation,
                    Some(Arc::clone(&source)),
                )
                .await?;
            // The registry admits an owned profile only with its minimal
            // Docker start profile; no host configuration is ever used.
            if start_profile != super::super::profile::PrearmedStartProfile::DockerMinimal {
                return Err(BrokerErrorCodeV1::IncompatibleControl);
            }
            prepared
                .select_minimal_docker_start_profile(context.runtime())
                .map_err(|_| BrokerErrorCodeV1::InvalidInput)?;
            if context.expected_generation() != preparation_generation
                || job.cancel.current() != preparation_generation
            {
                return Err(BrokerErrorCodeV1::Interrupted);
            }
            job.set_source(Some(source))?;
            let executor = self.executor(writer.clone())?;
            Ok::<_, BrokerErrorCodeV1>((prepared, context, executor))
        }
        .await;
        drop(preparation);
        let (prepared, context, executor) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                job.result(Some(error));
                let code = if job.cancel.current() != preparation_generation {
                    RejectionCodeV1::CancelledBeforeAcceptance
                } else {
                    RejectionCodeV1::PreparationFailed
                };
                let receipt = complete_rejection(&writer, operation, ticket, &job, code).await?;
                return Ok(Response::reply(rejected(&receipt, false)));
            }
        };
        let accepted_job =
            match complete_acceptance(&writer, ticket, prepared, &job, preparation_generation)
                .await?
            {
                Acceptance::Accepted(job) => job,
                Acceptance::Rejected(receipt) => {
                    job.set_source(None)?;
                    return Ok(Response::reply(rejected(&receipt, false)));
                }
            };
        let capacity = Arc::clone(&self.execution)
            .acquire_owned()
            .await
            .map_err(|_| BrokerErrorCodeV1::Unavailable)?;
        Ok(Response {
            reply: accepted(&accepted_job, false),
            cancel_observation: None,
            run: Some(DeferredRun {
                owner,
                executor,
                operation,
                context,
                job,
                _running: running,
                _capacity: capacity,
                stopping: Arc::clone(&self.stopping),
            }),
        })
    }
}

/// Pause between two polls of the owned inboxes.
const OWNED_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
/// Pages read from one inbox in one poll, so one profile never starves another.
const OWNED_POLL_PAGES: usize = 8;
const NATIVE_STOP_COMMAND_DOMAIN: &[u8] = b"ai-guard:owned-native-stop-command:v1";

/// The broker cancellation command of one human STOP: a replay of the same
/// STOP reaches the same durable cancellation, never a second one.
pub(super) fn native_stop_command(stop_operation_id: Uuid) -> Uuid {
    let digest = Sha256::new()
        .chain_update(NATIVE_STOP_COMMAND_DOMAIN)
        .chain_update([0])
        .chain_update(stop_operation_id.as_bytes())
        .finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// A refusal worth retrying on the next poll; any other one is final.
fn retry_later(code: BrokerErrorCodeV1) -> bool {
    matches!(
        code,
        BrokerErrorCodeV1::Busy
            | BrokerErrorCodeV1::Unavailable
            | BrokerErrorCodeV1::Interrupted
            | BrokerErrorCodeV1::NeedsReconciliation
    )
}

impl Service {
    /// Poll the StopInbox and the launch inbox of every owned execution
    /// profile until shutdown. A STOP becomes the durable cancellation of its
    /// job; an open launch becomes its native execution, exactly as the
    /// local command would. Both are replay safe, so a restart rescans them.
    pub(super) async fn owned_poll_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let Some(channels) = self.registry.owned_executions.get() else {
            return;
        };
        if channels.is_empty() || self.recovery_only() {
            return;
        }
        let mut cursors: BTreeMap<String, (Option<i64>, Option<i64>)> = BTreeMap::new();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(OWNED_POLL_INTERVAL) => {}
            }
            for (profile, owned) in channels {
                if self.fenced.load(Ordering::SeqCst) || self.stopping.load(Ordering::SeqCst) {
                    break;
                }
                let (stops, launches) = cursors.entry(profile.clone()).or_default();
                self.poll_owned_stops(profile, owned, stops).await;
                self.poll_owned_launches(profile, owned, launches).await;
            }
        }
    }

    async fn poll_owned_stops(
        self: &Arc<Self>,
        profile: &str,
        owned: &OwnedProfileExecution,
        cursor: &mut Option<i64>,
    ) {
        for _ in 0..OWNED_POLL_PAGES {
            let request = OwnedStopInboxRequestV1 {
                version: 1,
                after_seq: *cursor,
                limit: MAX_STOP_INBOX_PAGE,
            };
            let Ok(page) = self
                .owned_page::<OwnedStopInboxPageV1>(owned, Member::StopInbox, &request)
                .await
            else {
                return;
            };
            for entry in &page.entries {
                if self.native_stop(profile, entry).await.is_err() {
                    return;
                }
                *cursor = Some(entry.stop_audit_seq);
            }
            match page.next_after_seq {
                Some(next) => *cursor = Some(next),
                None => return,
            }
        }
    }

    async fn poll_owned_launches(
        self: &Arc<Self>,
        profile: &str,
        owned: &OwnedProfileExecution,
        cursor: &mut Option<i64>,
    ) {
        for _ in 0..OWNED_POLL_PAGES {
            let request = OwnedLaunchInboxRequestV1 {
                version: 1,
                after_seq: *cursor,
                limit: MAX_LAUNCH_INBOX_PAGE,
            };
            let Ok(page) = self
                .owned_page::<OwnedLaunchInboxPageV1>(owned, Member::LaunchInbox, &request)
                .await
            else {
                return;
            };
            for entry in &page.entries {
                if self
                    .native_execute(profile, entry.launch_operation_id)
                    .await
                    .is_err()
                {
                    return;
                }
                *cursor = Some(entry.launch_audit_seq);
            }
            match page.next_after_seq {
                Some(next) => *cursor = Some(next),
                None => return,
            }
        }
    }

    async fn owned_page<T: serde::de::DeserializeOwned>(
        &self,
        owned: &OwnedProfileExecution,
        member: Member,
        request: &impl Serialize,
    ) -> Result<T> {
        let target = OwnedExecutionTargetV1::broker(member)
            .map_err(|_| anyhow!("invalid owned inbox target"))?;
        owned
            .client()
            .exchange(target, Some(serde_json::to_vec(request)?))
            .await
    }

    /// One human STOP: the durable cancellation of its job, if the launch
    /// was accepted here. A launch never reserved or rejected needs nothing,
    /// since its material is closed. `Err` keeps the entry for the next poll.
    pub(super) async fn native_stop(
        self: &Arc<Self>,
        profile: &str,
        entry: &OwnedStopInboxEntryV1,
    ) -> Result<(), ()> {
        let profile = self.registry.profile(profile).map_err(|_| ())?.clone();
        let operation = native_job_operation(
            self.registry.data.installation_id,
            &profile.id,
            entry.launch_operation_id,
        );
        let scope = JournalScopeV1::new(
            self.registry.data.installation_id,
            &profile.tenant_id,
            &profile.gateway,
            profile.control_namespace_uuid,
            &profile.id,
        )
        .map_err(|_| ())?;
        let writer = self.writer(&profile.id, &scope).await.map_err(|_| ())?;
        match writer.status(operation).await {
            Ok(None | Some(JournalStatusV1::Rejected(_))) => return Ok(()),
            Ok(Some(JournalStatusV1::Accepted(_))) => {}
            Ok(Some(_)) | Err(_) => return Err(()),
        }
        let jobs = self.profile_jobs(&profile.id).map_err(|_| ())?;
        let origin = crate::broker::lifecycle::CancelOriginV1::HumanStop {
            stop_operation_id: entry.stop_operation_id,
        };
        match self
            .cancel_for_profile_from(
                &profile,
                &scope,
                jobs,
                operation,
                native_stop_command(entry.stop_operation_id),
                Some(origin),
            )
            .await
        {
            Ok(response) => {
                if let Some(observation) = response.cancel_observation {
                    observation.start(self);
                }
                Ok(())
            }
            Err(code) if retry_later(code) => Err(()),
            Err(code) => {
                write_bounded_broker_diagnostic(&json!({
                    "version": 1,
                    "component": "broker",
                    "event": "native_stop_refused",
                    "operation_id": operation,
                    "reason_code": code,
                }));
                Ok(())
            }
        }
    }

    /// One open launch of the inbox, executed as the local command would.
    async fn native_execute(self: &Arc<Self>, profile: &str, launch: Uuid) -> Result<(), ()> {
        let envelope = EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: profile.to_owned(),
            credential: String::new(),
            request: BrokerCommandV1::ExecuteLaunch {
                launch_operation_id: launch,
            },
        };
        match self.owned_dispatch(envelope).await {
            Ok(response) => {
                if let Some(run) = response.run {
                    let _ = run.start();
                }
                Ok(())
            }
            Err(code) if retry_later(code) => Err(()),
            Err(_) => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "native_launch_tests.rs"]
mod tests;
