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
    let Some(OwnedExecutionRefusal { failure, .. }) = error.downcast_ref::<OwnedExecutionRefusal>()
    else {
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
#[cfg(test)]
pub(super) fn check_material(
    material: &OwnedLaunchMaterialV1,
    launch_operation_id: Uuid,
    broker_id: Uuid,
    profile: &ControlProfileV1,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), BrokerErrorCodeV1> {
    check_material_with_egress(material, launch_operation_id, broker_id, profile, None, now)
}

pub(super) fn check_material_with_egress(
    material: &OwnedLaunchMaterialV1,
    launch_operation_id: Uuid,
    broker_id: Uuid,
    profile: &ControlProfileV1,
    profile_egress: Option<&crate::control::EgressLaunchV1>,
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
    let managed_egress_ok = match (&template.provider_resolution, &template.egress) {
        (None, None) => !profile.managed_clients && profile_egress.is_none(),
        (None, Some(egress)) => {
            !profile.managed_clients
                && profile.policy_profile == "observe"
                && profile_egress == Some(egress)
                && template.conversation.is_some()
        }
        (Some(resolution), Some(egress)) => {
            profile.managed_clients
                && profile.providers_file.is_some()
                && profile.policy_profile == "observe"
                && profile_egress == Some(egress)
                && resolution.transport == crate::provider::ClientTransport::Batch
        }
        (Some(_), None) => false,
    };
    if template.image_ref != profile.image
        || template.profile != profile.policy_profile
        || template.runtime_kind != runtime
        || profile.network != NetworkMode::None
        || template.network != crate::control::NetworkV1::None
        || !managed_egress_ok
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
                | BrokerCommandV1::RecoveryStatus { .. }
                | BrokerCommandV1::RecoveryStatusV2 { .. }
                | BrokerCommandV1::RecoveryInventory { .. }
        );
        if !read_only
            && !matches!(
                envelope.request,
                BrokerCommandV1::ExecuteLaunch { .. }
                    | BrokerCommandV1::Export { .. }
                    | BrokerCommandV1::Resume { .. }
            )
        {
            return Err(BrokerErrorCodeV1::Forbidden);
        }
        if matches!(
            &envelope.request,
            BrokerCommandV1::Result { version, operation_id }
                if *version != JOB_RESULT_VERSION || operation_id.is_nil()
        ) {
            return Err(BrokerErrorCodeV1::InvalidInput);
        }
        if read_only {
            self.validate_registry().await?;
        } else {
            self.validate_control().await?;
        }
        let scope = crate::broker::service::profile_journal_scope(&self.registry, &profile)
            .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
        match envelope.request {
            BrokerCommandV1::RecoveryStatus { operation_id } => {
                Box::pin(self.recovery_status_for_profile(&profile, &scope, operation_id)).await
            }
            BrokerCommandV1::RecoveryStatusV2 { operation_id } => {
                Box::pin(self.recovery_status_v2_for_profile(&profile, &scope, operation_id)).await
            }
            BrokerCommandV1::RecoveryInventory { after, limit } => {
                Box::pin(self.recovery_inventory_for_profile(&profile, &scope, after, limit)).await
            }
            BrokerCommandV1::Resume {
                operation_id,
                command_id,
            } => Box::pin(self.owned_resume(&profile, &scope, operation_id, command_id)).await,
            BrokerCommandV1::Status { operation_id } => {
                if self.recovery_only() {
                    return Err(BrokerErrorCodeV1::NeedsReconciliation);
                }
                let jobs = self.profile_jobs(&profile.id)?;
                let capabilities = self.profile_writers(&profile.id, &scope, true).await?;
                match capabilities.full() {
                    Some(full) => Box::pin(self.status_reply(&full, &jobs, operation_id)).await,
                    None => {
                        Box::pin(self.status_reply_stop_only(
                            &capabilities.stops(),
                            &jobs,
                            operation_id,
                        ))
                        .await
                    }
                }
            }
            BrokerCommandV1::List { after, limit } => {
                if self.recovery_only() {
                    return Err(BrokerErrorCodeV1::NeedsReconciliation);
                }
                let jobs = self.profile_jobs(&profile.id)?;
                let capabilities = self.profile_writers(&profile.id, &scope, true).await?;
                match capabilities.full() {
                    Some(full) => Box::pin(Self::list_reply(&full, &jobs, after, limit)).await,
                    None => {
                        Box::pin(Self::list_reply_stop_only(
                            &capabilities.stops(),
                            &jobs,
                            after,
                            limit,
                        ))
                        .await
                    }
                }
            }
            BrokerCommandV1::Result { operation_id, .. } => {
                if self.recovery_only() || self.stopping.load(Ordering::SeqCst) {
                    return Err(BrokerErrorCodeV1::NeedsReconciliation);
                }
                let writer = self
                    .profile_writers(&profile.id, &scope, false)
                    .await?
                    .full()
                    .ok_or(BrokerErrorCodeV1::NeedsReconciliation)?;
                let jobs = self.profile_jobs(&profile.id)?;
                Box::pin(self.result_reply(&writer, &jobs, operation_id)).await
            }
            BrokerCommandV1::ExecuteLaunch {
                launch_operation_id,
            } => {
                if self.recovery_only() {
                    return Err(BrokerErrorCodeV1::NeedsReconciliation);
                }
                if self.stopping.load(Ordering::SeqCst) {
                    return Err(BrokerErrorCodeV1::Unavailable);
                }
                let owned = self
                    .registry
                    .owned_executions
                    .get()
                    .and_then(|channels| channels.get(&profile.id))
                    .cloned()
                    .ok_or(BrokerErrorCodeV1::Unavailable)?;
                let owned_scope = owned
                    .scope(&self.registry, &profile)
                    .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
                let writer = self.writer(&profile.id, &owned_scope).await?;
                let jobs = self.profile_jobs(&profile.id)?;
                Box::pin(self.execute_launch(profile, owned, writer, jobs, launch_operation_id))
                    .await
            }
            BrokerCommandV1::Export {
                operation_id,
                command_id,
                destination,
            } => {
                if self.recovery_only() {
                    return Err(BrokerErrorCodeV1::NeedsReconciliation);
                }
                if self.stopping.load(Ordering::SeqCst) {
                    return Err(BrokerErrorCodeV1::Unavailable);
                }
                let owned = self
                    .registry
                    .owned_executions
                    .get()
                    .and_then(|channels| channels.get(&profile.id))
                    .cloned()
                    .ok_or(BrokerErrorCodeV1::Unavailable)?;
                let owned_scope = owned
                    .scope(&self.registry, &profile)
                    .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
                let writer = self.writer(&profile.id, &owned_scope).await?;
                let jobs = self.profile_jobs(&profile.id)?;
                self.material.screen(
                    &serde_json::to_value(&destination)
                        .map_err(|_| BrokerErrorCodeV1::InvalidInput)?,
                    "",
                )?;
                Box::pin(self.export_with_authority(
                    super::ExportDispatch {
                        authority: ContextAuthority::Owned(owned),
                        profile,
                        scope: owned_scope,
                        writer,
                        jobs,
                    },
                    operation_id,
                    command_id,
                    destination,
                ))
                .await
            }
            _ => Err(BrokerErrorCodeV1::Forbidden),
        }
    }

    /// Operator-authorized local IPC reconciliation and fence lift for an owned
    /// profile. Verifies control integrity, enforcer admission readiness, and
    /// absence of unresolved running unknowns before lifting `self.fenced`.
    async fn owned_resume(
        self: &Arc<Self>,
        profile: &ControlProfileV1,
        scope: &JournalScopeV1,
        operation_id: Uuid,
        command_id: Uuid,
    ) -> Result<Response, BrokerErrorCodeV1> {
        check_ids(operation_id, command_id)?;
        if self.stopping.load(Ordering::SeqCst) {
            return Err(BrokerErrorCodeV1::Unavailable);
        }
        if self.recovery_only() || !self.material.complete {
            return Err(BrokerErrorCodeV1::NeedsReconciliation);
        }
        self.full_enforcer()?
            .require_admission_ready()
            .await
            .map_err(|_| BrokerErrorCodeV1::NeedsReconciliation)?;
        let capabilities = self.profile_writers(&profile.id, scope, false).await?;
        let writer = capabilities
            .full()
            .ok_or(BrokerErrorCodeV1::NeedsReconciliation)?;
        let jobs = self.profile_jobs(&profile.id)?;
        if jobs.has_retained_retirement() {
            return Err(BrokerErrorCodeV1::NeedsReconciliation);
        }
        let mut after = None;
        loop {
            let page = capabilities
                .stops()
                .recovery_inventory(after, 100)
                .await
                .map_err(jobs::journal_error)?;
            if page.incomplete() || !page.issues().is_empty() || page.issues_truncated() {
                return Err(BrokerErrorCodeV1::NeedsReconciliation);
            }
            for entry in page.entries() {
                let entry_job = self
                    .load_job(&writer, entry.operation_id(), profile)
                    .await?;
                let has_unresolved_worker = entry_job
                    .checkpoint()
                    .broker_context()
                    .worker
                    .as_ref()
                    .is_some_and(|worker| {
                        worker.allocation_inconsistent
                            || matches!(
                                worker.state,
                                crate::control::WorkerStateV1::Created
                                    | crate::control::WorkerStateV1::StartIssued
                                    | crate::control::WorkerStateV1::Running
                                    | crate::control::WorkerStateV1::Stopping
                                    | crate::control::WorkerStateV1::InDoubt
                            )
                    });
                let has_pending_retirement = entry_job
                    .broker_checkpoint_v5()
                    .is_some_and(|cp| cp.retirements().iter().any(|r| r.finalized().is_none()));
                if has_unresolved_worker || has_pending_retirement {
                    return Err(BrokerErrorCodeV1::NeedsReconciliation);
                }
            }
            after = page.next_after();
            if after.is_none() {
                break;
            }
        }
        let (revision, checkpoint_hash) = match writer
            .load(operation_id)
            .await
            .map_err(jobs::journal_error)?
        {
            Some(durable) => {
                jobs::require_profile(&durable, profile)?;
                self.reject_export_command_reuse(&durable, command_id)
                    .await?;
                if durable
                    .broker_checkpoint_v3()
                    .is_some_and(|cp| cp.commands().iter().any(|c| c.command_id() == command_id))
                {
                    return Err(BrokerErrorCodeV1::Conflict);
                }
                (durable.head().revision(), durable.head().hash().to_owned())
            }
            None => match writer
                .status(operation_id)
                .await
                .map_err(jobs::journal_error)?
            {
                Some(JournalStatusV1::Rejected(receipt)) => (0, receipt.record_hash().to_owned()),
                _ => return Err(BrokerErrorCodeV1::InvalidInput),
            },
        };
        let was_fenced = self.fenced.swap(false, Ordering::SeqCst);
        write_bounded_broker_diagnostic(&json!({
            "version": 1,
            "component": "broker",
            "event": "owned_recovery_resumed",
            "profile": self.profile_label(&profile.id),
            "operation_id": operation_id,
            "fence_lifted": was_fenced,
        }));
        let input_hash = hex::encode(
            Sha256::new()
                .chain_update(b"ai-guard:owned-resume:v1\0")
                .chain_update(operation_id.as_bytes())
                .chain_update(command_id.as_bytes())
                .finalize(),
        );
        Ok(Response::reply(BrokerReplyV1::CommandAcknowledged {
            operation_id,
            command_id,
            input_hash,
            revision,
            checkpoint_hash,
        }))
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
        let scope = crate::broker::service::profile_journal_scope(&self.registry, profile)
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
            "provenance": origin.provenance(),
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
        let profile_egress = self.registry.egress(&profile.id).cloned();
        check_material_with_egress(
            &material,
            launch_operation_id,
            owned.broker_id(),
            &profile,
            profile_egress.as_ref(),
            chrono::Utc::now(),
        )?;
        let source_path = self
            .registry
            .native_launch_source(&profile.id, material.launch_target_id)
            .ok_or(BrokerErrorCodeV1::Forbidden)?
            .to_owned();
        let template = &material.execution.template;
        let execution = match &template.provider_resolution {
            None => RequestedExecutionV1::Command {
                argv: template.command.argv.clone(),
            },
            Some(resolution) => {
                let parsed = crate::provider::parse_bootstrap_argv(&template.command.argv)
                    .map_err(|_| BrokerErrorCodeV1::IncompatibleControl)?;
                let prompt = parsed
                    .prompt
                    .ok_or(BrokerErrorCodeV1::IncompatibleControl)?;
                if parsed.client != resolution.client
                    || parsed.auth_mode != resolution.auth_mode
                    || parsed.transport != crate::provider::ClientTransport::Batch
                    || parsed.model != resolution.model
                {
                    return Err(BrokerErrorCodeV1::IncompatibleControl);
                }
                let client = match resolution.client {
                    crate::provider::ClientKind::Codex => "codex",
                    crate::provider::ClientKind::ClaudeCode => "claude-code",
                };
                RequestedExecutionV1::Client {
                    client: client.into(),
                    auth_mode: Some(crate::provider::AuthPreference::from(resolution.auth_mode)),
                    client_profile: Some(resolution.profile_id.clone()),
                    prompt,
                    model: resolution.model.clone(),
                }
            }
        };
        let submit = SubmitV1 {
            version: 1,
            operation_id: operation,
            project: source_path,
            execution,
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
        // Check start readiness before reserving any journal slot or owner
        // capacity so a fenced or degraded broker surfaces the real error code
        // (e.g. `needs_reconciliation`, `unavailable`) without wedging a launch
        // reservation or masking it as `preparation_failed`.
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
        let job = jobs.job(operation)?;
        let preparation_generation = job.cancel.current();
        let owner = self.reserve_full_owner()?;
        let ticket = match writer
            .reserve_with_mode(
                operation,
                payload,
                ReservationMode::AllowNew(profile_egress.clone()),
            )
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
            let scan_material = Arc::clone(&self.material);
            let (source, options) = self
                .filesystem(move || {
                    let source = Arc::new(
                        AuthorizedSource::open(&submit.project, &source_profile.source_roots)
                            .map_err(|_| anyhow::Error::new(BrokerErrorCodeV1::InvalidInput))?,
                    );
                    // The launch names its source only by this opaque
                    // identity; a moved or replaced directory is refused.
                    let actual_identity = source
                        .identity_hash()
                        .map_err(|_| anyhow::Error::new(BrokerErrorCodeV1::InvalidInput))?;
                    if actual_identity != expected_identity {
                        return Err(anyhow::Error::new(BrokerErrorCodeV1::InvalidInput));
                    }
                    scan_source_import_secrets(&source, &scan_material, None, operation).map_err(
                        |error| {
                            if error.downcast_ref::<BrokerErrorCodeV1>().is_some() {
                                error
                            } else {
                                anyhow::Error::new(BrokerErrorCodeV1::InvalidInput)
                            }
                        },
                    )?;
                    let options = submit
                        .options(&source_profile, &source)
                        .map_err(|_| anyhow::Error::new(BrokerErrorCodeV1::InvalidInput))?;
                    Ok((source, options))
                })
                .await?;
            let config_dir = profile.config_dir.clone();
            let source_path = source.path().to_path_buf();
            let literals = self.material.literals.clone();
            let registered_literals = literals.clone();
            let launch = material.clone();
            let mut prepared = self
                .filesystem(move || {
                    prepare_native_launch_submission(options, operation, &launch, &literals)
                        .map_err(|_| anyhow::Error::new(BrokerErrorCodeV1::InvalidInput))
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
            // start profile (`docker_minimal` for Docker, `podman_minimal` for
            // Podman); no historical start profile is ever used.
            match start_profile {
                super::super::profile::PrearmedStartProfile::DockerMinimal => {
                    prepared
                        .select_minimal_docker_start_profile(context.runtime())
                        .map_err(|_| BrokerErrorCodeV1::InvalidInput)?;
                }
                super::super::profile::PrearmedStartProfile::PodmanMinimal => {
                    if context.runtime().kind != RuntimeKind::Podman
                        || context.runtime().invocation().policy_version != 2
                    {
                        return Err(BrokerErrorCodeV1::InvalidInput);
                    }
                    let options = prepared.intent().initial_options().run_options();
                    let endpoint = options
                        .runtime_endpoint
                        .as_deref()
                        .ok_or(BrokerErrorCodeV1::InvalidInput)?;
                    crate::runtime::selected_podman_target_args(endpoint)
                        .map_err(|_| BrokerErrorCodeV1::InvalidInput)?;
                }
                super::super::profile::PrearmedStartProfile::Legacy => {
                    return Err(BrokerErrorCodeV1::IncompatibleControl);
                }
            }
            if context.expected_generation() != preparation_generation
                || job.cancel.current() != preparation_generation
            {
                return Err(BrokerErrorCodeV1::Interrupted);
            }
            job.set_source(Some(source))?;
            let executor = self.executor(writer.clone())?;
            let import_secrets = crate::workspace::register_import_secret_policy(
                vec![source_path, config_dir.join("sessions")],
                registered_literals,
            );
            Ok::<_, BrokerErrorCodeV1>((prepared, context, executor, config_dir, import_secrets))
        }
        .await;
        drop(preparation);
        let (prepared, context, executor, config_dir, import_secrets) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                job.result(Some(error));
                let code = if job.cancel.current() != preparation_generation {
                    RejectionCodeV1::CancelledBeforeAcceptance
                } else {
                    match error {
                        BrokerErrorCodeV1::NeedsReconciliation => {
                            RejectionCodeV1::NeedsReconciliation
                        }
                        BrokerErrorCodeV1::Unavailable => RejectionCodeV1::Unavailable,
                        BrokerErrorCodeV1::Forbidden => RejectionCodeV1::SecretPolicyRefused,
                        _ => RejectionCodeV1::PreparationFailed,
                    }
                };
                let receipt = complete_rejection(&writer, operation, ticket, &job, code).await?;
                if matches!(
                    error,
                    BrokerErrorCodeV1::NeedsReconciliation | BrokerErrorCodeV1::Unavailable
                ) {
                    return Err(error);
                }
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
                writer,
                config_dir,
                import_secrets: Some(import_secrets),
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

#[path = "owned_poller.rs"]
mod poller;

#[cfg(test)]
#[path = "native_launch_tests.rs"]
mod tests;
