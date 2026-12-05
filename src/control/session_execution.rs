//! Native execution content of an owned launch target and the exact launch
//! material an owned broker reads (coordination decision D2 of 29 November
//! 2026). Pure data and validation: nothing here authenticates, opens a
//! Store, resolves a provider or prepares a workspace.
//!
//! A version 2 catalogue record carries one [`SessionExecutionTargetV1`]: the
//! designated broker, its private profile name, the opaque identity of the
//! authorized source and a closed [`SessionLaunchTemplateV1`]. The template is
//! the operator-provisioned launch without the three values only the broker
//! knows at preparation: the session assigned by the launch, the runtime
//! authority of the broker's engine binding and the digest of the real
//! filtered copy. Changing any templated value requires a new target
//! revision, which closes the launches made on the previous one.
//!
//! The first native slice admits only the subset the gateway can derive by
//! itself: generic provider, network `none`, batch preset without engine logs,
//! no credential, no provider resolution and no egress. Every other
//! combination is refused until its own slice qualifies it.
use super::{
    DecisionReceiptV1, EgressLaunchV1, LaunchSpecV1, NetworkV1, RestartPolicyV1, RuntimeKindV1,
    SecurityPresetV1, bounded, content_hash, hash, invalid, uuid,
};
use crate::model::{CommandSpec, Decision, DecisionRequest, Event};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const MATERIAL_DOMAIN: &str = "ai-guard:owned-launch-material:v1";
const TEMPLATE_DOMAIN: &str = "ai-guard:session-launch-template:v1";
const POLICY_REQUEST_DOMAIN: &[u8] = b"ai-guard:owned-initial-policy-request:v1";
pub const MAX_LAUNCH_INBOX_PAGE: u32 = 32;
const MAX_COMMAND_ARGS: usize = 128;
const MAX_COMMAND_ARG_BYTES: usize = 4096;
/// Total argv bound, the same as the runtime command validation.
const MAX_COMMAND_TOTAL_BYTES: usize = 64 * 1024;
/// Placeholder used only to run the shared launch validator on a template.
const TEMPLATE_PROBE_SESSION: Uuid = Uuid::from_u128(1);

/// Operator-provisioned launch of one target revision, without its session
/// and workspace digest. Field order is part of the template commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLaunchTemplateV1 {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::control::owned_conversation::optional_object"
    )]
    pub conversation: Option<crate::control::owned_conversation::ConversationSelectionV2>,
    pub version: u32,
    pub command: CommandSpec,
    pub profile: String,
    pub runtime_kind: RuntimeKindV1,
    pub image_ref: String,
    pub image_id: String,
    pub network: NetworkV1,
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub pids_limit: u32,
    pub timeout_seconds: u32,
    pub security_preset: SecurityPresetV1,
    pub restart_policy: RestartPolicyV1,
    pub workspace_import_policy_version: u32,
    pub provider: String,
    pub capture_output: bool,
    /// Optional mediated broker-proxy egress axis of the launch template.
    /// Absent on offline templates so historical template commitments are
    /// unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressLaunchV1>,
    /// Optional resolved provider selection bound to this target revision.
    /// Absent on generic offline templates so historical template commitments
    /// are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_resolution: Option<crate::provider::ProviderResolutionV1>,
}

impl SessionLaunchTemplateV1 {
    /// The exact launch for one session, the broker's runtime authority and
    /// one prepared workspace digest.
    pub fn launch_spec(
        &self,
        session_id: Uuid,
        authority_id: Uuid,
        workspace_manifest_digest: &str,
    ) -> anyhow::Result<LaunchSpecV1> {
        invalid(!session_id.is_nil() && !authority_id.is_nil())?;
        hash(workspace_manifest_digest)?;
        let (credential_binding_id, credential_names) = match &self.provider_resolution {
            Some(resolution) => (
                Some(resolution.credential_binding_id.to_string()),
                resolution.credential_names.clone(),
            ),
            None => (None, Vec::new()),
        };
        let spec = LaunchSpecV1 {
            conversation: self.conversation.clone(),
            version: 1,
            session_id: session_id.to_string(),
            command: self.command.clone(),
            profile: self.profile.clone(),
            runtime_kind: self.runtime_kind,
            authority_id: authority_id.to_string(),
            image_ref: self.image_ref.clone(),
            image_id: self.image_id.clone(),
            network: self.network,
            cpu_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            pids_limit: self.pids_limit,
            timeout_seconds: self.timeout_seconds,
            security_preset: self.security_preset,
            restart_policy: self.restart_policy,
            workspace_manifest_digest: workspace_manifest_digest.into(),
            workspace_import_policy_version: self.workspace_import_policy_version,
            provider: self.provider.clone(),
            capture_output: self.capture_output,
            credential_binding_id,
            credential_names,
            provider_resolution: self.provider_resolution.clone(),
            egress: self.egress.clone(),
        };
        spec.validate()?;
        spec.validate_supervised()?;
        Ok(spec)
    }

    /// Closed native subset, then the shared launch validator.
    pub fn validate(&self) -> anyhow::Result<()> {
        let (profile_admitted, provider_admitted, network_admitted) =
            match (&self.provider_resolution, &self.egress) {
                (Some(resolution), egress) => {
                    resolution.validate()?;
                    resolution.validate_argv(&self.command.argv)?;
                    if let Some(egress) = egress {
                        egress.validate()?;
                    }
                    (
                        self.profile == "observe",
                        self.provider == resolution.provider_name(),
                        self.network == NetworkV1::Bridge
                            || (self.network == NetworkV1::None && egress.is_some()),
                    )
                }
                (None, None) => (
                    ["strict", "review"].contains(&self.profile.as_str()),
                    self.provider == "generic",
                    self.network == NetworkV1::None,
                ),
                (None, Some(egress)) => {
                    egress.validate()?;
                    (
                        self.profile == "observe",
                        self.provider == "generic",
                        self.network == NetworkV1::None,
                    )
                }
            };
        invalid(
            self.version == 1
                && provider_admitted
                && network_admitted
                && self.security_preset.requires_no_engine_logs()
                && !self.security_preset.is_interactive()
                && profile_admitted
                && !self.command.argv.is_empty()
                && self.command.argv.len() <= MAX_COMMAND_ARGS
                && self
                    .command
                    .argv
                    .iter()
                    .all(|arg| arg.len() <= MAX_COMMAND_ARG_BYTES && !arg.contains('\0'))
                && self.command.argv.iter().map(String::len).sum::<usize>()
                    <= MAX_COMMAND_TOTAL_BYTES,
        )?;
        bounded(&self.command.cwd, MAX_COMMAND_ARG_BYTES)?;
        self.launch_spec(
            TEMPLATE_PROBE_SESSION,
            TEMPLATE_PROBE_SESSION,
            &"0".repeat(64),
        )
        .map(|_| ())
    }

    /// Whether a prepared launch is exactly this template for its own session,
    /// runtime authority and digest, compared by the canonical commitment.
    pub fn admits(&self, spec: &LaunchSpecV1) -> anyhow::Result<bool> {
        let session = Uuid::parse_str(&spec.session_id)?;
        let authority = Uuid::parse_str(&spec.authority_id)?;
        Ok(self
            .launch_spec(session, authority, &spec.workspace_manifest_digest)?
            .spec_hash()?
            == spec.spec_hash()?)
    }

    pub fn template_hash(&self) -> anyhow::Result<String> {
        self.validate()?;
        content_hash(TEMPLATE_DOMAIN, self)
    }
}

/// Execution content of a version 2 catalogue target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionExecutionTargetV1 {
    pub version: u32,
    /// The only owned broker that may read or execute launches of this target.
    pub broker_id: Uuid,
    /// The broker's private profile that maps this target to its source.
    pub broker_profile_id: String,
    /// Opaque identity of the authorized source, never a host path.
    pub source_identity_hash: String,
    pub template: SessionLaunchTemplateV1,
}

impl SessionExecutionTargetV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(self.version == 1 && !self.broker_id.is_nil())?;
        bounded(&self.broker_profile_id, 128)?;
        invalid(
            !self.broker_profile_id.is_empty()
                && self
                    .broker_profile_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        )?;
        hash(&self.source_identity_hash)?;
        self.template.validate()
    }
}

/// Exact launch material for its designated broker: the committed launch,
/// the target revision it engaged and that revision's execution content. No
/// principal key, membership or human credential reaches the broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedLaunchMaterialV1 {
    pub version: u32,
    pub launch_operation_id: Uuid,
    pub launch_id: String,
    pub session_id: Uuid,
    pub launch_target_id: Uuid,
    pub target_revision: u64,
    pub control_namespace_uuid: Uuid,
    pub launch_audit_seq: i64,
    pub launch_audit_hash: String,
    /// RFC3339 deadline inherited from the consumed preparation.
    pub expires_at: String,
    pub execution: SessionExecutionTargetV1,
}

impl OwnedLaunchMaterialV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(
            self.version == 1
                && !self.launch_operation_id.is_nil()
                && !self.session_id.is_nil()
                && !self.launch_target_id.is_nil()
                && !self.control_namespace_uuid.is_nil()
                && (1..=i64::MAX as u64).contains(&self.target_revision)
                && self.launch_audit_seq > 0,
        )?;
        uuid(&self.launch_id)?;
        hash(&self.launch_audit_hash)?;
        bounded(&self.expires_at, 40)?;
        chrono::DateTime::parse_from_rfc3339(&self.expires_at)?;
        self.execution.validate()
    }

    /// The policy input derived by the gateway from this exact material; the
    /// broker never supplies its own request for the initial decision. Its
    /// `project_id` (`target-<launch_target_id>`), `sandbox_id` (the session)
    /// and `agent_id` (`<provider>-<session>`) are labels derived from the
    /// material, with that provenance; no agent declared them.
    pub fn decision_request(&self) -> anyhow::Result<DecisionRequest> {
        self.validate()?;
        let template = &self.execution.template;
        Ok(DecisionRequest {
            request_id: crate::model::bound_event_id(
                POLICY_REQUEST_DOMAIN,
                self.launch_operation_id,
            ),
            profile: template.profile.clone(),
            command: template.command.clone(),
            project_id: Some(format!("target-{}", self.launch_target_id)),
            sandbox_id: Some(self.session_id.to_string()),
            agent_id: Some(format!("{}-{}", template.provider, self.session_id)),
            session_id: Some(self.session_id.to_string()),
            correlation_id: Some(self.launch_operation_id.to_string()),
            trace_id: None,
            human_approved: false,
            approval_hash: None,
            execution_mode: None,
            provider_resolution: template.provider_resolution.clone(),
        })
    }

    /// Commitment the broker journals and every later member compares.
    pub fn material_hash(&self) -> anyhow::Result<String> {
        self.validate()?;
        content_hash(MATERIAL_DOMAIN, self)
    }
}

/// Bounded read of the launches designated to the authenticated broker,
/// ordered by their launch audit sequence. A page is a discovery hint: the
/// material read and each later member revalidate their own authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedLaunchInboxRequestV1 {
    pub version: u32,
    pub after_seq: Option<i64>,
    pub limit: u32,
}

impl OwnedLaunchInboxRequestV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(
            self.version == 1
                && (1..=MAX_LAUNCH_INBOX_PAGE).contains(&self.limit)
                && self.after_seq.is_none_or(|seq| seq > 0),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedLaunchInboxEntryV1 {
    pub launch_operation_id: Uuid,
    pub session_id: Uuid,
    pub launch_target_id: Uuid,
    pub target_revision: u64,
    pub launch_audit_seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedLaunchInboxPageV1 {
    pub version: u32,
    pub entries: Vec<OwnedLaunchInboxEntryV1>,
    /// Cursor for the next page; absent when this page reached the head.
    pub next_after_seq: Option<i64>,
}

/// Request of the owned `InitialDecision` member: commits to the exact
/// `OwnedLaunchMaterialV1::material_hash` the broker read; the gateway derives
/// the policy `DecisionRequest` strictly from durable launch material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedInitialDecisionRequestV1 {
    pub version: u32,
    pub material_hash: String,
}

impl OwnedInitialDecisionRequestV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(self.version == 1)?;
        hash(&self.material_hash)
    }
}

/// Durable receipt of the owned `InitialDecision` member (D5/H5).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedInitialDecisionResultV1 {
    pub version: u32,
    pub launch_operation_id: Uuid,
    pub material_hash: String,
    pub request: DecisionRequest,
    pub decision: Decision,
    pub receipt: DecisionReceiptV1,
    pub replayed: bool,
}

/// Request of the owned `ExecutionEvents` member: one broker-observed event
/// from the closed allowed event kind set, strictly bound to the routed worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedExecutionEventRequestV1 {
    pub version: u32,
    pub worker_id: String,
    pub attempt_id: String,
    pub event: Event,
}

impl OwnedExecutionEventRequestV1 {
    pub fn validate(&self, routed_worker_id: &str) -> anyhow::Result<()> {
        invalid(self.version == 1 && self.worker_id == routed_worker_id)?;
        uuid(&self.worker_id)?;
        uuid(&self.attempt_id)?;
        uuid(&self.event.id)?;
        self.event.validate()
    }
}

/// Durable receipt of the owned `ExecutionEvents` member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedExecutionEventResultV1 {
    pub version: u32,
    pub worker_id: String,
    pub attempt_id: String,
    pub event_id: String,
    pub audit_seq: i64,
    pub audit_hash: String,
    pub replayed: bool,
}

/// Valid material of the closed first-slice template (`/bin/true`, strict,
/// Docker, 60 s, no capture) for the tests of the broker and runner seams.
#[cfg(test)]
pub(crate) fn test_material(
    launch_operation_id: Uuid,
    broker_id: Uuid,
    broker_profile_id: &str,
    image_ref: &str,
) -> OwnedLaunchMaterialV1 {
    let fixed = |text: &str| Uuid::parse_str(text).expect("fixed test identity");
    OwnedLaunchMaterialV1 {
        version: 1,
        launch_operation_id,
        launch_id: crate::model::bound_event_id(b"fixture-launch", launch_operation_id),
        session_id: fixed("8192a3b4-c5d6-4e7f-9081-92a3b4c5d6e7"),
        launch_target_id: fixed("92a3b4c5-d6e7-4f80-8192-a3b4c5d6e7f8"),
        target_revision: 1,
        control_namespace_uuid: fixed("a3b4c5d6-e7f8-4091-92a3-b4c5d6e7f809"),
        launch_audit_seq: 7,
        launch_audit_hash: "c".repeat(64),
        expires_at: "2099-01-01T00:00:00Z".into(),
        execution: SessionExecutionTargetV1 {
            version: 1,
            broker_id,
            broker_profile_id: broker_profile_id.into(),
            source_identity_hash: "b".repeat(64),
            template: SessionLaunchTemplateV1 {
                conversation: None,
                version: 1,
                command: CommandSpec {
                    argv: vec!["/bin/true".into()],
                    cwd: "/workspace".into(),
                },
                profile: "strict".into(),
                runtime_kind: RuntimeKindV1::Docker,
                image_ref: image_ref.into(),
                image_id: format!("sha256:{}", "a".repeat(64)),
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
                provider_resolution: None,
            },
        },
    }
}

#[cfg(test)]
#[path = "session_execution_tests.rs"]
mod tests;
