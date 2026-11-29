//! Trusted service integration. IPC authentication is distinct from Unix UID.
mod client;
mod client_selection;
#[cfg(all(test, unix))]
#[path = "gateway_trust_tests.rs"]
mod gateway_trust_tests;
mod jobs;
pub(crate) mod preclaim;
mod profile;
pub mod protocol;
mod recovery_inventory;
#[cfg(all(test, unix))]
#[path = "relay_gateway_trust_tests.rs"]
mod relay_gateway_trust_tests;
mod result;
mod retirement_startup;
mod server;
mod targets;
mod unit_plan;
pub use client::{BrokerClient, encode_submit, request};
pub use client_selection::BrokerClientSelection;
pub use preclaim::{AbandonBeforeClaimV1, PreclaimStateV1};
pub(crate) use profile::with_legacy_target_source;
pub use profile::{RequestedExecutionV1, SubmitV1};
pub(in crate::broker) use server::{NamedImportPrepareClaim, PendingLegacyNamedImportClaim};
pub use server::{ServiceShutdown, serve_selected_owned};
pub use server::{serve, serve_recovery, serve_selected};
pub use unit_plan::{ServicePlatform, plan_service_unit};

/// Explicit operator selection. Existing files never promote a legacy service
/// into Full3, and recovery never requests admission authority.
#[derive(Debug)]
pub enum ServiceEnforcerSelectionV1 {
    Legacy,
    Recovery { role_name: Option<String> },
    Full3Fresh { role_name: String },
    Full3Existing { role_name: String },
}

impl ServiceEnforcerSelectionV1 {
    fn validate(&self) -> anyhow::Result<()> {
        let role = match self {
            Self::Legacy | Self::Recovery { role_name: None } => return Ok(()),
            Self::Recovery {
                role_name: Some(role_name),
            }
            | Self::Full3Fresh { role_name }
            | Self::Full3Existing { role_name } => role_name,
        };
        anyhow::ensure!(
            !role.is_empty()
                && role.len() <= 100
                && role
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                && !matches!(role.as_str(), "broker" | "journals" | "enforcer"),
            "invalid or reserved private enforcer role name"
        );
        Ok(())
    }
}

use super::{enforcer::CancelGeneration, journal::JournalScopeV1};
use crate::{
    control::SupervisionProtocolV1,
    control_fs::{Directory, absolute_path},
    runner::{AuditClient, ControlIdentityError, broker::ExecutionControlV1},
    runtime::Runtime,
    workspace::{AuthorizedExportParent, AuthorizedSource},
};
use anyhow::{Result, anyhow, ensure};
use std::{
    fmt,
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

/// Opaque identity of the source directory that an owned execution profile
/// maps to one native launch target, as the target provisioning records it.
/// It reads the private registry and opens the authorized source only; no
/// broker, gateway or runtime is contacted and nothing is written.
pub fn native_launch_source_identity(
    config: &Path,
    profile_id: &str,
    launch_target_id: Uuid,
) -> Result<String> {
    let registry = profile::Registry::load(config)?;
    let profile = registry.profile(profile_id)?;
    ensure!(
        profile.owned_execution,
        "broker profile is not an owned execution profile"
    );
    let source = registry
        .native_launch_source(profile_id, launch_target_id)
        .ok_or_else(|| anyhow!("native launch target is not mapped by this broker profile"))?;
    AuthorizedSource::open(source, &profile.source_roots)?.identity_hash()
}

/// Created only after the same presented credential has been confirmed against
/// the current gateway. No serde or public constructor from caller strings.
pub(crate) struct AuthenticatedBatchContext {
    control: ExecutionControlV1,
    gateway_trust: crate::tls::ClientTrust,
    scope: JournalScopeV1,
    config: Directory,
    runtime: Runtime,
    cancel: CancelGeneration,
    preclaim: preclaim::PreclaimControlV1,
    expected_generation: u64,
    source: Option<Arc<AuthorizedSource>>,
    exclusions: Vec<File>,
}
impl fmt::Debug for AuthenticatedBatchContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthenticatedBatchContext(<private>)")
    }
}
impl AuthenticatedBatchContext {
    /// Test fixture for data/RPC contracts, using a real gateway identity check.
    /// This does not qualify operator-registry or filesystem admission.
    #[cfg(test)]
    pub(crate) async fn for_executor_test(
        client: AuditClient,
        scope: JournalScopeV1,
        config: Directory,
        runtime: Runtime,
    ) -> Result<Self> {
        let identity = client.control_supervision_identity().await?;
        ensure!(
            identity.active
                && [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13].contains(&identity.schema_version)
                && identity.protocols == [SupervisionProtocolV1::BrokerSupervisionV1]
                && identity.role == "runner"
                && identity.tenant_id == scope.tenant_id()
                && identity.control_namespace_uuid.as_deref()
                    == Some(scope.control_namespace_uuid().to_string().as_str()),
            "executor fixture requires the matching active gateway runner identity"
        );
        let cancel = CancelGeneration::new();
        let expected_generation = cancel.current();
        Ok(Self {
            control: ExecutionControlV1::Runner(client),
            // This data/RPC-only test constructor has no operator Registry.
            // Real broker contexts below retain the verified profile snapshot.
            gateway_trust: crate::tls::ClientTrust::default(),
            scope,
            config,
            runtime,
            preclaim: preclaim::PreclaimControlV1::new(cancel.clone()),
            cancel,
            expected_generation,
            source: None,
            exclusions: Vec::new(),
        })
    }

    /// Control channel of this execution: the owned broker binding, or the
    /// historical runner transport until the Legacy runner is removed.
    pub(crate) fn control(&self) -> &ExecutionControlV1 {
        &self.control
    }
    pub(crate) fn gateway_trust(&self) -> &crate::tls::ClientTrust {
        &self.gateway_trust
    }
    pub(crate) fn scope(&self) -> &JournalScopeV1 {
        &self.scope
    }
    pub(crate) fn config(&self) -> &Directory {
        &self.config
    }
    pub(crate) fn runtime(&self) -> &Runtime {
        &self.runtime
    }
    pub(crate) fn cancel_generation(&self) -> &CancelGeneration {
        &self.cancel
    }
    pub(crate) fn preclaim(&self) -> &preclaim::PreclaimControlV1 {
        &self.preclaim
    }
    pub(crate) fn expected_generation(&self) -> u64 {
        self.expected_generation
    }
    pub(crate) fn source_handle(&self) -> Option<Arc<AuthorizedSource>> {
        self.source.clone()
    }
    pub(crate) fn excluded_roots(&self) -> &[File] {
        &self.exclusions
    }
}

pub(crate) struct ValidatedExportTarget {
    request_id: Uuid,
    destination: PathBuf,
    destination_ref: String,
    destination_intent_hash: String,
    parent: Arc<AuthorizedExportParent>,
}
impl fmt::Debug for ValidatedExportTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ValidatedExportTarget(<private>)")
    }
}
impl ValidatedExportTarget {
    pub(crate) fn request_id(&self) -> Uuid {
        self.request_id
    }
    pub(crate) fn destination(&self) -> &Path {
        &self.destination
    }
    pub(crate) fn destination_ref(&self) -> &str {
        &self.destination_ref
    }
    pub(crate) fn destination_intent_hash(&self) -> &str {
        &self.destination_intent_hash
    }
    pub(crate) fn parent(&self) -> &AuthorizedExportParent {
        &self.parent
    }

    /// Test bridge to the real target validator and immutable input producer.
    /// A parsed fixture profile does not prove registry authentication.
    #[cfg(test)]
    pub(crate) fn for_executor_test(
        root: &Directory,
        profile: serde_json::Value,
        scope: &JournalScopeV1,
        operation: Uuid,
        request: Uuid,
        destination: &Path,
    ) -> Result<Self, protocol::BrokerErrorCodeV1> {
        let profile: profile::ControlProfileV1 = serde_json::from_value(profile)
            .map_err(|_| protocol::BrokerErrorCodeV1::InvalidInput)?;
        targets::validate_and_persist(root, &profile, scope, operation, request, destination)
    }
}

struct VerifiedProfile {
    client: AuditClient,
    gateway_trust: crate::tls::ClientTrust,
    scope: JournalScopeV1,
}

/// The owned execution channel of one owned execution profile, derived once
/// from its admitted owned presence (decision D1 of 29 November 2026). It
/// carries only the broker's own binding: no runner, viewer, human or worker
/// credential. The control plane authenticates the binding on every member.
struct OwnedProfileExecution {
    client: Arc<crate::runner::broker::OwnedExecutionClient>,
    broker_id: Uuid,
}

impl OwnedProfileExecution {
    /// Bind the enrolled subject to the operator profile it serves: the same
    /// tenant, control namespace and canonical gateway origin, or nothing.
    /// Its enrolled authority, of the profile's runtime and spelled as one
    /// canonical UUID, is the runtime authority of every launch it prepares.
    fn new(
        profile: &profile::ControlProfileV1,
        transport: Arc<dyn crate::runner::broker::OwnedExecutionTransport>,
        enrolled_origin: &str,
        subject: &crate::broker_registry::owned_supervision::OwnedBrokerSubjectV2,
        authority: &crate::broker_registry::BrokerAuthorityV1,
        literals: Vec<String>,
    ) -> Result<Self> {
        ensure!(
            profile.owned_execution
                && subject.tenant_id == profile.tenant_id
                && subject.control_namespace_uuid == profile.control_namespace_uuid.to_string()
                && enrolled_origin == profile.gateway,
            "owned execution binding differs from its broker profile"
        );
        let broker_id = Uuid::parse_str(&subject.broker_id)?;
        ensure!(!broker_id.is_nil(), "owned execution binding has no broker");
        let enrolled = enrolled_authority(profile, authority)?;
        let client = crate::runner::broker::OwnedExecutionClient::new(
            transport,
            crate::redaction::Redactor::new(literals),
            enrolled,
        );
        Ok(Self {
            client: Arc::new(client),
            broker_id,
        })
    }

    fn client(&self) -> &crate::runner::broker::OwnedExecutionClient {
        &self.client
    }

    fn broker_id(&self) -> Uuid {
        self.broker_id
    }

    /// Journal scope of the operator profile bound to this binding.
    fn scope(
        &self,
        registry: &profile::Registry,
        profile: &profile::ControlProfileV1,
    ) -> Result<JournalScopeV1> {
        profile_journal_scope(registry, profile)
    }

    /// Execution context of this binding for one job. The scope comes from
    /// the operator profile already bound to the enrolled subject; no runner
    /// identity read precedes it, since every member authenticates itself.
    #[allow(clippy::too_many_arguments)]
    fn open_context(
        &self,
        registry: &profile::Registry,
        profile: &profile::ControlProfileV1,
        root: &Directory,
        cancel: CancelGeneration,
        preclaim: preclaim::PreclaimControlV1,
        source: Option<Arc<AuthorizedSource>>,
        literals: Vec<String>,
    ) -> Result<AuthenticatedBatchContext> {
        let scope = self.scope(registry, profile)?;
        open_context_with(
            ExecutionControlV1::Owned(Arc::clone(&self.client)).with_secrets(literals),
            registry.gateway_trust(&profile.id),
            scope,
            registry,
            profile,
            root,
            cancel,
            preclaim,
            source,
        )
    }
}
impl VerifiedProfile {
    async fn authenticate(
        registry: &profile::Registry,
        profile_id: &str,
        credential: &str,
        require_active: bool,
    ) -> std::result::Result<Self, protocol::BrokerErrorCodeV1> {
        use protocol::BrokerErrorCodeV1 as Code;
        if credential.is_empty()
            || credential.len() > 4096
            || !credential.is_ascii()
            || credential.chars().any(char::is_whitespace)
            || credential.chars().any(char::is_control)
        {
            return Err(Code::Unauthorized);
        }
        // Profile lookup reads already validated operator memory only. No job,
        // project, provider or configuration directory is opened for this caller.
        let profile = registry
            .profile(profile_id)
            .map_err(|_| Code::Unauthorized)?;
        let gateway_trust = registry.gateway_trust(profile_id);
        let client = AuditClient::with_gateway_trust(&profile.gateway, credential, &gateway_trust)
            .map_err(|_| Code::Unauthorized)?;
        let protocol =
            client
                .control_supervision_identity()
                .await
                .map_err(|error| match error {
                    ControlIdentityError::Unauthorized => Code::Unauthorized,
                    ControlIdentityError::Forbidden => Code::Forbidden,
                    ControlIdentityError::Unavailable => Code::Unavailable,
                    ControlIdentityError::InvalidResponse => Code::IncompatibleControl,
                })?;
        if protocol.role != "runner"
            || protocol.tenant_id != profile.tenant_id
            || protocol.control_namespace_uuid.as_deref()
                != Some(profile.control_namespace_uuid.to_string().as_str())
        {
            return Err(Code::Forbidden);
        }
        if ![3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13].contains(&protocol.schema_version)
            || !protocol
                .protocols
                .contains(&SupervisionProtocolV1::BrokerSupervisionV1)
            || (require_active && !protocol.active)
        {
            return Err(Code::IncompatibleControl);
        }
        let scope = JournalScopeV1::new(
            registry.data.installation_id,
            &protocol.tenant_id,
            &profile.gateway,
            profile.control_namespace_uuid,
            &profile.id,
        )
        .map_err(|_| Code::IncompatibleControl)?;
        Ok(Self {
            client,
            gateway_trust,
            scope,
        })
    }

    fn open_context(
        self,
        registry: &profile::Registry,
        profile: &profile::ControlProfileV1,
        root: &Directory,
        cancel: CancelGeneration,
        preclaim: preclaim::PreclaimControlV1,
        source: Option<Arc<AuthorizedSource>>,
    ) -> Result<AuthenticatedBatchContext> {
        open_context_with(
            ExecutionControlV1::Runner(self.client),
            self.gateway_trust,
            self.scope,
            registry,
            profile,
            root,
            cancel,
            preclaim,
            source,
        )
    }
}

/// The journal scope of one operator profile: the installation, its tenant,
/// gateway, control namespace and identity. The one construction every owned
/// path uses, whether or not an execution channel exists.
fn profile_journal_scope(
    registry: &profile::Registry,
    profile: &profile::ControlProfileV1,
) -> Result<JournalScopeV1> {
    JournalScopeV1::new(
        registry.data.installation_id,
        &profile.tenant_id,
        &profile.gateway,
        profile.control_namespace_uuid,
        &profile.id,
    )
    .map_err(|_| anyhow!("invalid owned execution scope"))
}

/// The enrolled authority of an owned execution binding as its runtime
/// authority: one canonical non-nil UUID, of the profile's runtime kind.
fn enrolled_authority(
    profile: &profile::ControlProfileV1,
    authority: &crate::broker_registry::BrokerAuthorityV1,
) -> Result<Uuid> {
    use crate::{broker_registry::BrokerRuntimeKindV1 as Kind, runtime::RuntimeKind};
    let id = Uuid::parse_str(&authority.authority_id)
        .map_err(|_| anyhow!("an owned execution authority is one canonical UUID"))?;
    ensure!(
        !id.is_nil()
            && id.hyphenated().to_string() == authority.authority_id
            && matches!(
                (profile.runtime, authority.runtime_kind),
                (RuntimeKind::Docker, Kind::Docker) | (RuntimeKind::Podman, Kind::Podman)
            ),
        "owned execution authority differs from its broker profile runtime"
    );
    Ok(id)
}

/// The control authority of one job context: the historical runner
/// verification, or the broker's own owned binding.
enum ContextAuthority {
    Runner(VerifiedProfile),
    Owned(Arc<OwnedProfileExecution>),
}

impl ContextAuthority {
    #[allow(clippy::too_many_arguments)]
    fn open(
        self,
        registry: &profile::Registry,
        profile: &profile::ControlProfileV1,
        root: &Directory,
        cancel: CancelGeneration,
        preclaim: preclaim::PreclaimControlV1,
        source: Option<Arc<AuthorizedSource>>,
        literals: Vec<String>,
    ) -> Result<AuthenticatedBatchContext> {
        match self {
            Self::Runner(mut verified) => {
                verified.client = verified.client.with_secrets(literals);
                verified.open_context(registry, profile, root, cancel, preclaim, source)
            }
            Self::Owned(owned) => {
                owned.open_context(registry, profile, root, cancel, preclaim, source, literals)
            }
        }
    }
}

/// One execution context of a verified scope and its control channel.
#[allow(clippy::too_many_arguments)]
fn open_context_with(
    control: ExecutionControlV1,
    gateway_trust: crate::tls::ClientTrust,
    scope: JournalScopeV1,
    registry: &profile::Registry,
    profile: &profile::ControlProfileV1,
    root: &Directory,
    cancel: CancelGeneration,
    preclaim: preclaim::PreclaimControlV1,
    source: Option<Arc<AuthorizedSource>>,
) -> Result<AuthenticatedBatchContext> {
    // Capture once, before any filesystem operation or deferred task. A
    // context created before cancellation must never adopt its new epoch.
    let expected_generation = cancel.current();
    ensure!(
        scope.profile_id() == profile.id && scope.tenant_id() == profile.tenant_id,
        "broker profile identity changed"
    );
    let config_path = absolute_path(&profile.config_dir)
        .map_err(|_| anyhow!("invalid private broker configuration root"))?;
    let config = Directory::open_or_create(&config_path)
        .map_err(|_| anyhow!("private broker configuration root is unavailable"))?;
    let runtime = Runtime::with_program(profile.runtime, &profile.runtime_program)
        .map_err(|_| anyhow!("approved broker runtime is unavailable"))?;
    let exclusions = vec![
        root.try_clone_file()
            .map_err(|_| anyhow!("broker control root changed"))?,
        config
            .try_clone_file()
            .map_err(|_| anyhow!("broker configuration root changed"))?,
        registry
            .source_directory
            .try_clone_file()
            .map_err(|_| anyhow!("broker registry root changed"))?,
    ];
    Ok(AuthenticatedBatchContext {
        control,
        gateway_trust,
        scope,
        config,
        runtime,
        cancel,
        preclaim,
        expected_generation,
        source,
        exclusions,
    })
}

#[cfg(test)]
mod selection_tests {
    use super::ServiceEnforcerSelectionV1;

    #[test]
    fn service_selection_validates_roles_without_relying_on_cli_parser() {
        for role in [
            "../other",
            "/private/other",
            "a/b",
            "a\\b",
            ".",
            "..",
            "",
            "broker",
            "journals",
            "enforcer",
            "é",
            "role\0suffix",
        ] {
            for selection in [
                ServiceEnforcerSelectionV1::Full3Fresh {
                    role_name: role.into(),
                },
                ServiceEnforcerSelectionV1::Full3Existing {
                    role_name: role.into(),
                },
                ServiceEnforcerSelectionV1::Recovery {
                    role_name: Some(role.into()),
                },
            ] {
                assert!(selection.validate().is_err());
            }
        }
        assert!(ServiceEnforcerSelectionV1::Legacy.validate().is_ok());
        assert!(
            ServiceEnforcerSelectionV1::Recovery { role_name: None }
                .validate()
                .is_ok()
        );
        assert!(
            ServiceEnforcerSelectionV1::Full3Fresh {
                role_name: "role-D5_1".into()
            }
            .validate()
            .is_ok()
        );
        assert!(
            ServiceEnforcerSelectionV1::Full3Fresh {
                role_name: "a".repeat(101)
            }
            .validate()
            .is_err()
        );
    }
}

/// Test-only access to the real early broker authentication path. This helper
/// never calls open_context, prepares a job, or constructs an executor/runtime.
#[cfg(test)]
pub(crate) async fn owned_protocol_precheck_for_test(
    registry_path: &Path,
    profile_id: &str,
    credential: &str,
) -> std::result::Result<(), protocol::BrokerErrorCodeV1> {
    let registry = profile::Registry::load(registry_path)
        .expect("synthetic operator registry must be valid before broker precheck");
    // Ignore only the separate active-state condition so this canary is
    // discriminating for the unchanged schema3..13 gate on an owned reopen.
    VerifiedProfile::authenticate(&registry, profile_id, credential, false)
        .await
        .map(|_| ())
}
