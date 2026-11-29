//! Private initialization and broker identity maintenance for owned human sources.
#[cfg(test)]
use agentsandbox::human_authority::migration::operator::LegacySourceInput;
#[cfg(test)]
use agentsandbox::{
    api::{
        EnvelopeExpectationsV1, TechnicalCredentialInput, TechnicalCredentialRoleV1,
        prepare_envelope_configuration, validate_technical_credentials_configuration,
    },
    control_fs::PrivateFile,
    human_authority::migration::operator::{
        self, ExpectedOwnedSourceV1, InputBudget, OperatorMigrationRequest, OperatorResolvedView,
        OperatorSourceOptions, PreparationDirectoryIdentityV1, PrivatePreparationDirectory,
        SourceProfileV1, decode_closed, observe_private_file_binding, validate_absolute_path,
    },
    human_authority::{
        HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
        HumanConfigurationFileV1, HumanOidcConfigurationV1, HumanSourceKindV1,
        SourceStorageBindingV1,
    },
    redaction::Redactor,
};
use anyhow::{Context, Result};
#[cfg(test)]
use anyhow::{bail, ensure};
use clap::{Args, Subcommand};
#[cfg(test)]
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
#[cfg(test)]
use uuid::Uuid;
#[cfg(test)]
mod activation;
mod broker_identity;
#[cfg(unix)]
mod fresh;
#[cfg(test)]
mod inputs;
#[cfg(test)]
mod preparation;
#[cfg(unix)]
mod review_binding;
#[cfg(test)]
mod schema;
#[cfg(unix)]
mod session_target;
#[cfg(test)]
use activation::load_human_sources_activation;
#[cfg(test)]
use inputs::*;
#[cfg(test)]
use schema::*;

#[derive(Args)]
pub(crate) struct HumanSourcesArgs {
    #[command(subcommand)]
    pub command: HumanSourcesCommand,
}
#[derive(Subcommand)]
pub(crate) enum HumanSourcesCommand {
    /// Execute the shipped offline local Compose initializer using its fixed private mounts.
    #[cfg(unix)]
    #[command(name = "initialize-local-volume")]
    #[command(hide = true)]
    InitializeLocalVolume,
    /// Initialize a new private owned SQLite control for one tenant.
    #[cfg(unix)]
    #[command(name = "initialize-native")]
    InitializeNative(fresh::InitializeNativeArgs),
    /// Enroll a named local content reader under the stopped native installation owner.
    #[cfg(unix)]
    ProvisionLocalReader(fresh::ProvisionLocalReaderArgs),
    /// Record a first Review runner binding from an explicit private owner instruction.
    #[cfg(unix)]
    ProvisionReviewBinding(review_binding::ProvisionReviewBindingArgs),
    /// Offline owned broker identity (proposal): enroll, rotate, revoke, resume, status.
    BrokerIdentity(broker_identity::BrokerIdentityArgs),
    /// Publish one native session launch target with its execution content, offline.
    #[cfg(unix)]
    ProvisionSessionTarget(session_target::ProvisionSessionTargetArgs),
}

#[cfg(test)]
struct PrepareArgs {
    tenant_registry: PathBuf,
    installation_id: Uuid,
    control_config_revision: u64,
    output_dir: PathBuf,
    confirm_control_stopped: bool,
    oidc_config: Option<PathBuf>,
    oidc_mapping_revision: Option<u64>,
    max_events: u64,
}

pub(crate) async fn run(args: HumanSourcesArgs) -> Result<()> {
    match args.command {
        #[cfg(unix)]
        HumanSourcesCommand::InitializeNative(args) => fresh::run(args),
        #[cfg(unix)]
        HumanSourcesCommand::ProvisionLocalReader(args) => fresh::provision_local_reader(args),
        #[cfg(unix)]
        HumanSourcesCommand::ProvisionReviewBinding(args) => review_binding::run(args),
        #[cfg(unix)]
        HumanSourcesCommand::InitializeLocalVolume => {
            let source = agentsandbox::operations::native_compose::prepare_local_volume(
                crate::gateway_config::human_sources::native_public_digest,
            )
            .context("local native volume refused; preserve the configuration and volume")?;
            println!("{}", serde_json::to_string(&source)?);
            Ok(())
        }
        HumanSourcesCommand::BrokerIdentity(args) => broker_identity::run(args),
        #[cfg(unix)]
        HumanSourcesCommand::ProvisionSessionTarget(args) => session_target::run(args),
    }
}

#[cfg(test)]
mod tests;
