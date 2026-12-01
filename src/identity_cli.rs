//! Explicit offline identity maintenance and authenticated human read access.
//!
//! Offline authority comes from the private control filesystem and effective
//! UID. It is distinct from a human login or an HTTP runner credential.
use anyhow::Result;
use clap::{Args, Subcommand, ValueEnum};
use std::path::PathBuf;

mod export;
mod http;
#[cfg(unix)]
mod native_reader;
mod offline;
mod oidc;
mod oidc_callback;
mod oidc_session;
mod trust;

#[cfg(unix)]
pub use native_reader::provision_native_local_reader;
pub(crate) use offline::{LocalProvisionInput, prepare_local_provision};

#[derive(Args)]
pub struct HumanArgs {
    #[command(subcommand)]
    pub command: HumanCommand,
}

#[derive(Subcommand)]
pub enum HumanCommand {
    /// Sign in to ai-guard in an external browser; keep this human session in memory.
    Sso(oidc::SsoArgs),
    /// Display authenticated identity and the contexts offered by the control.
    Identity(ConnectionArgs),
    /// Read one authorized resource page, or list contexts when none is selected.
    Resources(ResourcesArgs),
    /// Read an explicitly selected resource and metadata/content view.
    Events(EventsArgs),
    /// Export an explicit authorized selection into a new private destination.
    Export(ExportArgs),
    /// Resume a retained incomplete export using its exact context and selection.
    ResumeExport(ResumeExportArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Capability {
    ReadMetadata,
    ReadContent,
    Export,
    ReadTenantMetadata,
    ManageMemberships,
    ManageGrants,
    ReadBrokerRegistry,
    ReadWorkerRegistry,
    ApproveLaunch,
    ReadMemberships,
    ReadConfiguration,
    LaunchSession,
    SendSessionMessage,
    ApproveEgress,
    StopSession,
    SettleExecution,
}
impl From<Capability> for crate::identity::HumanCapabilityV1 {
    fn from(value: Capability) -> Self {
        use crate::identity::HumanCapabilityV1 as C;
        match value {
            Capability::ReadMetadata => C::ReadMetadata,
            Capability::ReadContent => C::ReadContent,
            Capability::Export => C::Export,
            Capability::ReadTenantMetadata => C::ReadTenantMetadata,
            Capability::ManageMemberships => C::ManageMemberships,
            Capability::ManageGrants => C::ManageGrants,
            Capability::ReadBrokerRegistry => C::ReadBrokerRegistry,
            Capability::ReadWorkerRegistry => C::ReadWorkerRegistry,
            Capability::ReadMemberships => C::ReadMemberships,
            Capability::ReadConfiguration => C::ReadConfiguration,
            Capability::ApproveLaunch => C::ApproveLaunch,
            Capability::LaunchSession => C::LaunchSession,
            Capability::SendSessionMessage => C::SendSessionMessage,
            Capability::ApproveEgress => C::ApproveEgress,
            Capability::StopSession => C::StopSession,
            Capability::SettleExecution => C::SettleExecution,
        }
    }
}

#[derive(Args)]
pub struct ConnectionArgs {
    /// Gateway origin: verified HTTPS, or HTTP on a loopback address.
    #[arg(long)]
    pub gateway: String,
    /// Approved public CA PEM for this HTTPS gateway only; replaces built-in roots.
    #[arg(long)]
    pub gateway_ca_file: Option<PathBuf>,
    /// Checked private local human credential file; no token argv/env option.
    #[arg(long)]
    pub credential_file: PathBuf,
}

#[derive(Args)]
pub struct ContextArgs {
    #[command(flatten)]
    pub connection: ConnectionArgs,
    /// Exact opaque context ID returned by `human identity`.
    #[arg(long)]
    pub context: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum View {
    Metadata,
    Content,
}
impl View {
    fn wire(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Content => "content",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ResourceKind {
    Session,
    Sandbox,
    Agent,
    Project,
}
impl ResourceKind {
    fn wire(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Sandbox => "sandbox",
            Self::Agent => "agent",
            Self::Project => "project",
        }
    }
}

#[derive(Args)]
pub struct SelectionArgs {
    #[arg(long, value_enum)]
    pub view: View,
    #[arg(long, value_enum)]
    pub resource_kind: ResourceKind,
    #[arg(long)]
    pub resource_id: String,
}

#[derive(Args)]
pub struct ResourcesArgs {
    #[command(flatten)]
    pub connection: ConnectionArgs,
    #[arg(long)]
    pub context: Option<String>,
    #[arg(long, default_value_t = 25, value_parser = clap::value_parser!(u16).range(1..=100))]
    pub limit: u16,
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Args)]
pub struct EventsArgs {
    #[command(flatten)]
    pub access: ContextArgs,
    #[command(flatten)]
    pub selection: SelectionArgs,
    #[arg(long, default_value_t = 25, value_parser = clap::value_parser!(u16).range(1..=100))]
    pub limit: u16,
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Args)]
pub struct ExportArgs {
    #[command(flatten)]
    pub access: ContextArgs,
    #[command(flatten)]
    pub selection: SelectionArgs,
    /// New final directory; incomplete preparation is retained beside it.
    #[arg(long)]
    pub output_dir: PathBuf,
}

#[derive(Args)]
pub struct ResumeExportArgs {
    #[command(flatten)]
    pub access: ContextArgs,
    /// Same final directory requested by the original export.
    #[arg(long)]
    pub output_dir: PathBuf,
}

pub async fn execute(args: HumanArgs) -> Result<()> {
    match args.command {
        HumanCommand::Sso(args) => oidc::execute(args).await,
        HumanCommand::Identity(args) => http::identity(args).await,
        HumanCommand::Resources(args) => http::resources(args).await,
        HumanCommand::Events(args) => http::events(args).await,
        HumanCommand::Export(args) => export::start(args).await,
        HumanCommand::ResumeExport(args) => export::resume(args).await,
    }
}
