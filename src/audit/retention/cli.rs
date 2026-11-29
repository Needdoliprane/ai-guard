//! `agentsandbox audit-retention`: offline operator commands. Each prints
//! exactly one JSON document on standard output. Exit status 0 is success, 2
//! a refusal with a closed code (nothing changed), 1 an operational error.
//!
//! A native V1 tenant Store is selected by `--tenant-id` among the owned
//! sources named by `--human-sources-manifest` and its companion options. The
//! command takes every owner lock of the union, without waiting, and opens
//! only that tenant's Store, which records a startup incarnation; every owned
//! command therefore requires `--confirm-control-stopped`. `--data` keeps the
//! historical format 13 path.
use super::{
    failure::{RetentionFailure, code, refusal},
    policy::AuditRetentionPolicyV1,
    store::{OwnedEpochs, RetentionApplyRequest},
};
use crate::{
    audit::Store,
    human_authority::{
        HumanSourceKindV1,
        startup::{HumanOwnedMaintenanceBundle, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    redaction::Redactor,
};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::PathBuf};

pub const COMMAND_FORMAT: &str = "ai-guard.audit.retention-command.v1";
pub const ERROR_FORMAT: &str = "ai-guard.audit.retention-error.v1";
pub const BACKUP_COMMAND_FORMAT: &str = "ai-guard.audit.backup-command.v1";
/// The path-free message of a refused owned opening, as the gateway words it.
pub const OWNED_STARTUP_REFUSED: &str = "Owned human startup refused. Preserve sources, manifests and credentials. Verify native SQLite Store origins, Auth5 when configured, exact configuration, private files, explicit revisions and durable clocks.";

#[derive(Args, Debug)]
pub struct AuditRetentionArgs {
    #[command(subcommand)]
    command: RetentionCommand,
}

#[derive(Subcommand, Debug)]
enum RetentionCommand {
    /// Install the retention capability once, after a verified new backup.
    Install(InstallArgs),
    /// Show, without effect, the next segment that the policy admits.
    Plan(PlanArgs),
    /// Archive a reviewed segment into a new directory, then reclaim its leaf events.
    Apply(ApplyArgs),
    /// Verify the archived prefix end to end, and any export, against the live store.
    Verify(VerifyArgs),
    /// Write a verifiable export of a contiguous live range into a new directory.
    Export(ExportArgs),
}

#[derive(Args, Debug)]
struct StoreArgs {
    /// Existing private SQLite tenant store of the historical format 13.
    #[arg(
        long,
        required_unless_present = "human_sources_manifest",
        conflicts_with = "human_sources_manifest"
    )]
    data: Option<PathBuf>,
    #[arg(long)]
    tenant_id: String,
    /// The audit event bound the gateway uses for this store.
    #[arg(long, default_value_t = 100_000)]
    max_events: u64,
    /// The payload byte cap the gateway uses for a `--data` store
    /// (`--audit-max-bytes`, default 256 MiB).
    #[arg(long, conflicts_with = "human_sources_manifest")]
    audit_max_bytes: Option<u64>,
    #[command(flatten)]
    owned: OwnedSourceArgs,
}

/// Explicit references of the published owned-source closure, the same files
/// the gateway opens. The tenant Store is the source of `--tenant-id`.
#[derive(Args, Debug, Clone, Default)]
pub struct OwnedSourceArgs {
    /// Existing private closure manifest of the native owned sources.
    #[arg(
        long,
        requires_all = [
            "human_credentials_envelope",
            "tenants_file",
            "human_control_config_revision",
        ]
    )]
    pub human_sources_manifest: Option<PathBuf>,
    /// Existing private technical credential envelope of that manifest.
    #[arg(long, requires = "human_sources_manifest")]
    pub human_credentials_envelope: Option<PathBuf>,
    /// Owned tenant registry of that manifest.
    #[arg(long, requires = "human_sources_manifest")]
    pub tenants_file: Option<PathBuf>,
    /// Explicit positive revision of the retained public control configuration.
    #[arg(long, requires = "human_sources_manifest")]
    pub human_control_config_revision: Option<u64>,
    /// Private OIDC configuration of that manifest, when OIDC is selected.
    #[arg(long, requires_all = ["human_sources_manifest", "human_oidc_mapping_revision"])]
    pub oidc_config: Option<PathBuf>,
    /// Explicit positive OIDC mapping closure revision.
    #[arg(long, requires = "oidc_config")]
    pub human_oidc_mapping_revision: Option<u64>,
}

/// Resolves the owned startup request from the gateway's private files. The
/// binary supplies it, since the private configuration loaders live there;
/// this module opens only the selected tenant Store for maintenance.
pub type OwnedOpener<'a> =
    &'a dyn Fn(&OwnedSourceArgs, u64) -> anyhow::Result<HumanOwnedStartupRequest>;

/// Every reclaim keeps the signed checkpoint positions of the tenant live, so
/// that `ai-guard-audit-checkpoint` keeps comparing the store with them. The
/// operator names the checkpoint directories or attests that there are none.
#[derive(Args, Debug)]
struct CheckpointArgs {
    /// Checkpoint directory of this tenant; repeat for continuation directories.
    #[arg(
        long,
        required_unless_present = "without_signed_checkpoints",
        conflicts_with = "without_signed_checkpoints"
    )]
    checkpoint_dir: Vec<PathBuf>,
    /// Operator attestation: this tenant has no signed audit checkpoint.
    #[arg(long)]
    without_signed_checkpoints: bool,
}

#[derive(Args, Debug)]
struct InstallArgs {
    #[command(flatten)]
    store: StoreArgs,
    /// New private backup path; an existing destination is never overwritten.
    #[arg(long)]
    backup: PathBuf,
    /// Operator attestation: gateway, dashboard and brokers are stopped; not runtime fencing.
    #[arg(long, required = true)]
    confirm_control_stopped: bool,
}

#[derive(Args, Debug)]
struct PlanArgs {
    #[command(flatten)]
    store: StoreArgs,
    /// Private retention policy file.
    #[arg(long)]
    policy: PathBuf,
    /// End the segment here instead of at the highest admitted sequence.
    #[arg(long)]
    through_seq: Option<i64>,
    #[command(flatten)]
    checkpoints: CheckpointArgs,
    /// Operator attestation, required with owned sources: gateway, dashboard
    /// and brokers are stopped; not runtime fencing.
    #[arg(long)]
    confirm_control_stopped: bool,
}

#[derive(Args, Debug)]
struct ApplyArgs {
    #[command(flatten)]
    store: StoreArgs,
    #[arg(long)]
    policy: PathBuf,
    /// The `last_seq` of the reviewed plan.
    #[arg(long)]
    through_seq: i64,
    /// The `plan_sha256` of the reviewed plan.
    #[arg(long)]
    expect_plan: String,
    /// New archive directory under an existing private parent.
    #[arg(long)]
    archive_dir: PathBuf,
    #[command(flatten)]
    checkpoints: CheckpointArgs,
    /// Operator attestation: gateway, dashboard and brokers are stopped; not runtime fencing.
    #[arg(long, required = true)]
    confirm_control_stopped: bool,
}

#[derive(Args, Debug)]
struct VerifyArgs {
    #[command(flatten)]
    store: StoreArgs,
    /// Archive directory; repeat for every segment and export to examine.
    #[arg(long)]
    archive_dir: Vec<PathBuf>,
    /// Operator attestation, required with owned sources: gateway, dashboard
    /// and brokers are stopped; not runtime fencing.
    #[arg(long)]
    confirm_control_stopped: bool,
}

#[derive(Args, Debug)]
struct ExportArgs {
    #[command(flatten)]
    store: StoreArgs,
    #[arg(long)]
    archive_dir: PathBuf,
    /// First exported sequence; defaults to the first event after the archived prefix.
    #[arg(long)]
    first_seq: Option<i64>,
    /// Last exported sequence; defaults to the verified head.
    #[arg(long)]
    last_seq: Option<i64>,
    /// Operator attestation, required with owned sources: gateway, dashboard
    /// and brokers are stopped; not runtime fencing.
    #[arg(long)]
    confirm_control_stopped: bool,
}

/// `agentsandbox audit-backup`: verified backup of a native tenant Store
/// (create, then verify offline). Restoring a backup is outside V1.
#[derive(Args, Debug)]
pub struct AuditBackupArgs {
    #[command(subcommand)]
    command: BackupCommand,
}

#[derive(Subcommand, Debug)]
enum BackupCommand {
    /// Copy a native tenant Store into a new private directory and prove the copy.
    Create(BackupCreateArgs),
    /// Verify a backup offline from its manifest and copy; opens no live source.
    Verify(BackupVerifyArgs),
}

#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("owned_selection")
        .required(true)
        .args(["human_sources_manifest"])
))]
struct BackupCreateArgs {
    #[arg(long)]
    tenant_id: String,
    /// The audit event bound the gateway uses for this store.
    #[arg(long, default_value_t = 100_000)]
    max_events: u64,
    #[command(flatten)]
    owned: OwnedSourceArgs,
    /// New private backup directory under an existing private parent.
    #[arg(long)]
    backup_dir: PathBuf,
    /// Operator attestation: gateway, dashboard and brokers are stopped; not runtime fencing.
    #[arg(long)]
    confirm_control_stopped: bool,
}

#[derive(Args, Debug)]
struct BackupVerifyArgs {
    /// Tenant the backup must belong to.
    #[arg(long)]
    tenant_id: String,
    /// Backup directory written by `create`.
    #[arg(long)]
    backup_dir: PathBuf,
}

pub struct Completed {
    pub exit_code: i32,
    pub stdout: String,
}

fn check_max_events(args: &StoreArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        (1..=1_000_000).contains(&args.max_events),
        RetentionFailure::new(code::RANGE_INVALID, "--max-events must be 1 to 1000000")
    );
    Ok(())
}

/// The historical `--data` Store (format 13).
fn open(args: &StoreArgs) -> anyhow::Result<Store> {
    check_max_events(args)?;
    let data = args
        .data
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--data or --human-sources-manifest is required"))?;
    Store::open_existing_for_tenant(
        data,
        &args.tenant_id,
        Redactor::new(vec![]),
        args.max_events,
    )?
    .with_physical_bytes(
        args.audit_max_bytes
            .unwrap_or(crate::audit::DEFAULT_PHYSICAL_BYTES),
    )
}

/// The selected tenant source of an owned union opened like the gateway.
struct OwnedTenant {
    bundle: HumanOwnedMaintenanceBundle,
}

impl OwnedTenant {
    fn open(
        args: &StoreArgs,
        confirm_control_stopped: bool,
        opener: OwnedOpener<'_>,
    ) -> anyhow::Result<Self> {
        Self::open_for(
            &args.tenant_id,
            args.max_events,
            &args.owned,
            confirm_control_stopped,
            opener,
        )
    }

    fn open_for(
        tenant_id: &str,
        max_events: u64,
        owned: &OwnedSourceArgs,
        confirm_control_stopped: bool,
        opener: OwnedOpener<'_>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            confirm_control_stopped,
            RetentionFailure::new(
                code::CONTROL_STOP_REQUIRED,
                "opening the owned sources records a startup incarnation; stop the gateway, dashboard and brokers, then pass --confirm-control-stopped",
            )
        );
        anyhow::ensure!(
            (1..=1_000_000).contains(&max_events),
            RetentionFailure::new(code::RANGE_INVALID, "--max-events must be 1 to 1000000")
        );
        let request = opener(owned, max_events)?;
        // The published closure names the tenant sources; acquire verifies
        // the request against this same manifest before any opening.
        let closure =
            crate::human_authority::HumanAuthorityClosureV1::from_bytes(request.manifest.bytes())?;
        let mut matching = closure.sources.iter().filter(|source| {
            source.kind == HumanSourceKindV1::TenantStore
                && source.tenant_id.as_deref() == Some(tenant_id)
        });
        let source_id = match (matching.next(), matching.next()) {
            (Some(source), None) => source.source_id,
            _ => {
                return Err(RetentionFailure::new(
                    code::OWNED_TENANT_MISSING,
                    "the owned sources hold no single tenant Store for --tenant-id",
                )
                .with("tenant_id", tenant_id.to_owned())
                .into());
            }
        };
        // Only this tenant's Store is opened and receives an incarnation; the
        // owner locks of the whole union are still held for the command.
        let bundle =
            HumanOwnedStartupBundle::open_native_sqlite_for_maintenance(request, source_id)
                .map_err(opening_refusal)?;
        Ok(Self { bundle })
    }

    /// Run `work` on the tenant Store with this source's short epochs; each
    /// operation acquires its own epochs per phase.
    fn with_epochs<T>(
        &self,
        work: impl FnOnce(&Store, &OwnedEpochs<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let source = self.bundle.owner().source_token(self.bundle.source_id())?;
        let epochs = OwnedEpochs {
            owner: self.bundle.owner(),
            source: &source,
        };
        work(self.bundle.store()?, &epochs)
    }
}

/// The owner locks are exclusive and taken without waiting: a running
/// gateway, or another maintenance command, makes the opening refuse at once.
/// Any other refusal keeps the gateway's path-free startup message.
fn opening_refusal(error: anyhow::Error) -> anyhow::Error {
    let contended = Some(&crate::human_authority::HumanAuthorityFailure::OwnerContended);
    if error.chain().any(|cause| {
        cause.downcast_ref::<crate::human_authority::HumanAuthorityFailure>() == contended
    }) {
        return RetentionFailure::new(
            code::OWNED_SOURCES_BUSY,
            "a running gateway or another maintenance command holds the owned sources; stop it, then retry",
        )
        .into();
    }
    anyhow::anyhow!(OWNED_STARTUP_REFUSED)
}

fn owned(args: &StoreArgs) -> bool {
    args.owned.human_sources_manifest.is_some()
}

/// The library entry without an owned-source opener refuses owned options.
fn no_owned_opener(_: &OwnedSourceArgs, _: u64) -> anyhow::Result<HumanOwnedStartupRequest> {
    anyhow::bail!("owned sources are opened only by the agentsandbox binary")
}

fn kept_positions(args: &CheckpointArgs, tenant_id: &str) -> anyhow::Result<BTreeSet<i64>> {
    anyhow::ensure!(
        args.without_signed_checkpoints != !args.checkpoint_dir.is_empty(),
        RetentionFailure::new(
            code::RANGE_INVALID,
            "name the tenant checkpoint directories or attest --without-signed-checkpoints"
        )
    );
    let mut kept = BTreeSet::new();
    for directory in &args.checkpoint_dir {
        let positions = crate::audit::signed_checkpoint::signed_positions(directory, tenant_id)
            .map_err(|failure| {
                RetentionFailure::new(
                    code::CHECKPOINT_LOG_UNAVAILABLE,
                    "a checkpoint directory could not be read; nothing was changed",
                )
                .with("checkpoint_dir", directory.display().to_string())
                .with("cause", failure.to_string())
            })?;
        for position in positions {
            kept.insert(i64::try_from(position)?);
        }
    }
    Ok(kept)
}

fn command(name: &str, mut body: Value) -> Value {
    if let Value::Object(map) = &mut body {
        map.insert("format".into(), json!(COMMAND_FORMAT));
        map.insert("command".into(), json!(name));
    }
    body
}

fn execute(
    args: AuditRetentionArgs,
    opener: OwnedOpener<'_>,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<(i32, Value)> {
    match args.command {
        RetentionCommand::Install(args) => {
            if owned(&args.store) {
                return Err(RetentionFailure::new(
                    code::NATIVE_STORE,
                    "a native V1 store carries audit retention from its creation; run plan and apply through its owned sources",
                )
                .into());
            }
            anyhow::ensure!(
                args.confirm_control_stopped,
                "stop the control plane and all brokers before installing retention"
            );
            let store = open(&args.store)?;
            let report = store.install_audit_retention(&args.backup)?;
            Ok((
                0,
                command(
                    "install",
                    json!({
                        "tenant_id": args.store.tenant_id,
                        "backup_path": report.backup_path,
                        "backup_head_seq": report.backup_head_seq,
                        "backup_head_hash": report.backup_head_hash,
                        "genesis_seq": report.genesis_seq,
                        "genesis_hash": report.genesis_hash,
                    }),
                ),
            ))
        }
        RetentionCommand::Plan(args) => {
            let policy = AuditRetentionPolicyV1::load(&args.policy)?;
            let kept = kept_positions(&args.checkpoints, &args.store.tenant_id)?;
            let planned = if owned(&args.store) {
                OwnedTenant::open(&args.store, args.confirm_control_stopped, opener)?.with_epochs(
                    |store, epochs| {
                        store.audit_retention_plan_scoped(
                            epochs,
                            &policy,
                            now,
                            args.through_seq,
                            &kept,
                        )
                    },
                )?
            } else {
                open(&args.store)?.audit_retention_plan(&policy, now, args.through_seq, &kept)?
            };
            Ok((0, command("plan", serde_json::to_value(planned)?)))
        }
        RetentionCommand::Apply(args) => {
            anyhow::ensure!(
                args.confirm_control_stopped,
                "stop the control plane and all brokers before applying retention"
            );
            let policy = AuditRetentionPolicyV1::load(&args.policy)?;
            let kept = kept_positions(&args.checkpoints, &args.store.tenant_id)?;
            let request = RetentionApplyRequest {
                policy: &policy,
                now,
                through_seq: args.through_seq,
                expect_plan_sha256: &args.expect_plan,
                archive_dir: &args.archive_dir,
                kept_positions: &kept,
            };
            let receipt = if owned(&args.store) {
                OwnedTenant::open(&args.store, args.confirm_control_stopped, opener)?.with_epochs(
                    |store, epochs| store.apply_audit_retention_scoped(epochs, &request),
                )?
            } else {
                open(&args.store)?.apply_audit_retention(&request)?
            };
            Ok((0, command("apply", serde_json::to_value(receipt)?)))
        }
        RetentionCommand::Verify(args) => {
            let report = if owned(&args.store) {
                OwnedTenant::open(&args.store, args.confirm_control_stopped, opener)?.with_epochs(
                    |store, epochs| store.verify_audit_archives_scoped(epochs, &args.archive_dir),
                )?
            } else {
                open(&args.store)?.verify_audit_archives(&args.archive_dir)?
            };
            let exit = if report.verdict == "verified" { 0 } else { 2 };
            Ok((exit, serde_json::to_value(report)?))
        }
        RetentionCommand::Export(args) => {
            let archive = if owned(&args.store) {
                OwnedTenant::open(&args.store, args.confirm_control_stopped, opener)?.with_epochs(
                    |store, epochs| {
                        store.export_audit_archive_scoped(
                            epochs,
                            &args.archive_dir,
                            args.first_seq,
                            args.last_seq,
                        )
                    },
                )?
            } else {
                open(&args.store)?.export_audit_archive(
                    &args.archive_dir,
                    args.first_seq,
                    args.last_seq,
                )?
            };
            Ok((0, command("export", json!({ "archive": archive }))))
        }
    }
}

/// Run one command on a historical `--data` Store; owned options refuse.
pub fn run(args: AuditRetentionArgs) -> Completed {
    run_with(args, &no_owned_opener)
}

fn execute_backup(args: AuditBackupArgs, opener: OwnedOpener<'_>) -> anyhow::Result<(i32, Value)> {
    match args.command {
        BackupCommand::Create(args) => {
            let manifest = OwnedTenant::open_for(
                &args.tenant_id,
                args.max_events,
                &args.owned,
                args.confirm_control_stopped,
                opener,
            )?
            .with_epochs(|store, epochs| {
                store.create_audit_backup_scoped(epochs, &args.backup_dir)
            })?;
            Ok((
                0,
                json!({
                    "format": BACKUP_COMMAND_FORMAT,
                    "command": "create",
                    "backup_dir": args.backup_dir.display().to_string(),
                    "manifest": manifest,
                }),
            ))
        }
        BackupCommand::Verify(args) => {
            let report = super::backup::verify_audit_backup(&args.backup_dir, &args.tenant_id)?;
            let exit = if report.verdict == "verified" { 0 } else { 2 };
            Ok((exit, serde_json::to_value(report)?))
        }
    }
}

/// Run one backup command, with the same output contract as retention.
pub fn run_backup_with(args: AuditBackupArgs, opener: OwnedOpener<'_>) -> Completed {
    complete(execute_backup(args, opener))
}

/// Run one command; never panics on a refusal and never prints a secret.
/// `opener` opens the owned union for a native tenant Store.
pub fn run_with(args: AuditRetentionArgs, opener: OwnedOpener<'_>) -> Completed {
    complete(execute(args, opener, chrono::Utc::now()))
}

/// `run_with` at an explicit evaluation time, so that tests can plan history
/// older than the 24-hour policy floor without waiting.
#[cfg(test)]
pub(crate) fn run_at(
    args: AuditRetentionArgs,
    opener: OwnedOpener<'_>,
    now: chrono::DateTime<chrono::Utc>,
) -> Completed {
    complete(execute(args, opener, now))
}

fn complete(result: anyhow::Result<(i32, Value)>) -> Completed {
    let (exit_code, document) = match result {
        Ok(done) => done,
        Err(error) => match refusal(&error) {
            Some(refused) => (
                if refused.code == code::COMMIT_UNCONFIRMED {
                    1
                } else {
                    2
                },
                json!({
                    "format": ERROR_FORMAT,
                    "code": refused.code,
                    "message": refused.message,
                    "detail": refused.detail,
                }),
            ),
            None => (
                1,
                json!({
                    "format": ERROR_FORMAT,
                    "code": "operational_error",
                    "message": format!("{error:#}"),
                    "detail": {},
                }),
            ),
        },
    };
    Completed {
        exit_code,
        stdout: serde_json::to_string_pretty(&document).expect("serializable document"),
    }
}
