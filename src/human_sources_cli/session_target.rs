//! `human-sources provision-session-target`: offline publication of one
//! native session launch target (version 2, with its execution content) in
//! the stopped owned union, opened exactly like the gateway.
use super::broker_identity::{DEFAULT_MAX_EVENTS, ExplicitOwnedSourcesArgs, technical_tokens};
use crate::gateway_config::{load_owned_sources, load_owned_tenants};
use agentsandbox::{
    control::session_control::ProvisionSessionLaunchTargetV1,
    control_fs::{PrivateFile, absolute_path},
    operations::{MAX_SESSION_TARGET_FILE_BYTES, provision_native_session_target},
    redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{io::Write, path::PathBuf};

#[derive(Args)]
pub(crate) struct ProvisionSessionTargetArgs {
    #[command(flatten)]
    sources: ExplicitOwnedSourcesArgs,
    /// Private JSON file holding one exact target command: operation ID,
    /// expected previous revision and the version 2 target record.
    #[arg(long)]
    target_file: PathBuf,
    /// Operator attestation: gateway, dashboard, ingress and brokers are stopped.
    /// The owner locks are still taken; this is not fencing of an older process.
    #[arg(long, required = true)]
    confirm_control_stopped: bool,
}

pub(super) fn run(args: ProvisionSessionTargetArgs) -> Result<()> {
    ensure!(
        args.confirm_control_stopped,
        "confirm that every consumer of the owned union is stopped"
    );
    let file = PrivateFile::open(
        &absolute_path(&args.target_file).context("invalid target file path")?,
        MAX_SESSION_TARGET_FILE_BYTES,
    )
    .context("the private target file is unavailable or unsafe")?;
    let command: ProvisionSessionLaunchTargetV1 = serde_json::from_slice(file.bytes())
        .map_err(|_| anyhow::anyhow!("invalid native session target file"))?;
    let sources = &args.sources;
    let registry = sources
        .tenants_file
        .as_deref()
        .context("select the owned tenant registry")?;
    let tenants = load_owned_tenants(registry)?;
    ensure!(
        tenants
            .iter()
            .any(|tenant| tenant.tenant_id == command.target.tenant_id),
        "the target tenant is absent from the owned registry"
    );
    let prepared = load_owned_sources(
        sources
            .human_sources_manifest
            .as_deref()
            .context("select the owned manifest")?,
        sources
            .human_credentials_envelope
            .as_deref()
            .context("select the technical credential envelope")?,
        registry,
        sources.oidc_config.as_deref(),
        &tenants,
        sources.max_events.unwrap_or(DEFAULT_MAX_EVENTS),
        sources
            .human_control_config_revision
            .context("select the control configuration revision")?,
        sources.human_oidc_mapping_revision,
        Redactor::new(technical_tokens(&tenants)),
    )?;
    // The exact bytes read above are the ones published.
    file.revalidate()
        .context("the private target file changed before publication")?;
    let receipt = provision_native_session_target(prepared.bundle, &command)?;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string(&receipt)?
    )
    .context("target published; replay the same file to recover its receipt")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::human_sources_cli::{HumanSourcesArgs, HumanSourcesCommand};
    use agentsandbox::{
        control::{
            NetworkV1, RestartPolicyV1, RuntimeKindV1, SecurityPresetV1,
            session_control::SessionLaunchTargetRecordV1,
            session_execution::{SessionExecutionTargetV1, SessionLaunchTemplateV1},
        },
        identity::PrincipalRefV1,
        model::CommandSpec,
        operations::{FreshOwnedSqliteInstallation, InitialOwnedOperator},
    };
    use clap::Parser;
    use rusqlite::{Connection, OpenFlags};
    use serde_json::{Value, json};
    use std::{
        ffi::OsString,
        fs,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        path::Path,
    };
    use uuid::Uuid;

    const TENANT: &str = "target-tenant";

    fn native_installation() -> Result<(tempfile::TempDir, FreshOwnedSqliteInstallation)> {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let installation = crate::gateway_config::human_sources::initialize_native_owned_sqlite(
            &root.path().join("installation"),
            TENANT,
            Some(InitialOwnedOperator {
                name: "Initial operator",
                organization: "local-org",
            }),
        )?;
        Ok((root, installation))
    }

    fn command(target_id: Uuid, version: u32, revision: u64) -> Result<Value> {
        let principal: PrincipalRefV1 = serde_json::from_value(json!({
            "kind": "human_local",
            "installation_id": Uuid::new_v4().to_string(),
            "account_id": Uuid::new_v4().to_string(),
        }))?;
        let execution = (version == 2).then(|| SessionExecutionTargetV1 {
            version: 1,
            broker_id: Uuid::new_v4(),
            broker_profile_id: "local".into(),
            source_identity_hash: "c".repeat(64),
            template: SessionLaunchTemplateV1 {
                version: 1,
                command: CommandSpec {
                    argv: vec!["/bin/true".into()],
                    cwd: "/workspace".into(),
                },
                profile: "strict".into(),
                runtime_kind: RuntimeKindV1::Docker,
                authority_id: Uuid::new_v4().to_string(),
                image_ref: "ai-guard/worker:fixture".into(),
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
            },
        });
        Ok(serde_json::to_value(ProvisionSessionLaunchTargetV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            expected_revision: revision - 1,
            target: SessionLaunchTargetRecordV1 {
                version,
                launch_target_id: target_id,
                revision,
                tenant_id: TENANT.into(),
                organization_scope: "local-org".into(),
                active: true,
                launchers: vec![principal],
                execution,
            },
        })?)
    }

    fn private_json(path: &Path, value: &Value) -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&serde_json::to_vec(value)?)?;
        file.sync_all()?;
        Ok(())
    }

    fn args(
        installation: &FreshOwnedSqliteInstallation,
        target_file: &Path,
        confirm: bool,
    ) -> Result<ProvisionSessionTargetArgs> {
        let mut words = [
            "agentsandbox",
            "human-sources",
            "provision-session-target",
            "--human-control-config-revision",
        ]
        .map(OsString::from)
        .to_vec();
        words.push(installation.control_revision.to_string().into());
        for (option, path) in [
            ("--human-sources-manifest", installation.manifest.as_path()),
            (
                "--human-credentials-envelope",
                installation.envelope.as_path(),
            ),
            ("--tenants-file", installation.registry.as_path()),
            ("--target-file", target_file),
        ] {
            words.push(option.into());
            words.push(path.as_os_str().to_owned());
        }
        if confirm {
            words.push("--confirm-control-stopped".into());
        }
        match crate::Cli::try_parse_from(words)?.command {
            crate::Command::HumanSources(HumanSourcesArgs {
                command: HumanSourcesCommand::ProvisionSessionTarget(args),
            }) => Ok(args),
            _ => anyhow::bail!("unexpected command"),
        }
    }

    fn catalogue(database: &Path, target_id: Uuid) -> Result<Option<(i64, Value)>> {
        let db = Connection::open_with_flags(
            database,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let row: Option<(i64, String)> = db
            .query_row(
                "SELECT revision,payload_json FROM session_launch_targets WHERE launch_target_id=?1",
                [target_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        row.map(|(revision, payload)| Ok((revision, serde_json::from_str(&payload)?)))
            .transpose()
    }

    #[test]
    fn a_stopped_union_publishes_one_exact_native_target_and_replays_it() -> Result<()> {
        let (root, installation) = native_installation()?;
        let database = installation
            .registry
            .parent()
            .context("installation directory")?
            .join("events.sqlite");
        let target_id = Uuid::new_v4();
        let value = command(target_id, 2, 1)?;
        let file = root.path().join("target.json");
        private_json(&file, &value)?;

        assert!(
            args(&installation, &file, false).is_err(),
            "the stopped-control attestation is mandatory"
        );
        assert_eq!(catalogue(&database, target_id)?, None);

        run(args(&installation, &file, true)?)?;
        let (revision, record) = catalogue(&database, target_id)?.context("target absent")?;
        assert_eq!(revision, 1);
        assert_eq!(record, value["target"]);
        assert_eq!(record["version"], 2);
        assert!(record["execution"]["template"].is_object());

        // Exact replay is accepted without a second catalogue change.
        run(args(&installation, &file, true)?)?;
        assert_eq!(catalogue(&database, target_id)?.map(|(r, _)| r), Some(1));

        // Divergent content under the same operation is a conflict.
        let mut divergent = value.clone();
        divergent["target"]["execution"]["template"]["timeout_seconds"] = json!(61);
        let divergent_file = root.path().join("divergent.json");
        private_json(&divergent_file, &divergent)?;
        assert!(run(args(&installation, &divergent_file, true)?).is_err());
        assert_eq!(
            catalogue(&database, target_id)?.map(|(_, r)| r),
            Some(value["target"].clone())
        );
        Ok(())
    }

    #[test]
    fn catalogue_only_and_invalid_targets_are_refused_before_publication() -> Result<()> {
        let (root, installation) = native_installation()?;
        let database = installation
            .registry
            .parent()
            .context("installation directory")?
            .join("events.sqlite");
        let catalogue_only = Uuid::new_v4();
        let file = root.path().join("catalogue-only.json");
        private_json(&file, &command(catalogue_only, 1, 1)?)?;
        assert!(run(args(&installation, &file, true)?).is_err());
        assert_eq!(catalogue(&database, catalogue_only)?, None);

        let open_network = Uuid::new_v4();
        let mut value = command(open_network, 2, 1)?;
        value["target"]["execution"]["template"]["network"] = json!("bridge");
        let file = root.path().join("bridge.json");
        private_json(&file, &value)?;
        assert!(run(args(&installation, &file, true)?).is_err());
        assert_eq!(catalogue(&database, open_network)?, None);

        let other_tenant = Uuid::new_v4();
        let mut value = command(other_tenant, 2, 1)?;
        value["target"]["tenant_id"] = json!("another-tenant");
        let file = root.path().join("other-tenant.json");
        private_json(&file, &value)?;
        assert!(run(args(&installation, &file, true)?).is_err());
        assert_eq!(catalogue(&database, other_tenant)?, None);
        Ok(())
    }
}
