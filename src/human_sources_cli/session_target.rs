//! `human-sources provision-session-target`: offline publication of one
//! native session launch target (version 2, with its execution content) in
//! the stopped owned union, opened exactly like the gateway.
use super::broker_identity::{DEFAULT_MAX_EVENTS, ExplicitOwnedSourcesArgs, technical_tokens};
use crate::gateway_config::{load_owned_sources, load_owned_tenants};
use agentsandbox::{
    control::session_control::{ProvisionSessionLaunchTargetV1, SessionPrepareReceiptV1},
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
    let receipt = provision(args)?;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string(&receipt)?
    )
    .context("target published; replay the same file to recover its receipt")?;
    Ok(())
}

/// Publish the target file and return its committed receipt.
fn provision(args: ProvisionSessionTargetArgs) -> Result<SessionPrepareReceiptV1> {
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
    provision_native_session_target(prepared.bundle, &command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::human_sources_cli::{HumanSourcesArgs, HumanSourcesCommand};
    use agentsandbox::{
        broker_registry::BrokerRuntimeKindV1,
        control::{
            NetworkV1, RestartPolicyV1, RuntimeKindV1, SecurityPresetV1,
            session_control::SessionLaunchTargetRecordV1,
            session_execution::{SessionExecutionTargetV1, SessionLaunchTemplateV1},
        },
        human_authority::broker_identity::{
            BrokerEnrollmentRequestV1, BrokerIdentityBackupV1, BrokerIdentityMaintenance,
            BrokerRevocationRequestV1, BrokerRevocationScopeV1, BrokerSelectionV1,
        },
        identity::{IdentityFailureV1, PrincipalRefV1},
        model::CommandSpec,
        operations::{FreshOwnedSqliteInstallation, InitialOwnedOperator},
    };
    use clap::Parser;
    use rusqlite::{Connection, OpenFlags, OptionalExtension};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        ffi::OsString,
        fs,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        path::Path,
    };
    use uuid::Uuid;

    const TENANT: &str = "target-tenant";

    struct Native {
        root: tempfile::TempDir,
        installation: FreshOwnedSqliteInstallation,
        database: std::path::PathBuf,
    }

    fn native_installation() -> Result<Native> {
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
        let database = installation
            .registry
            .parent()
            .context("installation directory")?
            .join("events.sqlite");
        Ok(Native {
            root,
            installation,
            database,
        })
    }

    fn private_directory(path: &Path) -> Result<()> {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    impl Native {
        /// Enroll one broker granted for `runtime` in a maintenance session
        /// of the stopped union, after a fresh backup, as an operator would.
        fn enroll(&self, broker_id: Uuid, runtime: BrokerRuntimeKindV1, label: &str) -> Result<()> {
            self.enroll_until(
                broker_id,
                runtime,
                label,
                chrono::Utc::now() + chrono::Duration::days(30),
            )
        }

        /// The same enrollment, with a grant valid until `not_after`.
        fn enroll_until(
            &self,
            broker_id: Uuid,
            runtime: BrokerRuntimeKindV1,
            label: &str,
            not_after: chrono::DateTime<chrono::Utc>,
        ) -> Result<()> {
            let (maintenance, backup, plans) = self.maintenance(label)?;
            maintenance.enroll(BrokerEnrollmentRequestV1 {
                tenant_id: TENANT.into(),
                broker: BrokerSelectionV1::Existing(broker_id),
                authority_id: Uuid::new_v4().to_string(),
                runtime_kind: runtime,
                lease_seconds: 60,
                grant_not_after: not_after.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                credential_expires_at: None,
                gateway_origin: "http://127.0.0.1:18787".into(),
                replace_active_grant: false,
                backup,
                plan_dir: plans.join("plan"),
            })?;
            Ok(())
        }

        /// Revoke one broker's grant in its own maintenance session; its
        /// binding stays, no longer granted.
        fn revoke_grant(&self, broker_id: Uuid, label: &str) -> Result<()> {
            let (maintenance, backup, plans) = self.maintenance(label)?;
            maintenance.revoke(BrokerRevocationRequestV1 {
                tenant_id: TENANT.into(),
                broker_id,
                scope: BrokerRevocationScopeV1::Grant,
                backup,
                plan_dir: plans.join("plan"),
            })?;
            Ok(())
        }

        /// A maintenance session of the stopped union, after a fresh backup.
        fn maintenance(
            &self,
            label: &str,
        ) -> Result<(
            BrokerIdentityMaintenance,
            BrokerIdentityBackupV1,
            std::path::PathBuf,
        )> {
            let backups = self.root.path().join(format!("backups-{label}"));
            private_directory(&backups)?;
            let backup = backups.join("tenant.sqlite");
            {
                let from = Connection::open_with_flags(
                    &self.database,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )?;
                let mut to = Connection::open(&backup)?;
                rusqlite::backup::Backup::new(&from, &mut to)?.run_to_completion(
                    1024,
                    std::time::Duration::ZERO,
                    None,
                )?;
                to.pragma_update(None, "journal_mode", "DELETE")?;
            }
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o600))?;
            let sha256 = Sha256::digest(fs::read(&backup)?)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let plans = self.root.path().join(format!("plans-{label}"));
            private_directory(&plans)?;
            let installation = &self.installation;
            let tenants = load_owned_tenants(&installation.registry)?;
            let tokens = super::technical_tokens(&tenants);
            let prepared = load_owned_sources(
                &installation.manifest,
                &installation.envelope,
                &installation.registry,
                None,
                &tenants,
                DEFAULT_MAX_EVENTS,
                installation.control_revision,
                None,
                Redactor::new(tokens.clone()),
            )?;
            let digests: Vec<[u8; 32]> = tokens
                .iter()
                .map(|token| Sha256::digest(token.as_bytes()).into())
                .collect();
            let maintenance = BrokerIdentityMaintenance::open(prepared.bundle, digests)?;
            Ok((
                maintenance,
                BrokerIdentityBackupV1 {
                    path: backup,
                    sha256,
                },
                plans,
            ))
        }

        /// Last event of the tenant's audit chain other than the incarnation
        /// record each opening of the union appends, read from its file.
        fn head(&self) -> Result<(i64, String)> {
            let db = Connection::open_with_flags(
                &self.database,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            Ok(db.query_row(
                "SELECT seq,hash FROM events
                 WHERE kind<>'control.review_authority.incarnation'
                 ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        }

        fn catalogue(&self, target_id: Uuid) -> Result<Option<(i64, Value)>> {
            let db = Connection::open_with_flags(
                &self.database,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            let row: Option<(i64, String)> = db
                .query_row(
                    "SELECT revision,payload_json FROM session_launch_targets WHERE launch_target_id=?1",
                    [target_id.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            row.map(|(revision, payload)| Ok((revision, serde_json::from_str(&payload)?)))
                .transpose()
        }

        fn file(&self, name: &str, value: &Value) -> Result<std::path::PathBuf> {
            let path = self.root.path().join(name);
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(&serde_json::to_vec(value)?)?;
            file.sync_all()?;
            Ok(path)
        }

        /// Refused without publication: the catalogue keeps no row for the
        /// target and the tenant's audit chain does not advance.
        fn refused(&self, name: &str, value: &Value) -> Result<anyhow::Error> {
            let target: Uuid = serde_json::from_value(value["target"]["launch_target_id"].clone())?;
            let before = self.head()?;
            let path = self.file(name, value)?;
            let error = provision(args(&self.installation, &path, true)?)
                .err()
                .context("the target was published")?;
            assert_eq!(self.head()?, before, "{name}: the audit chain advanced");
            assert_eq!(self.catalogue(target)?, None, "{name}: a row was published");
            Ok(error)
        }
    }

    fn command(target_id: Uuid, version: u32, revision: u64, broker_id: Uuid) -> Result<Value> {
        let principal: PrincipalRefV1 = serde_json::from_value(json!({
            "kind": "human_local",
            "installation_id": Uuid::new_v4().to_string(),
            "account_id": Uuid::new_v4().to_string(),
        }))?;
        let execution = (version == 2).then(|| SessionExecutionTargetV1 {
            version: 1,
            broker_id,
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

    fn identity_failure(error: &anyhow::Error) -> Option<IdentityFailureV1> {
        error.downcast_ref::<IdentityFailureV1>().copied()
    }

    #[test]
    fn a_stopped_union_publishes_one_exact_native_target_and_replays_it() -> Result<()> {
        let native = native_installation()?;
        let broker = Uuid::new_v4();
        native.enroll(broker, BrokerRuntimeKindV1::Docker, "docker")?;
        let target_id = Uuid::new_v4();
        let value = command(target_id, 2, 1, broker)?;
        let file = native.file("target.json", &value)?;

        assert!(
            args(&native.installation, &file, false).is_err(),
            "the stopped-control attestation is mandatory"
        );
        assert_eq!(native.catalogue(target_id)?, None);

        let receipt = provision(args(&native.installation, &file, true)?)?;
        assert!(!receipt.replayed);
        let (revision, record) = native.catalogue(target_id)?.context("target absent")?;
        assert_eq!(revision, 1);
        assert_eq!(record, value["target"]);
        assert_eq!(record["version"], 2);
        assert!(record["execution"]["template"].is_object());
        assert_eq!(native.head()?.0, receipt.audit_seq);

        // Exact replay returns the same receipt without a catalogue or audit change.
        let head = native.head()?;
        let replay = provision(args(&native.installation, &file, true)?)?;
        assert!(replay.replayed);
        assert_eq!(
            (replay.audit_seq, &replay.audit_hash),
            (receipt.audit_seq, &receipt.audit_hash)
        );
        assert_eq!(native.head()?, head);
        assert_eq!(native.catalogue(target_id)?.map(|(r, _)| r), Some(1));

        // Divergent content under the same operation is a conflict.
        let mut divergent = value.clone();
        divergent["target"]["execution"]["template"]["timeout_seconds"] = json!(61);
        let path = native.file("divergent.json", &divergent)?;
        let error = provision(args(&native.installation, &path, true)?)
            .err()
            .context("a divergent replay was accepted")?;
        assert_eq!(identity_failure(&error), Some(IdentityFailureV1::Conflict));
        assert_eq!(native.head()?, head);
        assert_eq!(
            native.catalogue(target_id)?.map(|(_, r)| r),
            Some(value["target"].clone())
        );
        Ok(())
    }

    #[test]
    fn catalogue_only_and_invalid_targets_are_refused_before_publication() -> Result<()> {
        let native = native_installation()?;
        let docker = Uuid::new_v4();
        native.enroll(docker, BrokerRuntimeKindV1::Docker, "docker")?;

        // Invalid content: a catalogue-only record, an open network.
        let error = native.refused(
            "catalogue-only.json",
            &command(Uuid::new_v4(), 1, 1, docker)?,
        )?;
        assert_eq!(
            identity_failure(&error),
            Some(IdentityFailureV1::InvalidRequest)
        );
        let mut bridge = command(Uuid::new_v4(), 2, 1, docker)?;
        bridge["target"]["execution"]["template"]["network"] = json!("bridge");
        let error = native.refused("bridge.json", &bridge)?;
        assert_eq!(
            identity_failure(&error),
            Some(IdentityFailureV1::InvalidRequest)
        );

        // A broker without a current grant in this tenant, or whose grant
        // declares no authority of the template runtime.
        let error = native.refused(
            "unenrolled.json",
            &command(Uuid::new_v4(), 2, 1, Uuid::new_v4())?,
        )?;
        assert_eq!(
            identity_failure(&error),
            Some(IdentityFailureV1::PermissionDenied)
        );
        let mut podman = command(Uuid::new_v4(), 2, 1, docker)?;
        podman["target"]["execution"]["template"]["runtime_kind"] = json!("podman");
        let error = native.refused("podman.json", &podman)?;
        assert_eq!(
            identity_failure(&error),
            Some(IdentityFailureV1::PermissionDenied)
        );
        // A Kubernetes template is not even a valid native command.
        let mut kubernetes = command(Uuid::new_v4(), 2, 1, docker)?;
        kubernetes["target"]["execution"]["template"]["runtime_kind"] = json!("kubernetes");
        let error = native.refused("kubernetes.json", &kubernetes)?;
        assert_eq!(identity_failure(&error), None);
        assert!(format!("{error}").contains("invalid native session target file"));

        // Another tenant is refused by the owned registry selection.
        let mut other = command(Uuid::new_v4(), 2, 1, docker)?;
        other["target"]["tenant_id"] = json!("another-tenant");
        let error = native.refused("other-tenant.json", &other)?;
        assert_eq!(identity_failure(&error), None);
        assert!(format!("{error}").contains("the target tenant is absent from the owned registry"));
        Ok(())
    }

    /// Review L4 (29 November 2026): provisioning requires the designated
    /// broker's current grant, so a revoked grant and an expired one are
    /// refused like an unenrolled broker, with nothing published.
    #[test]
    fn a_revoked_or_expired_broker_grant_admits_no_provisioning() -> Result<()> {
        let native = native_installation()?;
        let revoked = Uuid::new_v4();
        native.enroll(revoked, BrokerRuntimeKindV1::Docker, "revoked")?;
        native.revoke_grant(revoked, "revoked-grant")?;
        let expired = Uuid::new_v4();
        let deadline = chrono::Utc::now() + chrono::Duration::seconds(2);
        native.enroll_until(expired, BrokerRuntimeKindV1::Docker, "expired", deadline)?;
        if let Ok(remaining) =
            (deadline - chrono::Utc::now() + chrono::Duration::milliseconds(200)).to_std()
        {
            std::thread::sleep(remaining);
        }
        for (broker, name) in [(revoked, "revoked.json"), (expired, "expired.json")] {
            let error = native.refused(name, &command(Uuid::new_v4(), 2, 1, broker)?)?;
            assert_eq!(
                identity_failure(&error),
                Some(IdentityFailureV1::PermissionDenied),
                "{name}"
            );
        }
        Ok(())
    }
}
