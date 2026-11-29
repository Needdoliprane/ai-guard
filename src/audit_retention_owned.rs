//! The owned union of `audit-retention` and `audit-backup`, opened with the
//! same private loaders and owned startup as the gateway
//! (`load_owned_tenants`, `resolve_owned_sources`, then the native SQLite
//! owned startup). The owner locks are exclusive and taken without waiting: a
//! running gateway makes the command refuse at once (`owned_sources_busy`),
//! and a gateway started during a command refuses at its own startup, so a
//! long copy or archive never stalls a live gateway. Opening the union records
//! a startup incarnation in every source. Retention records carry no secret,
//! so no technical token feeds the redaction dictionary here, exactly as on
//! the historical `--data` path.
use crate::gateway_config::{human_sources::resolve_owned_sources, load_owned_tenants};
use agentsandbox::audit::retention::cli::Completed;
use agentsandbox::{
    audit::retention::cli::OwnedSourceArgs,
    human_authority::{HumanAuthorityFailure, startup::HumanOwnedStartupBundle},
    redaction::Redactor,
};
use anyhow::Result;
use std::io::Write;

/// Print the one JSON document of an offline audit command, then exit with
/// its status. A failed write to standard output exits with status 1.
pub(crate) fn print(completed: Completed) {
    let mut stdout = std::io::stdout().lock();
    let written = writeln!(stdout, "{}", completed.stdout).and_then(|()| stdout.flush());
    drop(stdout);
    if written.is_err() {
        std::process::exit(1);
    }
    if completed.exit_code != 0 {
        std::process::exit(completed.exit_code);
    }
}

pub(crate) fn open(owned: &OwnedSourceArgs, max_events: u64) -> Result<HumanOwnedStartupBundle> {
    let (Some(manifest), Some(envelope), Some(tenants_file), Some(revision)) = (
        owned.human_sources_manifest.as_deref(),
        owned.human_credentials_envelope.as_deref(),
        owned.tenants_file.as_deref(),
        owned.human_control_config_revision,
    ) else {
        anyhow::bail!("the owned source options are incomplete");
    };
    let tenants = load_owned_tenants(tenants_file)?;
    let opened = (|| -> Result<HumanOwnedStartupBundle> {
        let (request, _credentials) = resolve_owned_sources(
            manifest,
            envelope,
            tenants_file,
            owned.oidc_config.as_deref(),
            &tenants,
            max_events,
            revision,
            owned.human_oidc_mapping_revision,
            Redactor::new(vec![]),
        )?
        .into_startup_request()?;
        HumanOwnedStartupBundle::open_native_sqlite(request)
    })();
    // Keep only the typed contention; every other refusal stays the
    // gateway's path-free message.
    opened.map_err(|error| {
        let contended = Some(&HumanAuthorityFailure::OwnerContended);
        if error
            .chain()
            .any(|cause| cause.downcast_ref::<HumanAuthorityFailure>() == contended)
        {
            HumanAuthorityFailure::OwnerContended.into()
        } else {
            anyhow::anyhow!(
                "Owned human startup refused. Preserve sources, manifests and credentials. Verify native SQLite Store origins, Auth5 when configured, exact configuration, private files, explicit revisions and durable clocks."
            )
        }
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::open;
    use crate::{Cli, Command, gateway_config::human_sources::initialize_native_owned_sqlite};
    use agentsandbox::audit::retention::cli::{run, run_backup_with, run_with};
    use clap::Parser;
    use serde_json::Value;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    struct Installation {
        _temporary: tempfile::TempDir,
        root: PathBuf,
        database: PathBuf,
        owned: Vec<String>,
    }

    fn installation() -> Installation {
        let temporary = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let output = root.join("native");
        let installation = initialize_native_owned_sqlite(&output, "tenant-a", None).unwrap();
        let path = |path: &Path| path.display().to_string();
        Installation {
            _temporary: temporary,
            database: output.join("events.sqlite"),
            owned: vec![
                "--human-sources-manifest".into(),
                path(&installation.manifest),
                "--human-credentials-envelope".into(),
                path(&installation.envelope),
                "--tenants-file".into(),
                path(&installation.registry),
                "--human-control-config-revision".into(),
                installation.control_revision.to_string(),
            ],
            root,
        }
    }

    impl Installation {
        fn policy(&self) -> String {
            let path = self.root.join("retention-policy.json");
            if !path.exists() {
                fs::write(
                    &path,
                    br#"{"version":1,"min_age_seconds":86400,"keep_recent_events":1,"max_segment_events":100000,"classes":["ordinary","human_read"]}"#,
                )
                .unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            path.display().to_string()
        }

        fn args(&self, command: &str, tenant: &str, extra: &[&str]) -> Vec<String> {
            [
                "agentsandbox",
                "audit-retention",
                command,
                "--tenant-id",
                tenant,
            ]
            .into_iter()
            .map(String::from)
            .chain(self.owned.iter().cloned())
            .chain(extra.iter().map(|value| (*value).to_owned()))
            .collect()
        }

        fn head(&self) -> (i64, String) {
            let db = rusqlite::Connection::open_with_flags(
                &self.database,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .unwrap();
            db.query_row(
                "SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        }
    }

    fn parse(arguments: Vec<String>) -> agentsandbox::audit::retention::cli::AuditRetentionArgs {
        match Cli::try_parse_from(arguments).unwrap().command {
            Command::AuditRetention(args) => args,
            _ => panic!("expected audit-retention"),
        }
    }

    fn execute(arguments: Vec<String>) -> (i32, Value) {
        let completed = run_with(parse(arguments), &open);
        (
            completed.exit_code,
            serde_json::from_str(&completed.stdout).unwrap(),
        )
    }

    #[test]
    fn owned_retention_commands_reach_the_native_tenant_store() {
        let native = installation();
        let policy = native.policy();
        let confirm = "--confirm-control-stopped";
        let checkpoints = "--without-signed-checkpoints";

        // A fresh native history is younger than the policy floor.
        let (exit, planned) = execute(native.args(
            "plan",
            "tenant-a",
            &["--policy", &policy, checkpoints, confirm],
        ));
        assert_eq!(
            (exit, planned["code"].as_str()),
            (2, Some("nothing_to_reclaim")),
            "{planned}"
        );
        let archive = native.root.join("segment-1");
        let archive_arg = archive.display().to_string();
        let (exit, applied) = execute(native.args(
            "apply",
            "tenant-a",
            &[
                "--policy",
                &policy,
                "--through-seq",
                "3",
                "--expect-plan",
                &"0".repeat(64),
                "--archive-dir",
                &archive_arg,
                checkpoints,
                confirm,
            ],
        ));
        assert_eq!(
            (exit, applied["code"].as_str()),
            (2, Some("nothing_to_reclaim")),
            "{applied}"
        );
        assert!(!archive.exists(), "a refused apply creates no archive");

        // An export of the live chain verifies against the same Store.
        let export = native.root.join("export-1");
        let export_arg = export.display().to_string();
        let (exit, exported) = execute(native.args(
            "export",
            "tenant-a",
            &["--archive-dir", &export_arg, confirm],
        ));
        assert_eq!(exit, 0, "{exported}");
        assert_eq!(exported["archive"]["purpose"], "export");
        let (exit, verified) = execute(native.args(
            "verify",
            "tenant-a",
            &["--archive-dir", &export_arg, confirm],
        ));
        assert_eq!(exit, 0, "{verified}");
        assert_eq!(verified["verdict"], "verified");
        assert_eq!(verified["exports_verified"], 1);
        assert_eq!(verified["segments"], 0);
    }

    #[test]
    fn owned_retention_refusals_name_their_closed_code_without_effect() {
        let native = installation();
        let policy = native.policy();
        // Opening the union records a startup incarnation: attest the stop.
        let before = native.head();
        let (exit, refused) = execute(native.args(
            "plan",
            "tenant-a",
            &["--policy", &policy, "--without-signed-checkpoints"],
        ));
        assert_eq!(
            (exit, refused["code"].as_str()),
            (2, Some("control_stop_attestation_required")),
            "{refused}"
        );
        assert_eq!(native.head(), before);

        let backup = native.root.join("backup.sqlite");
        let backup_arg = backup.display().to_string();
        let (exit, refused) = execute(native.args(
            "install",
            "tenant-a",
            &["--backup", &backup_arg, "--confirm-control-stopped"],
        ));
        assert_eq!(
            (exit, refused["code"].as_str()),
            (2, Some("retention_native_store")),
            "{refused}"
        );
        assert!(!backup.exists());
        assert_eq!(native.head(), before);

        let (exit, refused) =
            execute(native.args("verify", "tenant-b", &["--confirm-control-stopped"]));
        assert_eq!(
            (exit, refused["code"].as_str()),
            (2, Some("owned_tenant_source_missing")),
            "{refused}"
        );

        // While another owner holds the sources, a command refuses at once.
        let held = open(
            &agentsandbox::audit::retention::cli::OwnedSourceArgs {
                human_sources_manifest: Some(native.owned[1].clone().into()),
                human_credentials_envelope: Some(native.owned[3].clone().into()),
                tenants_file: Some(native.owned[5].clone().into()),
                human_control_config_revision: Some(native.owned[7].parse().unwrap()),
                ..Default::default()
            },
            100_000,
        )
        .unwrap();
        let started = std::time::Instant::now();
        let (exit, refused) =
            execute(native.args("verify", "tenant-a", &["--confirm-control-stopped"]));
        assert_eq!(
            (exit, refused["code"].as_str()),
            (2, Some("owned_sources_busy")),
            "{refused}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        drop(held);

        // The historical path and the owned sources are exclusive.
        let mut both = native.args("verify", "tenant-a", &["--confirm-control-stopped"]);
        both.extend(["--data".into(), native.database.display().to_string()]);
        assert!(Cli::try_parse_from(both).is_err());

        // The library entry without an opener refuses owned options.
        let completed = run(parse(native.args(
            "verify",
            "tenant-a",
            &["--confirm-control-stopped"],
        )));
        assert_eq!(completed.exit_code, 1, "{}", completed.stdout);
    }

    fn backup(arguments: Vec<String>) -> (i32, Value) {
        let args = match Cli::try_parse_from(arguments).unwrap().command {
            Command::AuditBackup(args) => args,
            _ => panic!("expected audit-backup"),
        };
        let completed = run_backup_with(args, &open);
        (
            completed.exit_code,
            serde_json::from_str(&completed.stdout).unwrap(),
        )
    }

    #[test]
    fn owned_backup_is_created_then_verified_offline_through_the_binary_commands() {
        let native = installation();
        let directory = native.root.join("backup-1");
        let directory_arg = directory.display().to_string();
        let create = |extra: &[&str]| -> Vec<String> {
            [
                "agentsandbox",
                "audit-backup",
                "create",
                "--tenant-id",
                "tenant-a",
            ]
            .into_iter()
            .map(String::from)
            .chain(native.owned.iter().cloned())
            .chain(["--backup-dir".to_owned(), directory_arg.clone()])
            .chain(extra.iter().map(|value| (*value).to_owned()))
            .collect()
        };
        let verify = |tenant: &str| -> Vec<String> {
            [
                "agentsandbox",
                "audit-backup",
                "verify",
                "--tenant-id",
                tenant,
                "--backup-dir",
                &directory_arg,
            ]
            .into_iter()
            .map(String::from)
            .collect()
        };

        let before = native.head();
        let (exit, refused) = backup(create(&[]));
        assert_eq!(
            (exit, refused["code"].as_str()),
            (2, Some("control_stop_attestation_required")),
            "{refused}"
        );
        assert!(!directory.exists());
        assert_eq!(native.head(), before);

        let (exit, created) = backup(create(&["--confirm-control-stopped"]));
        assert_eq!(exit, 0, "{created}");
        let manifest = &created["manifest"];
        assert_eq!(manifest["tenant_id"], "tenant-a");
        assert_eq!(manifest["store_format"], 15);
        let (seq, hash) = native.head();
        assert_eq!(manifest["head_seq"], seq);
        assert_eq!(manifest["head_hash"], hash.as_str());

        let (exit, verified) = backup(verify("tenant-a"));
        assert_eq!(exit, 0, "{verified}");
        assert_eq!(verified["verdict"], "verified");
        let (exit, refused) = backup(verify("tenant-b"));
        assert_eq!(exit, 2, "{refused}");
        assert_eq!(refused["failure"]["code"], "backup_tenant_mismatch");

        // The same destination is never reused.
        let (exit, refused) = backup(create(&["--confirm-control-stopped"]));
        assert_eq!(
            (exit, refused["code"].as_str()),
            (2, Some("backup_destination_not_new")),
            "{refused}"
        );
        // Owned sources are mandatory for create.
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "audit-backup",
                "create",
                "--tenant-id",
                "tenant-a",
                "--backup-dir",
                &directory_arg,
                "--confirm-control-stopped",
            ])
            .is_err()
        );
    }
}
