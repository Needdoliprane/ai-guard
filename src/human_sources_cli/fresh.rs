use super::broker_identity::{ExplicitOwnedSourcesArgs, technical_tokens};
use crate::gateway_config::human_sources::{load_owned_tenants, resolve_owned_sources};
use agentsandbox::{operations::InitialOwnedOperator, redaction::Redactor};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde_json::json;
use std::{io::Write, path::PathBuf};

#[derive(Args)]
pub(crate) struct InitializeNativeArgs {
    /// Absolute, absent destination in an existing private directory.
    #[arg(long)]
    output_dir: PathBuf,
    #[arg(long)]
    tenant_id: String,
    /// Explicit nominative operator provisioned as the initial tenant's
    /// administrator, attributed to the declared installer of this installation.
    #[arg(long, requires = "initial_operator_organization")]
    initial_operator_name: Option<String>,
    #[arg(long, requires = "initial_operator_name")]
    initial_operator_organization: Option<String>,
    /// The exact, explicit set of the initial operator's membership, comma
    /// separated. Without it, the default tenant administrator set applies. It
    /// may add export, approve-launch and approve-egress: on native formats only
    /// a holder can delegate an approval, so this is their bootstrap.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        requires = "initial_operator_name"
    )]
    initial_operator_capabilities: Vec<agentsandbox::identity_cli::Capability>,
}

pub(super) fn run(args: InitializeNativeArgs) -> Result<()> {
    let initial_operator = match (
        args.initial_operator_name.as_deref(),
        args.initial_operator_organization.as_deref(),
    ) {
        (Some(name), Some(organization)) => {
            let mut operator = InitialOwnedOperator::administrator(name, organization);
            if !args.initial_operator_capabilities.is_empty() {
                operator.capabilities = args
                    .initial_operator_capabilities
                    .iter()
                    .copied()
                    .map(Into::into)
                    .collect();
            }
            Some(operator)
        }
        (None, None) => None,
        _ => bail!("initial operator name and organization must be specified together"),
    };
    let installation = crate::gateway_config::human_sources::initialize_native_owned_sqlite(
        &args.output_dir,
        &args.tenant_id,
        initial_operator,
    )?;
    let mut report = json!({
        "version": 1,
        "state": "initialized",
        "tenant_id": args.tenant_id,
        "tenants_file": installation.registry,
        "human_sources_manifest": installation.manifest,
        "human_credentials_envelope": installation.envelope,
        "human_control_config_revision": installation.control_revision,
    });
    if let Some(operator) = installation.initial_operator {
        report["initial_operator"] = json!({
            "credential_file": operator.credential_file,
            "receipt_file": operator.receipt_file,
            "capabilities": operator.capabilities,
        });
    }
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

#[derive(Args)]
pub(crate) struct ProvisionLocalReaderArgs {
    #[command(flatten)]
    sources: ExplicitOwnedSourcesArgs,
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    name: String,
    #[arg(long)]
    organization: String,
    /// Grant read-content in the named tenant and organization. Existing resource grants apply.
    #[arg(long, required = true)]
    grant_read_content: bool,
    /// Confirm that all controls using the private installation have been stopped.
    #[arg(long, required = true)]
    confirm_control_stopped: bool,
    /// New destination under a private parent, or the exact preparation on resume.
    #[arg(long)]
    output_dir: PathBuf,
    /// Replay the previously prepared account, credential and membership.
    #[arg(long)]
    resume: bool,
}

pub(super) fn provision_local_reader(args: ProvisionLocalReaderArgs) -> Result<()> {
    ensure!(
        args.confirm_control_stopped && args.grant_read_content,
        "confirm the stopped control and explicitly grant read-content"
    );
    let sources = &args.sources;
    let registry = sources
        .tenants_file
        .as_deref()
        .context("select the owned tenant registry")?;
    let tenants = load_owned_tenants(registry)?;
    ensure!(
        tenants
            .iter()
            .any(|tenant| tenant.tenant_id == args.tenant_id),
        "the selected tenant is absent from the owned registry"
    );
    let resolved = resolve_owned_sources(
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
        sources
            .max_events
            .unwrap_or(super::broker_identity::DEFAULT_MAX_EVENTS),
        sources
            .human_control_config_revision
            .context("select the control configuration revision")?,
        sources.human_oidc_mapping_revision,
        Redactor::new(technical_tokens(&tenants)),
    )?;
    resolved.validate_for_maintenance(&tenants)?;
    let (request, _credentials) = resolved.into_startup_request()?;
    let receipt = agentsandbox::identity_cli::provision_native_local_reader(
        request,
        &args.tenant_id,
        &args.organization,
        &args.name,
        &args.output_dir,
        args.resume,
    )?;
    writeln!(
        std::io::stdout().lock(), "{}",
        serde_json::to_string(&json!({
            "version": 1, "state": "enrollment_recorded", "tenant_id": args.tenant_id,
            "credential_file": args.output_dir.join("credential"),
            "plan_file": args.output_dir.join("plan.json"), "receipt_file": receipt,
        }))?
    ).context("reader enrollment recorded. Use --resume with the exact preparation to recover its receipt")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentsandbox::{
        identity::{
            HumanCapabilityV1, IdentityChangeV1, IdentityReceiptV1, LocalHumanProvisionV1,
            MembershipV1,
        },
        operations::FreshOwnedSqliteInstallation,
    };
    use clap::Parser;
    use rusqlite::{Connection, OpenFlags};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
    };

    const TENANT: &str = "reader-tenant";
    const ORGANIZATION: &str = "local-org";

    fn native_installation() -> Result<(tempfile::TempDir, FreshOwnedSqliteInstallation)> {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let installation = crate::gateway_config::human_sources::initialize_native_owned_sqlite(
            &root.path().join("installation"),
            TENANT,
            Some(InitialOwnedOperator::administrator(
                "Initial operator",
                ORGANIZATION,
            )),
        )?;
        Ok((root, installation))
    }

    fn native_state(database: &Path) -> Result<(i64, i64, i64)> {
        let db = Connection::open_with_flags(
            database,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Ok(db.query_row(
            "SELECT incarnation_revision, (SELECT count(*) FROM identity_operations),
                    (SELECT max(seq) FROM events) FROM review_authority_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    }

    fn select(
        installation: &FreshOwnedSqliteInstallation,
        output: &Path,
        resume: bool,
    ) -> Result<ProvisionLocalReaderArgs> {
        let mut words = [
            "agentsandbox",
            "human-sources",
            "provision-local-reader",
            "--tenant-id",
            TENANT,
            "--organization",
            ORGANIZATION,
            "--name",
            "Content reader",
            "--grant-read-content",
            "--confirm-control-stopped",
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
            ("--output-dir", output),
        ] {
            words.push(option.into());
            words.push(path.as_os_str().to_owned());
        }
        if resume {
            words.push("--resume".into());
        }
        match crate::Cli::try_parse_from(words)?.command {
            crate::Command::HumanSources(super::super::HumanSourcesArgs {
                command: super::super::HumanSourcesCommand::ProvisionLocalReader(args),
            }) => Ok(args),
            _ => bail!("CLI did not select the native reader command"),
        }
    }

    fn check_enrollment(
        database: &Path,
        output: &Path,
        first: &LocalHumanProvisionV1,
    ) -> Result<()> {
        let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let plan: serde_json::Value = serde_json::from_slice(&fs::read(output.join("plan.json"))?)?;
        let added: LocalHumanProvisionV1 = serde_json::from_value(plan["provision"].clone())?;
        let completed: serde_json::Value =
            serde_json::from_slice(&fs::read(output.join("completed/receipt.json"))?)?;
        ensure!(completed["scope"] == plan["scope"] && plan["scope"]["tenant_id"] == TENANT);
        let IdentityChangeV1::Credential { binding, .. } = &added.mutations[1].change else {
            bail!("missing local reader credential");
        };
        let (credential_digest, owner_key): (String, String) = db.query_row(
            "SELECT digest,principal_key FROM identity_credentials WHERE credential_id=?1",
            [&binding.credential_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        ensure!(
            credential_digest == hex::encode(Sha256::digest(fs::read(output.join("credential"))?))
                && owner_key == binding.principal.key()?
                && completed["principal"] == serde_json::to_value(&binding.principal)?
        );
        let receipts: Vec<IdentityReceiptV1> =
            serde_json::from_value(completed["receipts"].clone())?;
        ensure!(receipts.len() == 3);
        let count: i64 = db.query_row("SELECT COUNT(*) FROM identity_operations", [], |row| {
            row.get(0)
        })?;
        ensure!(
            count == 6,
            "enrollment or replay changed the number of identity operations"
        );
        for (receipt, mutation) in receipts.iter().zip(&added.mutations) {
            let (input_hash, seq, audit_hash): (String, i64, String) = db.query_row(
                "SELECT o.input_hash,e.seq,e.hash FROM identity_operations o JOIN events e ON e.seq=o.event_seq WHERE o.operation_id=?1",
                [&receipt.operation_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            ensure!(
                receipt.operation_id == mutation.operation_id
                    && receipt.input_hash == mutation.input_hash()?
                    && receipt.input_hash == input_hash
                    && receipt.audit_seq == seq
                    && receipt.audit_hash == audit_hash
            );
        }
        // The reader enrollment leaves the initial administrator unchanged.
        for (provision, capabilities) in [
            (
                first,
                BTreeSet::from(HumanCapabilityV1::DEFAULT_INITIAL_OPERATOR),
            ),
            (&added, BTreeSet::from([HumanCapabilityV1::ReadContent])),
        ] {
            let IdentityChangeV1::Membership { membership, .. } = &provision.mutations[2].change
            else {
                bail!("missing expected enrollment membership");
            };
            let payload: String = db.query_row(
                "SELECT payload_json FROM identity_memberships WHERE membership_id=?1",
                [&membership.membership_id],
                |row| row.get(0),
            )?;
            let stored: MembershipV1 = serde_json::from_str(&payload)?;
            ensure!(
                stored == *membership
                    && stored.active
                    && stored.tenant_id == TENANT
                    && stored.organization_scope == ORGANIZATION
                    && stored.capabilities == capabilities
            );
        }
        Ok(())
    }

    #[test]
    fn native_named_reader_reopens_with_exact_receipts_and_preserves_the_initial_operator()
    -> Result<()> {
        let (root, installation) = native_installation()?;
        let native = root.path().join("installation");
        let initial: LocalHumanProvisionV1 = serde_json::from_slice(&fs::read(
            native.join("closure/initial-operator/provision.json"),
        )?)?;
        let output = root.path().join("reader");
        let mut no_grant = select(&installation, &output, false)?;
        no_grant.grant_read_content = false;
        ensure!(provision_local_reader(no_grant).is_err() && !output.exists());
        let tenants = load_owned_tenants(&installation.registry)?;
        let active = crate::gateway_config::load_owned_sources(
            &installation.manifest,
            &installation.envelope,
            &installation.registry,
            None,
            &tenants,
            super::super::broker_identity::DEFAULT_MAX_EVENTS,
            installation.control_revision,
            None,
            Redactor::new(technical_tokens(&tenants)),
        )?;
        ensure!(
            provision_local_reader(select(&installation, &output, false)?).is_err()
                && !output.exists()
        );
        drop(active);
        provision_local_reader(select(&installation, &output, false)?)?;
        let database = native.join("events.sqlite");
        check_enrollment(&database, &output, &initial)?;
        let credential = output.join("credential");
        let facts = fs::symlink_metadata(&credential)?;
        ensure!(facts.is_file() && facts.mode() & 0o7777 == 0o600 && facts.nlink() == 1);
        let original_credential = Sha256::digest(fs::read(&credential)?);
        fs::rename(output.join("completed"), output.join("original-receipt"))?;
        let before_refusal = native_state(&database)?;
        let mut different = select(&installation, &output, true)?;
        different.organization = "another-org".into();
        ensure!(provision_local_reader(different).is_err() && !output.join("completed").exists());
        assert_eq!(native_state(&database)?, before_refusal);
        provision_local_reader(select(&installation, &output, true)?)?;
        ensure!(
            Sha256::digest(fs::read(&credential)?) == original_credential
                && fs::read(output.join("completed/receipt.json"))?
                    == fs::read(output.join("original-receipt/receipt.json"))?
        );
        let before_replay = native_state(&database)?;
        provision_local_reader(select(&installation, &output, true)?)?;
        assert_eq!(native_state(&database)?, before_replay);
        check_enrollment(&database, &output, &initial)
    }

    #[test]
    fn native_named_reader_refuses_collisions_and_unconfirmed_receipts_without_writing()
    -> Result<()> {
        use rusqlite::backup::{Backup, StepResult};

        let (root, installation) = native_installation()?;
        let database = root.path().join("installation/events.sqlite");
        let output = root.path().join("reader");
        let initial = native_state(&database)?;
        let mut prior = Connection::open_in_memory()?;
        {
            let source = Connection::open_with_flags(
                &database,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            assert_eq!(
                Backup::new(&source, &mut prior)?.step(-1)?,
                StepResult::Done
            );
        }
        provision_local_reader(select(&installation, &output, false)?)?;
        let enrolled = native_state(&database)?;
        assert_eq!(enrolled.1, initial.1 + 3);
        ensure!(provision_local_reader(select(&installation, &output, false)?).is_err());
        assert_eq!(native_state(&database)?, enrolled);

        let receipt = output.join("completed/receipt.json");
        let original = fs::read(&receipt)?;
        let published: serde_json::Value = serde_json::from_slice(&original)?;
        for (index, field, mismatch) in [
            (0, "authorization_revision", json!(0)),
            (1, "audit_hash", json!("0".repeat(64))),
            (2, "audit_seq", json!(0)),
        ] {
            let mut different = published.clone();
            different["receipts"][index][field] = mismatch;
            let bytes = serde_json::to_vec(&different)?;
            fs::write(&receipt, &bytes)?;
            let error = provision_local_reader(select(&installation, &output, true)?).unwrap_err();
            assert_eq!(
                error.to_string(),
                "published reader receipts differ from the native tenant history"
            );
            assert_eq!(fs::read(&receipt)?, bytes);
            assert_eq!(native_state(&database)?, enrolled);
        }
        fs::write(&receipt, &original)?;
        // Restore the fixture's earlier, valid native history into the same inode.
        // The private plan and real published receipts now point to absent operations.
        {
            let mut restored = Connection::open_with_flags(
                &database,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            assert_eq!(
                Backup::new(&prior, &mut restored)?.step(-1)?,
                StepResult::Done
            );
        }
        assert_eq!(native_state(&database)?, initial);
        let error = provision_local_reader(select(&installation, &output, true)?).unwrap_err();
        assert_eq!(
            error.to_string(),
            "published reader receipts differ from the native tenant history"
        );
        assert_eq!(fs::read(&receipt)?, original);
        assert_eq!(native_state(&database)?, initial);
        Ok(())
    }

    #[test]
    fn native_named_reader_rejects_protected_labels_before_preparation_and_on_resume() -> Result<()>
    {
        let (root, installation) = native_installation()?;
        let database = root.path().join("installation/events.sqlite");
        let output = root.path().join("reader");
        let initial = native_state(&database)?;
        let configured = load_owned_tenants(&installation.registry)?;
        let token = &configured[0].technical()?.runner_token;
        for is_name in [true, false] {
            let mut args = select(&installation, &output, false)?;
            if is_name {
                args.name = token.clone();
            } else {
                args.organization = token.clone();
            }
            let error = provision_local_reader(args).unwrap_err();
            assert_eq!(
                error.to_string(),
                "reader selection contains protected material"
            );
            ensure!(!output.exists());
            assert_eq!(native_state(&database)?, initial);
        }
        provision_local_reader(select(&installation, &output, false)?)?;
        let enrolled = native_state(&database)?;
        let plan_path = output.join("plan.json");
        let mut plan: serde_json::Value = serde_json::from_slice(&fs::read(&plan_path)?)?;
        plan["provision"]["mutations"][0]["change"]["account"]["display_name"] = json!(token);
        let bytes = serde_json::to_vec(&plan)?;
        fs::write(&plan_path, &bytes)?;
        let error = provision_local_reader(select(&installation, &output, true)?).unwrap_err();
        assert_eq!(
            error.to_string(),
            "reader preparation contains protected material"
        );
        ensure!(fs::read(&plan_path)? == bytes);
        assert_eq!(native_state(&database)?, enrolled);
        Ok(())
    }
}
