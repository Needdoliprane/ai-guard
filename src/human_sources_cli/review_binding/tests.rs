use super::*;
use crate::human_sources_cli::{HumanSourcesArgs, HumanSourcesCommand, fresh};
use agentsandbox::{
    human_authority::HumanAuthorityClosureV1,
    operations::{FreshOwnedSqliteInstallation, InitialOwnedOperator},
};
use clap::Parser;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs,
    fs::OpenOptions,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};
use uuid::Uuid;

const TENANT: &str = "review-tenant";
const ORG: &str = "local-org";

fn command(
    installation: &FreshOwnedSqliteInstallation,
    action: &str,
    extra: &[&str],
    option: &str,
    path: &Path,
) -> Result<HumanSourcesCommand> {
    let mut words = [
        "agentsandbox",
        "human-sources",
        action,
        "--tenant-id",
        TENANT,
        "--confirm-control-stopped",
        "--human-control-config-revision",
    ]
    .map(OsString::from)
    .to_vec();
    words.push(installation.control_revision.to_string().into());
    for (flag, value) in [
        ("--human-sources-manifest", installation.manifest.as_path()),
        (
            "--human-credentials-envelope",
            installation.envelope.as_path(),
        ),
        ("--tenants-file", installation.registry.as_path()),
        (option, path),
    ] {
        words.push(flag.into());
        words.push(value.as_os_str().to_owned());
    }
    words.extend(extra.iter().map(|word| OsString::from(*word)));
    let crate::Command::HumanSources(HumanSourcesArgs { command }) =
        crate::Cli::try_parse_from(words)?.command
    else {
        anyhow::bail!("expected human sources CLI");
    };
    Ok(command)
}

fn reader(
    installation: &FreshOwnedSqliteInstallation,
    destination: &Path,
    name: &str,
) -> Result<Value> {
    let HumanSourcesCommand::ProvisionLocalReader(args) = command(
        installation,
        "provision-local-reader",
        &[
            "--name",
            name,
            "--organization",
            ORG,
            "--grant-read-content",
        ],
        "--output-dir",
        destination,
    )?
    else {
        anyhow::bail!("expected reader CLI");
    };
    fresh::provision_local_reader(args)?;
    let receipt: Value =
        serde_json::from_slice(&fs::read(destination.join("completed/receipt.json"))?)?;
    Ok(receipt["principal"].clone())
}

fn apply(installation: &FreshOwnedSqliteInstallation, file: &Path) -> Result<String> {
    let HumanSourcesCommand::ProvisionReviewBinding(args) = command(
        installation,
        "provision-review-binding",
        &[],
        "--instruction-file",
        file,
    )?
    else {
        anyhow::bail!("expected binding CLI");
    };
    provision(args)
}

fn state(database: &Path) -> Result<(i64, i64, i64)> {
    let db = Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    Ok(db.query_row(
        "SELECT incarnation_revision, (SELECT count(*) FROM runner_review_bindings),
        (SELECT count(*) FROM identity_operations) FROM review_authority_meta WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?)
}

#[test]
fn native_first_review_binding_checks_the_named_recipients_and_replays_the_recorded_receipt()
-> Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let native = root.path().join("installation");
    let installation = crate::gateway_config::human_sources::initialize_native_owned_sqlite(
        &native,
        TENANT,
        Some(InitialOwnedOperator {
            name: "Metadata operator",
            organization: ORG,
        }),
    )?;
    let owner = reader(&installation, &root.path().join("owner"), "Review owner")?;
    let recipient = reader(
        &installation,
        &root.path().join("recipient"),
        "Review recipient",
    )?;
    let first: Value = serde_json::from_slice(&fs::read(
        native.join("closure/initial-operator/provision.json"),
    )?)?;
    let closure = HumanAuthorityClosureV1::from_bytes(&fs::read(&installation.manifest)?)?;
    let source = closure
        .sources
        .iter()
        .find(|s| s.tenant_id.as_deref() == Some(TENANT))
        .context("native Store absent")?;
    let database = native.join("events.sqlite");
    let instruction = root.path().join("review.json");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&instruction)?;
    let request = json!({
        "version":1, "operation_id":Uuid::new_v4(), "instruction_id":Uuid::new_v4(),
        "installation_id":closure.installation_id,"closure_digest":closure.closure_digest,"authority_source_id":source.source_id,
        "binding_id":Uuid::new_v4(),"broker_id":Uuid::new_v4(),"broker_profile_id":"local",
        "source_id":"workspace","source_policy_digest":"1".repeat(64),
        "routing_policy_id":Uuid::new_v4(),"routing_policy_revision":1,"routing_policy_digest":"2".repeat(64),
        "policy":{"version":1,"policy_id":Uuid::new_v4(),"revision":1,"active":true,"tenant_id":TENANT,
            "control_namespace_uuid":source.durable_namespace_id,"organization_scope":ORG,"project_id":"project",
            "owner":owner,"owner_permissions":["content"],"shares":[{"principal":recipient,"permissions":["content"]}]}
    });
    let initial = state(&database)?;
    fs::write(&instruction, serde_json::to_vec(&request)?)?;
    fs::set_permissions(&instruction, fs::Permissions::from_mode(0o644))?;
    ensure!(apply(&installation, &instruction).is_err());
    assert_eq!(state(&database)?, initial);
    fs::set_permissions(&instruction, fs::Permissions::from_mode(0o600))?;
    let mut wrong = request.clone();
    wrong["authority_source_id"] = json!(Uuid::new_v4());
    fs::write(&instruction, serde_json::to_vec(&wrong)?)?;
    ensure!(apply(&installation, &instruction).is_err());
    assert_eq!(state(&database)?, initial);
    let mut wrong = request.clone();
    wrong["credential_id"] = json!(Uuid::new_v4());
    fs::write(&instruction, serde_json::to_vec(&wrong)?)?;
    ensure!(apply(&installation, &instruction).is_err());
    assert_eq!(state(&database)?, initial);
    let mut unqualified = request.clone();
    unqualified["policy"]["shares"][0]["principal"] =
        first["mutations"][0]["change"]["account"]["principal"].clone();
    let mut no_approval = request.clone();
    no_approval["policy"]["owner_permissions"] = json!(["content", "approve_launch"]);
    for denied in [unqualified, no_approval] {
        fs::write(&instruction, serde_json::to_vec(&denied)?)?;
        ensure!(apply(&installation, &instruction).is_err());
        let (_, rows, identities) = state(&database)?;
        assert_eq!((rows, identities), (0, initial.2));
    }
    fs::write(&instruction, serde_json::to_vec(&request)?)?;
    let receipt = apply(&installation, &instruction)?;
    assert_eq!(apply(&installation, &instruction)?, receipt);
    let mut divergent = request.clone();
    divergent["instruction_id"] = json!(Uuid::new_v4());
    fs::write(&instruction, serde_json::to_vec(&divergent)?)?;
    ensure!(apply(&installation, &instruction).is_err());
    let mut second = request.clone();
    second["operation_id"] = json!(Uuid::new_v4());
    second["binding_id"] = json!(Uuid::new_v4());
    second["policy"]["policy_id"] = json!(Uuid::new_v4());
    fs::write(&instruction, serde_json::to_vec(&second)?)?;
    ensure!(apply(&installation, &instruction).is_err());
    let (_, rows, identities) = state(&database)?;
    assert_eq!((rows, identities), (1, initial.2));
    let receipt: Value = serde_json::from_str(&receipt)?;
    let db = Connection::open_with_flags(
        &database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let (seq, hash, payload, count): (i64, String, String, i64) = db.query_row(
        "SELECT e.seq,e.hash,e.payload,(SELECT count(*) FROM events WHERE kind GLOB 'control.review_binding.*')
         FROM runner_review_bindings b JOIN events e ON e.seq=b.last_event_seq WHERE b.binding_id=?1",
        [request["binding_id"].as_str().context("binding UUID missing")?], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
    let event: Value = serde_json::from_str(&payload)?;
    let snapshot = &event["data"]["snapshot"];
    let envelope: Value = serde_json::from_slice(&fs::read(&installation.envelope)?)?;
    let runner = envelope["entries"]
        .as_array()
        .context("fixture envelope entries missing")?
        .iter()
        .find(|e| e["role"] == "runner" && e["tenant_id"] == TENANT)
        .context("fixture runner missing")?;
    ensure!(
        count == 1
            && event["kind"] == "control.review_binding.provisioned"
            && receipt.as_object().is_some_and(|fields| fields.len() == 7)
            && receipt["version"] == 1
            && receipt["audit_seq"] == seq
            && receipt["audit_hash"] == hash
            && receipt["operation_id"] == request["operation_id"]
            && receipt["binding_id"] == request["binding_id"]
            && receipt["input_hash"] == event["data"]["input_hash"]
            && receipt["binding_revision"] == 1
            && event["data"]["change"]["command"]["operator_delegation_id"]
                == request["instruction_id"]
            && snapshot["policy"] == request["policy"]
            && snapshot["binding"]["credential_id"] == runner["credential_id"]
            && snapshot["binding"]["credential_generation"] == runner["generation"]
    );
    Ok(())
}
