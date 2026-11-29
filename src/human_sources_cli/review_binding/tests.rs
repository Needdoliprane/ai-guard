use super::*;
use crate::human_sources_cli::{HumanSourcesArgs, HumanSourcesCommand, fresh};
use agentsandbox::{
    audit::{AuditCapacityPolicyV1, Store},
    control_fs::PrivateFile,
    human_authority::HumanAuthorityClosureV1,
    human_authority::{HumanConfigurationFileKindV1, startup::observe_human_storage_binding},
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

fn new_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

// Compose an actual second native Store in this test's installation. The
// registry, envelope and manifest are newly written fixture files; the first
// tenant's database, tokens and runner identities are kept intact.
fn include_peer(installation: &mut FreshOwnedSqliteInstallation, root: &Path) -> Result<PathBuf> {
    const PEER: &str = "peer-tenant";
    let mut closure = HumanAuthorityClosureV1::from_bytes(&fs::read(&installation.manifest)?)?;
    let database = root.join("peer.sqlite");
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
    let peer = Store::create_fresh_owned_tenant(
        &database,
        PEER,
        closure.installation_id,
        Redactor::new(Vec::new()),
        max_events,
        AuditCapacityPolicyV1::resolved(max_events),
    )?;
    let mut registry: Value = serde_json::from_slice(&fs::read(&installation.registry)?)?;
    let mut envelope: Value = serde_json::from_slice(&fs::read(&installation.envelope)?)?;
    let mut entry = json!({"tenant_id": PEER, "data":database});
    for (role, field) in [
        ("runner", "runner_token_file"),
        ("viewer", "viewer_token_file"),
    ] {
        let token = Uuid::new_v4().simple().to_string();
        let path = root.join(format!("peer-{role}.token"));
        new_private(&path, token.as_bytes())?;
        entry[field] = json!(path);
        envelope["entries"].as_array_mut().context("technical fixture entries absent")?.push(
            json!({"tenant_id":PEER, "role":role, "credential_id":Uuid::new_v4(), "generation":1, "token":token}));
    }
    registry["tenants"]
        .as_array_mut()
        .context("fixture tenant registry absent")?
        .push(entry);
    installation.registry = root.join("union-tenants.json");
    installation.envelope = root.join("union-envelope.json");
    installation.manifest = root.join("union-manifest.json");
    installation.control_revision += 1;
    new_private(&installation.registry, &serde_json::to_vec(&registry)?)?;
    let digest = crate::gateway_config::human_sources::native_public_digest(
        &PrivateFile::open(&installation.registry, 1_048_576)?,
        installation.control_revision,
    )?;
    closure.sources.push(peer);
    closure.sources.sort_by_key(|source| source.source_id);
    closure.closure_revision += 1;
    envelope["closure_revision"] = json!(closure.closure_revision);
    envelope["control_config_public_digest"] = json!(digest);
    new_private(&installation.envelope, &serde_json::to_vec(&envelope)?)?;
    closure.configuration.control_config_revision = installation.control_revision;
    closure.configuration.public_config_digest = digest;
    for file in &mut closure.configuration.files {
        file.storage_binding = observe_human_storage_binding(match file.kind {
            HumanConfigurationFileKindV1::ControlConfiguration => &installation.registry,
            HumanConfigurationFileKindV1::TechnicalCredentials => &installation.envelope,
            _ => anyhow::bail!("unexpected configuration in the native fixture"),
        })?;
    }
    closure.closure_digest = closure.compute_digest()?;
    new_private(&installation.manifest, &serde_json::to_vec(&closure)?)?;
    Ok(database)
}

fn head(database: &Path) -> Result<(i64, String)> {
    let db = Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    Ok(db.query_row(
        "SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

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
    let mut installation = crate::gateway_config::human_sources::initialize_native_owned_sqlite(
        &native,
        TENANT,
        // An explicit metadata-only operator: the unqualified recipient below.
        Some(InitialOwnedOperator {
            capabilities: [agentsandbox::identity::HumanCapabilityV1::ReadMetadata].into(),
            ..InitialOwnedOperator::administrator("Metadata operator", ORG)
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
    let peer = include_peer(&mut installation, root.path())?;
    let peer_before = (state(&peer)?, head(&peer)?);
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
    let initial_head = head(&database)?;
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
        assert_eq!(state(&database)?, initial);
        assert_eq!(head(&database)?, initial_head);
    }
    fs::write(&instruction, serde_json::to_vec(&request)?)?;
    let receipt = apply(&installation, &instruction)?;
    let committed = state(&database)?;
    assert_eq!(committed, (initial.0 + 1, 1, initial.2));
    let committed_head = head(&database)?;
    assert_eq!(apply(&installation, &instruction)?, receipt);
    assert_eq!(state(&database)?, committed);
    assert_eq!(head(&database)?, committed_head);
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
    assert_eq!(state(&database)?, committed);
    assert_eq!(head(&database)?, committed_head);
    assert_eq!((state(&peer)?, head(&peer)?), peer_before);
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
