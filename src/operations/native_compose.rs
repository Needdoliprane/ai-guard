//! Binding between the operator's private Compose configuration and its native local Store.
use super::fresh_owned_sqlite::{ComposeCredentials, InitialOwnedOperator, initialize_native};
use crate::{
    control_fs::{Directory, PrivateFile},
    human_authority::{
        HumanAuthorityClosureV1, HumanSourceDescriptorV1, HumanSourceKindV1,
        MAX_HUMAN_MANIFEST_BYTES,
        migration::operator::{decode_closed, parse_private_token_file},
        startup::observe_human_storage_binding,
    },
    tenancy::LOCAL_TENANT,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use uuid::Uuid;

mod host;
pub(super) use host::LocalInstallation;

const MAX_PLAN: usize = 4096;
const MAX_BINDING: usize = 8192;
// The image keeps this directory private even when the runtime mounts its own /run/secrets.
const PROJECTION_DIRECTORY: &str = "/app/native-projections";
const INPUT: &str = "native-request";
const BINDING: &str = "native-binding";
const OPERATOR: &str = "native-operator";
const INSTALLATION: &str = "installation";
pub(super) const SOURCE_RECEIPT: &str = "compose-source.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationPlan {
    version: u32,
    project: String,
    installation_id: Uuid,
    operator_name: String,
    organization: String,
    runner_digest: String,
    viewer_digest: String,
}

impl InstallationPlan {
    fn validate(&self) -> Result<()> {
        super::parse_stack_name(&self.project).map_err(anyhow::Error::msg)?;
        self.operator()?;
        ensure!(
            self.version == 1
                && !self.installation_id.is_nil()
                && self.runner_digest != self.viewer_digest
                && [&self.runner_digest, &self.viewer_digest]
                    .iter()
                    .all(|digest| digest.len() == 64
                        && digest
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
            "invalid local installation request"
        );
        Ok(())
    }

    fn operator(&self) -> Result<InitialOwnedOperator<'_>> {
        InitialOwnedOperator::for_compose(&self.operator_name, &self.organization)
    }

    fn check_keys(&self, runner: &str, viewer: &str) -> Result<()> {
        ensure!(
            self.runner_digest == digest(runner) && self.viewer_digest == digest(viewer),
            "technical credentials differ from this installation's retained configuration"
        );
        Ok(())
    }

    fn check_source(&self, source: &HumanSourceDescriptorV1) -> Result<()> {
        ensure!(
            source.installation_id == self.installation_id
                && source.kind == HumanSourceKindV1::TenantStore
                && source.tenant_id.as_deref() == Some(LOCAL_TENANT)
                && source.required_format == 15,
            "native source differs from the selected installation or tenant"
        );
        Ok(())
    }
}

fn digest(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BootstrapAction {
    Create,
    Recover,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapRequest {
    action: BootstrapAction,
    plan: InstallationPlan,
}

// Compose file secrets are host-owned read-only projections. Their host UID may
// differ across user namespaces. Trust the private mount directory and snapshot
// the bounded regular file. Authoritative files in /data still require 0600.
fn projected(directory: &Directory, name: &str, max: usize) -> Result<Vec<u8>> {
    directory.revalidate()?;
    let path = directory.path().join(name);
    let open = || {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
    };
    let mut file = open()?;
    let facts = file.metadata()?;
    ensure!(
        facts.is_file()
            && facts.nlink() == 1
            && facts.mode() & 0o7777 == 0o444
            && facts.len() <= max as u64,
        "invalid Compose input projection"
    );
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    let identity = |m: &std::fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.nlink(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    ensure!(
        bytes.len() as u64 == facts.len()
            && identity(&facts) == identity(&file.metadata()?)
            && identity(&facts) == identity(&open()?.metadata()?),
        "Compose input projection changed"
    );
    directory.revalidate()?;
    Ok(bytes)
}

/// Only the offline, profile-scoped Compose service calls this operation.
/// Recovery observes a complete publication; it cannot enter the constructor.
pub fn prepare_local_volume(
    resolve: impl FnOnce(&PrivateFile, u64) -> Result<String>,
) -> Result<HumanSourceDescriptorV1> {
    let volume = Directory::open_existing(Path::new("/data"))?;
    let projections = Directory::open_existing(Path::new(PROJECTION_DIRECTORY))?;
    let request: BootstrapRequest =
        decode_closed(&projected(&projections, INPUT, MAX_PLAN)?, MAX_PLAN, 16)?;
    let runner = parse_private_token_file(&projected(&projections, "runner", 514)?)?;
    let viewer = parse_private_token_file(&projected(&projections, "viewer", 514)?)?;
    let operator = parse_private_token_file(&projected(&projections, OPERATOR, 128)?)?;
    prepare_at(&volume, &request, runner, viewer, operator, resolve)
}

fn prepare_at(
    volume: &Directory,
    request: &BootstrapRequest,
    runner: String,
    viewer: String,
    operator: String,
    resolve: impl FnOnce(&PrivateFile, u64) -> Result<String>,
) -> Result<HumanSourceDescriptorV1> {
    let plan = &request.plan;
    plan.validate()?;
    plan.check_keys(&runner, &viewer)?;
    ensure!(
        crate::identity::local_credential_format(&operator)
            && operator != runner
            && operator != viewer,
        "invalid or reused initial operator credential"
    );
    let root = volume.path().join(INSTALLATION);
    let entries = volume.persistent_inventory(2)?;
    ensure!(
        !entries.incomplete,
        "local audit volume has unknown or incomplete entries"
    );
    match request.action {
        BootstrapAction::Create => {
            ensure!(
                entries.visited == 0,
                "local audit volume must be empty for creation; preserve its contents"
            );
            let max_events = crate::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
            initialize_native(
                &root,
                LOCAL_TENANT,
                max_events,
                Some(plan.operator()?),
                Some(ComposeCredentials {
                    installation_id: plan.installation_id,
                    runner,
                    viewer,
                    operator,
                }),
                resolve,
            )?;
        }
        BootstrapAction::Recover => {
            ensure!(
                entries.entries.len() == 1
                    && entries.entries[0].name == INSTALLATION
                    && entries.entries[0].directory,
                "no complete native installation to reopen"
            );
            for (path, expected) in [
                ("runner.token", &runner),
                ("viewer.token", &viewer),
                ("closure/initial-operator/credential", &operator),
            ] {
                let file = PrivateFile::open(&root.join(path), 514)?;
                ensure!(
                    parse_private_token_file(file.bytes())? == *expected,
                    "native installation credentials differ; preserve the volume"
                );
            }
        }
    }
    let manifest = PrivateFile::open(
        &root.join("closure/manifest.json"),
        MAX_HUMAN_MANIFEST_BYTES as u64,
    )?;
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
    let [source] = closure.sources.as_slice() else {
        anyhow::bail!("expected one native tenant");
    };
    plan.check_source(source)?;
    ensure!(
        source.storage_binding == observe_human_storage_binding(&root.join("events.sqlite"))?,
        "native audit volume's physical binding changed"
    );
    let receipt = PrivateFile::open(
        &root.join("closure").join(SOURCE_RECEIPT),
        MAX_BINDING as u64,
    )?;
    let recorded: HumanSourceDescriptorV1 = decode_closed(receipt.bytes(), MAX_BINDING, 32)?;
    ensure!(
        recorded == *source,
        "local native publication receipt differs from its manifest"
    );
    receipt.revalidate()?;
    manifest.revalidate()?;
    volume.revalidate()?;
    Ok(source.clone())
}

/// Validate the host's retained descriptor against the exact manifest used by
/// the ordinary owned opener, before SQLite or a listener is opened.
pub fn verify_expected_local_source(manifest: &PrivateFile) -> Result<()> {
    let projections = Directory::open_existing(Path::new(PROJECTION_DIRECTORY))?;
    let expected: HumanSourceDescriptorV1 = decode_closed(
        &projected(&projections, BINDING, MAX_BINDING)?,
        MAX_BINDING,
        32,
    )?;
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
    ensure!(
        expected.storage_binding.path() == Path::new("/data/installation/events.sqlite")
            && expected.kind == HumanSourceKindV1::TenantStore
            && expected.tenant_id.as_deref() == Some(LOCAL_TENANT)
            && expected.required_format == 15
            && closure.sources.as_slice() == std::slice::from_ref(&expected),
        "local volume differs from the operator's retained installation"
    );
    manifest.revalidate()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn empty_volume_requires_creation_and_only_its_complete_native_source_can_be_recovered()
    -> Result<()> {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let parent = Directory::open_existing(&temp.path().canonicalize()?)?;
        let volume = parent.exclusive_child("volume")?;
        let runner = "compose-test-runner-credential-000000000000";
        let viewer = "compose-test-viewer-credential-000000000000";
        let operator = crate::identity::generate_local_credential()?;
        let mut request = BootstrapRequest {
            action: BootstrapAction::Recover,
            plan: InstallationPlan {
                version: 1,
                project: "fixture".into(),
                installation_id: Uuid::new_v4(),
                operator_name: "Fixture Operator".into(),
                organization: "fixture".into(),
                runner_digest: digest(runner),
                viewer_digest: digest(viewer),
            },
        };
        let prepare = |volume: &Directory, request: &BootstrapRequest| {
            prepare_at(
                volume,
                request,
                runner.into(),
                viewer.into(),
                operator.clone(),
                |_, _| Ok("a".repeat(64)),
            )
        };
        assert!(prepare(&volume, &request).is_err());
        assert_eq!(volume.persistent_inventory(1)?.visited, 0);

        let occupied = parent.exclusive_child("occupied")?;
        occupied.persistent_create("audit.sqlite", b"retained bytes")?;
        request.action = BootstrapAction::Create;
        assert!(prepare(&occupied, &request).is_err());
        assert_eq!(occupied.persistent_inventory(2)?.visited, 1);
        assert_eq!(
            fs::read(occupied.path().join("audit.sqlite"))?,
            b"retained bytes"
        );

        let source = prepare(&volume, &request)?;
        assert!(prepare(&volume, &request).is_err());
        request.action = BootstrapAction::Recover;
        assert!(prepare(&volume, &request)? == source);
        request.plan.installation_id = Uuid::new_v4();
        assert!(prepare(&volume, &request).is_err());
        let partial = parent.exclusive_child("partial")?;
        partial.exclusive_child(INSTALLATION)?;
        assert!(prepare(&partial, &request).is_err());
        assert!(
            partial
                .open_existing_child(INSTALLATION)?
                .persistent_entries(1)?
                .is_empty()
        );
        Ok(())
    }
}
