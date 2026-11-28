//! The host keeps the installation request, human bearer and the volume's
//! returned descriptor. Only the offline initializer receives the bearer.
use super::*;
use crate::control_fs::publication::PublicationFailure;

pub(in crate::operations) struct LocalInstallation {
    directory: Directory,
    plan_file: PrivateFile,
    credential: PrivateFile,
    projections: Directory,
    plan: InstallationPlan,
    expected: Option<HumanSourceDescriptorV1>,
    action: BootstrapAction,
}

impl LocalInstallation {
    pub(in crate::operations) fn open(
        config: &Directory,
        project: &str,
        create: Option<(&str, &str)>,
    ) -> Result<Self> {
        let secrets = config.open_existing_child("secrets")?;
        let runner = parse_private_token_file(secrets.read_private_file("runner", 514)?.bytes())?;
        let viewer = parse_private_token_file(secrets.read_private_file("viewer", 514)?.bytes())?;
        let directory = match config.persistent_child("native-local", false)? {
            Some(directory) => directory,
            None => {
                let (name, organization) = create.context(
                    "no native installation has been prepared for this configuration; use up --initialize-new --initial-operator-name NAME --initial-operator-organization ORGANIZATION on a new project and volume")?;
                let plan = InstallationPlan {
                    version: 1,
                    project: project.into(),
                    installation_id: Uuid::new_v4(),
                    operator_name: name.into(),
                    organization: organization.into(),
                    runner_digest: digest(&runner),
                    viewer_digest: digest(&viewer),
                };
                plan.validate()?;
                let stage = config.exclusive_child(&format!(".native-{}", plan.installation_id))?;
                stage
                    .persistent_create("request.json", &serde_json::to_vec(&plan)?)?
                    .persistent_sync()?;
                stage
                    .persistent_create(
                        "credential",
                        crate::identity::generate_local_credential()?.as_bytes(),
                    )?
                    .persistent_sync()?;
                stage.durable_bootstrap()?;
                match config.publish_child_exclusive(&stage, "native-local") {
                    Ok(()) => {}
                    Err(PublicationFailure::NotPublished) => anyhow::bail!(
                        "native configuration already exists or could not be published; preserve it"
                    ),
                    Err(PublicationFailure::DurabilityUnknown) => {
                        anyhow::bail!("native configuration durability is unknown; preserve it")
                    }
                }
                config.open_existing_child("native-local")?
            }
        };
        let plan_file = directory.read_private_file("request.json", MAX_PLAN as u64)?;
        ensure!(
            plan_file.persistent_try_lock()?,
            "this native installation is already being prepared or opened"
        );
        let plan: InstallationPlan = decode_closed(plan_file.bytes(), MAX_PLAN, 16)?;
        plan.validate()?;
        plan.check_keys(&runner, &viewer)?;
        ensure!(
            plan.project == project,
            "this private configuration belongs to another Compose project"
        );
        if let Some((name, organization)) = create {
            ensure!(
                plan.operator_name == name && plan.organization == organization,
                "the retained initial operator differs; preserve the existing configuration"
            );
        }
        let credential = directory.read_private_file("credential", 128)?;
        let operator = std::str::from_utf8(credential.bytes())?;
        ensure!(
            crate::identity::local_credential_format(operator)
                && operator != runner
                && operator != viewer,
            "invalid or reused retained local human credential"
        );
        let expected = directory
            .persistent_read("source.json", MAX_BINDING as u64, &[])?
            .map(|file| decode_closed(file.bytes(), MAX_BINDING, 32))
            .transpose()?;
        if let Some(source) = &expected {
            plan.check_source(source)?;
            ensure!(
                create.is_none(),
                "native installation already recorded; use up to reopen it"
            );
        }
        let local = Self {
            directory,
            plan_file,
            credential,
            projections: config.open_existing_child("mounted-secrets")?,
            plan,
            expected,
            action: if create.is_some() {
                BootstrapAction::Create
            } else {
                BootstrapAction::Recover
            },
        };
        local.project(
            BINDING,
            &serde_json::to_string(&local.expected)?,
            MAX_BINDING,
        )?;
        // Some Compose providers resolve every declared file, even when only one
        // profile is selected. These are mounted only by the offline initializer.
        local.project(
            INPUT,
            &serde_json::to_string(&BootstrapRequest {
                action: local.action,
                plan: local.plan.clone(),
            })?,
            MAX_PLAN,
        )?;
        local.project(
            OPERATOR,
            std::str::from_utf8(local.credential.bytes())?,
            128,
        )?;
        Ok(local)
    }

    fn project(&self, role: &str, contents: &str, limit: usize) -> Result<()> {
        use crate::operations::secret_projections;
        ensure!(
            contents.len() < limit,
            "native Compose projection exceeds its bound"
        );
        self.plan_file.persistent_revalidate()?;
        self.credential.persistent_revalidate()?;
        let target = secret_projections::open_root(&self.projections)?;
        secret_projections::validate_existing_bounded(&target, role, limit as u64)?;
        secret_projections::publish(&target, role, contents)?;
        self.projections.revalidate()
    }

    pub(in crate::operations) fn needs_source(&self) -> bool {
        self.expected.is_none()
    }

    pub(in crate::operations) fn record_source(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(self.expected.is_none(), "local source already recorded");
        let source: HumanSourceDescriptorV1 = decode_closed(bytes, MAX_BINDING, 32)?;
        self.plan.check_source(&source)?;
        crate::human_authority::validate_sources(
            std::slice::from_ref(&source),
            self.plan.installation_id,
        )?;
        self.plan_file.persistent_revalidate()?;
        let canonical = serde_json::to_vec(&source)?;
        self.directory
            .persistent_create("source.json", &canonical)?
            .persistent_sync()?;
        self.directory.sync()?;
        self.action = BootstrapAction::Recover;
        self.project(
            INPUT,
            &serde_json::to_string(&BootstrapRequest {
                action: self.action,
                plan: self.plan.clone(),
            })?,
            MAX_PLAN,
        )?;
        self.project(BINDING, std::str::from_utf8(&canonical)?, MAX_BINDING)?;
        self.expected = Some(source);
        Ok(())
    }

    pub(in crate::operations) fn source(&self) -> Result<&HumanSourceDescriptorV1> {
        self.expected
            .as_ref()
            .context("local source identity is unavailable")
    }

    pub(in crate::operations) fn credential(&self) -> Result<&str> {
        self.plan_file.persistent_revalidate()?;
        self.credential.persistent_revalidate()?;
        std::str::from_utf8(self.credential.bytes()).map_err(Into::into)
    }

    pub(in crate::operations) fn credential_path(&self) -> &Path {
        self.credential.path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn pending_host_configuration_recovers_only_the_same_project_and_operator() -> Result<()> {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let config = crate::operations::initialize_config_directory(
            &temp.path().canonicalize()?.join("config"),
        )?;
        assert!(LocalInstallation::open(&config, "qa", None).is_err());
        assert!(!config.path().join("native-local").exists());
        let create = LocalInstallation::open(&config, "qa", Some(("Fixture Operator", "fixture")))?;
        let token = create.credential()?.to_owned();
        let installation = create.plan.installation_id;
        assert!(create.needs_source());
        assert!(LocalInstallation::open(&config, "qa", None).is_err());
        assert_eq!(
            fs::metadata(create.credential_path())?.mode() & 0o777,
            0o600
        );
        drop(create);

        assert!(LocalInstallation::open(&config, "other", None).is_err());
        assert!(
            LocalInstallation::open(&config, "qa", Some(("Another Operator", "fixture"))).is_err()
        );
        let recovering = LocalInstallation::open(&config, "qa", None)?;
        assert!(
            recovering.plan.installation_id == installation && recovering.credential()? == token
        );
        let projected_request: BootstrapRequest = decode_closed(
            &projected(&recovering.projections, INPUT, MAX_PLAN)?,
            MAX_PLAN,
            16,
        )?;
        assert!(matches!(projected_request.action, BootstrapAction::Recover));
        assert!(!serde_json::to_string(&projected_request)?.contains(&token));
        Ok(())
    }
}
