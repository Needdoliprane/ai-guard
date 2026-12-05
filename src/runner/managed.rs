use super::*;
use crate::{
    control::*,
    runtime::{
        ContainerObservation, InvocationBindingV1, ManagedRuntime, OwnedContainerSnapshot,
        RuntimeAuthority,
    },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManagedCheckpoint {
    pub tenant_id: String,
    pub gateway_origin: String,
    pub config_root: PathBuf,
    pub binding: Option<RuntimeAuthority>,
    pub authority_file: String,
    pub admission: AdmissionV1,
    pub worker: Option<WorkerV1>,
    pub owned: Option<OwnedContainerSnapshot>,
    pub pending: Option<WorkerMutationV1>,
    pub uncertain: Vec<WorkerMutationV1>,
    pub lock_identity: Option<LockIdentity>,
    pub before: Manifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_directories: Option<std::collections::BTreeSet<String>>,
    pub import: Option<HelperCheckpoint>,
    pub decision: Value,
    pub output_event: Option<Value>,
    pub output_acknowledged: bool,
    pub result: Option<RunSummary>,
    pub archive_name: String,
    pub archive_digest: String,
    pub credential_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_control_exclusion_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_event: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HelperCheckpoint {
    pub operation_id: Uuid,
    pub owned: Option<OwnedContainerSnapshot>,
    pub start_issued: bool,
    pub completed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LockIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
mod private_state {
    use super::*;
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{MetadataExt, PermissionsExt},
        },
    };
    pub(super) struct Directory {
        file: fs::File,
        trusted: crate::control_fs::Directory,
    }
    impl Directory {
        pub(super) fn root(path: &Path) -> Result<Self> {
            let trusted = crate::control_fs::Directory::open_existing(
                &crate::control_fs::absolute_path(path)?,
            )?;
            Self::from_control(trusted)
        }
        pub(super) fn from_control(trusted: crate::control_fs::Directory) -> Result<Self> {
            let file = trusted.try_clone_file()?;
            Self::check_directory(&file)?;
            trusted.revalidate()?;
            Ok(Self { file, trusted })
        }
        fn check_directory(file: &fs::File) -> Result<()> {
            let m = file.metadata()?;
            anyhow::ensure!(
                m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o700,
                "broker state directory must be owned by the current account with mode 0700"
            );
            Ok(())
        }
        pub(super) fn child(&self, name: &str) -> Result<Self> {
            self.trusted.revalidate()?;
            Self::from_control(self.trusted.child(name)?)
        }
        pub(super) fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
            self.read_bounded(name, 32 * 1024 * 1024)
        }
        pub(super) fn read_bounded<T: serde::de::DeserializeOwned>(
            &self,
            name: &str,
            maximum: usize,
        ) -> Result<Option<T>> {
            self.trusted.revalidate()?;
            let name = checked_name(name)?;
            let fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(None);
                }
                return Err(error.into());
            }
            let file = unsafe { fs::File::from_raw_fd(fd) };
            check_private_file(&file)?;
            anyhow::ensure!(
                file.metadata()?.len() <= maximum as u64,
                "broker checkpoint exceeds its bound"
            );
            let read_limit = maximum
                .checked_add(1)
                .context("checkpoint read bound overflow")?;
            // from_reader(File) performs unbuffered byte reads. Use a fresh,
            // bounded buffer on this same verified FD before deserializing.
            let mut bytes = Vec::with_capacity(read_limit);
            std::io::copy(&mut file.take(u64::try_from(read_limit)?), &mut bytes)?;
            anyhow::ensure!(
                bytes.len() <= maximum,
                "broker checkpoint exceeds its bound"
            );
            Ok(Some(serde_json::from_slice(&bytes)?))
        }
        pub(super) fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
            self.trusted.revalidate()?;
            let target = checked_name(name)?;
            // Existing entries must be private regular files. A symlink/hardlink
            // is never overwritten to make a checkpoint appear valid.
            let existing_fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    target.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if existing_fd >= 0 {
                check_private_file(&unsafe { fs::File::from_raw_fd(existing_fd) })?;
            } else {
                let error = std::io::Error::last_os_error();
                anyhow::ensure!(
                    error.raw_os_error() == Some(libc::ENOENT),
                    "broker checkpoint target is inaccessible or substituted"
                );
            }
            let temporary = checked_name(&format!(".checkpoint-{}", Uuid::new_v4().simple()))?;
            let fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    temporary.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            anyhow::ensure!(fd >= 0, "cannot create private broker checkpoint");
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            let bytes = serde_json::to_vec(value)?;
            anyhow::ensure!(
                bytes.len() <= 32 * 1024 * 1024,
                "broker checkpoint exceeds its bound"
            );
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            self.trusted.revalidate()?;
            anyhow::ensure!(
                unsafe {
                    libc::renameat(
                        self.file.as_raw_fd(),
                        temporary.as_ptr(),
                        self.file.as_raw_fd(),
                        target.as_ptr(),
                    )
                } == 0,
                "cannot publish broker checkpoint"
            );
            self.file.sync_all()?;
            Ok(())
        }
        pub(super) fn copy_archive(&self, name: &str, source: &mut fs::File) -> Result<String> {
            self.trusted.revalidate()?;
            use std::io::{Seek, SeekFrom};
            let facts = source.metadata()?;
            anyhow::ensure!(
                facts.is_file()
                    && facts.nlink() <= 1
                    && facts.uid() == unsafe { libc::geteuid() }
                    && facts.permissions().mode() & 0o7777 == 0o600,
                "staged workspace archive must be a private, owned regular file without hard links"
            );
            anyhow::ensure!(
                facts.len() <= Limits::default().max_archive_bytes() as u64,
                "workspace snapshot exceeds its archive bound"
            );
            source.seek(SeekFrom::Start(0))?;
            let raw = checked_name(name)?;
            let fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    raw.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            anyhow::ensure!(
                fd >= 0,
                "immutable workspace snapshot already exists or is inaccessible"
            );
            let mut destination = unsafe { fs::File::from_raw_fd(fd) };
            let mut digest = Sha256::new();
            let mut buffer = [0u8; 65536];
            let mut total = 0usize;
            loop {
                let n = source.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                total = total
                    .checked_add(n)
                    .context("workspace archive size overflow")?;
                anyhow::ensure!(
                    total <= Limits::default().max_archive_bytes(),
                    "workspace snapshot exceeds its archive bound"
                );
                digest.update(&buffer[..n]);
                destination.write_all(&buffer[..n])?;
            }
            destination.sync_all()?;
            self.file.sync_all()?;
            Ok(hex::encode(digest.finalize()))
        }
        pub(super) fn archive(&self, name: &str, expected: &str) -> Result<fs::File> {
            self.trusted.revalidate()?;
            use std::io::{Seek, SeekFrom};
            let raw = checked_name(name)?;
            let fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    raw.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            anyhow::ensure!(fd >= 0, "immutable workspace snapshot is unavailable");
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            check_private_file(&file)?;
            anyhow::ensure!(
                file.metadata()?.len() <= Limits::default().max_archive_bytes() as u64,
                "workspace snapshot exceeds its bound"
            );
            let mut digest = Sha256::new();
            let mut buffer = [0u8; 65536];
            loop {
                let n = file.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                digest.update(&buffer[..n]);
            }
            anyhow::ensure!(
                hex::encode(digest.finalize()) == expected,
                "immutable workspace snapshot changed; import refused"
            );
            file.seek(SeekFrom::Start(0))?;
            Ok(file)
        }
    }
    fn checked_name(name: &str) -> Result<CString> {
        anyhow::ensure!(
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && name != "."
                && name != "..",
            "invalid broker state entry name"
        );
        Ok(CString::new(name)?)
    }
    fn check_private_file(file: &fs::File) -> Result<()> {
        let m = file.metadata()?;
        anyhow::ensure!(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == unsafe { libc::geteuid() }
                && m.permissions().mode() & 0o7777 == 0o600,
            "broker state file must be private, owned, regular and without hard links"
        );
        Ok(())
    }
}
#[cfg(unix)]
use private_state::Directory;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthoritySeed {
    version: u32,
    authority_id: Uuid,
    kind: RuntimeKind,
    endpoint: String,
    binding: Option<RuntimeAuthority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invocation: Option<InvocationBindingV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    docker_launch_profile: Option<crate::runtime::launch_profile::DockerLaunchProfileBindingV1>,
}

fn image_capture(output: crate::runtime::Capture) -> Result<String> {
    anyhow::ensure!(
        !output.truncated,
        "runtime image reference exceeds its bound"
    );
    let raw = std::str::from_utf8(&output.bytes)?.trim();
    let raw = raw.strip_prefix("sha256:").unwrap_or(raw);
    anyhow::ensure!(
        raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()),
        "runtime did not prove an immutable image ID"
    );
    Ok(format!("sha256:{raw}"))
}

async fn selected_endpoint(options: &RunOptions, runtime: &Runtime) -> Result<String> {
    if let Some(endpoint) = &options.runtime_endpoint {
        return Ok(endpoint.clone());
    }
    if options.runtime == RuntimeKind::Podman {
        return Ok("local".into());
    }
    docker_endpoint(runtime, None).await
}

fn legacy_authority_seed_name(
    kind: RuntimeKind,
    endpoint: &str,
    invocation: &InvocationBindingV1,
) -> String {
    format!(
        "{}-{}-{}.json",
        kind,
        &hex::encode(Sha256::digest(endpoint.as_bytes()))[..24],
        &invocation.fingerprint()[..24],
    )
}

/// The authority a launch specification names: its prepared seed's. For an
/// owned channel it must be the enrolled broker authority, the one the
/// supervised reservation checks against the broker's current grant; any
/// other value refuses the launch before it is specified.
fn launch_spec_authority(seed: &AuthoritySeed, enrolled: Option<Uuid>) -> Result<String> {
    anyhow::ensure!(
        enrolled.is_none_or(|enrolled| seed.authority_id == enrolled),
        "launch authority differs from the enrolled broker authority"
    );
    Ok(seed.authority_id.to_string())
}

/// The runtime authority of a seed. An owned execution profile uses its
/// enrolled broker authority for every seed, including each per-operation
/// minimal Docker seed; a retained seed of another authority is refused and
/// never rewritten. Without an enrolled authority a new seed draws its own.
fn seed_authority(retained: Option<Uuid>, enrolled: Option<Uuid>) -> Result<Uuid> {
    match (retained, enrolled) {
        (Some(retained), Some(enrolled)) => {
            anyhow::ensure!(
                retained == enrolled,
                "runtime authority seed differs from the enrolled broker authority"
            );
            Ok(retained)
        }
        (Some(retained), None) => Ok(retained),
        (None, Some(enrolled)) => Ok(enrolled),
        (None, None) => Ok(Uuid::new_v4()),
    }
}

fn launch_authority_seed_name(
    profile: &crate::runtime::launch_profile::DockerLaunchProfileBindingV1,
) -> Result<String> {
    profile.validate()?;
    let value = json!({"version":2,"kind":"docker","journal_scope_hash":profile.journal_scope_hash,
        "parent_operation_id":profile.parent_operation_id,"intent_hash":profile.intent_hash,
        "launch_profile":profile,"invocation_fingerprint":profile.invocation_fingerprint,
        "runtime_endpoint":profile.runtime_endpoint});
    let mut hash = Sha256::new();
    hash.update(b"ai-guard:runtime-authority-seed:v2\0");
    hash.update(crate::broker::journal::canonical(&value)?);
    Ok(format!(
        "docker-launch-v1-{}.json",
        hex::encode(hash.finalize())
    ))
}

async fn prepare_authority_for_launch(
    plan: &RunPlan,
    approved: &Runtime,
    launch: Option<&crate::runtime::launch_profile::RetainedDockerLaunchProfile>,
    enrolled: Option<Uuid>,
) -> Result<(String, AuthoritySeed, String)> {
    let endpoint = selected_endpoint(&plan.options, approved).await?;
    let name = if let Some(profile) = launch {
        profile.revalidate()?;
        let binding = profile.binding();
        anyhow::ensure!(
            plan.options.runtime == RuntimeKind::Docker
                && binding.runtime_endpoint == endpoint
                && binding.parent_operation_id == plan.operation_id
                && binding.invocation_fingerprint == approved.invocation().fingerprint(),
            "Docker start profile differs from preparation"
        );
        launch_authority_seed_name(binding)?
    } else {
        legacy_authority_seed_name(plan.options.runtime, &endpoint, approved.invocation())
    };
    let directory = Directory::root(&plan.options.config_dir)?.child("authorities")?;
    let retained = directory.read::<AuthoritySeed>(&name)?;
    let authority_id = seed_authority(retained.as_ref().map(|seed| seed.authority_id), enrolled)?;
    let mut seed = retained.unwrap_or(AuthoritySeed {
        version: if launch.is_some() { 2 } else { 1 },
        authority_id,
        kind: plan.options.runtime,
        endpoint: endpoint.clone(),
        binding: None,
        invocation: Some(approved.invocation().clone()),
        docker_launch_profile: launch.map(|p| p.binding().clone()),
    });
    let expected_version = if launch.is_some() { 2 } else { 1 };
    anyhow::ensure!(
        seed.version == expected_version
            && !seed.authority_id.is_nil()
            && seed.kind == plan.options.runtime
            && seed.endpoint == endpoint,
        "runtime authority seed conflicts with the configured target"
    );
    anyhow::ensure!(
        seed.invocation.as_ref() == Some(approved.invocation()),
        "runtime authority invocation differs from the approved program"
    );
    anyhow::ensure!(
        seed.docker_launch_profile.as_ref() == launch.map(|p| p.binding()),
        "runtime authority start profile differs from accepted binding"
    );
    let image = if let Some(binding) = seed.binding.clone() {
        anyhow::ensure!(
            binding.docker_launch_profile.as_ref() == seed.docker_launch_profile.as_ref(),
            "runtime authority seed binding differs"
        );
        // An owned launch reopens only a binding of its enrolled authority.
        anyhow::ensure!(
            enrolled.is_none_or(|enrolled| binding.authority_id == enrolled),
            "runtime authority binding differs from the enrolled broker authority"
        );
        if launch.is_some() {
            anyhow::ensure!(
                binding.authority_id == seed.authority_id
                    && binding.kind == seed.kind
                    && binding.endpoint == seed.endpoint
                    && binding.invocation == seed.invocation,
                "strict runtime authority seed fields differ from its binding"
            );
        }
        let runtime = ManagedRuntime::reopen_with_runtime(binding, approved.clone()).await?;
        let runtime = if let Some(profile) = launch {
            runtime.retain_docker_launch_profile(profile.clone())?
        } else {
            runtime
        };
        runtime.doctor(plan.options.allow_rootful_runtime).await?;
        runtime.resolve_image(&plan.options.image).await?
    } else if seed.kind == RuntimeKind::Docker {
        let runtime = ManagedRuntime::connect_docker_with_runtime(
            seed.authority_id,
            &endpoint,
            approved.clone(),
        )
        .await?;
        let runtime = if let Some(profile) = launch {
            runtime.bind_docker_launch_profile(profile.clone())?
        } else {
            runtime
        };
        runtime.doctor(plan.options.allow_rootful_runtime).await?;
        let image = runtime.resolve_image(&plan.options.image).await?;
        seed.binding = Some(runtime.binding().clone());
        image
    } else {
        let mut args = crate::runtime::selected_podman_target_args(&endpoint)?;
        args.extend([
            "image".into(),
            "inspect".into(),
            "--format".into(),
            "{{.Id}}".into(),
            plan.options.image.clone(),
        ]);
        image_capture(approved.cli(&args, Duration::from_secs(15)).await?)?
    };
    directory.write(&name, &seed)?;
    Ok((name, seed, image))
}

fn credential_digest(credentials: Option<&CredentialFile>) -> Result<Option<String>> {
    Ok(credentials.map(|credentials| credentials.file.digest().to_owned()))
}

/// Inputs supplied by the authenticated broker after its durable decision.
/// This builder performs no admission and creates no runtime resource.
pub(super) struct BrokerPreparation<'a> {
    pub conversation: Option<&'a crate::control::owned_conversation::ConversationSelectionV2>,
    pub plan: &'a RunPlan,
    pub egress: Option<&'a EgressLaunchV1>,
    pub scope: &'a crate::broker::journal::JournalScopeV1,
    pub binding: &'a crate::broker::journal::BindingManifestV1,
    pub answer: &'a crate::broker::checkpoint::DecisionAnswerV1,
    pub runtime: &'a Runtime,
    pub workspace: workspace::PreparedWorkspace,
    pub credentials: Option<&'a CredentialFile>,
    pub launch_profile: Option<&'a crate::runtime::launch_profile::RetainedDockerLaunchProfile>,
    /// The enrolled broker authority of an owned execution profile, used as
    /// the runtime authority of its seeds; `None` for the historical profile.
    pub enrolled_authority: Option<Uuid>,
}

pub(super) fn broker_require_new_archive(config: &Path, operation: Uuid) -> Result<()> {
    let root = crate::control_fs::Directory::open_existing(config)?;
    require_new_archive_sessions(&root, &format!("{operation}.tar"))?;
    Ok(())
}

fn require_new_archive_sessions(
    root: &crate::control_fs::Directory,
    archive_name: &str,
) -> Result<crate::control_fs::Directory> {
    let sessions = root.child("sessions")?;
    sessions.sync()?;
    root.sync()?;
    anyhow::ensure!(
        sessions
            .private_entry(std::ffi::OsStr::new(archive_name))?
            .is_none(),
        "unbound workspace archive requires reconciliation; original source was not reread"
    );
    Ok(sessions)
}

pub(super) async fn broker_prepare(input: BrokerPreparation<'_>) -> Result<ManagedCheckpoint> {
    let plan = input.plan;
    anyhow::ensure!(!plan.options.interactive, "broker requires batch mode");
    super::validate_new_runtime_target(&plan.options)?;
    let root = crate::control_fs::Directory::open_existing(&plan.options.config_dir)?;
    if let Some(profile) = input.launch_profile {
        let mut scope_hash = Sha256::new();
        scope_hash.update(b"ai-guard:broker-journal-scope:v1\0");
        scope_hash.update(crate::broker::journal::canonical(input.scope)?);
        anyhow::ensure!(
            profile.binding().journal_scope_hash == hex::encode(scope_hash.finalize()),
            "Docker start profile scope differs from preparation"
        );
    }
    let authorities = root.child("authorities")?;
    authorities.sync()?;
    root.sync()?;
    let (authority_file, seed, image_id) = prepare_authority_for_launch(
        plan,
        input.runtime,
        input.launch_profile,
        input.enrolled_authority,
    )
    .await?;
    let archive_name = format!("{}.tar", plan.operation_id);
    // O_EXCL is the authority here. An orphan, including a partial file, is
    // preserved and cannot cause the original project to be copied again.
    // Never reopen the ambient $TMPDIR pathname: duplicate and rewind the
    // already-open descriptor inside the blocking copy task.
    let workspace = input.workspace;
    let staged_archive = workspace.archive;
    let manifest = workspace.manifest;
    let directories = workspace.directories;
    let config = plan.options.config_dir.clone();
    let name = archive_name.clone();
    let archive_digest = tokio::task::spawn_blocking(move || {
        let mut source = staged_archive.as_file().try_clone()?;
        Directory::root(&config)?
            .child("sessions")?
            .copy_archive(&name, &mut source)
    })
    .await??;
    let launch = LaunchSpecV1 {
        conversation: input.conversation.cloned(),
        version: 1,
        session_id: plan.session.to_string(),
        command: plan.request.command.clone(),
        profile: plan.options.profile.clone(),
        runtime_kind: runtime_kind(plan.options.runtime),
        authority_id: launch_spec_authority(&seed, input.enrolled_authority)?,
        image_ref: plan.options.image.clone(),
        image_id,
        network: network_kind(plan.options.network),
        cpu_millis: 2000,
        memory_bytes: 1024 * 1024 * 1024,
        pids_limit: 256,
        timeout_seconds: u32::try_from(plan.options.timeout)?,
        security_preset: SecurityPresetV1::FixedSandboxV2,
        restart_policy: RestartPolicyV1::No,
        workspace_manifest_digest: content_hash("ai-guard:workspace-manifest:v1", &manifest)?,
        workspace_import_policy_version: 1,
        provider: plan.options.provider.clone(),
        capture_output: plan.options.capture_output,
        credential_binding_id: input.binding.binding_id().map(|id| id.to_string()),
        credential_names: input.binding.names().to_vec(),
        provider_resolution: plan.request.provider_resolution.clone(),
        egress: input.egress.cloned(),
    };
    Ok(ManagedCheckpoint {
        tenant_id: input.scope.tenant_id().into(),
        gateway_origin: input.scope.gateway_origin().into(),
        config_root: plan.options.config_dir.clone(),
        binding: seed.binding,
        authority_file,
        admission: AdmissionV1 {
            version: 1,
            operation_id: plan.operation_id.to_string(),
            decision_request: plan.request.clone(),
            receipt: input.answer.receipt().clone(),
            launch,
        },
        worker: None,
        owned: None,
        pending: None,
        uncertain: Vec::new(),
        lock_identity: None,
        before: manifest,
        before_directories: Some(directories),
        import: None,
        decision: serde_json::to_value(input.answer.decision())?,
        output_event: None,
        output_acknowledged: false,
        result: None,
        archive_name,
        archive_digest,
        credential_digest: credential_digest(input.credentials)?,
        workspace_control_exclusion_version: Some(1),
        invocation_event: None,
    })
}

pub(super) fn broker_archive(checkpoint: &ManagedCheckpoint) -> Result<fs::File> {
    let sessions = Directory::root(&checkpoint.config_root)?.child("sessions")?;
    open_verified_workspace_archive(
        &sessions,
        &checkpoint.archive_name,
        &checkpoint.archive_digest,
        Some(&checkpoint.before),
        checkpoint.before_directories.as_ref(),
        &checkpoint.admission.launch.workspace_manifest_digest,
    )
}

fn open_verified_workspace_archive(
    sessions: &Directory,
    archive_name: &str,
    archive_digest: &str,
    recorded_manifest: Option<&Manifest>,
    recorded_directories: Option<&std::collections::BTreeSet<String>>,
    expected_manifest_digest: &str,
) -> Result<fs::File> {
    let mut archive = sessions.archive(archive_name, archive_digest)?;
    let (mut manifest, observed_directories) =
        workspace::scan_workspace_archive_with_directories(&mut archive, Limits::default())?;
    if let Some(expected) = recorded_manifest {
        // Old checkpoints did not observe modes. Preserve their recorded coverage.
        manifest = workspace::manifest_at_recorded_coverage(expected, &manifest);
        anyhow::ensure!(
            &manifest == expected,
            "immutable archive manifest differs from the admitted workspace"
        );
    } else {
        anyhow::ensure!(
            manifest.values().all(|file| file.mode.is_some()),
            "immutable archive has incomplete mode coverage"
        );
    }
    if let Some(expected_dirs) = recorded_directories {
        anyhow::ensure!(
            &observed_directories == expected_dirs,
            "immutable archive directories differ from the admitted workspace"
        );
    }
    anyhow::ensure!(
        content_hash("ai-guard:workspace-manifest:v1", &manifest)? == expected_manifest_digest,
        "immutable archive manifest differs from the admitted workspace"
    );
    use std::io::{Seek, SeekFrom};
    archive.seek(SeekFrom::Start(0))?;
    Ok(archive)
}

/// Exact invocation only. Podman's existing bootstrap is retained, but is
/// reachable here only after an accepted admission has supplied the real worker.
pub(super) async fn broker_runtime(
    checkpoint: &ManagedCheckpoint,
    approved: &Runtime,
    allow_rootful: bool,
    launch: Option<&crate::runtime::launch_profile::RetainedDockerLaunchProfile>,
) -> Result<ManagedRuntime> {
    anyhow::ensure!(
        checkpoint.worker.is_some(),
        "runtime requires an admitted worker"
    );
    let runtime = if let Some(binding) = &checkpoint.binding {
        anyhow::ensure!(
            binding.invocation.as_ref() == Some(approved.invocation()),
            "runtime invocation differs from its durable binding"
        );
        ManagedRuntime::reopen_with_runtime(binding.clone(), approved.clone()).await?
    } else {
        let directory = Directory::root(&checkpoint.config_root)?.child("authorities")?;
        let mut seed: AuthoritySeed = directory
            .read(&checkpoint.authority_file)?
            .context("runtime authority seed is unavailable")?;
        anyhow::ensure!(
            seed.authority_id.to_string() == checkpoint.admission.launch.authority_id
                && seed.kind == RuntimeKind::Podman
                && seed.invocation.as_ref() == Some(approved.invocation()),
            "runtime authority differs from the admitted launch"
        );
        let runtime = if let Some(binding) = seed.binding.clone() {
            ManagedRuntime::reopen_with_runtime(binding, approved.clone()).await?
        } else {
            ManagedRuntime::bootstrap_podman_for_launch(
                seed.authority_id,
                &seed.endpoint,
                approved.clone(),
                allow_rootful,
            )
            .await?
        };
        seed.binding = Some(runtime.binding().clone());
        directory.write(&checkpoint.authority_file, &seed)?;
        runtime
    };
    let runtime = if let Some(profile) = launch {
        runtime.retain_docker_launch_profile(profile.clone())?
    } else {
        anyhow::ensure!(
            runtime.binding().docker_launch_profile.is_none(),
            "Docker start profile capability is unavailable"
        );
        runtime
    };
    runtime.doctor(allow_rootful).await?;
    anyhow::ensure!(
        runtime
            .resolve_image(&checkpoint.admission.launch.image_id)
            .await?
            == checkpoint.admission.launch.image_id,
        "admitted image changed"
    );
    Ok(runtime)
}

pub(crate) fn broker_helper_spec(policy: &HelperExecutionPolicyV1) -> Result<ContainerSpec> {
    policy.validate()?;
    ContainerSpec::with_operation(
        Uuid::parse_str(&policy.session_id)?,
        if policy.purpose == HelperPurposeV1::Import {
            ContainerPurpose::Import
        } else {
            ContainerPurpose::Export
        },
        &policy.image_id,
        policy.command.argv.clone(),
        NetworkMode::None,
        Uuid::parse_str(&policy.helper_id)?,
    )?
    .with_security_preset(policy.security_preset)
    .with_managed_names(&policy.stable_name, &policy.volume_name)
}

pub(super) fn broker_helper_observation(
    parent: &WorkerV1,
    policy: &HelperExecutionPolicyV1,
    observation: &ContainerObservation,
) -> Result<RuntimeObservationV1> {
    // Reuse the existing pure allocation/process normalization. Override only
    // the specification identity, which belongs to this real helper policy.
    let mut normalized = observation_dto(parent, observation)?;
    normalized.inspection.spec_hash = policy.spec_hash()?;
    normalized.inspection.network = policy.network;
    normalized.inspection.security_preset = policy.security_preset;
    Ok(normalized)
}

fn runtime_kind(kind: RuntimeKind) -> RuntimeKindV1 {
    match kind {
        RuntimeKind::Docker => RuntimeKindV1::Docker,
        RuntimeKind::Podman => RuntimeKindV1::Podman,
    }
}

fn network_kind(network: NetworkMode) -> NetworkV1 {
    match network {
        NetworkMode::None => NetworkV1::None,
        NetworkMode::Bridge => NetworkV1::Bridge,
    }
}

pub(super) fn inspection(
    worker: &WorkerV1,
    observation: &ContainerObservation,
) -> Result<RuntimeInspectionV1> {
    let cpu = observation
        .allocation
        .cpu
        .as_ref()
        .context("runtime CPU allocation is unknown")?;
    let millis = u128::from(cpu.quota)
        .checked_mul(1000)
        .context("runtime CPU allocation overflow")?;
    anyhow::ensure!(
        cpu.period > 0 && millis % u128::from(cpu.period) == 0,
        "runtime CPU allocation cannot be represented exactly"
    );
    anyhow::ensure!(
        observation.configuration_fingerprint.is_some(),
        "runtime sandbox configuration proof is unknown"
    );
    anyhow::ensure!(
        observation.configuration_fingerprint_version.unwrap_or(1)
            == worker
                .launch
                .security_preset
                .configuration_fingerprint_version(),
        "runtime sandbox configuration proof uses a different security preset"
    );
    Ok(RuntimeInspectionV1 {
        authority_id: worker.launch.authority_id.clone(),
        runtime_kind: worker.launch.runtime_kind,
        container_id: observation
            .id
            .clone()
            .context("runtime container ID is unknown")?,
        stable_name: observation.name.clone(),
        volume_name: worker.attempt.volume_name.clone(),
        image_id: observation
            .image_id
            .clone()
            .context("runtime image ID is unknown")?,
        spec_hash: worker.spec_hash.clone(),
        cpu_millis: u32::try_from(millis / u128::from(cpu.period))?,
        memory_bytes: observation
            .allocation
            .memory_bytes
            .context("runtime memory allocation is unknown")?,
        pids_limit: u32::try_from(
            observation
                .allocation
                .pids_limit
                .context("runtime PID allocation is unknown")?,
        )?,
        network: worker.launch.network,
        security_preset: worker.launch.security_preset,
        restart_policy: RestartPolicyV1::No,
    })
}

pub(super) fn observation_dto(
    worker: &WorkerV1,
    observation: &ContainerObservation,
) -> Result<RuntimeObservationV1> {
    let status = match observation.process.status.as_deref() {
        Some("created" | "configured" | "initialized") => RuntimeStatusV1::Created,
        Some("running") => RuntimeStatusV1::Running,
        Some("exited" | "stopped") => RuntimeStatusV1::Exited,
        Some("dead") => RuntimeStatusV1::Dead,
        _ => RuntimeStatusV1::Unknown,
    };
    Ok(RuntimeObservationV1 {
        inspection: inspection(worker, observation)?,
        observed_at: observation
            .observed_at
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        status,
        running: observation.process.running,
        started_at: observation.process.started_at.map(|date| {
            date.with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        }),
        finished_at: observation.process.finished_at.map(|date| {
            date.with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        }),
        exit_code: observation.process.exit_code.map(i64::from),
        oom_killed: observation.process.oom_killed,
        restart_count: observation.restart_count.map(u32::try_from).transpose()?,
    })
}

pub(super) fn worker_spec(
    plan: &RunPlan,
    worker: &WorkerV1,
    credentials: Option<&CredentialFile>,
) -> Result<ContainerSpec> {
    let mut spec = ContainerSpec::with_operation(
        plan.session,
        ContainerPurpose::Run,
        &worker.launch.image_id,
        worker.launch.command.argv.clone(),
        match worker.launch.network {
            NetworkV1::None => NetworkMode::None,
            NetworkV1::Bridge => NetworkMode::Bridge,
        },
        plan.operation_id,
    )?
    .with_security_preset(worker.launch.security_preset)
    .with_managed_names(&worker.attempt.stable_name, &worker.attempt.volume_name)?;
    if let Some(credentials) = credentials {
        spec = spec.with_secret_env_handle(credentials.file.private_file())?;
    }
    if worker.launch.conversation.is_some() {
        spec = spec.with_owned_conversation(&worker.launch)?;
    }
    if worker.launch.security_preset.is_interactive() {
        anyhow::ensure!(
            credentials
                .is_none_or(|credentials| !credentials.names.iter().any(|name| name == "TERM")),
            "TERM is fixed by the interactive preset and cannot be supplied in a credential file"
        );
        let mut secrets = control_secrets(&plan.options.config_dir)?;
        secrets.extend(
            credentials
                .map(|credentials| credentials.secrets.clone())
                .unwrap_or_default(),
        );
        spec = spec.with_terminal_secrets(secrets)?;
    }
    Ok(spec)
}

pub(super) async fn worker_status(_session: Uuid, _config: &Path, _gateway: &str) -> Result<Value> {
    bail!(
        "direct legacy worker-status is removed in V1; inspect owned executions through the control plane or `agentsandbox broker`"
    )
}

pub(super) async fn resume_worker(
    _session: Uuid,
    _config: &Path,
    _gateway: &str,
    _wait_seconds: u64,
    _program: Option<&Path>,
    _adopt: bool,
    _interactive: bool,
) -> Result<Value> {
    bail!("direct legacy worker-resume is removed in V1; manage executions through an owned broker")
}

pub(super) async fn stop_worker(
    _session: Uuid,
    _config: &Path,
    _gateway: &str,
    _program: Option<&Path>,
    _adopt: bool,
) -> Result<Value> {
    bail!(
        "direct legacy worker-stop is removed in V1; cancel executions through `agentsandbox broker cancel`"
    )
}

pub(super) async fn export_workspace(
    _session: Uuid,
    output: PathBuf,
    _config: &Path,
    _gateway: &str,
    _program: Option<&Path>,
    _adopt: bool,
) -> Result<usize> {
    let _destination = crate::control_fs::absolute_path(&output)?;
    bail!(
        "direct legacy export-workspace is removed in V1; export broker-managed workspaces via `agentsandbox broker export`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_owned_profile_seeds_only_its_enrolled_broker_authority() {
        let enrolled = Uuid::new_v4();
        assert_eq!(seed_authority(None, Some(enrolled)).unwrap(), enrolled);
        assert_eq!(
            seed_authority(Some(enrolled), Some(enrolled)).unwrap(),
            enrolled
        );
        assert!(
            seed_authority(Some(Uuid::new_v4()), Some(enrolled)).is_err(),
            "a retained seed of another authority is refused, not rewritten"
        );
        let retained = Uuid::new_v4();
        assert_eq!(seed_authority(Some(retained), None).unwrap(), retained);
        let fresh = seed_authority(None, None).unwrap();
        assert!(!fresh.is_nil() && fresh != enrolled);
    }

    /// The chain from the preparation inputs to the launch specification: an
    /// owned preparation's new seed takes the enrolled authority, and the
    /// specification names exactly it, which the supervised reservation then
    /// checks against the broker's current grant (decision of 29 November
    /// 2026, point 4). A seed of another authority never reaches a spec.
    #[test]
    fn an_owned_launch_specification_names_the_enrolled_authority() {
        let enrolled = Uuid::new_v4();
        let seed = |authority_id| AuthoritySeed {
            version: 2,
            authority_id,
            kind: RuntimeKind::Docker,
            endpoint: "unix:///never-used".into(),
            binding: None,
            invocation: None,
            docker_launch_profile: None,
        };
        let prepared = seed(seed_authority(None, Some(enrolled)).unwrap());
        assert_eq!(
            launch_spec_authority(&prepared, Some(enrolled)).unwrap(),
            enrolled.to_string()
        );
        assert!(launch_spec_authority(&seed(Uuid::new_v4()), Some(enrolled)).is_err());
        let historical = Uuid::new_v4();
        assert_eq!(
            launch_spec_authority(&seed(historical), None).unwrap(),
            historical.to_string()
        );
    }

    #[test]
    fn launch_seed_is_distinct_for_scope_parent_intent_ref_and_invocation() {
        use crate::runtime::launch_profile::DockerLaunchProfileBindingV1;
        let profile = DockerLaunchProfileBindingV1::new(
            &"1".repeat(64),
            Uuid::from_u128(1),
            &"2".repeat(64),
            "unix:///not-opened/docker.sock",
            &"3".repeat(64),
        )
        .unwrap();
        let first = launch_authority_seed_name(&profile).unwrap();
        let mut names = std::collections::HashSet::from([first]);
        for field in 0..5 {
            let mut other = profile.clone();
            match field {
                0 => other.journal_scope_hash = "4".repeat(64),
                1 => other.parent_operation_id = Uuid::from_u128(2),
                2 => other.intent_hash = "5".repeat(64),
                3 => other.invocation_fingerprint = "6".repeat(64),
                _ => other.runtime_endpoint = "unix:///not-opened/other.sock".into(),
            }
            assert!(names.insert(launch_authority_seed_name(&other).unwrap()));
        }
        let mut invalid = profile;
        invalid.directory_ref = "../elsewhere".into();
        assert!(launch_authority_seed_name(&invalid).is_err());
    }

    #[tokio::test]
    async fn direct_legacy_worker_commands_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing-config");
        let traversal_err = export_workspace(
            Uuid::new_v4(),
            PathBuf::from("../escape"),
            &missing,
            "http://127.0.0.1:1",
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            traversal_err
                .to_string()
                .contains("control path must not contain parent traversal"),
            "{traversal_err}"
        );
        let export_err = export_workspace(
            Uuid::new_v4(),
            root.path().join("out"),
            &missing,
            "http://127.0.0.1:1",
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            export_err.to_string().contains("removed in V1"),
            "{export_err}"
        );
        let status_err = worker_status(Uuid::new_v4(), &missing, "http://127.0.0.1:1")
            .await
            .unwrap_err();
        assert!(
            status_err.to_string().contains("removed in V1"),
            "{status_err}"
        );
        let resume_err = resume_worker(
            Uuid::new_v4(),
            &missing,
            "http://127.0.0.1:1",
            5,
            None,
            false,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            resume_err.to_string().contains("removed in V1"),
            "{resume_err}"
        );
        let stop_err = stop_worker(Uuid::new_v4(), &missing, "http://127.0.0.1:1", None, false)
            .await
            .unwrap_err();
        assert!(stop_err.to_string().contains("removed in V1"), "{stop_err}");
    }
}

#[cfg(test)]
mod credential_digest_tests {
    use super::*;
    #[test]
    fn prepared_credential_digest_does_not_reopen_a_substituted_snapshot_name() {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("provider.env");
        fs::write(&source, "OPENAI_API_KEY=example-private-value\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let config = crate::control_fs::Directory::open_or_create(
            &temporary
                .path()
                .canonicalize()
                .unwrap()
                .join("private-config"),
        )
        .unwrap();
        let credential = credentials(&source, &config).unwrap();
        let snapshot = credential.file.path().to_owned();
        fs::rename(&snapshot, temporary.path().join("held-original")).unwrap();
        fs::write(&snapshot, "OPENAI_API_KEY=wrong-substitute-value\n").unwrap();
        let expected = hex::encode(Sha256::digest(b"OPENAI_API_KEY=example-private-value\n"));
        assert_eq!(
            credential_digest(Some(&credential)).unwrap(),
            Some(expected)
        );
    }

    #[cfg(unix)]
    #[test]
    fn staged_workspace_copy_ignores_replaced_temp_path_and_rejects_unmanifested_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let project = root.join("project");
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(project.join("src/main.rs"), b"fn main() {}\n").unwrap();

        let staging = root.join("staging");
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();

        let prepared =
            workspace::prepare_workspace_in(&project, &staging, Limits::default()).unwrap();
        let temp_path = prepared.archive.path().to_path_buf();
        let sentinel = root.join("host-secret.txt");
        fs::write(&sentinel, b"HOST_SENTINEL_NEVER_COPIED").unwrap();
        // Unlink the staged path and replace it with a symlink to a host file.
        fs::remove_file(&temp_path).unwrap();
        std::os::unix::fs::symlink(&sentinel, &temp_path).unwrap();

        let config_dir = root.join("private-config");
        let _control = crate::control_fs::Directory::open_or_create(&config_dir).unwrap();
        let sessions = Directory::root(&config_dir)
            .unwrap()
            .child("sessions")
            .unwrap();
        let mut source = prepared.archive.as_file().try_clone().unwrap();
        let digest = sessions.copy_archive("original.tar", &mut source).unwrap();
        let manifest_digest =
            content_hash("ai-guard:workspace-manifest:v1", &prepared.manifest).unwrap();
        let mut verified = open_verified_workspace_archive(
            &sessions,
            "original.tar",
            &digest,
            Some(&prepared.manifest),
            Some(&prepared.directories),
            &manifest_digest,
        )
        .unwrap();
        let mut bytes = Vec::new();
        verified.read_to_end(&mut bytes).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("HOST_SENTINEL_NEVER_COPIED"));

        // Now craft a tar with identical file manifest plus an extra unmanifested directory.
        let mut crafted = tempfile::NamedTempFile::new_in(&staging).unwrap();
        {
            let mut builder = tar::Builder::new(crafted.as_file_mut());
            for dir in ["src", "injected-extra-dir"] {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Directory);
                h.set_size(0);
                h.set_mode(0o755);
                h.set_cksum();
                builder.append_data(&mut h, dir, std::io::empty()).unwrap();
            }
            let content = b"fn main() {}\n";
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(content.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            builder
                .append_data(&mut h, "src/main.rs", content.as_slice())
                .unwrap();
            builder.finish().unwrap();
        }
        crafted.as_file_mut().flush().unwrap();
        let mut crafted_fd = crafted.as_file().try_clone().unwrap();
        let crafted_digest = sessions
            .copy_archive("crafted.tar", &mut crafted_fd)
            .unwrap();
        let err = open_verified_workspace_archive(
            &sessions,
            "crafted.tar",
            &crafted_digest,
            Some(&prepared.manifest),
            Some(&prepared.directories),
            &manifest_digest,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("directories differ"),
            "expected directory mismatch error, got: {err:#}"
        );
    }
}
