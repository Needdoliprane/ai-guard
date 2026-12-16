//! Native owned launch entry: the owned envelope carries no credential, the
//! launch material is read through the broker's own channel, bound to this
//! broker, profile and target source, reserved once and replayed exactly
//! from the durable journal. The fixture gateway is an in-process transport
//! serving fixed material; no runtime or provider is reachable. While the
//! owned decision member is unwired, every reservation is completed as a
//! durable rejection before the start gate, whether it is closed (no
//! enforcer) or open (a real admission-ready enforcer peer).

use super::super::*;
use super::*;
use crate::control_fs::Directory;
use std::{os::unix::fs::PermissionsExt, sync::Mutex};

#[test]
fn owned_terminal_releases_the_original_source_only_after_convergence() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().canonicalize()?;
    let source = Arc::new(crate::workspace::AuthorizedSource::open(
        &path,
        std::slice::from_ref(&path),
    )?);
    let retained = Arc::downgrade(&source);
    let job = ProfileJobs::new().job(Uuid::new_v4())?;
    job.set_source(Some(source))?;
    assert_eq!(
        job.finish_owned_observation(Err(BrokerErrorCodeV1::NeedsReconciliation)),
        Err(BrokerErrorCodeV1::NeedsReconciliation)
    );
    assert!(job.source()?.is_some() && retained.upgrade().is_some());
    job.finish_owned_observation(Ok(()))?;
    assert!(job.source()?.is_none() && retained.upgrade().is_none());
    Ok(())
}

const INSTALLATION: &str = "11111111-1111-4111-8111-111111111111";
const NAMESPACE: &str = "a3b4c5d6-e7f8-4091-92a3-b4c5d6e7f809";
const BROKER: &str = "6f708192-a3b4-4c5d-9e6f-708192a3b4c5";
const OTHER_BROKER: &str = "7f708192-a3b4-4c5d-9e6f-708192a3b4c5";
const TARGET: &str = "92a3b4c5-d6e7-4f80-8192-a3b4c5d6e7f8";
const UNMAPPED_TARGET: &str = "93a3b4c5-d6e7-4f80-8192-a3b4c5d6e7f8";
const PROFILE: &str = "owned-local";
const IMAGE: &str = "ai-guard/worker:test";

fn id(text: &str) -> Uuid {
    Uuid::parse_str(text).unwrap()
}

fn material(launch: Uuid) -> OwnedLaunchMaterialV1 {
    crate::control::session_execution::test_material(launch, id(BROKER), PROFILE, IMAGE)
}

fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc)
}

/// The owned operator profile as the version 2 registry describes it.
fn profile_wire(base: &Path) -> serde_json::Value {
    json!({
        "id": PROFILE,
        "gateway": "http://127.0.0.1:18787",
        "tenant_id": "tenant-a",
        "control_namespace_uuid": NAMESPACE,
        "config_dir": base.join("config"),
        "owned_execution": true,
        "launch_sources": [{
            "launch_target_id": TARGET,
            "source": base.join("sources/project"),
        }],
        "runtime": "docker",
        "runtime_program": "/usr/bin/false",
        "runtime_endpoint": "unix:///never-used",
        "image": IMAGE,
        "policy_profile": "strict",
        "network": "none",
        "allow_rootful_runtime": false,
        "max_timeout_seconds": 120,
        "allow_capture_output": false,
        "managed_clients": false,
        "source_roots": [base.join("sources")],
        "export_roots": [base.join("exports")],
        "prearmed_start_profile": {"version": 1, "mode": "docker_minimal"},
        "presence_file": base.join("presence-not-opened.json"),
    })
}

/// The resolved operator profile of `profile_wire`, as the registry selects
/// it for its owned execution, without loading a registry.
fn owned_operator_profile(base: &Path) -> ControlProfileV1 {
    let mut wire = profile_wire(base);
    let object = wire.as_object_mut().unwrap();
    for key in [
        "owned_execution",
        "launch_sources",
        "prearmed_start_profile",
        "presence_file",
    ] {
        object.remove(key);
    }
    let mut profile: ControlProfileV1 = serde_json::from_value(wire).unwrap();
    profile.owned_execution = true;
    profile
}

fn registry_wire(base: &Path) -> serde_json::Value {
    json!({
        "version": 2,
        "installation_id": INSTALLATION,
        "root": base.join("broker"),
        "max_enforcer_slots": 8,
        "profiles": [profile_wire(base)],
        "additional_control_secret_files": [],
    })
}

/// Fixed answers per path (launch material, inbox pages); every exchange is
/// recorded. A read carries no body and an inbox page request carries one.
struct FixtureGateway {
    responses: BTreeMap<String, Vec<u8>>,
    calls: Mutex<Vec<String>>,
}

impl crate::runner::broker::OwnedExecutionTransport for FixtureGateway {
    fn send<'a>(
        &'a self,
        method: reqwest::Method,
        path: &'a str,
        body: Option<Vec<u8>>,
        _limits: (u64, u64, u64),
    ) -> futures_util::future::BoxFuture<'a, Result<(u16, Vec<u8>)>> {
        Box::pin(async move {
            assert_eq!(method == reqwest::Method::POST, body.is_some());
            self.calls.lock().unwrap().push(path.to_owned());
            let answer = match self.responses.get(path) {
                Some(bytes) => (200, bytes.clone()),
                None => (
                    Remote::NotFound.status(),
                    serde_json::to_vec(&Remote::NotFound.body()).expect("closed error body"),
                ),
            };
            Ok::<_, anyhow::Error>(answer)
        })
    }
}

fn material_path(launch: Uuid) -> String {
    OwnedExecutionTargetV1::launch(Member::LaunchMaterial, launch)
        .unwrap()
        .path()
}

struct Fixture {
    _directory: tempfile::TempDir,
    base: std::path::PathBuf,
    config: std::path::PathBuf,
    service: Arc<Service>,
    gateway: Arc<FixtureGateway>,
}

impl Fixture {
    fn new(materials: Vec<OwnedLaunchMaterialV1>) -> Result<Self> {
        Self::build(materials, Vec::new(), None)
    }

    fn with_enforcer(
        materials: Vec<OwnedLaunchMaterialV1>,
        enforcer: Option<ServiceEnforcer>,
    ) -> Result<Self> {
        Self::build(materials, Vec::new(), enforcer)
    }

    /// The same fixture whose gateway also serves fixed inbox pages.
    fn with_pages(
        materials: Vec<OwnedLaunchMaterialV1>,
        pages: Vec<(Member, serde_json::Value)>,
    ) -> Result<Self> {
        Self::build(materials, pages, None)
    }

    fn build(
        materials: Vec<OwnedLaunchMaterialV1>,
        pages: Vec<(Member, serde_json::Value)>,
        enforcer: Option<ServiceEnforcer>,
    ) -> Result<Self> {
        Self::build_with_setup(materials, pages, enforcer, Vec::new(), |_| Ok(()))
    }

    fn build_with_setup(
        mut materials: Vec<OwnedLaunchMaterialV1>,
        pages: Vec<(Member, serde_json::Value)>,
        enforcer: Option<ServiceEnforcer>,
        literals: Vec<String>,
        setup: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Self> {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let base = directory.path().canonicalize()?;
        for child in ["broker", "config", "sources", "sources/project", "exports"] {
            Directory::open_or_create(&base.join(child))?;
        }
        setup(&base)?;
        if !literals.is_empty() {
            let identity =
                AuthorizedSource::open(&base.join("sources/project"), &[base.join("sources")])?
                    .identity_hash()?;
            for item in &mut materials {
                item.execution.source_identity_hash = identity.clone();
            }
        }
        let registry_root = Directory::open_or_create(&base.join("registry"))?;
        let file = registry_root
            .persistent_create("registry.json", &serde_json::to_vec(&registry_wire(&base))?)?;
        file.persistent_sync()?;
        registry_root.sync()?;
        let registry = Registry::load(file.path())?;
        let gateway = Arc::new(FixtureGateway {
            responses: materials
                .iter()
                .map(|material| -> Result<(String, Vec<u8>)> {
                    Ok((
                        material_path(material.launch_operation_id),
                        serde_json::to_vec(material)?,
                    ))
                })
                .chain(
                    pages
                        .iter()
                        .map(|(member, page)| -> Result<(String, Vec<u8>)> {
                            Ok((
                                OwnedExecutionTargetV1::broker(*member)
                                    .map_err(|code| anyhow!("{code}"))?
                                    .path(),
                                serde_json::to_vec(page)?,
                            ))
                        }),
                )
                .collect::<Result<_>>()?,
            calls: Mutex::new(Vec::new()),
        });
        let transport: Arc<dyn crate::runner::broker::OwnedExecutionTransport> = gateway.clone();
        let channel = OwnedProfileExecution {
            client: Arc::new(crate::runner::broker::OwnedExecutionClient::new(
                transport,
                Redactor::new(Vec::new()),
                Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_0001),
            )),
            broker_id: id(BROKER),
        };
        assert!(
            registry
                .owned_executions
                .set(BTreeMap::from([(PROFILE.to_owned(), Arc::new(channel))]))
                .is_ok()
        );
        let service = Arc::new(Service {
            registry: Arc::new(registry),
            root: Directory::open_existing(&base.join("broker"))?,
            material: Arc::new(Material {
                literals,
                files: Vec::new(),
                parents: Vec::new(),
                exclusions: FsExclusions::new(),
                complete: true,
            }),
            profiles: BTreeMap::from([(PROFILE.into(), Arc::new(ProfileJobs::new()))]),
            // Without an enforcer the start gate stays closed.
            enforcer,
            stop_enforcer: None,
            blocking: Arc::new(Semaphore::new(1)),
            preparation: Arc::new(Semaphore::new(1)),
            execution: Arc::new(Semaphore::new(1)),
            cold_owners: retained_audit::ColdOwners::new(1)?,
            full_owners: FullOwners::new(1)?,
            stopping: Arc::new(AtomicBool::new(false)),
            fenced: Arc::new(AtomicBool::new(false)),
        });
        Ok(Self {
            _directory: directory,
            base,
            config: file.path().to_owned(),
            service,
            gateway,
        })
    }

    async fn send(
        &self,
        version: u32,
        credential: &str,
        request: BrokerCommandV1,
    ) -> Result<BrokerReplyV1, BrokerErrorCodeV1> {
        Box::pin(self.service.dispatch(EnvelopeV1 {
            version,
            profile_id: PROFILE.into(),
            credential: credential.into(),
            request,
        }))
        .await
        .map(|response| {
            assert!(response.run.is_none(), "no execution can start here");
            response.reply
        })
    }

    fn calls(&self) -> usize {
        self.gateway.calls.lock().unwrap().len()
    }

    fn operation(launch: Uuid) -> Uuid {
        native_job_operation(id(INSTALLATION), PROFILE, launch)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn open_gate_fixture(
    materials: Vec<OwnedLaunchMaterialV1>,
    pages: Vec<(Member, serde_json::Value)>,
) -> (
    Fixture,
    tempfile::TempDir,
    super::super::full_owner_tests::NativeChild,
) {
    open_gate_fixture_with_setup(materials, pages, Vec::new(), |_| Ok(())).await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn open_gate_fixture_with_setup(
    materials: Vec<OwnedLaunchMaterialV1>,
    pages: Vec<(Member, serde_json::Value)>,
    literals: Vec<String>,
    setup: impl FnOnce(&Path) -> Result<()>,
) -> (
    Fixture,
    tempfile::TempDir,
    super::super::full_owner_tests::NativeChild,
) {
    let root = crate::test_support::broker_ipc_tempdir::fixture("ag-nl-", "fo/enforcer");
    let (enforcer, peer) = super::super::full_owner_tests::empty_full_enforcer_in(
        &root.path().canonicalize().unwrap(),
    )
    .await;
    let fixture = Fixture::build_with_setup(
        materials,
        pages,
        Some(ServiceEnforcer::Native(enforcer.into())),
        literals,
        setup,
    )
    .unwrap();
    (fixture, root, peer)
}

fn launch(command: Uuid) -> BrokerCommandV1 {
    BrokerCommandV1::ExecuteLaunch {
        launch_operation_id: command,
    }
}

#[test]
fn a_launch_maps_to_one_job_per_installation_and_profile() {
    // A fixed vector of the derivation, computed independently: the domain,
    // a zero byte, the installation, the length-prefixed profile and the
    // launch, hashed with SHA-256 into a version 8 UUID.
    let launch = id("22222222-2222-4222-8222-222222222222");
    let job = native_job_operation(id(INSTALLATION), PROFILE, launch);
    assert_eq!(job, id("a7fd4de8-6eaa-87f8-b8b2-cee8a4814d0a"));
    for other in [
        native_job_operation(Uuid::new_v4(), PROFILE, launch),
        native_job_operation(id(INSTALLATION), "owned-other", launch),
        native_job_operation(id(INSTALLATION), PROFILE, Uuid::new_v4()),
    ] {
        assert_ne!(other, job);
    }
    assert_ne!(job, launch, "the job never reuses the gateway identity");
}

#[test]
fn launch_material_must_designate_this_broker_profile_and_launch() {
    let directory = tempfile::tempdir().unwrap();
    let profile = owned_operator_profile(directory.path());
    let launch = Uuid::new_v4();
    let good = material(launch);
    assert_eq!(
        check_material(&good, launch, id(BROKER), &profile, now()),
        Ok(())
    );
    // Another launch, broker, profile or control namespace.
    assert_eq!(
        check_material(&good, Uuid::new_v4(), id(BROKER), &profile, now()),
        Err(BrokerErrorCodeV1::Forbidden)
    );
    assert_eq!(
        check_material(&good, launch, id(OTHER_BROKER), &profile, now()),
        Err(BrokerErrorCodeV1::Forbidden)
    );
    let mut other_profile = good.clone();
    other_profile.execution.broker_profile_id = "owned-other".into();
    assert_eq!(
        check_material(&other_profile, launch, id(BROKER), &profile, now()),
        Err(BrokerErrorCodeV1::Forbidden)
    );
    let mut other_namespace = good.clone();
    other_namespace.control_namespace_uuid = Uuid::new_v4();
    assert_eq!(
        check_material(&other_namespace, launch, id(BROKER), &profile, now()),
        Err(BrokerErrorCodeV1::Forbidden)
    );
    // An expired launch is closed before any reservation.
    let mut expired = good.clone();
    expired.expires_at = "2026-11-29T11:59:59Z".into();
    assert_eq!(
        check_material(&expired, launch, id(BROKER), &profile, now()),
        Err(BrokerErrorCodeV1::Conflict)
    );
    // The operator profile must reproduce the values the broker supplies.
    let mut image = profile.clone();
    image.image = "ai-guard/worker:other".into();
    let mut policy = profile.clone();
    policy.policy_profile = "review".into();
    let mut runtime = profile.clone();
    runtime.runtime = RuntimeKind::Podman;
    let mut timeout = profile.clone();
    timeout.max_timeout_seconds = 59;
    for mismatch in [image, policy, runtime, timeout] {
        assert_eq!(
            check_material(&good, launch, id(BROKER), &mismatch, now()),
            Err(BrokerErrorCodeV1::Conflict)
        );
    }
    let mut capture = good.clone();
    capture.execution.template.capture_output = true;
    assert_eq!(
        check_material(&capture, launch, id(BROKER), &profile, now()),
        Err(BrokerErrorCodeV1::Conflict)
    );
    // An invalid material never reaches the binding comparison.
    let mut invalid = good;
    invalid.execution.template.provider = "codex".into();
    assert_eq!(
        check_material(&invalid, launch, id(BROKER), &profile, now()),
        Err(BrokerErrorCodeV1::IncompatibleControl)
    );
}

#[test]
fn material_read_refusals_keep_their_closed_class() {
    let refusal = |failure| anyhow::Error::new(OwnedExecutionRefusal::new(failure, None));
    let cases = [
        (
            OwnedExecutionRemoteFailureV1::Execution(Remote::AuthenticationRequired),
            BrokerErrorCodeV1::Unauthorized,
        ),
        (
            OwnedExecutionRemoteFailureV1::Execution(Remote::IdentityMismatch),
            BrokerErrorCodeV1::Forbidden,
        ),
        (
            OwnedExecutionRemoteFailureV1::Execution(Remote::NotFound),
            BrokerErrorCodeV1::NotFound,
        ),
        (
            OwnedExecutionRemoteFailureV1::Execution(Remote::InvalidRequest),
            BrokerErrorCodeV1::InvalidInput,
        ),
        (
            OwnedExecutionRemoteFailureV1::Execution(Remote::LaunchClosed),
            BrokerErrorCodeV1::Conflict,
        ),
        (
            OwnedExecutionRemoteFailureV1::Execution(Remote::OperationNotAvailable),
            BrokerErrorCodeV1::IncompatibleControl,
        ),
        (
            OwnedExecutionRemoteFailureV1::Execution(Remote::AuditUnavailable),
            BrokerErrorCodeV1::Unavailable,
        ),
        (
            OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::GatewayCapacityBusy),
            BrokerErrorCodeV1::Busy,
        ),
        (
            OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::TransportOutcomeUnknown),
            BrokerErrorCodeV1::Unavailable,
        ),
        (
            OwnedExecutionRemoteFailureV1::Unrecognized,
            BrokerErrorCodeV1::IncompatibleControl,
        ),
    ];
    for (failure, expected) in cases {
        assert_eq!(material_refusal(&refusal(failure)), expected);
    }
    assert_eq!(
        material_refusal(&anyhow!("transport lost")),
        BrokerErrorCodeV1::Unavailable
    );
}

#[test]
fn owned_envelopes_carry_no_credential_field() {
    let envelope = EnvelopeV1 {
        version: OWNED_ENVELOPE_VERSION,
        profile_id: PROFILE.into(),
        credential: String::new(),
        request: launch(Uuid::new_v4()),
    };
    let wire = serde_json::to_value(&envelope).unwrap();
    assert!(wire.get("credential").is_none());
    let parsed: EnvelopeV1 = serde_json::from_value(wire).unwrap();
    assert!(parsed.credential.is_empty());
    assert_eq!(parsed.version, OWNED_ENVELOPE_VERSION);
}

#[tokio::test(flavor = "current_thread")]
async fn an_owned_profile_admits_only_its_native_commands_without_a_credential() {
    let launch_id = Uuid::new_v4();
    let fixture = Fixture::new(vec![material(launch_id)]).unwrap();
    // A runner key, even with the historical envelope, is never accepted.
    for (version, credential) in [(1, "runner-key"), (OWNED_ENVELOPE_VERSION, "runner-key")] {
        assert_eq!(
            fixture
                .send(version, credential, launch(launch_id))
                .await
                .err(),
            Some(BrokerErrorCodeV1::Unauthorized)
        );
    }
    // The historical submission and approval are not native; Cancel is the
    // local emergency STOP and RecoveryStatus/RecoveryInventory/Resume are
    // authorized owned recovery commands, each covered by its own test.
    for request in [
        BrokerCommandV1::Submit {
            payload: "{}".into(),
        },
        BrokerCommandV1::Approve {
            operation_id: Uuid::new_v4(),
            command_id: Uuid::new_v4(),
            request_hash: "a".repeat(64),
        },
    ] {
        assert_eq!(
            fixture
                .send(OWNED_ENVELOPE_VERSION, "", request)
                .await
                .err(),
            Some(BrokerErrorCodeV1::Forbidden)
        );
    }
    assert_eq!(
        fixture
            .send(OWNED_ENVELOPE_VERSION, "", launch(Uuid::nil()))
            .await
            .err(),
        Some(BrokerErrorCodeV1::InvalidInput)
    );
    // An unknown profile is not an owned execution profile.
    assert_eq!(
        fixture
            .service
            .dispatch(EnvelopeV1 {
                version: OWNED_ENVELOPE_VERSION,
                profile_id: "unknown".into(),
                credential: String::new(),
                request: launch(launch_id),
            })
            .await
            .map(|response| response.reply)
            .err(),
        Some(BrokerErrorCodeV1::Unauthorized)
    );
    assert_eq!(fixture.calls(), 0, "no refusal reads launch material");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_launch_is_reserved_once_and_replayed_from_the_journal() {
    let launch_id = Uuid::new_v4();
    let (fixture, _enforcer_root, _peer) =
        open_gate_fixture(vec![material(launch_id)], Vec::new()).await;
    let operation = Fixture::operation(launch_id);
    let first = fixture
        .send(OWNED_ENVELOPE_VERSION, "", launch(launch_id))
        .await
        .unwrap();
    let BrokerReplyV1::Rejected {
        operation_id,
        phase,
        code,
        record_hash,
        replayed,
    } = first
    else {
        panic!("mismatched source identity completes the reservation as a rejection");
    };
    assert_eq!(operation_id, operation);
    assert_eq!(phase, RejectionPhaseV1::SubmissionPreparation);
    assert_eq!(code, RejectionCodeV1::PreparationFailed);
    assert!(!replayed);
    assert_eq!(fixture.calls(), 1);
    // A lost reply: the same launch is answered from the durable journal,
    // with no second material read, preparation or start.
    let BrokerReplyV1::Rejected {
        operation_id: again,
        record_hash: again_hash,
        replayed,
        ..
    } = fixture
        .send(OWNED_ENVELOPE_VERSION, "", launch(launch_id))
        .await
        .unwrap()
    else {
        panic!("the replay returns the same durable rejection");
    };
    assert_eq!(
        (again, again_hash, replayed),
        (operation, record_hash, true)
    );
    assert_eq!(fixture.calls(), 1);
    // The read-only view of the same journal is available without a key.
    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Status {
                    operation_id: operation
                }
            )
            .await,
        Ok(BrokerReplyV1::Status { .. })
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn a_launch_for_another_broker_or_an_unmapped_target_reserves_nothing() {
    let other_broker = Uuid::new_v4();
    let unmapped = Uuid::new_v4();
    let expired = Uuid::new_v4();
    let unknown = Uuid::new_v4();
    let mut foreign = material(other_broker);
    foreign.execution.broker_id = id(OTHER_BROKER);
    let mut elsewhere = material(unmapped);
    elsewhere.launch_target_id = id(UNMAPPED_TARGET);
    let mut closed = material(expired);
    closed.expires_at = "2020-01-01T00:00:00Z".into();
    let fixture = Fixture::new(vec![foreign, elsewhere, closed]).unwrap();
    for (launch_id, expected) in [
        (other_broker, BrokerErrorCodeV1::Forbidden),
        (unmapped, BrokerErrorCodeV1::Forbidden),
        (expired, BrokerErrorCodeV1::Conflict),
        (unknown, BrokerErrorCodeV1::NotFound),
    ] {
        assert_eq!(
            fixture
                .send(OWNED_ENVELOPE_VERSION, "", launch(launch_id))
                .await
                .err(),
            Some(expected)
        );
        let jobs = fixture.service.profile_jobs(PROFILE).unwrap();
        let writer = jobs.writer.get().and_then(ProfileWriterCapabilities::full);
        let writer = writer.expect("the status read opened this profile's journal");
        assert!(
            writer
                .status(Fixture::operation(launch_id))
                .await
                .unwrap()
                .is_none(),
            "a refused launch leaves no reservation"
        );
    }
    assert_eq!(fixture.calls(), 4);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owned_client_reaches_the_launch_over_the_private_listener_without_a_key() {
    let launch_id = Uuid::new_v4();
    let (fixture, _enforcer_root, _enforcer_peer) =
        open_gate_fixture(vec![material(launch_id)], Vec::new()).await;
    // The registry client of an owned profile opens without any key file.
    assert!(
        crate::broker::service::BrokerClient::open_from_config(&fixture.config, PROFILE.into())
            .is_ok()
    );
    let serving = Arc::clone(&fixture.service);
    let peer = owned_ipc_peer::OwnedIpcPeer::start(move |stream| {
        let serving = Arc::clone(&serving);
        async move {
            Box::pin(serving.connection(stream)).await;
            Ok(())
        }
    })
    .await
    .unwrap();
    let reply =
        crate::broker::service::client::request_owned(&peer.root, PROFILE, launch(launch_id))
            .await
            .unwrap();
    assert!(matches!(
        reply,
        BrokerReplyV1::Rejected {
            replayed: false,
            ..
        }
    ));
    // The historical keyed envelope is refused for this profile.
    let keyed =
        crate::broker::service::request(&peer.root, PROFILE, "runner-key", launch(launch_id))
            .await
            .unwrap();
    assert!(matches!(
        keyed,
        BrokerReplyV1::Error {
            code: BrokerErrorCodeV1::Unauthorized
        }
    ));
    let replay =
        crate::broker::service::client::request_owned(&peer.root, PROFILE, launch(launch_id))
            .await
            .unwrap();
    assert!(matches!(
        replay,
        BrokerReplyV1::Rejected { replayed: true, .. }
    ));
    assert_eq!(fixture.calls(), 1);
    peer.finish().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn the_source_identity_names_only_a_mapped_target_of_an_owned_profile() {
    let fixture = Fixture::new(Vec::new()).unwrap();
    let identity = |target| {
        crate::broker::service::native_launch_source_identity(&fixture.config, PROFILE, target)
    };
    let first = identity(id(TARGET)).unwrap();
    assert_eq!(first.len(), 64);
    assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(identity(id(TARGET)).unwrap(), first, "a reopen keeps it");
    let refusal = |result: Result<String>| format!("{:#}", result.expect_err("refused"));
    assert!(
        refusal(identity(id(UNMAPPED_TARGET)))
            .contains("native launch target is not mapped by this broker profile")
    );
    assert!(
        refusal(crate::broker::service::native_launch_source_identity(
            &fixture.config,
            "unknown",
            id(TARGET)
        ))
        .contains("broker request is not authorized")
    );
    assert_eq!(fixture.calls(), 0, "nothing is read from the control plane");
}

#[test]
fn an_owned_channel_carries_only_a_canonical_enrolled_authority_of_its_runtime() {
    use crate::broker_registry::{BrokerAuthorityV1, BrokerRuntimeKindV1 as Kind};
    let directory = tempfile::tempdir().unwrap();
    let profile = owned_operator_profile(directory.path());
    let id = Uuid::new_v4();
    let authority = |authority_id: String, runtime_kind| BrokerAuthorityV1 {
        authority_id,
        runtime_kind,
    };
    assert_eq!(
        crate::broker::service::enrolled_authority(
            &profile,
            &authority(id.to_string(), Kind::Docker)
        )
        .unwrap(),
        id
    );
    const NOT_UUID: &str = "an owned execution authority is one canonical UUID";
    const DIFFERS: &str = "owned execution authority differs from its broker profile runtime";
    for (refused, reason) in [
        (
            authority("tenant-a-local-docker".into(), Kind::Docker),
            NOT_UUID,
        ),
        (
            authority(id.to_string().to_uppercase(), Kind::Docker),
            DIFFERS,
        ),
        (authority(Uuid::nil().to_string(), Kind::Docker), DIFFERS),
        (authority(id.to_string(), Kind::Podman), DIFFERS),
        (authority(id.to_string(), Kind::Kubernetes), DIFFERS),
    ] {
        let error = crate::broker::service::enrolled_authority(&profile, &refused)
            .expect_err("the authority was admitted");
        assert!(
            format!("{error:#}").contains(reason),
            "{}: {error:#}",
            refused.authority_id
        );
    }
    // The authority survives the per-job secret union of the channel.
    let gateway: Arc<dyn crate::runner::broker::OwnedExecutionTransport> =
        Arc::new(FixtureGateway {
            responses: BTreeMap::new(),
            calls: Mutex::new(Vec::new()),
        });
    let control = crate::runner::broker::ExecutionControlV1::Owned(Arc::new(
        crate::runner::broker::OwnedExecutionClient::new(gateway, Redactor::new(Vec::new()), id),
    ))
    .with_secrets(vec!["job-secret".into()]);
    assert_eq!(control.enrolled_authority(), Some(id));
}

#[tokio::test(flavor = "current_thread")]
async fn a_local_emergency_stop_takes_the_durable_stop_path_without_a_key() {
    let launch_id = Uuid::new_v4();
    let fixture = Fixture::new(vec![material(launch_id)]).unwrap();
    let cancel = |operation_id| BrokerCommandV1::Cancel {
        operation_id,
        command_id: Uuid::new_v4(),
    };
    // The historical keyed envelope never reaches it on an owned profile.
    assert_eq!(
        fixture
            .send(1, "runner-key", cancel(Uuid::new_v4()))
            .await
            .err(),
        Some(BrokerErrorCodeV1::Unauthorized)
    );
    // Without a key, Cancel enters the durable STOP path itself: an unknown
    // job is refused by that path, never as an authentication refusal, and
    // nothing is reserved for it.
    let unknown = Uuid::new_v4();
    assert_eq!(
        fixture
            .send(OWNED_ENVELOPE_VERSION, "", cancel(unknown))
            .await
            .err(),
        Some(BrokerErrorCodeV1::NeedsReconciliation),
        "an unknown job is refused by the durable STOP path"
    );
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
    let scope =
        crate::broker::service::profile_journal_scope(&fixture.service.registry, &profile).unwrap();
    let writer = fixture.service.writer(PROFILE, &scope).await.unwrap();
    assert!(
        writer.status(unknown).await.unwrap().is_none(),
        "nothing was reserved for it"
    );
    assert_eq!(
        fixture.calls(),
        0,
        "a local STOP reads nothing from the gateway"
    );
}

/// With the start gate open and owned decision members wired, an owned launch
/// whose source identity matches its target is accepted durably, records its
/// immutable native launch commitment in the journal, and replays the exact
/// acceptance without a second material read; a divergent source identity is
/// rejected cleanly before acceptance.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_start_gate_accepts_a_verified_owned_launch_and_replays_it() {
    // A short root keeps the peer's Unix paths within their native bound.
    let root = crate::test_support::broker_ipc_tempdir::fixture("ag-m1-", "fo/enforcer");
    let (enforcer, _peer) = super::super::full_owner_tests::empty_full_enforcer_in(
        &root.path().canonicalize().unwrap(),
    )
    .await;
    // First, mismatched source_identity_hash still rejects cleanly before acceptance.
    let bad_launch = Uuid::new_v4();
    let bad_fixture = Fixture::with_enforcer(
        vec![material(bad_launch)],
        Some(ServiceEnforcer::Native(enforcer.clone().into())),
    )
    .unwrap();
    assert_eq!(
        bad_fixture.service.require_starts().await,
        Ok(()),
        "the start gate is open"
    );
    let reply = bad_fixture
        .send(OWNED_ENVELOPE_VERSION, "", launch(bad_launch))
        .await
        .unwrap();
    let BrokerReplyV1::Rejected {
        operation_id,
        phase,
        code,
        replayed,
        ..
    } = reply
    else {
        panic!("mismatched source identity rejects before acceptance");
    };
    assert_eq!(operation_id, Fixture::operation(bad_launch));
    assert_eq!(phase, RejectionPhaseV1::SubmissionPreparation);
    assert_eq!(code, RejectionCodeV1::PreparationFailed);
    assert!(!replayed);
    assert_eq!(bad_fixture.calls(), 1, "only the launch material was read");
    assert_eq!(
        enforcer.status().await.unwrap().slot_count(),
        0,
        "the enforcer received nothing"
    );

    // Now build a fixture whose launch material commits to the exact authorized source identity.
    let launch_id = Uuid::new_v4();
    let fixture = Fixture::with_enforcer(
        Vec::new(),
        Some(ServiceEnforcer::Native(enforcer.clone().into())),
    )
    .unwrap();
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
    let source_path = fixture
        .service
        .registry
        .native_launch_source(PROFILE, id(TARGET))
        .unwrap()
        .to_owned();
    let expected_identity = AuthorizedSource::open(&source_path, &profile.source_roots)
        .unwrap()
        .identity_hash()
        .unwrap();
    let mut matching = material(launch_id);
    matching.execution.source_identity_hash = expected_identity;
    let matching_hash = matching.material_hash().unwrap();
    let matching_bytes = serde_json::to_vec(&matching).unwrap();
    // Install the matching material in a fresh fixture that shares the same enforcer.
    // Re-open source on the new fixture's directory so the source identity matches that directory.
    drop(fixture);
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let base = directory.path().canonicalize().unwrap();
    for child in ["broker", "config", "sources", "sources/project", "exports"] {
        Directory::open_or_create(&base.join(child)).unwrap();
    }
    let registry_root = Directory::open_or_create(&base.join("registry")).unwrap();
    let file = registry_root
        .persistent_create(
            "registry.json",
            &serde_json::to_vec(&registry_wire(&base)).unwrap(),
        )
        .unwrap();
    file.persistent_sync().unwrap();
    registry_root.sync().unwrap();
    let registry = Registry::load(file.path()).unwrap();
    let profile = registry.profile(PROFILE).unwrap().clone();
    let real_identity =
        AuthorizedSource::open(&base.join("sources/project"), &profile.source_roots)
            .unwrap()
            .identity_hash()
            .unwrap();
    let mut good_material = material(launch_id);
    good_material.execution.source_identity_hash = real_identity;
    let good_hash = good_material.material_hash().unwrap();
    let _ = (matching_hash, matching_bytes);
    let gateway = Arc::new(FixtureGateway {
        responses: BTreeMap::from([(
            material_path(launch_id),
            serde_json::to_vec(&good_material).unwrap(),
        )]),
        calls: Mutex::new(Vec::new()),
    });
    let transport: Arc<dyn crate::runner::broker::OwnedExecutionTransport> = gateway.clone();
    let channel = OwnedProfileExecution {
        client: Arc::new(crate::runner::broker::OwnedExecutionClient::new(
            transport,
            Redactor::new(Vec::new()),
            Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_0001),
        )),
        broker_id: id(BROKER),
    };
    assert!(
        registry
            .owned_executions
            .set(BTreeMap::from([(PROFILE.to_owned(), Arc::new(channel))]))
            .is_ok()
    );
    let service = Arc::new(Service {
        registry: Arc::new(registry),
        root: Directory::open_existing(&base.join("broker")).unwrap(),
        material: Arc::new(Material {
            literals: Vec::new(),
            files: Vec::new(),
            parents: Vec::new(),
            exclusions: FsExclusions::new(),
            complete: true,
        }),
        profiles: BTreeMap::from([(PROFILE.into(), Arc::new(ProfileJobs::new()))]),
        enforcer: Some(ServiceEnforcer::Native(enforcer.clone().into())),
        stop_enforcer: None,
        blocking: Arc::new(Semaphore::new(1)),
        preparation: Arc::new(Semaphore::new(1)),
        execution: Arc::new(Semaphore::new(1)),
        cold_owners: retained_audit::ColdOwners::new(1).unwrap(),
        full_owners: FullOwners::new(1).unwrap(),
        stopping: Arc::new(AtomicBool::new(false)),
        fenced: Arc::new(AtomicBool::new(false)),
    });
    let accepted = service
        .dispatch(EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: PROFILE.into(),
            credential: String::new(),
            request: launch(launch_id),
        })
        .await
        .unwrap();
    assert!(
        accepted.run.is_some(),
        "accepted launch prepares deferred execution"
    );
    let BrokerReplyV1::Accepted {
        operation_id,
        replayed,
        ..
    } = accepted.reply
    else {
        panic!("matching native launch must be accepted");
    };
    assert_eq!(operation_id, Fixture::operation(launch_id));
    assert!(!replayed);
    assert_eq!(gateway.calls.lock().unwrap().len(), 1);
    let scope = crate::broker::service::profile_journal_scope(&service.registry, &profile).unwrap();
    let writer = service.writer(PROFILE, &scope).await.unwrap();
    let stored = writer.load(operation_id).await.unwrap().unwrap();
    assert_eq!(
        stored.intent().native_launch(),
        Some(&crate::broker::intent::OwnedLaunchCommitmentV1 {
            conversation: None,
            launch_operation_id: launch_id,
            material_hash: good_hash,
        })
    );
    // Replay returns the exact durable acceptance without reading material again.
    let replayed = service
        .dispatch(EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: PROFILE.into(),
            credential: String::new(),
            request: launch(launch_id),
        })
        .await
        .unwrap();
    assert!(replayed.run.is_none());
    assert!(matches!(
        replayed.reply,
        BrokerReplyV1::Accepted {
            operation_id: same,
            replayed: true,
            ..
        } if same == operation_id
    ));
    assert_eq!(gateway.calls.lock().unwrap().len(), 1);
}

/// Review n9: the retirement reconciler does not skip an owned profile, it
/// checks that no accepted job exists there. Rejected launches leave nothing
/// to retire and never fence the service.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owned_profile_with_only_rejected_launches_has_nothing_to_retire() {
    let launch_id = Uuid::new_v4();
    let (fixture, _enforcer_root, _peer) =
        open_gate_fixture(vec![material(launch_id)], Vec::new()).await;
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
    // Before any reservation, there is no journal to scan.
    assert_eq!(
        fixture.service.refuse_unsettled_owned_jobs(&profile).await,
        Ok(())
    );
    assert!(matches!(
        fixture
            .send(OWNED_ENVELOPE_VERSION, "", launch(launch_id))
            .await,
        Ok(BrokerReplyV1::Rejected { .. })
    ));
    assert_eq!(
        fixture.service.refuse_unsettled_owned_jobs(&profile).await,
        Ok(())
    );
    assert!(!fixture.service.fenced.load(Ordering::SeqCst));
}

/// Review m6' (29 November 2026): the fencing branch of the owned retirement
/// check. An accepted job under an owned profile, which no owned path could
/// settle or retire, fences the service instead of being skipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_owned_job_fences_the_service_at_retirement() {
    use crate::broker::journal::{BindingInputs, JournalLimitsV1};
    let fixture = Fixture::new(Vec::new()).unwrap();
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
    let scope =
        crate::broker::service::profile_journal_scope(&fixture.service.registry, &profile).unwrap();
    // The journal the service opens later, holding one accepted job, as a
    // build that accepted owned jobs would have left it.
    {
        let journals = fixture
            .service
            .root
            .persistent_child("journals", true)
            .unwrap()
            .unwrap();
        let directory = journals.persistent_child(PROFILE, true).unwrap().unwrap();
        let journal = Journal::open(
            &directory,
            scope,
            &fixture.service.material.exclusions,
            JournalLimitsV1::default(),
            ControlSecrets::new(Vec::new()).unwrap(),
        )
        .unwrap();
        let operation = Uuid::new_v4();
        let mut plan: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/broker_intent-plan-v3.json"
        )))
        .unwrap();
        plan["version"] = json!(1);
        plan["operation_id"] = json!(operation.to_string());
        // The journal scope binds the profile's gateway origin.
        plan["options"]["gateway"] = json!(profile.gateway);
        plan["options"]["profile"] = json!("strict");
        plan["options"]["network"] = json!("none");
        plan["options"]["provider"] = json!("generic");
        plan["options"]["argv"] = json!(["/usr/bin/id"]);
        for field in [
            "client",
            "auth_mode",
            "client_profile",
            "providers_file",
            "prompt",
            "model",
        ] {
            plan["options"].as_object_mut().unwrap().remove(field);
        }
        plan["request"]["profile"] = json!("strict");
        plan["request"]["agent_id"] = json!("generic-22222222-2222-4222-8222-222222222222");
        plan["request"]["command"]["argv"] = json!(["/usr/bin/id"]);
        plan["request"]
            .as_object_mut()
            .unwrap()
            .remove("provider_resolution");
        plan["provider_input"] = serde_json::Value::Null;
        plan["provider_credential"] = serde_json::Value::Null;
        let intent = crate::broker::intent::ExecutionIntentV1::from_plan_bytes(
            &serde_json::to_vec(&plan).unwrap(),
        )
        .unwrap();
        let ReserveResult::New(ticket) = journal
            .reserve(operation, br#"{"fencing_fixture":true}"#)
            .unwrap()
        else {
            panic!("a fresh reservation");
        };
        let initial = crate::runner::CheckpointPayloadV1::initial(&intent).unwrap();
        journal
            .accept(ticket, &intent, BindingInputs::None, &initial)
            .unwrap();
    }
    assert_eq!(
        fixture.service.refuse_unsettled_owned_jobs(&profile).await,
        Err(BrokerErrorCodeV1::NeedsReconciliation)
    );
    assert!(fixture.service.fenced.load(Ordering::SeqCst));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_human_stop_of_a_never_accepted_launch_needs_no_cancellation() {
    let launch_id = Uuid::new_v4();
    let (fixture, _enforcer_root, _peer) =
        open_gate_fixture(vec![material(launch_id)], Vec::new()).await;
    // The launch is reserved here and rejected: its decision member is unwired.
    assert!(matches!(
        fixture
            .send(OWNED_ENVELOPE_VERSION, "", launch(launch_id))
            .await,
        Ok(BrokerReplyV1::Rejected { .. })
    ));
    let stop = |launch_operation_id| crate::control::session_stop::OwnedStopInboxEntryV1 {
        stop_operation_id: Uuid::new_v4(),
        stop_id: Uuid::new_v4().to_string(),
        launch_operation_id,
        session_id: Uuid::new_v4(),
        stop_audit_seq: 1,
    };
    for entry in [stop(launch_id), stop(Uuid::new_v4())] {
        assert_eq!(
            fixture.service.native_stop(PROFILE, &entry).await,
            super::poller::EntryOutcome::Settled
        );
    }
    // The rejection stays the job's durable outcome; no cancellation exists.
    assert!(matches!(
        fixture
            .send(OWNED_ENVELOPE_VERSION, "", launch(launch_id))
            .await,
        Ok(BrokerReplyV1::Rejected { replayed: true, .. })
    ));
    // One STOP has one cancellation command, distinct from its operation: a
    // fixed vector of the derivation, computed independently.
    let operation = id("33333333-3333-4333-8333-333333333333");
    assert_eq!(
        native_stop_command(operation),
        id("5525ac9f-3d35-8f2f-bf53-c08f6e203db6")
    );
    assert_ne!(
        native_stop_command(operation),
        native_stop_command(Uuid::new_v4())
    );
}

fn seed_accepted_owned_job(
    service: &Service,
    profile: &ControlProfileV1,
    operation: Uuid,
) -> AcceptedJobV1 {
    use crate::broker::journal::{BindingInputs, JournalLimitsV1};
    let scope = crate::broker::service::profile_journal_scope(&service.registry, profile).unwrap();
    let journals = service
        .root
        .persistent_child("journals", true)
        .unwrap()
        .unwrap();
    let directory = journals.persistent_child(PROFILE, true).unwrap().unwrap();
    let journal = Journal::open(
        &directory,
        scope,
        &service.material.exclusions,
        JournalLimitsV1::default(),
        ControlSecrets::new(Vec::new()).unwrap(),
    )
    .unwrap();
    let mut plan: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/broker_intent-plan-v3.json"
    )))
    .unwrap();
    plan["version"] = json!(1);
    plan["operation_id"] = json!(operation.to_string());
    plan["options"]["config_dir"] = json!(profile.config_dir);
    plan["options"]["gateway"] = json!(profile.gateway);
    plan["options"]["runtime"] = json!(profile.runtime);
    plan["options"]["runtime_program"] = json!(profile.runtime_program);
    plan["options"]["runtime_endpoint"] = json!(profile.runtime_endpoint);
    plan["options"]["image"] = json!(profile.image);
    plan["options"]["profile"] = json!(profile.policy_profile);
    plan["options"]["network"] = json!(profile.network);
    plan["options"]["allow_rootful_runtime"] = json!(profile.allow_rootful_runtime);
    plan["options"]["timeout"] = json!(u64::from(profile.max_timeout_seconds).min(60));
    plan["options"]["provider"] = json!("generic");
    plan["options"]["argv"] = json!(["/usr/bin/id"]);
    for field in [
        "client",
        "auth_mode",
        "client_profile",
        "providers_file",
        "prompt",
        "model",
    ] {
        plan["options"].as_object_mut().unwrap().remove(field);
    }
    plan["request"]["profile"] = json!("strict");
    plan["request"]["agent_id"] = json!("generic-22222222-2222-4222-8222-222222222222");
    plan["request"]["command"]["argv"] = json!(["/usr/bin/id"]);
    plan["request"]
        .as_object_mut()
        .unwrap()
        .remove("provider_resolution");
    plan["provider_input"] = serde_json::Value::Null;
    plan["provider_credential"] = serde_json::Value::Null;
    let intent = crate::broker::intent::ExecutionIntentV1::from_plan_bytes(
        &serde_json::to_vec(&plan).unwrap(),
    )
    .unwrap();
    let ReserveResult::New(ticket) = journal
        .reserve(operation, br#"{"owned_recovery_fixture":true}"#)
        .unwrap()
    else {
        panic!("expected fresh journal reservation");
    };
    let initial = crate::runner::CheckpointPayloadV1::initial(&intent).unwrap();
    journal
        .accept(ticket, &intent, BindingInputs::None, &initial)
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn fenced_or_no_enforcer_launch_returns_needs_reconciliation_without_reserving() {
    let launch_id = Uuid::new_v4();
    let fixture = Fixture::new(vec![material(launch_id)]).unwrap();
    let err = fixture
        .send(OWNED_ENVELOPE_VERSION, "", launch(launch_id))
        .await
        .err();
    assert_eq!(
        err,
        Some(BrokerErrorCodeV1::NeedsReconciliation),
        "closed start gate must return NeedsReconciliation rather than masking as preparation_failed"
    );
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
    let scope =
        crate::broker::service::profile_journal_scope(&fixture.service.registry, &profile).unwrap();
    let writer = fixture.service.writer(PROFILE, &scope).await.unwrap();
    assert!(
        writer
            .status(Fixture::operation(launch_id))
            .await
            .unwrap()
            .is_none(),
        "refused launch must leave no journal reservation"
    );
    assert!(
        fixture.service.reserve_full_owner().is_ok(),
        "refused launch must hold no full owner slot"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn known_prestart_failure_classifies_prestart_vs_post_start_without_wedging_broker() {
    use crate::broker::lifecycle::{LocalFailureCodeV1, LocalFailurePhaseV1};

    let fixture = Fixture::new(Vec::new()).unwrap();
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
    let op_prestart = Uuid::new_v4();
    let op_poststart = Uuid::new_v4();
    let seeded_pre = seed_accepted_owned_job(&fixture.service, &profile, op_prestart);
    let _seeded_post = seed_accepted_owned_job(&fixture.service, &profile, op_poststart);
    assert!(
        known_prestart_failure(&seeded_pre),
        "accepted job with no created worker is a known pre-start state"
    );
    let scope =
        crate::broker::service::profile_journal_scope(&fixture.service.registry, &profile).unwrap();
    let writer = fixture.service.writer(PROFILE, &scope).await.unwrap();
    writer
        .append_command(
            op_prestart,
            Uuid::new_v4(),
            LocalCommandRequestV1::FailureObserved {
                phase: LocalFailurePhaseV1::Import,
                code: LocalFailureCodeV1::Unavailable,
            },
        )
        .await
        .unwrap();
    let after_import = writer.load(op_prestart).await.unwrap().unwrap();
    assert!(
        known_prestart_failure(&after_import),
        "import failure before worker creation must not wedge the broker"
    );
    writer
        .append_command(
            op_prestart,
            Uuid::new_v4(),
            LocalCommandRequestV1::FailureObserved {
                phase: LocalFailurePhaseV1::ImportVerification,
                code: LocalFailureCodeV1::IoFailed,
            },
        )
        .await
        .unwrap();
    let after_verify = writer.load(op_prestart).await.unwrap().unwrap();
    assert!(known_prestart_failure(&after_verify));

    writer
        .append_command(
            op_poststart,
            Uuid::new_v4(),
            LocalCommandRequestV1::FailureObserved {
                phase: LocalFailurePhaseV1::Worker,
                code: LocalFailureCodeV1::Unavailable,
            },
        )
        .await
        .unwrap();
    let after_worker = writer.load(op_poststart).await.unwrap().unwrap();
    assert!(
        !known_prestart_failure(&after_worker),
        "post-start worker failure must keep fail-closed reconciliation"
    );
    assert!(!fixture.service.full_owners.has_failure());
    assert!(!fixture.service.fenced.load(Ordering::SeqCst));
    assert!(fixture.base.join("config").exists());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fenced_owned_broker_serves_reads_terminal_result_export_gate_and_owned_recovery_resume() {
    let rejected_launch = Uuid::new_v4();
    let fenced_launch = Uuid::new_v4();
    let (fixture, _enforcer_root, _peer) = open_gate_fixture(
        vec![material(rejected_launch), material(fenced_launch)],
        Vec::new(),
    )
    .await;
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
    let accepted_op = Uuid::new_v4();
    let _accepted = seed_accepted_owned_job(&fixture.service, &profile, accepted_op);
    let rejected_op = Fixture::operation(rejected_launch);
    assert!(matches!(
        fixture
            .send(OWNED_ENVELOPE_VERSION, "", launch(rejected_launch))
            .await,
        Ok(BrokerReplyV1::Rejected {
            operation_id,
            code: RejectionCodeV1::PreparationFailed,
            ..
        }) if operation_id == rejected_op
    ));

    // Fence admission and verify owned read-only + recovery + launch error propagation.
    fixture.service.fenced.store(true, Ordering::SeqCst);

    // 1. Launch while fenced returns real NeedsReconciliation (not masked preparation_failed)
    // and leaves no reservation.
    assert_eq!(
        fixture
            .send(OWNED_ENVELOPE_VERSION, "", launch(fenced_launch))
            .await
            .err(),
        Some(BrokerErrorCodeV1::NeedsReconciliation)
    );

    // 2. Read-only list, status, and terminal/refused result remain available while fenced.
    let BrokerReplyV1::Page { entries, .. } = fixture
        .send(
            OWNED_ENVELOPE_VERSION,
            "",
            BrokerCommandV1::List {
                after: None,
                limit: 10,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Page from fenced owned list");
    };
    assert!(
        entries
            .iter()
            .any(|entry| entry.operation_id == accepted_op)
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.operation_id == rejected_op)
    );

    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Status {
                    operation_id: rejected_op,
                },
            )
            .await,
        Ok(BrokerReplyV1::Status { status }) if status.state == JobStateV1::Rejected
    ));
    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Status {
                    operation_id: accepted_op,
                },
            )
            .await,
        Ok(BrokerReplyV1::Status { status }) if status.state == JobStateV1::Accepted
    ));
    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Result {
                    version: JOB_RESULT_VERSION,
                    operation_id: rejected_op,
                },
            )
            .await,
        Ok(BrokerReplyV1::Result { result })
            if matches!(result.outcome, JobResultOutcomeV1::Refused { .. })
    ));
    // Non-terminal job result and export stay fenced until reconciled.
    assert_eq!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Result {
                    version: JOB_RESULT_VERSION,
                    operation_id: accepted_op,
                },
            )
            .await
            .err(),
        Some(BrokerErrorCodeV1::NeedsReconciliation)
    );
    assert_eq!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Export {
                    operation_id: accepted_op,
                    command_id: Uuid::new_v4(),
                    destination: fixture.base.join("exports/out"),
                },
            )
            .await
            .err(),
        Some(BrokerErrorCodeV1::NeedsReconciliation)
    );

    // 3. Owned recovery-status and recovery-inventory work on owned profiles.
    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::RecoveryStatus {
                    operation_id: accepted_op,
                },
            )
            .await,
        Ok(BrokerReplyV1::RecoveryStatus { status }) if status.operation_id == accepted_op
    ));
    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::RecoveryInventory {
                    after: None,
                    limit: 10,
                },
            )
            .await,
        Ok(BrokerReplyV1::RecoveryInventory { inventory })
            if inventory.entries.iter().any(|entry| entry.operation_id == accepted_op)
    ));

    // 4. Resume refuses unknown operations without lifting the fence, and lifts
    // the fence once reconciliation invariants hold.
    assert_eq!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Resume {
                    operation_id: Uuid::new_v4(),
                    command_id: Uuid::new_v4(),
                },
            )
            .await
            .err(),
        Some(BrokerErrorCodeV1::InvalidInput)
    );
    assert!(fixture.service.fenced.load(Ordering::SeqCst));

    let resume_command = Uuid::new_v4();
    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Resume {
                    operation_id: accepted_op,
                    command_id: resume_command,
                },
            )
            .await,
        Ok(BrokerReplyV1::CommandAcknowledged {
            operation_id,
            command_id,
            ..
        }) if operation_id == accepted_op && command_id == resume_command
    ));
    assert!(
        !fixture.service.fenced.load(Ordering::SeqCst),
        "owned resume must lift the fence after verifying clean reconciliation state"
    );

    // Negative control: without an admission-ready enforcer, owned resume refuses and stays fenced.
    let no_enforcer = Fixture::new(Vec::new()).unwrap();
    let no_enforcer_profile = no_enforcer
        .service
        .registry
        .profile(PROFILE)
        .unwrap()
        .clone();
    let op_no_enforcer = Uuid::new_v4();
    let _ = seed_accepted_owned_job(&no_enforcer.service, &no_enforcer_profile, op_no_enforcer);
    no_enforcer.service.fenced.store(true, Ordering::SeqCst);
    assert_eq!(
        no_enforcer
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Resume {
                    operation_id: op_no_enforcer,
                    command_id: Uuid::new_v4(),
                },
            )
            .await
            .err(),
        Some(BrokerErrorCodeV1::NeedsReconciliation)
    );
    assert!(no_enforcer.service.fenced.load(Ordering::SeqCst));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_launch_refuses_control_secret_straddling_16kib_and_filename_leaving_no_tar() {
    const CANARY: &str = "AG_OWNED_IMPORT_CANARY_03011_SECRET";

    let assert_no_staged_tar = |base: &Path| {
        let sessions = base.join("config/sessions");
        if sessions.exists() {
            let tar_count = std::fs::read_dir(&sessions)
                .unwrap()
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("tar"))
                .count();
            assert_eq!(tar_count, 0, "refused import must leave no staged .tar");
        }
    };

    // Case A: secret straddling 16 KiB read chunk boundary (offset 16364).
    let launch_boundary = Uuid::new_v4();
    let (fixture_a, _root_a, _peer_a) = open_gate_fixture_with_setup(
        vec![material(launch_boundary)],
        Vec::new(),
        vec![CANARY.to_owned()],
        |base| {
            let mut payload = vec![b'a'; 16364];
            payload.extend_from_slice(CANARY.as_bytes());
            std::fs::write(base.join("sources/project/straddle.txt"), payload)?;
            Ok(())
        },
    )
    .await;
    assert!(matches!(
        fixture_a
            .send(OWNED_ENVELOPE_VERSION, "", launch(launch_boundary))
            .await,
        Ok(BrokerReplyV1::Rejected {
            phase: RejectionPhaseV1::SubmissionPreparation,
            code: RejectionCodeV1::SecretPolicyRefused,
            replayed: false,
            ..
        })
    ));
    assert_no_staged_tar(&fixture_a.base);

    // Case B: secret embedded in filename (`note-<canary>.txt`).
    let launch_name = Uuid::new_v4();
    let (fixture_b, _root_b, _peer_b) = open_gate_fixture_with_setup(
        vec![material(launch_name)],
        Vec::new(),
        vec![CANARY.to_owned()],
        |base| {
            std::fs::write(
                base.join("sources/project")
                    .join(format!("note-{CANARY}.txt")),
                b"benign content",
            )?;
            Ok(())
        },
    )
    .await;
    assert!(matches!(
        fixture_b
            .send(OWNED_ENVELOPE_VERSION, "", launch(launch_name))
            .await,
        Ok(BrokerReplyV1::Rejected {
            phase: RejectionPhaseV1::SubmissionPreparation,
            code: RejectionCodeV1::SecretPolicyRefused,
            replayed: false,
            ..
        })
    ));
    assert_no_staged_tar(&fixture_b.base);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full3_fresh_cold_restart_accepts_settled_journal_and_refuses_unsettled_jobs() {
    let settled_op = Uuid::new_v4();
    let (fixture, _root, _peer) = open_gate_fixture(Vec::new(), Vec::new()).await;
    let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();

    // 1. Negative control: an accepted job at revision 0 (never reached terminal,
    // failure, or cancellation) MUST keep blocking fresh Full3 genesis.
    let _accepted = seed_accepted_owned_job(&fixture.service, &profile, settled_op);
    let Err(err) = super::verify_fresh_installation(
        &fixture.service.root,
        &fixture.service.registry,
        &fixture.service.material,
    ) else {
        panic!("unsettled rev-0 job must refuse fresh Full3 genesis");
    };
    assert!(
        format!("{err:#}").contains("fresh enforcer requires empty or fully settled"),
        "unexpected error: {err:#}"
    );

    // 2. Durably cancel the job (zero Arms, no worker ever created -> settled),
    // simulating clean settlement before a foreground SIGINT shutdown.
    let scope =
        crate::broker::service::profile_journal_scope(&fixture.service.registry, &profile).unwrap();
    let journals = fixture
        .service
        .root
        .persistent_child("journals", false)
        .unwrap()
        .unwrap();
    let dir = journals.persistent_child(PROFILE, false).unwrap().unwrap();
    let journal = Journal::open(
        &dir,
        scope,
        &fixture.service.material.exclusions,
        crate::broker::journal::JournalLimitsV1::default(),
        ControlSecrets::new(Vec::new()).unwrap(),
    )
    .unwrap();
    let cancel_cmd = Uuid::new_v4();
    let stops = crate::broker::journal::StopJournal::from_full(&journal);
    stops
        .append_cancel_from(
            settled_op,
            cancel_cmd,
            Some(crate::broker::lifecycle::CancelOriginV1::TrustedControlLocal { local_uid: 501 }),
        )
        .unwrap();
    drop(stops);
    drop(journal);

    // 3. After clean settlement, verify_fresh_installation accepts the non-empty
    // confirmed journal, and restore_stops promotes it directly to an unfenced
    // Full writer that both reads the settled history and admits new jobs.
    let reports = super::verify_fresh_installation(
        &fixture.service.root,
        &fixture.service.registry,
        &fixture.service.material,
    )
    .expect("fully settled confirmed journal must permit fresh Full3 cold restart");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].jobs().len(), 1);
    assert!(reports[0].jobs()[0].is_settled_for_fresh_genesis());
    drop(reports);

    fixture.service.restore_stops().await;
    assert!(
        !fixture.service.fenced.load(Ordering::SeqCst),
        "cold restart on a settled journal must keep admissions unfenced"
    );
    assert!(matches!(
        fixture
            .send(
                OWNED_ENVELOPE_VERSION,
                "",
                BrokerCommandV1::Status {
                    operation_id: settled_op,
                },
            )
            .await,
        Ok(BrokerReplyV1::Status { status })
            if status.operation_id == settled_op && status.cancel_requested
    ));
}

mod poller_tests {
    //! Reviews M-a, MJ2 and L-a (29 November 2026): one inbox entry never
    //! holds back the entries behind it; a final refusal is recorded and
    //! skipped; STOPs keep being polled where launches are not.
    use super::super::poller::{EntryOutcome, Inbox, InboxCursor, Pending};
    use super::*;

    fn stop_entry(launch: Uuid, seq: i64) -> serde_json::Value {
        json!({
            "stop_operation_id": Uuid::new_v4(),
            "stop_id": Uuid::new_v4().to_string(),
            "launch_operation_id": launch,
            "session_id": Uuid::new_v4(),
            "stop_audit_seq": seq,
        })
    }

    fn owned(fixture: &Fixture) -> Arc<OwnedProfileExecution> {
        Arc::clone(
            fixture
                .service
                .registry
                .owned_executions
                .get()
                .and_then(|channels| channels.get(PROFILE))
                .expect("the fixture's owned channel"),
        )
    }

    async fn reserve(fixture: &Fixture, launch: Uuid) -> crate::broker::journal::ReservationTicket {
        let profile = fixture.service.registry.profile(PROFILE).unwrap().clone();
        let scope =
            crate::broker::service::profile_journal_scope(&fixture.service.registry, &profile)
                .unwrap();
        let writer = fixture.service.writer(PROFILE, &scope).await.unwrap();
        match writer
            .reserve_with_mode(
                Fixture::operation(launch),
                br#"{"poller_fixture":true}"#.to_vec(),
                ReservationMode::AllowNew(None),
            )
            .await
            .unwrap()
        {
            ReserveResult::New(ticket) => ticket,
            _ => panic!("a fresh reservation"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn one_stuck_stop_never_holds_back_the_stops_behind_it() {
        let (held, interrupted, never) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let page = json!({
            "version": 1,
            "entries": [stop_entry(held, 1), stop_entry(interrupted, 2), stop_entry(never, 3)],
            "next_after_seq": null,
        });
        let fixture = Fixture::with_pages(Vec::new(), vec![(Member::StopInbox, page)]).unwrap();
        let owned = owned(&fixture);
        // One reservation still held in this process, one interrupted before
        // its acceptance (its ticket dropped), one launch never reserved.
        let ticket = reserve(&fixture, held).await;
        drop(reserve(&fixture, interrupted).await);
        let mut cursor = InboxCursor::default();
        fixture
            .service
            .poll_inbox(PROFILE, &owned, Inbox::Stop, &mut cursor)
            .await;
        assert_eq!(cursor.after, Some(3), "every entry was consumed");
        assert_eq!(
            cursor.deferred.keys().copied().collect::<Vec<_>>(),
            vec![1],
            "only the reservation still in progress waits"
        );
        assert!(matches!(cursor.deferred.get(&1), Some(Pending::Stop(_))));
        // Once that reservation is no longer held, the retried STOP settles:
        // an interrupted reservation was never accepted, nothing to cancel.
        drop(ticket);
        fixture
            .service
            .poll_inbox(PROFILE, &owned, Inbox::Stop, &mut cursor)
            .await;
        assert!(cursor.deferred.is_empty());
    }

    /// A full deferral list stops the page before the entry it cannot keep,
    /// reports that once, and resumes from that entry once room frees up.
    #[tokio::test(flavor = "current_thread")]
    async fn a_full_deferral_list_stops_the_page_and_reports_it_once() {
        let (first, second, never) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let page = json!({
            "version": 1,
            "entries": [stop_entry(first, 1), stop_entry(second, 2), stop_entry(never, 3)],
            "next_after_seq": null,
        });
        let fixture = Fixture::with_pages(Vec::new(), vec![(Member::StopInbox, page)]).unwrap();
        let owned = owned(&fixture);
        let tickets = [
            reserve(&fixture, first).await,
            reserve(&fixture, second).await,
        ];
        let mut cursor = InboxCursor::with_limit(1);
        for _ in 0..2 {
            fixture
                .service
                .poll_inbox(PROFILE, &owned, Inbox::Stop, &mut cursor)
                .await;
            assert_eq!(
                cursor.after,
                Some(1),
                "the page stops before the second STOP"
            );
            assert_eq!(cursor.deferred.keys().copied().collect::<Vec<_>>(), vec![1]);
            assert!(cursor.backlog_reported, "the full list is reported, once");
        }
        drop(tickets);
        fixture
            .service
            .poll_inbox(PROFILE, &owned, Inbox::Stop, &mut cursor)
            .await;
        assert_eq!(cursor.after, Some(3));
        assert!(cursor.deferred.is_empty());
        assert!(!cursor.backlog_reported);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_launch_is_skipped_and_the_launch_behind_it_still_runs() {
        let (unknown, open) = (Uuid::new_v4(), Uuid::new_v4());
        let entry = |launch: Uuid, seq: i64| {
            json!({
                "launch_operation_id": launch,
                "session_id": Uuid::new_v4(),
                "launch_target_id": id(TARGET),
                "target_revision": 1,
                "launch_audit_seq": seq,
            })
        };
        let page = json!({
            "version": 1,
            "entries": [entry(unknown, 1), entry(open, 2)],
            "next_after_seq": null,
        });
        let (fixture, _enforcer_root, _peer) =
            open_gate_fixture(vec![material(open)], vec![(Member::LaunchInbox, page)]).await;
        let owned = owned(&fixture);
        let mut cursor = InboxCursor::default();
        fixture
            .service
            .poll_inbox(PROFILE, &owned, Inbox::Launch, &mut cursor)
            .await;
        assert_eq!(cursor.after, Some(2));
        assert!(cursor.deferred.is_empty(), "a final refusal is not kept");
        // The unknown launch was refused at its material read; the open one
        // reached its durable preparation rejection (mismatched source identity).
        assert_eq!(
            fixture.service.native_execute(PROFILE, unknown).await,
            EntryOutcome::Refused(BrokerErrorCodeV1::NotFound)
        );
        assert!(matches!(
            fixture.send(OWNED_ENVELOPE_VERSION, "", launch(open)).await,
            Ok(BrokerReplyV1::Rejected {
                code: RejectionCodeV1::PreparationFailed,
                replayed: true,
                ..
            })
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_inbox_read_keeps_its_cursor_and_its_cause() {
        // No page is served: the control plane answers not_found.
        let fixture = Fixture::new(Vec::new()).unwrap();
        let owned = owned(&fixture);
        let mut cursor = InboxCursor::default();
        fixture
            .service
            .poll_inbox(PROFILE, &owned, Inbox::Stop, &mut cursor)
            .await;
        assert_eq!(cursor.after, None);
        assert_eq!(cursor.last_failure, Some(BrokerErrorCodeV1::NotFound));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_fenced_or_stopping_service_polls_stops_but_no_launch() {
        let fixture = Fixture::new(Vec::new()).unwrap();
        assert!(fixture.service.polls_launches());
        fixture.service.fenced.store(true, Ordering::SeqCst);
        assert!(!fixture.service.polls_launches());
        fixture.service.fenced.store(false, Ordering::SeqCst);
        fixture.service.stopping.store(true, Ordering::SeqCst);
        assert!(!fixture.service.polls_launches());
    }
}

/// QA only, on a Linux runner with passwordless `sudo` (decision D4 of 29
/// November 2026): another OS user that can reach the private socket never
/// reaches the local emergency STOP. The child runs as root, which passes
/// the directory permissions, so the peer-uid check alone must refuse it.
/// Both tests are ignored by default; the QA conductor step runs the parent
/// explicitly, and the parent runs the child under `sudo`.
#[cfg(target_os = "linux")]
mod foreign_uid {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;

    const SOCKET: &str = "AI_GUARD_QA_FOREIGN_UID_SOCKET";
    const PARENT_UID: &str = "AI_GUARD_QA_FOREIGN_UID_PARENT";
    const CHILD: &str = "broker::service::server::native_launch::tests::foreign_uid::foreign_uid_child_sends_a_well_formed_local_stop";

    fn socket_under(root: &std::path::Path) -> std::path::PathBuf {
        use std::os::unix::fs::FileTypeExt;
        let mut pending = vec![root.to_path_buf()];
        let mut found = Vec::new();
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    pending.push(entry.path());
                } else if kind.is_socket() {
                    found.push(entry.path());
                }
            }
        }
        assert_eq!(found.len(), 1, "one private listener");
        found.pop().unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "QA only: Linux with passwordless sudo, run by the foreign-uid conductor step"]
    async fn a_foreign_os_user_never_reaches_the_local_emergency_stop() {
        let fixture = Fixture::new(vec![material(Uuid::new_v4())]).unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&served);
        let serving = Arc::clone(&fixture.service);
        let peer = owned_ipc_peer::OwnedIpcPeer::start(move |stream| {
            counted.fetch_add(1, Ordering::SeqCst);
            let serving = Arc::clone(&serving);
            async move {
                Box::pin(serving.connection(stream)).await;
                Ok(())
            }
        })
        .await
        .unwrap();
        let socket = socket_under(&peer.root);
        let parent = crate::broker::local_ipc::effective_uid();
        let executable = std::env::current_exe().unwrap();
        let status = tokio::task::spawn_blocking(move || {
            std::process::Command::new("sudo")
                .args(["-n", "env"])
                .arg(format!("{SOCKET}={}", socket.display()))
                .arg(format!("{PARENT_UID}={parent}"))
                .arg(executable)
                .args([CHILD, "--exact", "--ignored", "--test-threads=1"])
                .status()
        })
        .await
        .unwrap()
        .expect("passwordless sudo is a prerequisite of this QA step");
        assert!(status.success(), "the foreign client observes its refusal");
        assert_eq!(
            served.load(Ordering::SeqCst),
            0,
            "nothing from another OS user is dispatched"
        );
        // The listener refused the peer itself, with its closed class.
        let refusal = peer.finish().await.unwrap_err();
        assert_eq!(
            refusal.downcast_ref::<crate::broker::local_ipc::IpcError>(),
            Some(&crate::broker::local_ipc::IpcError::Unauthorized)
        );
        assert_eq!(fixture.calls(), 0, "nothing was read from the gateway");
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "QA only: the foreign process of the test above"]
    async fn foreign_uid_child_sends_a_well_formed_local_stop() {
        let socket = std::env::var_os(SOCKET).expect("run only by its parent test");
        let parent: u32 = std::env::var(PARENT_UID).unwrap().parse().unwrap();
        assert_ne!(
            crate::broker::local_ipc::effective_uid(),
            parent,
            "the child runs as another OS user"
        );
        // A raw connection: the product client would refuse this broker's
        // uid itself, before sending anything.
        let mut stream = tokio::net::UnixStream::connect(&socket)
            .await
            .expect("root passes the directory permissions");
        let envelope = EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: PROFILE.into(),
            credential: String::new(),
            request: BrokerCommandV1::Cancel {
                operation_id: Uuid::new_v4(),
                command_id: Uuid::new_v4(),
            },
        };
        // The write may land in the socket buffer or fail after the close.
        let _ = crate::broker::local_ipc::write_frame(
            &mut stream,
            &envelope,
            512 * 1024,
            Duration::from_secs(15),
        )
        .await;
        let mut answer = [0_u8; 64];
        match tokio::time::timeout(Duration::from_secs(30), stream.read(&mut answer)).await {
            Ok(Ok(0) | Err(_)) => {}
            Ok(Ok(bytes)) => panic!("a foreign OS user received {bytes} reply bytes"),
            Err(_) => panic!("the listener neither refused nor answered"),
        }
    }
}

#[test]
fn check_material_with_egress_accepts_managed_batch_egress_and_refuses_drift() {
    use crate::{
        control::{EgressLaunchV1, NetworkV1},
        provider::{
            AuthMode, ChoiceSource, ClientKind, ClientTransport, ProviderChoiceProvenanceV1,
            ProviderResolutionV1,
        },
    };
    let directory = tempfile::tempdir().unwrap();
    let mut profile = owned_operator_profile(directory.path());
    profile.policy_profile = "observe".into();
    profile.managed_clients = true;
    profile.providers_file = Some(directory.path().join("providers.json"));
    let egress = EgressLaunchV1::broker_proxy(3128).unwrap();
    let launch_id = Uuid::new_v4();
    let resolution = ProviderResolutionV1 {
        version: 1,
        client: ClientKind::Codex,
        auth_mode: AuthMode::Api,
        transport: ClientTransport::Batch,
        profile_id: "codex-api".into(),
        profile_revision: 1,
        model: Some("gpt-6-luna".into()),
        credential_binding_id: Uuid::new_v4(),
        credential_names: vec![crate::provider::BOOTSTRAP_ENV.into()],
        invocation_preset_version: 1,
        provenance: ProviderChoiceProvenanceV1 {
            client: ChoiceSource::Cli,
            auth_mode: ChoiceSource::Cli,
            profile: ChoiceSource::Profile,
            model: ChoiceSource::Cli,
        },
    };
    let mut good = material(launch_id);
    good.execution.template.profile = "observe".into();
    good.execution.template.network = NetworkV1::None;
    good.execution.template.provider = "codex".into();
    good.execution.template.egress = Some(egress.clone());
    good.execution.template.command.argv =
        crate::provider::bootstrap_argv(&resolution, Some("Reply with OK")).unwrap();
    good.execution.template.provider_resolution = Some(resolution);
    assert_eq!(
        check_material_with_egress(&good, launch_id, id(BROKER), &profile, Some(&egress), now()),
        Ok(())
    );
    // Podman runtime matches Podman profile.
    let mut podman_profile = profile.clone();
    podman_profile.runtime = RuntimeKind::Podman;
    let mut podman_good = good.clone();
    podman_good.execution.template.runtime_kind = RuntimeKindV1::Podman;
    assert_eq!(
        check_material_with_egress(
            &podman_good,
            launch_id,
            id(BROKER),
            &podman_profile,
            Some(&egress),
            now()
        ),
        Ok(())
    );
    // Wrong egress port is refused.
    let other_egress = EgressLaunchV1::broker_proxy(3129).unwrap();
    assert_eq!(
        check_material_with_egress(
            &good,
            launch_id,
            id(BROKER),
            &profile,
            Some(&other_egress),
            now()
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    // Bridge network on template or profile is refused (Q2).
    let mut bridge_profile = profile.clone();
    bridge_profile.network = NetworkMode::Bridge;
    assert_eq!(
        check_material_with_egress(
            &good,
            launch_id,
            id(BROKER),
            &bridge_profile,
            Some(&egress),
            now()
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    // M80: Conversation + mediated egress (`broker_proxy_v1` + `network: none`) is now admitted
    // on owned_execution profiles, while `bridge` or missing profile egress remain refused.
    let mut conv = good.clone();
    conv.execution.template.capture_output = false;
    conv.execution.template.conversation = Some(
        crate::control::owned_conversation::ConversationSelectionV2 {
            profile: crate::control::owned_conversation::PROFILE.into(),
            protocol:
                crate::control::owned_conversation::ConversationProtocolV2::DeterministicPeerV1,
            client_revision: "1".into(),
        },
    );
    assert_eq!(
        check_material_with_egress(&conv, launch_id, id(BROKER), &profile, Some(&egress), now()),
        Ok(())
    );
    assert_eq!(
        check_material_with_egress(
            &conv,
            launch_id,
            id(BROKER),
            &bridge_profile,
            Some(&egress),
            now()
        ),
        Err(BrokerErrorCodeV1::Conflict)
    );
    // Missing profile egress is refused.
    assert_eq!(
        check_material_with_egress(&good, launch_id, id(BROKER), &profile, None, now()),
        Err(BrokerErrorCodeV1::Conflict)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_managed_egress_launch_accepts_replays_and_repeats_with_same_binding_id() {
    use crate::{
        control::{EgressLaunchV1, NetworkV1},
        provider::{
            AuthMode, ChoiceSource, ClientKind, ClientTransport, ProviderChoiceProvenanceV1,
            ProviderResolutionV1,
        },
    };
    let enforcer_root = crate::test_support::broker_ipc_tempdir::fixture("ag-me-", "fo/enforcer");
    let (enforcer, _peer) = super::super::full_owner_tests::empty_full_enforcer_in(
        &enforcer_root.path().canonicalize().unwrap(),
    )
    .await;
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let base = directory.path().canonicalize().unwrap();
    for child in ["broker", "config", "sources", "sources/project", "exports"] {
        Directory::open_or_create(&base.join(child)).unwrap();
    }
    let config_dir = Directory::open_existing(&base.join("config")).unwrap();
    let env_file = config_dir
        .persistent_create(
            "api.env",
            b"OPENAI_API_KEY=sk-synthetic-owned-egress-0123456789\n",
        )
        .unwrap();
    env_file.persistent_sync().unwrap();
    let providers_file = config_dir
        .persistent_create(
            "providers.json",
            &serde_json::to_vec(&json!({
                "version": 1,
                "profiles": [{
                    "id": "codex-api",
                    "revision": 1,
                    "client": "codex",
                    "auth_mode": "api",
                    "model": "gpt-6-luna",
                    "credential": {
                        "kind": "api_env_file",
                        "path": env_file.path(),
                        "key": "OPENAI_API_KEY"
                    }
                }]
            }))
            .unwrap(),
        )
        .unwrap();
    providers_file.persistent_sync().unwrap();
    config_dir.sync().unwrap();

    let mut reg = registry_wire(&base);
    reg["egress_resolver"] = json!({
        "version": 1,
        "host_resolver_approved": true,
        "control_ip_exclusions": ["127.0.0.1", "::1"]
    });
    reg["profiles"][0]["policy_profile"] = json!("observe");
    reg["profiles"][0]["network"] = json!("none");
    reg["profiles"][0]["managed_clients"] = json!(true);
    reg["profiles"][0]["providers_file"] = json!(providers_file.path());
    reg["profiles"][0]["egress"] =
        json!({"version": 1, "profile": "broker_proxy_v1", "proxy_port": 3128});
    let registry_root = Directory::open_or_create(&base.join("registry")).unwrap();
    let reg_file = registry_root
        .persistent_create("registry.json", &serde_json::to_vec(&reg).unwrap())
        .unwrap();
    reg_file.persistent_sync().unwrap();
    registry_root.sync().unwrap();
    let registry = Registry::load(reg_file.path()).unwrap();
    let profile = registry.profile(PROFILE).unwrap().clone();
    let real_identity =
        AuthorizedSource::open(&base.join("sources/project"), &profile.source_roots)
            .unwrap()
            .identity_hash()
            .unwrap();
    let egress = EgressLaunchV1::broker_proxy(3128).unwrap();
    let shared_binding_id = Uuid::new_v4();
    let build_material = |launch_id: Uuid| {
        let resolution = ProviderResolutionV1 {
            version: 1,
            client: ClientKind::Codex,
            auth_mode: AuthMode::Api,
            transport: ClientTransport::Batch,
            profile_id: "codex-api".into(),
            profile_revision: 1,
            model: Some("gpt-6-luna".into()),
            credential_binding_id: shared_binding_id,
            credential_names: vec![crate::provider::BOOTSTRAP_ENV.into()],
            invocation_preset_version: 1,
            provenance: ProviderChoiceProvenanceV1 {
                client: ChoiceSource::Cli,
                auth_mode: ChoiceSource::Cli,
                profile: ChoiceSource::Profile,
                model: ChoiceSource::Cli,
            },
        };
        let mut m = material(launch_id);
        m.execution.source_identity_hash = real_identity.clone();
        m.execution.template.profile = "observe".into();
        m.execution.template.network = NetworkV1::None;
        m.execution.template.provider = "codex".into();
        m.execution.template.egress = Some(egress.clone());
        m.execution.template.command.argv =
            crate::provider::bootstrap_argv(&resolution, Some("Reply with OK")).unwrap();
        m.execution.template.provider_resolution = Some(resolution);
        m
    };
    let launch_1 = Uuid::new_v4();
    let launch_2 = Uuid::new_v4();
    let mat_1 = build_material(launch_1);
    let mat_2 = build_material(launch_2);
    let gateway = Arc::new(FixtureGateway {
        responses: BTreeMap::from([
            (material_path(launch_1), serde_json::to_vec(&mat_1).unwrap()),
            (material_path(launch_2), serde_json::to_vec(&mat_2).unwrap()),
        ]),
        calls: Mutex::new(Vec::new()),
    });
    let transport: Arc<dyn crate::runner::broker::OwnedExecutionTransport> = gateway.clone();
    let channel = OwnedProfileExecution {
        client: Arc::new(crate::runner::broker::OwnedExecutionClient::new(
            transport,
            Redactor::new(Vec::new()),
            Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_0009),
        )),
        broker_id: id(BROKER),
    };
    assert!(
        registry
            .owned_executions
            .set(BTreeMap::from([(PROFILE.to_owned(), Arc::new(channel))]))
            .is_ok()
    );
    let service = Arc::new(Service {
        registry: Arc::new(registry),
        root: Directory::open_existing(&base.join("broker")).unwrap(),
        material: Arc::new(Material {
            literals: Vec::new(),
            files: Vec::new(),
            parents: Vec::new(),
            exclusions: FsExclusions::new(),
            complete: true,
        }),
        profiles: BTreeMap::from([(PROFILE.into(), Arc::new(ProfileJobs::new()))]),
        enforcer: Some(ServiceEnforcer::Native(enforcer.clone().into())),
        stop_enforcer: None,
        blocking: Arc::new(Semaphore::new(2)),
        preparation: Arc::new(Semaphore::new(2)),
        execution: Arc::new(Semaphore::new(2)),
        cold_owners: retained_audit::ColdOwners::new(2).unwrap(),
        full_owners: FullOwners::new(2).unwrap(),
        stopping: Arc::new(AtomicBool::new(false)),
        fenced: Arc::new(AtomicBool::new(false)),
    });

    // Launch 1 accepts durably with provider binding + mediated egress.
    let first = service
        .dispatch(EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: PROFILE.into(),
            credential: String::new(),
            request: launch(launch_1),
        })
        .await
        .unwrap();
    let BrokerReplyV1::Accepted {
        operation_id: op_1,
        replayed: false,
        ..
    } = first.reply
    else {
        panic!("expected fresh acceptance for launch 1");
    };
    assert!(first.run.is_some());
    drop(first.run);

    let scope = crate::broker::service::profile_journal_scope(&service.registry, &profile).unwrap();
    let writer = service.writer(PROFILE, &scope).await.unwrap();
    let stored_1 = writer.load(op_1).await.unwrap().unwrap();
    assert_eq!(stored_1.intent().egress(), Some(&egress));
    assert!(stored_1.intent().native_launch().is_some());
    let creds = crate::runner::broker::credentials_from_job(&stored_1, &config_dir)
        .unwrap()
        .expect("retained provider credential must load for accepted native owned egress job");
    assert!(
        creds
            .secrets()
            .iter()
            .any(|s| s == "sk-synthetic-owned-egress-0123456789")
    );

    // Replay of launch 1 returns replayed=true without a second gateway read.
    let replay = service
        .dispatch(EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: PROFILE.into(),
            credential: String::new(),
            request: launch(launch_1),
        })
        .await
        .unwrap();
    assert!(matches!(
        replay.reply,
        BrokerReplyV1::Accepted {
            operation_id,
            replayed: true,
            ..
        } if operation_id == op_1
    ));
    assert_eq!(gateway.calls.lock().unwrap().len(), 1);

    // Launch 2 of the SAME target revision with the SAME `credential_binding_id` also succeeds!
    let second = service
        .dispatch(EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: PROFILE.into(),
            credential: String::new(),
            request: launch(launch_2),
        })
        .await
        .unwrap();
    assert!(matches!(
        second.reply,
        BrokerReplyV1::Accepted {
            replayed: false,
            ..
        }
    ));
    assert_eq!(gateway.calls.lock().unwrap().len(), 2);
}
