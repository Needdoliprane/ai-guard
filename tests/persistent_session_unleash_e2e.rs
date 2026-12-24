//! Integration & Real-Docker E2E Suite:
//! - Long-lived persistent container sessions (`src/persistent_session/`)
//! - Per-tenant isolated SQLite stores (`0o600`, `PRAGMA trusted_schema = OFF`, `PRAGMA integrity_check`),
//!   uniform `NotFound` cross-tenant responses, and zero victim audit chain pollution
//! - Audit-BEFORE-effect + revocation-under-audit-outage (`audit: unavailable` + catch-up drain)
//! - Resilient `spawn_reconciling_kill_switch_watcher` (cold-restart reconciliation, `Lagged`
//!   recovery, verified `docker rm -f` + `inspect` retry)
//! - Confinement hardening (`--pull=never`, custom `user_uid:user_gid`, volume/network allowlists,
//!   `docker network inspect Internal == true`, streaming bounded + timed-out `snapshot_workspace`,
//!   strict Zero-Secret env allowlist & secret-value scanner)
//! - Authenticated `PersistentSessionHttpService` & `ovtp-ops-manifest.template.json` validation
//! - Portable GitHub `Unleash` (`307c3350`) <-> `ai-guard` (`GuardPort v1.1`)

#![cfg(unix)]

#[allow(dead_code)]
#[path = "support/relay_admission_fixture.rs"]
mod relay_admission_fixture;

use agentsandbox::{
    api::{GatewayState, OidcGatewayConfigV1, TenantGateway, gateway_router},
    audit::Store,
    control::*,
    guard_v1::{
        CONTRACT_V1_1,
        kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope},
        policy::{GuardProfileMode, GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig},
    },
    model::{CommandSpec, DecisionRequest},
    persistent_session::{
        AuditWriteStatusV1, AuthenticatedPersistentCallerV1, CliContainerRuntime,
        ContainerEngineKind, HttpCreatePersistentSessionRequestV1,
        HttpExecPersistentSessionRequestV1, HttpRevokePersistentSessionRequestV1,
        HttpStopPersistentSessionRequestV1, KillSwitchWatcherConfig,
        PersistentContainerHardeningV1, PersistentContainerRuntime, PersistentEgressModeV1,
        PersistentRevocationSource, PersistentSessionCreateRequestV1, PersistentSessionError,
        PersistentSessionHttpService, PersistentSessionManager, PersistentSessionManagerConfig,
        PersistentSessionPolicyV1, PersistentSessionQuotaV1, PersistentSessionStateV1,
        runtime::RawExecOutput,
    },
    policy::{self, Policy},
    redaction::Redactor,
    relay::RelayEndpointV1,
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tower::ServiceExt as _;
use uuid::Uuid;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

const RUNNER_TOKEN: &str = "ps-e2e-runner-token-0000000000000001";
const VIEWER_TOKEN: &str = "ps-e2e-viewer-token-0000000000000002";
const HMAC_KEY: &[u8] = b"ps-e2e-hmac-secret-key-0123456789abcd";
const UNLEASH_EXPECTED_SHA: &str = "307c3350a534b8fe42641b2a8519748ac5aa90e2";

fn private_tempdir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .prefix(prefix)
        .tempdir_in(fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir"))
        .expect("private tempdir")
}

#[derive(Default)]
struct RecordingFakeRuntime {
    running: Mutex<BTreeMap<String, bool>>,
    removed: Mutex<Vec<String>>,
    internal_networks: Mutex<BTreeSet<String>>,
    exec_calls: AtomicUsize,
    snapshot_calls: AtomicUsize,
    pause_next_snapshot: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pause_next_probe: Mutex<Option<Box<dyn FnOnce() -> bool + Send>>>,
    remove_calls: AtomicUsize,
    fail_remove_remaining: AtomicUsize,
}

impl PersistentContainerRuntime for RecordingFakeRuntime {
    fn create_volume(
        &self,
        _volume_name: &str,
        _labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        Ok(())
    }
    fn verify_internal_network(&self, network_name: &str) -> Result<(), PersistentSessionError> {
        if self
            .internal_networks
            .lock()
            .unwrap()
            .contains(network_name)
        {
            Ok(())
        } else {
            Err(PersistentSessionError::InvalidConfig(format!(
                "network `{network_name}` is not internal"
            )))
        }
    }
    fn start_container(
        &self,
        container_name: &str,
        _volume_name: &str,
        _req: &PersistentSessionCreateRequestV1,
        _labels: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        self.running
            .lock()
            .unwrap()
            .insert(container_name.to_owned(), true);
        Ok(())
    }
    fn exec_in_container(
        &self,
        container_name: &str,
        _user_uid: u32,
        _user_gid: u32,
        argv: &[String],
        _workdir: &str,
        _timeout_secs: u64,
    ) -> Result<RawExecOutput, PersistentSessionError> {
        self.exec_calls.fetch_add(1, Ordering::SeqCst);
        if !self.is_container_running(container_name)? {
            return Err(PersistentSessionError::Runtime("stopped".into()));
        }
        Ok(RawExecOutput {
            exit_code: 0,
            stdout: argv.join(" "),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
    fn snapshot_workspace(
        &self,
        _container_name: &str,
        _user_uid: u32,
        _user_gid: u32,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentSessionError> {
        let index = self.snapshot_calls.fetch_add(1, Ordering::SeqCst);
        let pause = self.pause_next_snapshot.lock().unwrap().take();
        if let Some(pause) = pause {
            pause();
        }
        let data = format!("snapshot-{index}");
        fs::write(output_path, &data).unwrap();
        Ok((
            format!("sha256:{:x}", Sha256::digest(data.as_bytes())),
            data.len() as u64,
        ))
    }
    fn is_container_running(&self, container_name: &str) -> Result<bool, PersistentSessionError> {
        let pause = self.pause_next_probe.lock().unwrap().take();
        if let Some(probe) = pause {
            return Ok(probe());
        }
        Ok(*self
            .running
            .lock()
            .unwrap()
            .get(container_name)
            .unwrap_or(&false))
    }
    fn container_exists(&self, container_name: &str) -> Result<bool, PersistentSessionError> {
        self.is_container_running(container_name)
    }
    fn force_remove_container(&self, container_name: &str) -> Result<(), PersistentSessionError> {
        self.remove_calls.fetch_add(1, Ordering::SeqCst);
        let remaining = self.fail_remove_remaining.load(Ordering::SeqCst);
        if remaining > 0 {
            self.fail_remove_remaining.fetch_sub(1, Ordering::SeqCst);
            return Err(PersistentSessionError::Runtime(format!(
                "simulated docker rm -f failure for `{container_name}`"
            )));
        }
        self.running
            .lock()
            .unwrap()
            .insert(container_name.to_owned(), false);
        self.removed.lock().unwrap().push(container_name.to_owned());
        Ok(())
    }
    fn remove_volume(&self, _volume_name: &str) -> Result<(), PersistentSessionError> {
        Ok(())
    }
}

#[derive(Default)]
struct InMemoryRevocationSource {
    records: Mutex<Vec<KillSwitchRecord>>,
    fail_reads: Mutex<bool>,
}

impl InMemoryRevocationSource {
    fn push(&self, rec: KillSwitchRecord) {
        self.records.lock().unwrap().push(rec);
    }
}

impl PersistentRevocationSource for InMemoryRevocationSource {
    fn list_active_revocations(&self) -> Result<Vec<KillSwitchRecord>, PersistentSessionError> {
        if *self.fail_reads.lock().unwrap() {
            return Err(PersistentSessionError::Store(
                "simulated durable revocation store outage".into(),
            ));
        }
        Ok(self.records.lock().unwrap().clone())
    }
}

fn write_executable_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn persistent_session_hardening_and_zero_secret_invariants() {
    let hardening = PersistentContainerHardeningV1 {
        user_uid: 2001,
        user_gid: 2002,
        ..PersistentContainerHardeningV1::default()
    };
    let req = PersistentSessionCreateRequestV1 {
        tenant_id: "tenant-alpha".into(),
        owner_principal_id: "user:alice".into(),
        mission_id: None,
        image_ref: "agentsandbox-unleash-worker:307c3350".into(),
        hardening,
        egress: PersistentEgressModeV1::None,
        absolute_ttl_secs: 3600,
        idle_timeout_secs: 900,
        env: BTreeMap::from([
            ("AIGUARD_SESSION_LABEL".into(), "long-run-1".into()),
            ("RUST_LOG".into(), "info".into()),
        ]),
        guard_creds_volume: None,
    };
    req.validate().expect("default hardened spec must validate");

    let args = CliContainerRuntime::build_start_args(
        "aig-ps-test-1",
        "aig-ps-test-1-work",
        &req,
        &BTreeMap::new(),
    );
    assert!(
        args.contains(&"--pull=never".to_owned()),
        "build_start_args must enforce --pull=never"
    );
    assert!(args.contains(&"--read-only".to_owned()));
    assert!(args.contains(&"--cap-drop=ALL".to_owned()));
    assert!(args.contains(&"--security-opt=no-new-privileges:true".to_owned()));
    assert!(args.windows(2).any(|w| w == ["--user", "2001:2002"]));
    assert!(args.windows(2).any(|w| w == ["--network", "none"]));
    assert!(args.windows(2).any(|w| w == ["--pids-limit", "128"]));

    // exec & snapshot args must honor configured uid:gid (NOT hardcoded 1000:1000).
    let exec_args = CliContainerRuntime::build_exec_args(
        "aig-ps-test-1",
        2001,
        2002,
        &["id".into()],
        "/workspace",
    );
    assert!(exec_args.windows(2).any(|w| w == ["-u", "2001:2002"]));
    let snap_args = CliContainerRuntime::build_snapshot_args("aig-ps-test-1", 2001, 2002);
    assert!(snap_args.windows(2).any(|w| w == ["-u", "2001:2002"]));

    // Forbidden networks refused fail-closed.
    for bad_net in [
        "host",
        "bridge",
        "default",
        "pasta",
        "slirp4netns",
        "ovtp-identity",
        "jev_egress",
        "container:gateway",
    ] {
        let mut r = req.clone();
        r.egress = PersistentEgressModeV1::ControlledInternal {
            network_name: bad_net.into(),
            public_ca_volume: None,
            egress_proxy_url: None,
        };
        assert!(
            r.validate().is_err(),
            "forbidden network `{bad_net}` must be rejected"
        );
    }

    // Forbidden dangerous dynamic/runtime/secret & non-allowlisted env keys refused fail-closed.
    for secret_key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OIDC_CLIENT_SECRET",
        "CA_PRIVATE_KEY",
        "DOCKER_HOST",
        "HMAC_KEY",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "DATABASE_URL",
        "PGPASSWORD",
        "REDIS_PASSWORD",
        "KUBECONFIG",
        "SSH_AUTH_SOCK",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "JWT",
        "AUTHORIZATION",
        "COOKIE",
        "UNAPPROVED_CUSTOM_VAR",
    ] {
        let mut r = req.clone();
        r.env.insert(secret_key.into(), "synthetic-value".into());
        assert!(
            matches!(
                r.validate(),
                Err(PersistentSessionError::ForbiddenSecretEnv(_))
            ),
            "forbidden or non-allowlisted env key `{secret_key}` must be rejected"
        );
    }

    // Secret-shaped values refused EVEN inside allowlisted env keys!
    for secret_val in [
        "sk-ant-api03-synthetic-key",
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig",
        "ghp_0123456789abcdef",
        "gho_0123456789abcdef",
        "AIzaSySyntheticFakeKeyValue",
        "AKIAIOSFODNN7EXAMPLE",
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
        "Bearer fake.token.here",
        "https://user:pass@internal.service/api",
    ] {
        let mut r = req.clone();
        r.env
            .insert("AIGUARD_SESSION_LABEL".into(), secret_val.into());
        assert!(
            matches!(
                r.validate(),
                Err(PersistentSessionError::ForbiddenSecretEnv(_))
            ),
            "secret-shaped value `{secret_val}` must be rejected even under allowlisted key"
        );
    }

    // Cross-tenant workspace & control secret volumes forbidden by name validation.
    for bad_vol in [
        "aig-ps-abcdef123456-0000111122223333-work",
        "ai-guard-live_jev_secret_vol",
        "installation_data",
        "audit_store_vol",
        "ai-guard-live_tls_proxy_config",
    ] {
        let mut r = req.clone();
        r.guard_creds_volume = Some(bad_vol.into());
        assert!(
            matches!(r.validate(), Err(PersistentSessionError::InvalidConfig(_))),
            "sensitive volume `{bad_vol}` must be rejected"
        );
    }
}

#[test]
fn checkpoint_stream_retries_interruptions_without_losing_bytes_or_hiding_errors() {
    use agentsandbox::workspace::copy_checkpoint;
    use std::io::{ErrorKind, Read};

    struct FaultOnce(Option<ErrorKind>);
    impl Read for FaultOnce {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.0.take().map_or(Ok(0), |kind| Err(kind.into()))
        }
    }
    let stream = |kind| {
        b"abc"
            .as_slice()
            .chain(FaultOnce(Some(kind)))
            .chain(b"def".as_slice())
    };
    let mut bytes = Vec::new();
    let result = copy_checkpoint(stream(ErrorKind::Interrupted), &mut bytes, 6).unwrap();
    assert_eq!(bytes, b"abcdef");
    assert_eq!(
        result,
        Some((format!("{:x}", Sha256::digest(b"abcdef")), 6))
    );

    bytes.clear();
    let result = copy_checkpoint(stream(ErrorKind::Interrupted), &mut bytes, 5).unwrap();
    assert_eq!(result, None);
    assert!(bytes.len() <= 5);

    bytes.clear();
    let error = copy_checkpoint(stream(ErrorKind::BrokenPipe), &mut bytes, 6).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert_eq!(bytes, b"abc");

    let mut too_short = [0; 2];
    let error = copy_checkpoint(b"abc".as_slice(), &mut too_short[..], 6).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WriteZero);
    assert_eq!(too_short, *b"ab");
}

#[test]
fn late_attach_after_stop_cannot_report_success_after_reopen() {
    for observed_running in [true, false] {
        let dir = private_tempdir("ps-attach-stop-");
        let runtime = Arc::new(RecordingFakeRuntime::default());
        let open = || {
            PersistentSessionManager::open(dir.path(), runtime.clone(), Default::default()).unwrap()
        };
        let (a, b) = (open(), open());
        let now = 1_700_000_000_000;
        let request = serde_json::from_value(json!({
            "tenant_id": "tenant-a",
            "owner_principal_id": "alice",
            "image_ref": "agentsandbox-worker:local"
        }))
        .unwrap();
        let id = a.create_session(request, now).unwrap().session_id;
        a.detach_session(id, "tenant-a", "alice", now + 1).unwrap();
        let (started, ready) = std::sync::mpsc::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let limit = Duration::from_secs(5);
        *runtime.pause_next_probe.lock().unwrap() = Some(Box::new(move || {
            started.send(()).unwrap();
            paused.recv_timeout(limit).unwrap();
            observed_running
        }));
        let result = std::thread::scope(|scope| {
            let pending = scope.spawn(|| a.attach_session(id, "tenant-a", "alice", now + 2));
            ready.recv_timeout(limit).unwrap();
            b.stop_session(id, "tenant-a", "alice", false, now + 3)
                .unwrap();
            resume.send(()).unwrap();
            pending.join().unwrap()
        });
        drop((a, b));
        let reopened = open();
        let row = reopened
            .get_session_status(id, "tenant-a", "alice", now + 4)
            .unwrap();
        let events = reopened
            .store()
            .list_audit_events_for_tenant("tenant-a")
            .unwrap();
        let attached = events.iter().filter(|e| e.event_kind == "attached").count();
        assert_eq!(
            (row.state, row.terminated_at_ms, result.is_ok(), attached),
            (PersistentSessionStateV1::Stopped, Some(now + 3), false, 0)
        );
        assert_eq!(row.termination_reason.as_deref(), Some("operator_stopped"));
        assert_eq!(
            events.iter().filter(|e| e.event_kind == "stopped").count(),
            1
        );
        if observed_running {
            assert!(matches!(
                result,
                Err(PersistentSessionError::InvalidState {
                    from: "stopped",
                    operation: "attach"
                })
            ));
        } else {
            assert!(matches!(result, Err(PersistentSessionError::Runtime(_))));
        }
    }
}

#[test]
fn checkpoint_request_survives_reopen_without_consuming_a_generation() {
    let dir = private_tempdir("ps-interrupted-");
    let runtime = Arc::new(RecordingFakeRuntime::default());
    let open =
        || PersistentSessionManager::open(dir.path(), runtime.clone(), Default::default()).unwrap();
    let first = open();
    let now = 1_700_000_000_000;
    let request = serde_json::from_value(json!({
        "tenant_id": "tenant-a", "owner_principal_id": "alice", "image_ref": "agentsandbox-worker:local"
    })).unwrap();
    let id = first.create_session(request, now).unwrap().session_id;
    let saved = first
        .checkpoint_session(id, "tenant-a", "alice", now + 1)
        .unwrap();
    // Simulate interruption after the durable request, before the runtime is called.
    let pending = Uuid::new_v4();
    first
        .store()
        .record_checkpoint_requested("tenant-a", id, "alice", pending, now + 2)
        .unwrap();
    drop(first);

    let second = open();
    let status = second
        .get_session_status(id, "tenant-a", "alice", now + 3)
        .unwrap();
    assert_eq!(status.checkpoint_count, 1);
    assert_eq!(runtime.snapshot_calls.load(Ordering::SeqCst), 1);
    second
        .detach_session(id, "tenant-a", "alice", now + 4)
        .unwrap();
    let attached = second
        .attach_session(id, "tenant-a", "alice", now + 5)
        .unwrap();
    assert_eq!(attached.state, PersistentSessionStateV1::Running);
    let reattached = second
        .attach_session(id, "tenant-a", "alice", now + 5)
        .unwrap();
    assert_eq!(reattached.state, PersistentSessionStateV1::Running);
    let output = second
        .exec_in_session(
            id,
            "tenant-a",
            "alice",
            &["sample".into(), "two words".into()],
            "/workspace",
            10,
            now + 6,
        )
        .unwrap();
    let next = second
        .checkpoint_session(id, "tenant-a", "alice", now + 7)
        .unwrap();
    drop(second);

    let reopened = open();
    let row = reopened
        .get_session_status(id, "tenant-a", "alice", now + 8)
        .unwrap();
    assert_eq!(
        (saved.generation, next.generation, row.checkpoint_count),
        (1, 2, 2)
    );
    assert_eq!(fs::read(saved.archive_path).unwrap(), b"snapshot-0");
    assert_eq!(fs::read(next.archive_path).unwrap(), b"snapshot-1");
    let events = reopened
        .store()
        .list_audit_events_for_tenant("tenant-a")
        .unwrap();
    let pending_id = pending.to_string();
    let unfinished: Vec<_> = events
        .iter()
        .filter(|e| e.detail.contains(&pending_id))
        .map(|e| e.event_kind.as_str())
        .collect();
    assert_eq!(unfinished, ["checkpoint_requested"]);
    assert_eq!(
        events.iter().filter(|e| e.event_kind == "attached").count(),
        2
    );
    assert_eq!(
        (row.exec_count, output.session_id, output.stdout.as_str()),
        (1, id, "sample two words")
    );
    // In-memory wire sample for the dashboard parser check with --nocapture.
    println!("PS_V1 {}", json!({ "record": row, "output": output }));
}

#[test]
fn overlapping_snapshots_keep_both_generations_and_latest_activity_after_reopen() {
    let dir = private_tempdir("ps-overlap-");
    let runtime = Arc::new(RecordingFakeRuntime::default());
    let open =
        || PersistentSessionManager::open(dir.path(), runtime.clone(), Default::default()).unwrap();
    let slow = open();
    let now = 1_700_000_000_000;
    let request = serde_json::from_value(json!({
        "tenant_id": "tenant-a", "owner_principal_id": "alice", "image_ref": "agentsandbox-worker:local"
    })).unwrap();
    let id = slow.create_session(request, now).unwrap().session_id;
    let fast = open();
    let (started, ready) = std::sync::mpsc::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let limit = Duration::from_secs(5);
    *runtime.pause_next_snapshot.lock().unwrap() = Some(Box::new(move || {
        started.send(()).unwrap();
        paused.recv_timeout(limit).unwrap();
    }));
    let (early, late) = std::thread::scope(|scope| {
        let pending = scope.spawn(|| slow.checkpoint_session(id, "tenant-a", "alice", now + 10));
        ready.recv_timeout(limit).unwrap();
        let early = fast
            .checkpoint_session(id, "tenant-a", "alice", now + 20)
            .unwrap();
        resume.send(()).unwrap();
        (early, pending.join().unwrap().unwrap())
    });
    // Re-registering the same archive must roll back both the counter and the activity update.
    let mut duplicate = late.clone();
    duplicate.created_at_ms = now + 25;
    assert!(
        slow.store()
            .record_checkpoint_completed(&duplicate, "alice")
            .is_err()
    );
    drop((slow, fast));
    let reopened = open();
    let record = reopened
        .get_session_status(id, "tenant-a", "alice", now + 30)
        .unwrap();
    assert_eq!(
        (
            early.generation,
            late.generation,
            record.checkpoint_count,
            record.last_activity_at_ms,
            early.archive_path != late.archive_path
        ),
        (1, 2, 2, now + 20, true)
    );
    assert_eq!(fs::read(early.archive_path).unwrap(), b"snapshot-1");
    assert_eq!(fs::read(late.archive_path).unwrap(), b"snapshot-0");
    let events = reopened
        .store()
        .list_audit_events_for_tenant("tenant-a")
        .unwrap();
    for (checkpoint, generation) in [(early.checkpoint_id, 1), (late.checkpoint_id, 2)] {
        let key = format!("checkpoint_id={checkpoint}");
        let request = events
            .iter()
            .find(|e| e.event_kind == "checkpoint_requested" && e.detail == key)
            .unwrap();
        let result = events
            .iter()
            .find(|e| {
                e.event_kind == "checkpoint_completed"
                    && e.detail.starts_with(&format!("{key} gen={generation} "))
            })
            .unwrap();
        assert!(request.seq < result.seq);
    }
}

#[test]
fn persistent_session_per_tenant_isolation_integrity_and_uniform_not_found() {
    let dir = private_tempdir("ps-per-tenant-");
    let rt = Arc::new(RecordingFakeRuntime::default());
    let mgr = PersistentSessionManager::open(
        dir.path(),
        Arc::clone(&rt) as _,
        PersistentSessionQuotaV1::default(),
    )
    .unwrap();
    let now = 1_700_000_000_000i64;

    let rec_a = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: "tenant-a".into(),
                owner_principal_id: "user:alice".into(),
                mission_id: None,
                image_ref: "agentsandbox-worker:local".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now,
        )
        .unwrap();

    // Per-tenant SQLite files strictly separated and atomically 0600.
    assert!(!dir.path().join("persistent_sessions.sqlite").exists());
    let db_a = mgr.store().tenant_db_path("tenant-a");
    assert!(db_a.is_file());
    assert_eq!(
        fs::metadata(&db_a).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Cross-tenant probes MUST return uniform NotFound (same as random nonexistent UUID)
    // and NEVER create tenant-b's DB or pollute tenant-a's audit chain!
    let victim_audit_before = mgr
        .store()
        .list_audit_events_for_tenant("tenant-a")
        .unwrap()
        .len();
    assert!(matches!(
        mgr.get_session_status(rec_a.session_id, "tenant-b", "user:mallory", now + 10),
        Err(PersistentSessionError::NotFound(_))
    ));
    assert!(matches!(
        mgr.exec_in_session(
            rec_a.session_id,
            "tenant-b",
            "user:mallory",
            &["id".into()],
            "/workspace",
            10,
            now + 20,
        ),
        Err(PersistentSessionError::NotFound(_))
    ));
    assert!(matches!(
        mgr.attach_session(rec_a.session_id, "tenant-b", "user:mallory", now + 30),
        Err(PersistentSessionError::NotFound(_))
    ));
    assert!(matches!(
        mgr.revoke_session(
            rec_a.session_id,
            Some("tenant-b"),
            "user:mallory",
            "cross-tenant",
            false,
            now + 40,
        ),
        Err(PersistentSessionError::NotFound(_))
    ));
    assert_eq!(
        mgr.store()
            .list_audit_events_for_tenant("tenant-a")
            .unwrap()
            .len(),
        victim_audit_before,
        "victim audit chain must have zero cross-tenant pollution"
    );
    assert!(
        !mgr.store().tenant_db_path("tenant-b").exists(),
        "failed cross-tenant read must not create attacker tenant DB"
    );

    // Corrupting tenant-a's SQLite file triggers PRAGMA integrity_check fail-closed on reopen!
    drop(mgr);
    let mut bytes = fs::read(&db_a).unwrap();
    if bytes.len() > 4096 {
        for b in &mut bytes[4096..4128] {
            *b ^= 0xFF;
        }
    }
    fs::write(&db_a, &bytes).unwrap();
    let reopen_res = PersistentSessionManager::open(
        dir.path(),
        Arc::clone(&rt) as _,
        PersistentSessionQuotaV1::default(),
    );
    assert!(
        reopen_res.is_err(),
        "corrupted tenant SQLite store must fail integrity_check on open"
    );
}

#[test]
fn late_exec_does_not_expire_a_recently_active_session() {
    let dir = private_tempdir("ps-activity-");
    let runtime = Arc::new(RecordingFakeRuntime::default());
    let manager = PersistentSessionManager::open(dir.path(), runtime, Default::default()).unwrap();
    let now = 1_700_000_000_000;
    let request = serde_json::from_value(json!({
        "tenant_id": "tenant-a", "owner_principal_id": "alice",
        "image_ref": "agentsandbox-worker:local", "idle_timeout_secs": 30
    }))
    .unwrap();
    let id = manager.create_session(request, now).unwrap().session_id;
    let store = manager.store();
    let first = store
        .record_exec_requested("tenant-a", id, "alice", "one", "/workspace", now + 10)
        .unwrap();
    store
        .record_exec_requested("tenant-a", id, "alice", "two", "/workspace", now + 20_000)
        .unwrap();
    // The manager records completion with the request timestamp.
    store
        .record_exec_completed("tenant-a", id, "alice", first, "one", 0, 21_000, now + 10)
        .unwrap();
    let expired = |ms| {
        manager
            .reap_expired(now + ms, false)
            .unwrap()
            .expired_sessions
    };
    assert!(expired(31_000).is_empty());
    assert_eq!(expired(50_000), vec![id]);
}

#[test]
fn persistent_session_audit_before_effect_and_revocation_under_audit_outage() {
    let dir = private_tempdir("ps-audit-outage-");
    let rt = Arc::new(RecordingFakeRuntime::default());
    let mgr = PersistentSessionManager::open(
        dir.path(),
        Arc::clone(&rt) as _,
        PersistentSessionQuotaV1::default(),
    )
    .unwrap();
    let now = 1_700_000_000_000i64;
    let rec = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: "tenant-a".into(),
                owner_principal_id: "user:alice".into(),
                mission_id: None,
                image_ref: "agentsandbox-worker:local".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now,
        )
        .unwrap();

    // Inject a SQLite write outage (ABORT trigger on `persistent_session_audit`) to fail all
    // audit inserts deterministically in <1ms!
    let db_a = mgr.store().tenant_db_path("tenant-a");
    let outage_conn = rusqlite::Connection::open(&db_a).unwrap();
    outage_conn
        .execute_batch(
            "CREATE TRIGGER test_simulate_audit_outage
             BEFORE INSERT ON persistent_session_audit
             BEGIN
                 SELECT RAISE(ABORT, 'simulated_audit_outage');
             END;",
        )
        .unwrap();

    // 1. Audit-BEFORE-effect: exec, checkpoint, and stop MUST fail closed BEFORE calling runtime!
    let exec_err = mgr
        .exec_in_session(
            rec.session_id,
            "tenant-a",
            "user:alice",
            &["id".into()],
            "/workspace",
            10,
            now + 100,
        )
        .unwrap_err();
    assert!(matches!(exec_err, PersistentSessionError::Store(_)));
    assert_eq!(
        rt.exec_calls.load(Ordering::SeqCst),
        0,
        "exec_in_container must NOT be called when pre-exec audit fails"
    );

    let ckpt_err = mgr
        .checkpoint_session(rec.session_id, "tenant-a", "user:alice", now + 200)
        .unwrap_err();
    assert!(matches!(ckpt_err, PersistentSessionError::Store(_)));
    assert_eq!(
        rt.snapshot_calls.load(Ordering::SeqCst),
        0,
        "snapshot_workspace must NOT be called when pre-checkpoint audit fails"
    );

    let stop_err = mgr
        .stop_session(rec.session_id, "tenant-a", "user:alice", false, now + 300)
        .unwrap_err();
    assert!(matches!(stop_err, PersistentSessionError::Store(_)));
    assert_eq!(
        rt.remove_calls.load(Ordering::SeqCst),
        0,
        "force_remove_container must NOT be called for normal stop when audit fails"
    );

    // 2. Revocation Exception: revocation MUST NOT be blocked by audit outage!
    let outcome = mgr
        .revoke_session_with_audit_status(
            rec.session_id,
            Some("tenant-a"),
            "user:secops",
            "emergency_under_outage",
            false,
            now + 400,
        )
        .expect("revocation must succeed immediately even when audit is unavailable");
    assert_eq!(outcome.audit, AuditWriteStatusV1::Unavailable);
    assert_eq!(outcome.record.state, PersistentSessionStateV1::Revoked);
    assert!(
        !rt.is_container_running(&rec.container_name).unwrap(),
        "container must be destroyed immediately even under audit outage"
    );
    assert_eq!(mgr.pending_audit_debt_len(), 1);

    // Subsequent exec is immediately blocked by the in-memory revocation fence!
    assert!(matches!(
        mgr.exec_in_session(
            rec.session_id,
            "tenant-a",
            "user:alice",
            &["id".into()],
            "/workspace",
            10,
            now + 500,
        ),
        Err(PersistentSessionError::SessionRevoked(_))
    ));

    // 3. Audit recovery: drop simulated outage and drain catch-up debt!
    outage_conn
        .execute_batch("DROP TRIGGER test_simulate_audit_outage;")
        .unwrap();
    let drained = mgr.drain_audit_catchup().unwrap();
    assert_eq!(drained, 1);
    assert_eq!(mgr.pending_audit_debt_len(), 0);
    let stored = mgr
        .store()
        .get_session_for_tenant("tenant-a", rec.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.state, PersistentSessionStateV1::Revoked);
    assert!(mgr.store().verify_audit_chain().unwrap() >= 3);
}

#[tokio::test]
async fn persistent_session_reconciling_kill_switch_watcher_live_cold_restart_lag_and_retry() {
    let dir = private_tempdir("ps-live-ks-");
    let tenant_a = Uuid::new_v4().to_string();
    let tenant_b = Uuid::new_v4().to_string();
    let store_a = Arc::new(relay_admission_fixture::fresh(
        dir.path(),
        &tenant_a,
        10_000,
    ));
    let store_b = Arc::new(relay_admission_fixture::fresh(
        dir.path(),
        &tenant_b,
        10_000,
    ));

    let mut guard_cfg = GuardV1Config::default();
    guard_cfg.tenants.insert(
        tenant_a.clone(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: false,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: GuardV1PolicyRules {
                policy_revision: 1,
                profile: GuardProfileMode::Strict,
                allowed_workspace_roots: vec!["/workspace".into()],
                ..GuardV1PolicyRules::default()
            },
        },
    );

    let state = GatewayState::for_tenants_with_backend(
        vec![
            TenantGateway {
                tenant_id: tenant_a.clone(),
                store: store_a,
                runner_token: RUNNER_TOKEN.into(),
                viewer_token: VIEWER_TOKEN.into(),
            },
            TenantGateway {
                tenant_id: tenant_b.clone(),
                store: store_b,
                runner_token: "runner-b-token-00000000000000000001".into(),
                viewer_token: "viewer-b-token-00000000000000000002".into(),
            },
        ],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(guard_cfg)
    .unwrap();

    let rt = Arc::new(RecordingFakeRuntime::default());
    let rev_source = Arc::new(InMemoryRevocationSource::default());
    let mgr = Arc::new(
        PersistentSessionManager::open_with_config(
            &dir.path().join("ps-state"),
            Arc::clone(&rt) as _,
            PersistentSessionManagerConfig {
                kill_switch: Some(Arc::clone(state.kill_switch())),
                revocation_source: Some(Arc::clone(&rev_source) as _),
                max_removal_retries: 3,
                removal_retry_backoff: Duration::from_millis(10),
                ..PersistentSessionManagerConfig::default()
            },
        )
        .unwrap(),
    );

    // Pre-existing active session + pre-existing durable revocation BEFORE watcher starts
    // (cold-restart safety test!).
    let cold_mission = Uuid::new_v4();
    let now = chrono::Utc::now().timestamp_millis();
    let cold_rec = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_a.clone(),
                owner_principal_id: "user:cold".into(),
                mission_id: Some(cold_mission),
                image_ref: "agentsandbox-unleash-worker:307c3350".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now,
        )
        .unwrap();
    rev_source.push(KillSwitchRecord {
        revocation_id: "rev-cold-restart-001".into(),
        scope: KillSwitchScope::Mission {
            tenant_id: tenant_a.clone(),
            mission_id: cold_mission,
        },
        reason: "persisted_before_restart".into(),
        actor_id: "user:secops".into(),
        revoked_at_ms: now + 50,
    });

    // Fail the first container removal attempt to prove watcher retries and verifies removal!
    rt.fail_remove_remaining.store(1, Ordering::SeqCst);

    let watcher = mgr.spawn_reconciling_kill_switch_watcher(
        state.kill_switch(),
        Arc::clone(&rev_source) as _,
        KillSwitchWatcherConfig {
            remove_workspace_volume: true,
            reconcile_interval: Duration::from_millis(80),
            max_removal_retries: 3,
            retry_backoff: Duration::from_millis(10),
        },
    );

    // 1. Cold-restart startup reconciliation destroys `cold_rec` even though no broadcast arrived!
    for _ in 0..50 {
        if !rt.is_container_running(&cold_rec.container_name).unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !rt.is_container_running(&cold_rec.container_name).unwrap(),
        "cold-restart startup reconciliation must destroy pre-revoked container"
    );

    // 2. Live GuardPort POST /v1/revocations destroys tenant_a container without touching tenant_b!
    let ks_coord = Arc::clone(state.kill_switch());
    let router = gateway_router(state);
    let mission_a = Uuid::new_v4();
    let rec_a = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_a.clone(),
                owner_principal_id: "user:alice".into(),
                mission_id: Some(mission_a),
                image_ref: "agentsandbox-unleash-worker:307c3350".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now + 100,
        )
        .unwrap();
    let rec_b = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_b.clone(),
                owner_principal_id: "user:bob".into(),
                mission_id: Some(mission_a),
                image_ref: "agentsandbox-unleash-worker:307c3350".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now + 100,
        )
        .unwrap();

    let body = serde_json::to_vec(&json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": Uuid::new_v4().to_string(),
        "revocation_id": "rev-ps-live-001",
        "subject_kind": "mission",
        "subject_key": format!("mission:{mission_a}"),
        "scope": "global",
        "reason": "live_persistent_kill_switch",
        "revision": 1,
        "actor_id": "user:secops"
    }))
    .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/revocations")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(body))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.unwrap();

    for _ in 0..80 {
        let stopped = !rt.is_container_running(&rec_a.container_name).unwrap();
        let revoked = mgr
            .get_session_status(rec_a.session_id, &tenant_a, "user:alice", now + 1000)
            .unwrap()
            .state
            == PersistentSessionStateV1::Revoked;
        if stopped && revoked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!rt.is_container_running(&rec_a.container_name).unwrap());
    assert!(rt.is_container_running(&rec_b.container_name).unwrap());
    assert_eq!(
        mgr.get_session_status(rec_a.session_id, &tenant_a, "user:alice", now + 1000)
            .unwrap()
            .state,
        PersistentSessionStateV1::Revoked
    );

    // 3. Broadcast `Lagged` overflow (> 256 events): watcher MUST reconcile from durable source
    //    and destroy `lag_rec` without ever dropping the revocation!
    let lag_mission = Uuid::new_v4();
    let lag_rec = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_b.clone(),
                owner_principal_id: "user:lag".into(),
                mission_id: Some(lag_mission),
                image_ref: "agentsandbox-unleash-worker:307c3350".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now + 200,
        )
        .unwrap();
    let lag_ks = KillSwitchRecord {
        revocation_id: "rev-lag-target".into(),
        scope: KillSwitchScope::Mission {
            tenant_id: tenant_b.clone(),
            mission_id: lag_mission,
        },
        reason: "lag_overflow_recovery".into(),
        actor_id: "user:secops".into(),
        revoked_at_ms: now + 250,
    };
    rev_source.push(lag_ks.clone());
    // Burst 300 unrelated revocations to overflow the 256-slot broadcast channel!
    for i in 0..300u32 {
        ks_coord.activate(KillSwitchRecord {
            revocation_id: format!("rev-noise-{i}"),
            scope: KillSwitchScope::Subject {
                tenant_id: "noise-tenant".into(),
                subject_kind: "agent".into(),
                subject_key: format!("agent:noise-{i}"),
            },
            reason: "burst".into(),
            actor_id: "user:secops".into(),
            revoked_at_ms: now + 300 + i64::from(i),
        });
    }
    for _ in 0..60 {
        if !rt.is_container_running(&lag_rec.container_name).unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !rt.is_container_running(&lag_rec.container_name).unwrap(),
        "lag-overflow reconciliation must destroy container even if broadcast lagged"
    );

    // 4. Fail-closed check when durable revocation source becomes unreadable!
    *rev_source.fail_reads.lock().unwrap() = true;
    assert!(
        mgr.create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_b.clone(),
                owner_principal_id: "user:bob".into(),
                mission_id: None,
                image_ref: "agentsandbox-unleash-worker:307c3350".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now + 2000,
        )
        .is_err(),
        "create_session must fail closed when durable revocation source is unreadable"
    );
    assert!(
        mgr.exec_in_session(
            rec_b.session_id,
            &tenant_b,
            "user:bob",
            &["id".into()],
            "/workspace",
            10,
            now + 2010,
        )
        .is_err(),
        "exec_in_session must fail closed when durable revocation source is unreadable"
    );
    assert!(
        mgr.attach_session(rec_b.session_id, &tenant_b, "user:bob", now + 2020)
            .is_err(),
        "attach_session must fail closed when durable revocation source is unreadable"
    );

    watcher.abort();
}

#[test]
fn cli_runtime_streaming_snapshot_bounds_timeout_internal_network_and_verified_rm() {
    let dir = private_tempdir("ps-cli-runtime-");

    // 1. Streaming 64 MiB (capped to 16 KiB in test) OOM protection: stub outputs 64 KiB -> rejected!
    let flood_stub = write_executable_script(
        dir.path(),
        "docker-flood",
        "#!/bin/sh\ndd if=/dev/zero bs=1024 count=64 2>/dev/null\n",
    );
    let rt_flood = CliContainerRuntime::with_program(flood_stub)
        .with_snapshot_limits(16 * 1024, Duration::from_secs(5));
    let out_flood = dir.path().join("flood.tar.gz");
    let err = rt_flood
        .snapshot_workspace("c1", 1000, 1000, &out_flood)
        .unwrap_err();
    assert!(
        err.to_string().contains("byte limit"),
        "expected byte limit error, got: {err}"
    );
    assert!(
        !out_flood.exists(),
        "oversized snapshot must leave no output file"
    );
    assert!(
        fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().starts_with(".ckpt-tmp-")),
        "oversized snapshot must leave zero orphaned .ckpt-tmp-* files"
    );

    // 2. Hang / FIFO timeout DoS protection: stub sleeps 10s -> killed within ~300ms!
    let hang_stub = write_executable_script(dir.path(), "docker-hang", "#!/bin/sh\nsleep 10\n");
    let rt_hang = CliContainerRuntime::with_program(hang_stub)
        .with_snapshot_limits(64 * 1024, Duration::from_millis(250));
    let out_hang = dir.path().join("hang.tar.gz");
    let started = Instant::now();
    let err = rt_hang
        .snapshot_workspace("c1", 1000, 1000, &out_hang)
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "hanging snapshot took too long: {:?}",
        started.elapsed()
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );
    assert!(
        !out_hang.exists(),
        "timed-out snapshot must leave no output file"
    );
    assert!(
        fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().starts_with(".ckpt-tmp-")),
        "timed-out snapshot must leave zero orphaned .ckpt-tmp-* files"
    );

    // 3. Clean snapshot creates output atomically with exact 0600 permissions & valid SHA-256!
    let ok_stub = write_executable_script(
        dir.path(),
        "docker-ok",
        "#!/bin/sh\nprintf 'hello-workspace-tar'\n",
    );
    let rt_ok = CliContainerRuntime::with_program(ok_stub)
        .with_snapshot_limits(64 * 1024, Duration::from_secs(5));
    let out_ok = dir.path().join("ok.tar.gz");
    let (sha, size) = rt_ok.snapshot_workspace("c1", 2001, 2002, &out_ok).unwrap();
    assert_eq!(size, 19);
    let expected = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(b"hello-workspace-tar"))
    );
    assert_eq!(sha, expected);
    assert_eq!(
        fs::metadata(&out_ok).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 4. `verify_internal_network` enforces `docker network inspect --format {{.Internal}} == true`!
    let net_stub = write_executable_script(
        dir.path(),
        "docker-net",
        "#!/bin/sh\ncase \"$*\" in\n  *good-internal*) echo true ;;\n  *) echo false ;;\nesac\n",
    );
    let rt_net = CliContainerRuntime::with_program(net_stub);
    assert!(rt_net.verify_internal_network("good-internal").is_ok());
    assert!(rt_net.verify_internal_network("external-bridge").is_err());

    // 5. `force_remove_container` checks BOTH `rm -f` exit code AND `inspect` non-existence!
    let rm_still_exists_stub = write_executable_script(
        dir.path(),
        "docker-rm-ghost",
        "#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then exit 0; fi\nif [ \"$1\" = \"inspect\" ]; then echo container-id-still-alive; exit 0; fi\n",
    );
    let rt_ghost = CliContainerRuntime::with_program(rm_still_exists_stub);
    let ghost_err = rt_ghost.force_remove_container("c-ghost").unwrap_err();
    assert!(ghost_err.to_string().contains("still exists"));

    let rm_verified_stub = write_executable_script(
        dir.path(),
        "docker-rm-ok",
        "#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then exit 0; fi\nif [ \"$1\" = \"inspect\" ]; then echo 'Error: No such container: c-ok' >&2; exit 1; fi\n",
    );
    let rt_rm_ok = CliContainerRuntime::with_program(rm_verified_stub);
    assert!(rt_rm_ok.force_remove_container("c-ok").is_ok());

    // 6. Generic daemon/context/socket "not found" errors MUST NOT fool `container_exists` or `force_remove_container`!
    for bogus_err in [
        "Error: context default not found",
        "Error: socket /var/run/docker.sock not found",
        "executable file not found in $PATH",
    ] {
        let bogus_stub = write_executable_script(
            dir.path(),
            "docker-bogus-err",
            &format!("#!/bin/sh\necho '{bogus_err}' >&2\nexit 1\n"),
        );
        let rt_bogus = CliContainerRuntime::with_program(bogus_stub);
        assert!(
            rt_bogus.container_exists("c-live").is_err(),
            "container_exists must fail closed on `{bogus_err}`"
        );
        assert!(
            rt_bogus.force_remove_container("c-live").is_err(),
            "force_remove_container must fail closed on `{bogus_err}`"
        );
    }
}

#[test]
fn http_service_adapter_and_ovtp_ops_manifest_template_validation() {
    let dir = private_tempdir("ps-http-svc-");
    let rt = Arc::new(RecordingFakeRuntime::default());
    let ks = Arc::new(KillSwitchCoordinator::new());
    let mgr = Arc::new(
        PersistentSessionManager::open_with_config(
            dir.path(),
            Arc::clone(&rt) as _,
            PersistentSessionManagerConfig {
                kill_switch: Some(Arc::clone(&ks)),
                ..PersistentSessionManagerConfig::default()
            },
        )
        .unwrap(),
    );
    let svc = PersistentSessionHttpService::new(Arc::clone(&mgr));

    // Closed schema: injecting `tenant_id` or `owner_principal_id` into HTTP JSON MUST fail!
    let spoofed_json = json!({
        "tenant_id": "victim-tenant",
        "image_ref": "agentsandbox-worker:local"
    });
    assert!(serde_json::from_value::<HttpCreatePersistentSessionRequestV1>(spoofed_json).is_err());

    let alice = AuthenticatedPersistentCallerV1 {
        tenant_id: "tenant-a".into(),
        principal_id: "user:alice".into(),
        can_launch_session: true,
        can_exec_session: true,
        can_stop_session: true,
        can_revoke_tenant_sessions: false,
    };
    let readonly = AuthenticatedPersistentCallerV1 {
        tenant_id: "tenant-a".into(),
        principal_id: "user:viewer".into(),
        can_launch_session: false,
        can_exec_session: false,
        can_stop_session: false,
        can_revoke_tenant_sessions: false,
    };
    let bob_other_tenant = AuthenticatedPersistentCallerV1 {
        tenant_id: "tenant-b".into(),
        principal_id: "user:bob".into(),
        can_launch_session: true,
        can_exec_session: true,
        can_stop_session: true,
        can_revoke_tenant_sessions: true,
    };
    let now = 1_700_000_000_000i64;

    let create_req: HttpCreatePersistentSessionRequestV1 = serde_json::from_value(json!({
        "image_ref": "agentsandbox-worker:local"
    }))
    .unwrap();
    assert!(matches!(
        svc.create(&readonly, create_req.clone(), now),
        Err(PersistentSessionError::PermissionDenied(_))
    ));
    let created = svc.create(&alice, create_req, now).unwrap();
    assert_eq!(created.tenant_id, "tenant-a");
    assert_eq!(created.owner_principal_id, "user:alice");

    // Cross-tenant admin revoke returns uniform 404 NotFound!
    let cross_err = svc
        .revoke(
            &bob_other_tenant,
            created.session_id,
            HttpRevokePersistentSessionRequestV1 {
                reason: "cross".into(),
                remove_workspace_volume: false,
            },
            now + 50,
        )
        .unwrap_err();
    assert_eq!(
        PersistentSessionHttpService::error_to_http_status(&cross_err),
        (StatusCode::NOT_FOUND, "not_found")
    );

    let exec_res = svc
        .exec(
            &alice,
            created.session_id,
            HttpExecPersistentSessionRequestV1 {
                argv: vec!["echo".into(), "ok".into()],
                workdir: "/workspace".into(),
                timeout_secs: 15,
            },
            now + 100,
        )
        .unwrap();
    assert_eq!(exec_res.exit_code, 0);

    let stopped = svc
        .stop(
            &alice,
            created.session_id,
            HttpStopPersistentSessionRequestV1 {
                remove_workspace_volume: true,
            },
            now + 200,
        )
        .unwrap();
    assert_eq!(stopped.state, PersistentSessionStateV1::Stopped);

    // Non-admin owner revocation under SQLite outage (including unreadable tenant DB)
    // MUST still succeed via `active_cache` + `audit: unavailable`, while a different
    // non-admin user in the SAME tenant still gets `403 CrossOwnerAccessDenied`!
    let created2 = svc
        .create(
            &alice,
            serde_json::from_value(json!({ "image_ref": "agentsandbox-worker:local" })).unwrap(),
            now + 300,
        )
        .unwrap();
    let eve_same_tenant = AuthenticatedPersistentCallerV1 {
        tenant_id: "tenant-a".into(),
        principal_id: "user:eve".into(),
        can_launch_session: true,
        can_exec_session: true,
        can_stop_session: true,
        can_revoke_tenant_sessions: false,
    };
    let db_a = mgr.store().tenant_db_path("tenant-a");
    let outage_conn = rusqlite::Connection::open(&db_a).unwrap();
    outage_conn
        .execute_batch(
            "CREATE TRIGGER test_outage_http_audit
             BEFORE INSERT ON persistent_session_audit
             BEGIN SELECT RAISE(ABORT, 'audit_down'); END;
             CREATE TRIGGER test_outage_http_rev
             BEFORE INSERT ON persistent_session_revocations
             BEGIN SELECT RAISE(ABORT, 'rev_down'); END;",
        )
        .unwrap();

    // Same-tenant non-owner Eve is refused WITHOUT killing Alice's container.
    let eve_err = svc
        .revoke(
            &eve_same_tenant,
            created2.session_id,
            HttpRevokePersistentSessionRequestV1 {
                reason: "hijack".into(),
                remove_workspace_volume: false,
            },
            now + 350,
        )
        .unwrap_err();
    assert!(matches!(
        eve_err,
        PersistentSessionError::CrossOwnerAccessDenied { .. }
    ));
    assert!(rt.is_container_running(&created2.container_name).unwrap());

    // Non-admin owner Alice revokes her own session under outage -> container killed + audit: unavailable!
    let owner_rev = svc
        .revoke(
            &alice,
            created2.session_id,
            HttpRevokePersistentSessionRequestV1 {
                reason: "owner_emergency".into(),
                remove_workspace_volume: false,
            },
            now + 360,
        )
        .expect("non-admin owner revoke must succeed under SQLite outage");
    assert_eq!(owner_rev.audit, AuditWriteStatusV1::Unavailable);
    assert!(!rt.is_container_running(&created2.container_name).unwrap());

    // Empty-candidates scope revocation under SQLite outage MUST still fence in memory AND queue catch-up debt!
    let empty_mission = Uuid::new_v4();
    let scope_ks = KillSwitchRecord {
        revocation_id: "rev-empty-outage-001".into(),
        scope: KillSwitchScope::Mission {
            tenant_id: "tenant-a".into(),
            mission_id: empty_mission,
        },
        reason: "preemptive_block".into(),
        actor_id: "user:secops".into(),
        revoked_at_ms: now + 370,
    };
    assert_eq!(
        mgr.handle_kill_switch_record(&scope_ks, false).unwrap(),
        Vec::<Uuid>::new()
    );
    assert!(
        mgr.pending_audit_debt_len() >= 2,
        "both session revocation debt and empty-candidate scope debt must be queued"
    );
    // Subsequent create_session for `empty_mission` MUST fail closed via in-memory `revoked_records` fence!
    assert!(matches!(
        svc.create(
            &alice,
            serde_json::from_value(json!({
                "mission_id": empty_mission.to_string(),
                "image_ref": "agentsandbox-worker:local"
            }))
            .unwrap(),
            now + 380,
        ),
        Err(PersistentSessionError::SessionRevoked(_))
    ));
    outage_conn
        .execute_batch("DROP TRIGGER test_outage_http_audit; DROP TRIGGER test_outage_http_rev;")
        .unwrap();
    let drained = mgr.drain_audit_catchup().unwrap();
    assert_eq!(drained, 2);
    assert_eq!(mgr.pending_audit_debt_len(), 0);
    assert!(
        mgr.store()
            .list_durable_revocations_for_tenant("tenant-a")
            .unwrap()
            .iter()
            .any(|r| r.revocation_id == "rev-empty-outage-001")
    );

    // `egress_proxy_url` allowlist enforcement: unallowlisted proxy URL is rejected even when network IS allowlisted!
    let dir_proxy = private_tempdir("ps-proxy-allow-");
    let rt_proxy = Arc::new(RecordingFakeRuntime::default());
    rt_proxy
        .internal_networks
        .lock()
        .unwrap()
        .insert("internal-egress".into());
    let mut proxy_policy = PersistentSessionPolicyV1::default();
    proxy_policy
        .allowed_internal_networks
        .insert("internal-egress".into());
    proxy_policy
        .allowed_egress_proxy_urls
        .insert("http://egress-proxy:3128".into());
    let mgr_proxy = PersistentSessionManager::open(
        dir_proxy.path(),
        Arc::clone(&rt_proxy) as _,
        PersistentSessionQuotaV1::default(),
    )
    .unwrap()
    .with_policy(proxy_policy)
    .unwrap();
    let bad_proxy_req = PersistentSessionCreateRequestV1 {
        tenant_id: "tenant-a".into(),
        owner_principal_id: "user:alice".into(),
        mission_id: None,
        image_ref: "agentsandbox-worker:local".into(),
        hardening: PersistentContainerHardeningV1::default(),
        egress: PersistentEgressModeV1::ControlledInternal {
            network_name: "internal-egress".into(),
            public_ca_volume: None,
            egress_proxy_url: Some("http://evil-proxy:9999".into()),
        },
        absolute_ttl_secs: 600,
        idle_timeout_secs: 300,
        env: BTreeMap::new(),
        guard_creds_volume: None,
    };
    assert!(matches!(
        mgr_proxy.create_session(bad_proxy_req, now),
        Err(PersistentSessionError::InvalidConfig(_))
    ));
    let good_proxy_req = PersistentSessionCreateRequestV1 {
        tenant_id: "tenant-a".into(),
        owner_principal_id: "user:alice".into(),
        mission_id: None,
        image_ref: "agentsandbox-worker:local".into(),
        hardening: PersistentContainerHardeningV1::default(),
        egress: PersistentEgressModeV1::ControlledInternal {
            network_name: "internal-egress".into(),
            public_ca_volume: None,
            egress_proxy_url: Some("http://egress-proxy:3128".into()),
        },
        absolute_ttl_secs: 600,
        idle_timeout_secs: 300,
        env: BTreeMap::new(),
        guard_creds_volume: None,
    };
    assert!(mgr_proxy.create_session(good_proxy_req, now + 10).is_ok());

    // Verify `nginx-tls.conf` SSE location covers `/api/v1/human/stream`.
    let nginx_conf = fs::read_to_string("deploy/docker/nginx-tls.conf").unwrap();
    assert!(
        nginx_conf.contains("human/stream"),
        "nginx-tls.conf SSE block must match /api/v1/human/stream"
    );

    // Validate checked-in Day-0 `ovtp-ops-manifest.template.json` against Rust OIDC gateway rules!
    let raw =
        fs::read_to_string("docs/setup/sso/examples/ovtp-ops-manifest.template.json").unwrap();
    let manifest: Value = serde_json::from_str(&raw).unwrap();
    let gw_cfg: OidcGatewayConfigV1 =
        serde_json::from_value(manifest["gateway"].clone()).expect("valid gateway config JSON");
    gw_cfg
        .validate()
        .expect("ovtp-ops-manifest.template.json must pass OidcGatewayConfigV1::validate()");
    assert_eq!(gw_cfg.web_origin, "https://127.0.0.1:18444");
    assert_eq!(
        gw_cfg.provider.web_redirect_uri,
        "https://127.0.0.1:18444/auth/oidc/callback"
    );
    let admin_caps: BTreeSet<String> = manifest["tenants"][0]["identities"][0]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    for required in [
        "read_worker_registry",
        "read_broker_registry",
        "launch_session",
        "send_session_message",
        "stop_session",
        "approve_egress",
        "manage_memberships",
        "manage_grants",
        "approve_launch",
    ] {
        assert!(
            admin_caps.contains(required),
            "admin-ai-guard template missing required capability `{required}`"
        );
    }
}

/// REAL DOCKER E2E (no mocks):
/// Drives a real hardened persistent container built from GitHub Unleash (`307c3350`):
/// - verifies container hardening via `docker inspect` (including `--pull=never` image posture)
/// - verifies GitHub Unleash binaries + `BUILD-REVISION` SHA + `/usr/share/licenses/unleash/LICENSE`
/// - executes multi-step stateful commands persisting files across execs
/// - creates a verified SHA-256 `/workspace` checkpoint (`0600`)
/// - detaches, proves uniform cross-tenant `NotFound` & cross-owner refusal, re-attaches
/// - proves outbound egress is blocked (`--network=none`)
/// - fires live GuardPort `/v1/revocations` -> immediately destroys the real Docker container!
#[tokio::test]
#[ignore = "requires live Docker daemon and agentsandbox-unleash-worker:307c3350 image"]
async fn e2e_real_docker_persistent_session_lifecycle_isolation_and_kill_switch() {
    let dir = private_tempdir("ps-real-docker-e2e-");
    let tenant_a = Uuid::new_v4().to_string();
    let store_a = Arc::new(relay_admission_fixture::fresh(
        dir.path(),
        &tenant_a,
        10_000,
    ));

    let mut guard_cfg = GuardV1Config::default();
    guard_cfg.tenants.insert(
        tenant_a.clone(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY.to_vec()),
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: false,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: GuardV1PolicyRules::default(),
        },
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: tenant_a.clone(),
            store: store_a,
            runner_token: RUNNER_TOKEN.into(),
            viewer_token: VIEWER_TOKEN.into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(guard_cfg)
    .unwrap();

    let rt = Arc::new(CliContainerRuntime::new(ContainerEngineKind::Docker));
    let rev_source = Arc::new(InMemoryRevocationSource::default());
    let mgr = Arc::new(
        PersistentSessionManager::open_with_config(
            &dir.path().join("ps-state"),
            Arc::clone(&rt) as _,
            PersistentSessionManagerConfig {
                default_quota: PersistentSessionQuotaV1 {
                    max_active_sessions: 1,
                    max_total_memory_mb: 1024,
                    max_total_cpus_millicores: 2000,
                },
                kill_switch: Some(Arc::clone(state.kill_switch())),
                revocation_source: Some(Arc::clone(&rev_source) as _),
                ..PersistentSessionManagerConfig::default()
            },
        )
        .unwrap(),
    );
    let watcher = mgr.spawn_reconciling_kill_switch_watcher(
        state.kill_switch(),
        rev_source,
        KillSwitchWatcherConfig::default(),
    );
    let router = gateway_router(state);

    let mission_id = Uuid::new_v4();
    let now = chrono::Utc::now().timestamp_millis();
    let rec = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_a.clone(),
                owner_principal_id: "user:alice".into(),
                mission_id: Some(mission_id),
                image_ref: "agentsandbox-unleash-worker:307c3350".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::from([("AIGUARD_PERSISTENT_MODE".into(), "neon-e2e".into())]),
                guard_creds_volume: None,
            },
            now,
        )
        .expect("create real persistent Docker container");

    // 1. Inspect real Docker container hardening attributes.
    let inspect_out = Command::new("docker")
        .args(["inspect", &rec.container_name])
        .stdin(Stdio::null())
        .output()
        .expect("docker inspect");
    assert!(inspect_out.status.success());
    let inspected: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    let hc = &inspected[0]["HostConfig"];
    assert_eq!(hc["ReadonlyRootfs"], true);
    assert_eq!(hc["NetworkMode"], "none");
    assert_eq!(hc["PidsLimit"], 128);
    assert_eq!(inspected[0]["Config"]["User"], "1000:1000");
    assert!(hc["CapDrop"].as_array().unwrap().iter().any(|c| c == "ALL"));
    assert!(
        hc["SecurityOpt"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().is_some_and(|v| v.contains("no-new-privileges")))
    );

    // 2. Verify GitHub-fetched Unleash revision, LICENSE & binaries inside the live container.
    let rev_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["cat".into(), "/usr/share/unleash/BUILD-REVISION".into()],
            "/workspace",
            15,
            now + 100,
        )
        .unwrap();
    assert_eq!(rev_exec.exit_code, 0);
    assert_eq!(rev_exec.stdout.trim(), UNLEASH_EXPECTED_SHA);

    let lic_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &[
                "test".into(),
                "-f".into(),
                "/usr/share/licenses/unleash/LICENSE".into(),
            ],
            "/workspace",
            15,
            now + 150,
        )
        .unwrap();
    assert_eq!(lic_exec.exit_code, 0);

    let bin_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["unleash".into(), "--version".into()],
            "/workspace",
            15,
            now + 200,
        )
        .unwrap();
    assert_eq!(bin_exec.exit_code, 0, "stderr: {}", bin_exec.stderr);

    // 3. Multi-step stateful execution preserving `/workspace/session.log` across commands.
    let s1 = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &[
                "sh".into(),
                "-c".into(),
                "printf 'step-1-ok\\n' > /workspace/session.log".into(),
            ],
            "/workspace",
            15,
            now + 300,
        )
        .unwrap();
    assert_eq!(s1.exit_code, 0);

    let s2 = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &[
                "sh".into(),
                "-c".into(),
                "printf 'step-2-persisted\\n' >> /workspace/session.log && cat /workspace/session.log".into(),
            ],
            "/workspace",
            15,
            now + 400,
        )
        .unwrap();
    assert_eq!(s2.exit_code, 0);
    assert_eq!(s2.stdout, "step-1-ok\nstep-2-persisted\n");

    // 4. Verify read-only rootfs refuses writes outside `/workspace` and `/tmp`.
    let ro_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["touch".into(), "/usr/local/bin/pwn".into()],
            "/workspace",
            15,
            now + 500,
        )
        .unwrap();
    assert_ne!(ro_exec.exit_code, 0, "read-only rootfs must reject writes");

    // 5. Verify unauthorized outbound network is blocked (`--network=none`).
    let egress_exec = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &[
                "unleash-guard-runner".into(),
                "--endpoint".into(),
                "https://127.0.0.1:8443".into(),
                "egress-probe".into(),
                "--url".into(),
                "https://1.1.1.1".into(),
            ],
            "/workspace",
            15,
            now + 600,
        )
        .unwrap();
    assert_eq!(egress_exec.exit_code, 0, "stderr: {}", egress_exec.stderr);
    let egress_val: Value = serde_json::from_str(&egress_exec.stdout).unwrap();
    assert_eq!(egress_val["reachable"], false);

    // 6. Workspace checkpoint SHA-256 + detach + uniform cross-tenant NotFound + re-attach!
    let ckpt = mgr
        .checkpoint_session(rec.session_id, &tenant_a, "user:alice", now + 700)
        .unwrap();
    assert!(ckpt.sha256.starts_with("sha256:"));
    assert!(ckpt.size_bytes > 0);
    assert!(Path::new(&ckpt.archive_path).is_file());
    assert_eq!(
        fs::metadata(&ckpt.archive_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let detached = mgr
        .detach_session(rec.session_id, &tenant_a, "user:alice", now + 800)
        .unwrap();
    assert_eq!(detached.state, PersistentSessionStateV1::Detached);

    assert!(matches!(
        mgr.attach_session(rec.session_id, "foreign-tenant", "user:mallory", now + 850),
        Err(PersistentSessionError::NotFound(_))
    ));
    assert!(matches!(
        mgr.attach_session(rec.session_id, &tenant_a, "user:bob", now + 860),
        Err(PersistentSessionError::CrossOwnerAccessDenied { .. })
    ));

    let reattached = mgr
        .attach_session(rec.session_id, &tenant_a, "user:alice", now + 900)
        .unwrap();
    assert_eq!(reattached.state, PersistentSessionStateV1::Running);

    let s3 = mgr
        .exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["cat".into(), "/workspace/session.log".into()],
            "/workspace",
            15,
            now + 1000,
        )
        .unwrap();
    assert_eq!(s3.stdout, "step-1-ok\nstep-2-persisted\n");

    // 7. Tenant quota (max 1 active) blocks a second concurrent session.
    assert!(matches!(
        mgr.create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_a.clone(),
                owner_principal_id: "user:alice".into(),
                mission_id: None,
                image_ref: "agentsandbox-unleash-worker:307c3350".into(),
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::None,
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: None,
            },
            now + 1100,
        ),
        Err(PersistentSessionError::QuotaExceeded(_))
    ));

    // 8. Live GuardPort POST /v1/revocations triggers KillSwitchCoordinator ->
    //    immediately kills and destroys the REAL Docker container & volume!
    let rev_body = serde_json::to_vec(&json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": Uuid::new_v4().to_string(),
        "revocation_id": "rev-real-docker-ps-001",
        "subject_kind": "mission",
        "subject_key": format!("mission:{mission_id}"),
        "scope": "global",
        "reason": "e2e_kill_switch_test",
        "revision": 1,
        "actor_id": "user:secops"
    }))
    .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/revocations")
        .header(header::AUTHORIZATION, format!("Bearer {RUNNER_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .body(Body::from(rev_body))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    for _ in 0..80 {
        if !rt.is_container_running(&rec.container_name).unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !rt.is_container_running(&rec.container_name).unwrap(),
        "real Docker container must be destroyed by live kill-switch"
    );

    // Late exec fails closed with SessionRevoked, and chained SQLite audit verifies 100%.
    assert!(matches!(
        mgr.exec_in_session(
            rec.session_id,
            &tenant_a,
            "user:alice",
            &["id".into()],
            "/workspace",
            10,
            now + 2000,
        ),
        Err(PersistentSessionError::SessionRevoked(_))
    ));
    assert!(mgr.store().verify_audit_chain().unwrap() >= 8);
    watcher.abort();
}

#[test]
fn late_expiry_preserves_the_committed_stop_and_counts_each_transition_once() {
    for concurrent_stop in [true, false] {
        let dir = private_tempdir("ps-expiry-race-");
        let runtime = Arc::new(RecordingFakeRuntime::default());
        let open = || {
            PersistentSessionManager::open(dir.path(), runtime.clone(), Default::default()).unwrap()
        };
        let (a, b) = (open(), open());
        let now = 1_700_000_000_000;
        let request = serde_json::from_value(json!({
            "tenant_id": "tenant-a", "owner_principal_id": "alice",
            "image_ref": "agentsandbox-worker:local", "idle_timeout_secs": 30
        }))
        .unwrap();
        let id = a.create_session(request, now).unwrap().session_id;
        assert!(
            a.reap_expired(now + 29_999, false)
                .unwrap()
                .expired_sessions
                .is_empty()
        );
        // Hold the final presence probe after the first reaper took its snapshot.
        let (started, ready) = std::sync::mpsc::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let limit = Duration::from_secs(5);
        *runtime.pause_next_probe.lock().unwrap() = Some(Box::new(move || {
            started.send(()).unwrap();
            paused.recv_timeout(limit).unwrap();
            false
        }));
        let won_at = now + 30_001;
        let late = std::thread::scope(|scope| {
            let pending = scope.spawn(|| a.reap_expired(now + 30_000, false));
            ready.recv_timeout(limit).unwrap();
            if concurrent_stop {
                b.stop_session(id, "tenant-a", "alice", false, won_at)
                    .unwrap();
            } else {
                assert_eq!(
                    b.reap_expired(won_at, false).unwrap().expired_sessions,
                    [id]
                );
            }
            resume.send(()).unwrap();
            pending.join().unwrap().unwrap()
        });
        drop((a, b));
        let reopened = open();
        let row = reopened
            .get_session_status(id, "tenant-a", "alice", won_at + 1)
            .unwrap();
        let expected = if concurrent_stop {
            (PersistentSessionStateV1::Stopped, "operator_stopped")
        } else {
            (PersistentSessionStateV1::Expired, "idle_timeout_expired")
        };
        assert_eq!(
            (row.state, row.termination_reason.as_deref().unwrap()),
            expected
        );
        assert_eq!(row.terminated_at_ms, Some(won_at));
        assert!(late.expired_sessions.is_empty());
        assert!(
            reopened
                .reap_expired(won_at + 1, false)
                .unwrap()
                .expired_sessions
                .is_empty()
        );
    }
}
