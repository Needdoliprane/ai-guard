//! Regression suite for Jalon 2 / 185-R3 Rust backend constats:
//! - **FIAB-744** (P1 — ARBITRAGE_METIER): A late persistent-workspace checkpoint whose timestamp
//!   falls strictly behind 5 already-committed newer captures must be rejected with `Conflict`
//!   before pruning, preserving all 5 newer rows and archive files across every `6! = 720`
//!   finish-order permutation while allowing equal timestamps to win by sequence.
//! - **FIAB-745** (P2): Confirming a workspace pause requested at `t = 200` after a checkpoint
//!   committed at `t = 201 / 210 / 220` must never backdate `updated_at` in either the returned
//!   record or the reopened SQLite store.

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmErrorCodeV1, AifmMachineCredentialConfig,
        AifmMachineIdentity, AifmMachineRole, AifmService, AifmServiceRuntimeOptions, AifmStore,
        AifmStoreError, CreatePersistentWorkspaceRequestV1, PERSISTENT_WORKSPACE_SCHEMA_V1,
        PersistentWorkspaceActionRequestV1, PersistentWorkspaceBackend,
        PersistentWorkspaceBackendError, PersistentWorkspaceC14RelayConfigV1,
        PersistentWorkspaceRecordV1, PersistentWorkspaceResourcesV1,
        PersistentWorkspaceRuntimeKindV1, PersistentWorkspaceStateV1,
    },
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, MissionResourceProfileV1,
        MissionRuntimeBackend, ObservedJob, ObservedJobPod, RuntimeClassObservation,
    },
};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
};
use tempfile::TempDir;
use uuid::Uuid;

const POLICY_JSON: &str = r#"{
  "allowed_argv": [["/usr/local/bin/unleash-worker"]],
  "denied_executables": [
    "sh","bash","curl","wget","rm","dd","mkfs","mount","umount",
    "sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"
  ]
}"#;
const IMAGE_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const IMAGE_REF: &str = "registry.internal.example.invalid/aifm/unleash-worker@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OP_TOKEN: &str = "fiab-r3-aifm-operator-token-0000000000000001";

fn new_private_dir() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn open_store(dir: &Path, installation_id: Uuid, tenant_id: Uuid) -> AifmStore {
    let policy_sha = hex::encode(Sha256::digest(POLICY_JSON.as_bytes()));
    AifmStore::open(
        dir,
        installation_id,
        tenant_id,
        POLICY_JSON,
        &policy_sha,
        "file",
        10,
        Redactor::new(Vec::new()),
    )
    .unwrap()
}

fn make_workspace_record(
    installation_id: Uuid,
    tenant_id: Uuid,
    workspace_id: Uuid,
    created_at: i64,
    generation: u64,
) -> PersistentWorkspaceRecordV1 {
    PersistentWorkspaceRecordV1 {
        schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
        workspace_id,
        installation_id,
        tenant_id,
        owner_principal_id: "alice".into(),
        owner_display_name: "Alice".into(),
        label: "Atelier FIAB-R3".into(),
        state: PersistentWorkspaceStateV1::Provisioning,
        generation,
        runtime_kind: PersistentWorkspaceRuntimeKindV1::Docker,
        image_digest: IMAGE_DIGEST.into(),
        image_ref: IMAGE_REF.into(),
        volume_name: format!("aig-ws-vol-{workspace_id}"),
        workload_name: format!("aig-ws-{workspace_id}"),
        internal_ui_endpoint: None,
        ui_base_path: format!("/ui-proxy/workspaces/{workspace_id}"),
        resources: PersistentWorkspaceResourcesV1::default(),
        idle_sleep_secs: 600,
        ttl_secs: 3600,
        c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
            relay_url: "https://relay.example.invalid".into(),
            model_profile_id: "default".into(),
            guardport_url: "https://guard.example.invalid".into(),
            mtls_secret_name: None,
            return_url: None,
            internal_ui_port: 8787,
        },
        latest_checkpoint_sha256: None,
        latest_checkpoint_bytes: None,
        storage_bytes_used: 0,
        created_at,
        updated_at: created_at,
        last_active_at: created_at,
        expires_at: created_at + 3600,
        killed_at: None,
        kill_reason: None,
        data_workspace_id: None,
        data_workspace_slug: None,
    }
}

fn capture_sha(id: usize) -> String {
    hex::encode(Sha256::digest(format!("fiab744-capture-{id}").as_bytes()))
}

fn archive_name(workspace_id: Uuid, created_at: i64, checkpoint_id: Uuid) -> String {
    format!("ws-{workspace_id}-{created_at}-{checkpoint_id}.tar.gz")
}

fn read_db_checkpoint_ids(db_path: &Path, workspace_id: Uuid) -> Vec<(Uuid, i64, u64)> {
    let conn = Connection::open(db_path).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT checkpoint_id, created_at, size_bytes
             FROM persistent_workspace_checkpoints
             WHERE workspace_id = ?1
             ORDER BY created_at ASC, audit_seq ASC",
        )
        .unwrap();
    stmt.query_map([workspace_id.to_string()], |row| {
        let id_str: String = row.get(0)?;
        let at: i64 = row.get(1)?;
        let size: i64 = row.get(2)?;
        Ok((Uuid::parse_str(&id_str).unwrap(), at, size as u64))
    })
    .unwrap()
    .map(|r| r.unwrap())
    .collect()
}

fn list_archive_names(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn all_permutations(items: &mut [usize], start: usize, out: &mut Vec<Vec<usize>>) {
    if start == items.len() {
        out.push(items.to_vec());
        return;
    }
    for i in start..items.len() {
        items.swap(start, i);
        all_permutations(items, start + 1, out);
        items.swap(start, i);
    }
}

struct ManualClock(AtomicI64);
impl ManualClock {
    fn new(t: i64) -> Self {
        Self(AtomicI64::new(t))
    }
    fn set(&self, t: i64) {
        self.0.store(t, Ordering::Release);
    }
}
impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

struct NoopMissionBackend;
impl MissionRuntimeBackend for NoopMissionBackend {
    fn cluster_id(&self) -> &str {
        "fiab-r3-cluster"
    }
    fn namespace(&self) -> &str {
        "ai-guard-fiab-r3"
    }
    fn check_sandbox_qualified<'a>(
        &'a self,
        _: MissionResourceProfileV1,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async {
            Ok(Some(RuntimeClassObservation {
                name: "gvisor".into(),
                handler: "runsc".into(),
            }))
        })
    }
    fn create_job<'a>(&'a self, spec: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        let name = spec.job_name.clone();
        Box::pin(async move {
            Ok(ObservedJob {
                cluster_id: "fiab-r3-cluster".into(),
                namespace: "ai-guard-fiab-r3".into(),
                job_name: name,
                job_uid: "uid".into(),
                resource_version: "1".into(),
                active: 1,
                succeeded: 0,
                failed: 0,
                terminal_reason: None,
            })
        })
    }
    fn get_job<'a>(&'a self, _: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async { Ok(None) })
    }
    fn observe_job_pods<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn delete_job_with_uid<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        Box::pin(async { Ok(DeleteJobOutcome::Deleted) })
    }
}

/// Gate helper used to overlap two real `AifmService` calls deterministically without sleep races.
#[derive(Default)]
struct StepGate {
    state: Mutex<u8>,
    cv: Condvar,
}
impl StepGate {
    fn advance(&self, next: u8) {
        let mut s = self.state.lock().unwrap();
        *s = next;
        self.cv.notify_all();
    }
    fn wait_for(&self, target: u8) {
        let mut s = self.state.lock().unwrap();
        while *s < target {
            s = self.cv.wait(s).unwrap();
        }
    }
}

struct InterleavingPwBackend {
    checkpoint_calls: AtomicUsize,
    gate: Arc<StepGate>,
    pause_gate: Option<Arc<StepGate>>,
    /// Payload size in bytes per checkpoint invocation index (0-based).
    checkpoint_sizes: Vec<usize>,
}

impl PersistentWorkspaceBackend for InterleavingPwBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        _hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        Ok(format!("http://127.0.0.1:19876/{}", record.workspace_id))
    }

    fn pause_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        if let Some(gate) = &self.pause_gate {
            // Signal that pause entered the backend at t=200 and wait until the concurrent
            // checkpoint has committed at t=220.
            gate.advance(1);
            gate.wait_for(2);
        }
        Ok(())
    }

    fn checkpoint_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        out_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        let idx = self.checkpoint_calls.fetch_add(1, Ordering::AcqRel);
        let size = self.checkpoint_sizes.get(idx).copied().unwrap_or(11);
        let payload = vec![b'a' + (idx as u8 % 26); size];
        fs::write(out_path, &payload).unwrap();
        let sha = hex::encode(Sha256::digest(&payload));
        if self.pause_gate.is_none() && idx == 0 {
            // FIAB-744 interleaving: capture #1 (oldest, t=100) writes its archive file, then
            // pauses while captures #2..#6 commit through the real AifmService.
            self.gate.advance(1);
            self.gate.wait_for(2);
        }
        Ok((sha, size as u64))
    }

    fn kill_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        Ok(remove_volume)
    }
}

fn build_service(
    root: &Path,
    installation_id: Uuid,
    tenant_id: Uuid,
    clock: Arc<ManualClock>,
    pw_backend: Arc<dyn PersistentWorkspaceBackend>,
) -> (Arc<AifmService>, AifmMachineIdentity, PathBuf) {
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let token_path = root.join("op.token");
    fs::write(&token_path, OP_TOKEN).unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    let policy: Policy = serde_json::from_str(POLICY_JSON).unwrap();
    let creds = vec![AifmMachineCredentialConfig {
        credential_id: "op-fiab-r3".into(),
        principal_id: Uuid::from_u128(0xABCD),
        role: AifmMachineRole::MissionOperator,
        token_file: token_path,
        tenant_id,
        installation_id,
        mtls_allowed_identities: Vec::new(),
    }];
    let opts = AifmServiceRuntimeOptions {
        tenant_id,
        installation_id,
        max_active_missions: 4,
        policy_freshness_window_seconds: 60,
        watched_policy_file: None,
        worker_service_account: "unleash-worker".into(),
        workload_issuer: "https://issuer.local.invalid".into(),
        projected_token_audience: "aifm-c12".into(),
        projected_token_expiration_seconds: 600,
        gvisor_runtime_class_name: Some("gvisor".into()),
        gvisor_runtime_class_handler: Some("runsc".into()),
        worker_mtls_secret_name: None,
        allowed_images: vec![AifmAllowedImageV1 {
            image_digest: IMAGE_DIGEST.into(),
            image_ref: IMAGE_REF.into(),
        }],
    };
    let (service, _policy_handle, _redactor) = AifmService::new(
        &state_dir,
        opts,
        &creds,
        policy,
        POLICY_JSON.as_bytes(),
        Arc::new(NoopMissionBackend),
        clock,
        &Redactor::new(Vec::new()),
    )
    .unwrap();
    service
        .attach_persistent_workspace_backend(pw_backend)
        .unwrap();
    let identity = AifmMachineIdentity {
        credential_id: "op-fiab-r3".into(),
        principal_id: Uuid::from_u128(0xABCD),
        tenant_id,
        installation_id,
        role: AifmMachineRole::MissionOperator,
        mtls_allowed_identities: Vec::new(),
    };
    (service, identity, state_dir)
}

/// FIAB-744: Exhaustively verify all `6! = 720` commit-order permutations of 6 captures
/// (`t = 100, 200, 300, 400, 500, 600`; sizes `11, 22, 33, 44, 55, 66`). Every single
/// permutation must preserve captures 2..=6 in SQLite and on disk (`220` bytes total, latest
/// capture 6 with `66` bytes, `updated_at = 600`), and the 120 permutations where capture 1
/// commits last must reject it with `AifmStoreError::Conflict` without pruning capture 2.
#[test]
fn fiab_744_late_checkpoint_preserves_five_newest_across_all_720_permutations() {
    let dir = new_private_dir();
    let installation_id = Uuid::from_u128(0x74401);
    let tenant_id = Uuid::from_u128(0x74402);
    let store = open_store(dir.path(), installation_id, tenant_id);
    let archive_root = dir.path().join("archives");
    fs::create_dir_all(&archive_root).unwrap();

    let mut base = [1usize, 2, 3, 4, 5, 6];
    let mut perms = Vec::with_capacity(720);
    all_permutations(&mut base, 0, &mut perms);
    assert_eq!(perms.len(), 720);

    let mut conflict_count = 0usize;
    let mut slow_ws_id = None;

    for (perm_idx, order) in perms.iter().enumerate() {
        let ws_id = Uuid::from_u128(0x744_0000 + perm_idx as u128 + 1);
        let ws_archive_dir = archive_root.join(format!("p{perm_idx}"));
        fs::create_dir_all(&ws_archive_dir).unwrap();

        let rec = make_workspace_record(installation_id, tenant_id, ws_id, 10, 1);
        store
            .create_persistent_workspace(&rec, &[0x22; 32], "op", None, 10)
            .unwrap();

        let ckpt_ids: [Uuid; 7] =
            std::array::from_fn(|i| Uuid::from_u128(((perm_idx as u128 + 1) << 32) | (i as u128)));

        let expected_conflict = *order.last().unwrap() == 1;
        let mut saw_conflict = false;

        for &cap in order {
            let at = (cap as i64) * 100;
            let size = (cap as u64) * 11;
            let sha = capture_sha(cap);
            let ckpt_id = ckpt_ids[cap];
            let name = archive_name(ws_id, at, ckpt_id);
            let path = ws_archive_dir.join(&name);
            fs::write(&path, vec![cap as u8; size as usize]).unwrap();

            match store.record_persistent_workspace_checkpoint(
                installation_id,
                tenant_id,
                ws_id,
                ckpt_id,
                &sha,
                size,
                "op",
                at,
            ) {
                Ok((_receipt, pruned)) => {
                    for pruned_name in pruned {
                        let _ = fs::remove_file(ws_archive_dir.join(pruned_name));
                    }
                }
                Err(AifmStoreError::Conflict(msg)) => {
                    assert!(
                        msg.contains("newer captures already fill the checkpoint window"),
                        "FIAB-744: unexpected conflict message: {msg}"
                    );
                    assert_eq!(
                        cap, 1,
                        "FIAB-744: only oldest capture 1 may conflict in order {order:?}"
                    );
                    saw_conflict = true;
                    // Mirror AifmService cleanup: remove only the rejected late archive.
                    fs::remove_file(&path).unwrap();
                }
                Err(other) => {
                    panic!("FIAB-744: unexpected store error for order {order:?}: {other:?}")
                }
            }
        }

        assert_eq!(
            saw_conflict, expected_conflict,
            "FIAB-744: conflict mismatch for permutation {order:?}"
        );
        if saw_conflict {
            conflict_count += 1;
            if *order == [2, 3, 4, 5, 6, 1] {
                slow_ws_id = Some((ws_id, ws_archive_dir.clone(), ckpt_ids));
            }
        }

        // Verify surviving archives on disk match captures 2..=6.
        let expected_archives: BTreeSet<String> = (2..=6)
            .map(|c| archive_name(ws_id, (c as i64) * 100, ckpt_ids[c]))
            .collect();
        assert_eq!(
            list_archive_names(&ws_archive_dir),
            expected_archives,
            "FIAB-744: surviving archive set mismatch for permutation {order:?}"
        );

        // Verify workspace summary matches captures 2..=6.
        let summary = store
            .get_persistent_workspace(installation_id, tenant_id, ws_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            summary.storage_bytes_used, 220,
            "FIAB-744: storage_bytes_used mismatch for order {order:?}"
        );
        assert_eq!(
            summary.latest_checkpoint_bytes,
            Some(66),
            "FIAB-744: latest_checkpoint_bytes mismatch for order {order:?}"
        );
        assert_eq!(
            summary.latest_checkpoint_sha256.as_deref(),
            Some(capture_sha(6).as_str()),
            "FIAB-744: latest_checkpoint_sha256 mismatch for order {order:?}"
        );
        assert_eq!(
            summary.updated_at, 600,
            "FIAB-744: updated_at mismatch for order {order:?}"
        );

        // Release active-workspace quota before the next permutation, keeping [2,3,4,5,6,1]
        // alive on disk for the cold-reopen check below.
        if *order != [2, 3, 4, 5, 6, 1] {
            store
                .kill_persistent_workspace(
                    installation_id,
                    tenant_id,
                    ws_id,
                    "op",
                    "done",
                    false,
                    700,
                )
                .unwrap();
        }
    }

    assert_eq!(
        conflict_count, 120,
        "FIAB-744: exactly 120 of 720 permutations end with oldest capture 1"
    );

    // Cold reopen from disk and verify SQLite rows for [2, 3, 4, 5, 6, 1].
    drop(store);
    let reopened = open_store(dir.path(), installation_id, tenant_id);
    let (slow_ws, slow_dir, slow_ids) = slow_ws_id.expect("[2,3,4,5,6,1] permutation visited");
    let reopened_summary = reopened
        .get_persistent_workspace(installation_id, tenant_id, slow_ws)
        .unwrap()
        .unwrap();
    assert_eq!(reopened_summary.storage_bytes_used, 220);
    assert_eq!(reopened_summary.latest_checkpoint_bytes, Some(66));
    assert_eq!(reopened_summary.updated_at, 600);

    let db_rows = read_db_checkpoint_ids(&dir.path().join("aifm_control.sqlite"), slow_ws);
    let expected_rows: Vec<(Uuid, i64, u64)> = (2..=6)
        .map(|c| (slow_ids[c], (c as i64) * 100, (c as u64) * 11))
        .collect();
    assert_eq!(
        db_rows, expected_rows,
        "FIAB-744: reopened DB must hold exactly captures 2..=6"
    );
    let expected_archives: BTreeSet<String> = (2..=6)
        .map(|c| archive_name(slow_ws, (c as i64) * 100, slow_ids[c]))
        .collect();
    assert_eq!(list_archive_names(&slow_dir), expected_archives);
}

/// FIAB-744: Equal timestamps still favor the later sequence; a late capture when fewer than 5
/// newer captures exist is still accepted; and an overlapped `AifmService` late capture fails
/// with `Conflict`, deletes only its own archive, and leaves the 5 newer archives & DB rows
/// intact across reopen.
#[test]
fn fiab_744_equal_timestamps_and_concurrent_service_cleanup() {
    // 1. Equal timestamps favor later sequence (all 6 at t=100, and tie at oldest slot t=100).
    let dir = new_private_dir();
    let installation_id = Uuid::from_u128(0x74411);
    let tenant_id = Uuid::from_u128(0x74412);
    let store = open_store(dir.path(), installation_id, tenant_id);

    // 1a. All 6 captures at identical created_at = 100 -> captures 2..=6 survive by sequence.
    let ws_ties = Uuid::from_u128(0x74413);
    let rec_ties = make_workspace_record(installation_id, tenant_id, ws_ties, 10, 1);
    store
        .create_persistent_workspace(&rec_ties, &[0x33; 32], "op", None, 10)
        .unwrap();
    let tie_ids: [Uuid; 7] = std::array::from_fn(|i| Uuid::from_u128(0x9000 + i as u128));
    for cap in 1..=6 {
        let (_, pruned) = store
            .record_persistent_workspace_checkpoint(
                installation_id,
                tenant_id,
                ws_ties,
                tie_ids[cap],
                &capture_sha(cap),
                (cap as u64) * 11,
                "op",
                100,
            )
            .expect("FIAB-744: equal-timestamp capture must not conflict");
        if cap == 6 {
            assert_eq!(
                pruned,
                vec![archive_name(ws_ties, 100, tie_ids[1])],
                "FIAB-744: 6th equal-timestamp capture must evict 1st by sequence"
            );
        } else {
            assert!(pruned.is_empty());
        }
    }
    let summary_ties = store
        .get_persistent_workspace(installation_id, tenant_id, ws_ties)
        .unwrap()
        .unwrap();
    assert_eq!(summary_ties.storage_bytes_used, 220);
    assert_eq!(summary_ties.latest_checkpoint_bytes, Some(66));
    assert_eq!(
        summary_ties.latest_checkpoint_sha256.as_deref(),
        Some(capture_sha(6).as_str())
    );

    // 1b. Tie at oldest slot: [100, 200, 300, 400, 500] then incoming t=100 (only 4 strictly newer)
    //     -> incoming t=100 evicts earlier t=100 by sequence.
    let ws_oldest_tie = Uuid::from_u128(0x74414);
    store
        .create_persistent_workspace(
            &make_workspace_record(installation_id, tenant_id, ws_oldest_tie, 10, 1),
            &[0x44; 32],
            "op",
            None,
            10,
        )
        .unwrap();
    let oldest_a = Uuid::from_u128(0xA001);
    let oldest_b = Uuid::from_u128(0xA006);
    store
        .record_persistent_workspace_checkpoint(
            installation_id,
            tenant_id,
            ws_oldest_tie,
            oldest_a,
            &capture_sha(1),
            11,
            "op",
            100,
        )
        .unwrap();
    for cap in 2..=5 {
        store
            .record_persistent_workspace_checkpoint(
                installation_id,
                tenant_id,
                ws_oldest_tie,
                Uuid::from_u128(0xA000 + cap as u128),
                &capture_sha(cap),
                (cap as u64) * 11,
                "op",
                (cap as i64) * 100,
            )
            .unwrap();
    }
    let (_, pruned) = store
        .record_persistent_workspace_checkpoint(
            installation_id,
            tenant_id,
            ws_oldest_tie,
            oldest_b,
            &capture_sha(6),
            77,
            "op",
            100,
        )
        .expect("FIAB-744: equal created_at at 5th slot must win by sequence");
    assert_eq!(pruned, vec![archive_name(ws_oldest_tie, 100, oldest_a)]);
    let rows_oldest_tie =
        read_db_checkpoint_ids(&dir.path().join("aifm_control.sqlite"), ws_oldest_tie);
    assert_eq!(rows_oldest_tie.len(), 5);
    assert_eq!(rows_oldest_tie[0], (oldest_b, 100, 77));

    // 1c. Late capture with room left: [200, 300, 400, 500] then 100 -> all 5 kept.
    let ws_room = Uuid::from_u128(0x74415);
    store
        .create_persistent_workspace(
            &make_workspace_record(installation_id, tenant_id, ws_room, 10, 1),
            &[0x55; 32],
            "op",
            None,
            10,
        )
        .unwrap();
    for cap in [2usize, 3, 4, 5, 1] {
        let (_, pruned) = store
            .record_persistent_workspace_checkpoint(
                installation_id,
                tenant_id,
                ws_room,
                Uuid::from_u128(0xB000 + cap as u128),
                &capture_sha(cap),
                (cap as u64) * 11,
                "op",
                (cap as i64) * 100,
            )
            .unwrap();
        assert!(pruned.is_empty());
    }
    let summary_room = store
        .get_persistent_workspace(installation_id, tenant_id, ws_room)
        .unwrap()
        .unwrap();
    assert_eq!(summary_room.storage_bytes_used, 165);
    assert_eq!(summary_room.latest_checkpoint_bytes, Some(55));
    assert_eq!(summary_room.updated_at, 500);
    drop(store);

    // 2. Real overlapped AifmService::checkpoint_persistent_workspace concurrency test.
    let svc_dir = new_private_dir();
    let svc_inst = Uuid::from_u128(0x74421);
    let svc_tenant = Uuid::from_u128(0x74422);
    let clock = Arc::new(ManualClock::new(100));
    let gate = Arc::new(StepGate::default());
    let backend = Arc::new(InterleavingPwBackend {
        checkpoint_calls: AtomicUsize::new(0),
        gate: Arc::clone(&gate),
        pause_gate: None,
        checkpoint_sizes: vec![11, 22, 33, 44, 55, 66],
    });
    let (service, identity, state_dir) = build_service(
        svc_dir.path(),
        svc_inst,
        svc_tenant,
        Arc::clone(&clock),
        backend,
    );

    let ws_rec = service
        .create_persistent_workspace(
            &identity,
            svc_inst,
            CreatePersistentWorkspaceRequestV1 {
                schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
                workspace_id: None,
                tenant_id: None,
                owner_principal_id: "alice".into(),
                owner_display_name: Some("Alice".into()),
                label: "Concurrent FIAB-744".into(),
                image_digest: IMAGE_DIGEST.into(),
                resources: PersistentWorkspaceResourcesV1::default(),
                idle_sleep_secs: 600,
                ttl_secs: 3600,
                runtime_kind: PersistentWorkspaceRuntimeKindV1::Docker,
                c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                    relay_url: "https://relay.example.invalid".into(),
                    model_profile_id: "default".into(),
                    guardport_url: "https://guard.example.invalid".into(),
                    mtls_secret_name: None,
                    return_url: None,
                    internal_ui_port: 8787,
                },
                data_workspace_id: None,
                data_workspace_slug: None,
            },
        )
        .unwrap();
    let ws_id = ws_rec.workspace_id;

    // Thread 1 begins capture #1 at t=100 and parks inside backend.checkpoint_workspace
    // after writing its archive file on disk.
    let svc_t1 = Arc::clone(&service);
    let id_t1 = identity.clone();
    let t1 =
        std::thread::spawn(move || svc_t1.checkpoint_persistent_workspace(&id_t1, svc_inst, ws_id));

    gate.wait_for(1);

    // Captures #2..#6 start and commit cleanly at t=200..600 while capture #1 is still in flight.
    let mut committed_receipts = Vec::new();
    for step in 2..=6 {
        clock.set((step as i64) * 100);
        let receipt = service
            .checkpoint_persistent_workspace(&identity, svc_inst, ws_id)
            .unwrap();
        committed_receipts.push(receipt);
    }

    // Release capture #1 so it attempts to commit at t=100 after 2..=6 have committed.
    gate.advance(2);
    let err = t1
        .join()
        .unwrap()
        .expect_err("FIAB-744: late concurrent checkpoint must fail with Conflict");
    assert_eq!(
        err.code,
        AifmErrorCodeV1::Conflict,
        "FIAB-744: service must surface AifmErrorCodeV1::Conflict (HTTP 409)"
    );

    // Only the 5 newer archives (200..600) must remain on disk; late archive at t=100 is removed.
    let ckpt_dir = state_dir.join("persistent-workspace-checkpoints");
    let expected_archives: BTreeSet<String> = committed_receipts
        .iter()
        .map(|r| archive_name(ws_id, r.created_at, r.checkpoint_id))
        .collect();
    assert_eq!(
        list_archive_names(&ckpt_dir),
        expected_archives,
        "FIAB-744: service must delete only the rejected late archive and keep all 5 newer files"
    );

    // Reopen AifmStore from disk and confirm the 5 newer captures and workspace summary survived.
    drop(service);
    let reopened = open_store(&state_dir, svc_inst, svc_tenant);
    let ws_after = reopened
        .get_persistent_workspace(svc_inst, svc_tenant, ws_id)
        .unwrap()
        .unwrap();
    assert_eq!(ws_after.storage_bytes_used, 220);
    assert_eq!(ws_after.latest_checkpoint_bytes, Some(66));
    assert_eq!(ws_after.updated_at, 600);
    let db_rows = read_db_checkpoint_ids(&state_dir.join("aifm_control.sqlite"), ws_id);
    let expected_rows: Vec<(Uuid, i64, u64)> = committed_receipts
        .iter()
        .map(|r| (r.checkpoint_id, r.created_at, r.size_bytes))
        .collect();
    assert_eq!(db_rows, expected_rows);
}

/// FIAB-745: Confirming a pause requested at `t = 200` after a checkpoint committed at
/// `t = 201`, `210`, or `220` must preserve the newer `updated_at` in both the returned
/// `PersistentWorkspaceRecordV1` and the reopened SQLite database, without breaking normal
/// pauses or subsequent resumes — proven at both `AifmStore` and overlapped `AifmService` layers.
#[test]
fn fiab_745_pause_confirmation_preserves_newer_checkpoint_updated_at() {
    let installation_id = Uuid::from_u128(0x74501);
    let tenant_id = Uuid::from_u128(0x74502);

    // 1. Store-level scenarios covering both delayed pause confirmations (201/210/220 vs 200)
    //    and normal ordering (201 vs 200, 200 vs 200), each verified across reopen + resume.
    for (pause_req_at, checkpoint_at, expected_updated_at) in [
        (200_i64, 201_i64, 201_i64),
        (200, 210, 210),
        (200, 220, 220),
        (201, 200, 201),
        (200, 200, 200),
    ] {
        let dir = new_private_dir();
        let ws_id =
            Uuid::from_u128(0x745_0000 + (pause_req_at as u128) * 1000 + checkpoint_at as u128);
        let store = open_store(dir.path(), installation_id, tenant_id);
        let rec = make_workspace_record(installation_id, tenant_id, ws_id, 100, 8);
        store
            .create_persistent_workspace(&rec, &[0x66; 32], "op", None, 100)
            .unwrap();
        store
            .record_persistent_workspace_start_intent(installation_id, tenant_id, ws_id, "op", 150)
            .unwrap();
        let running = store
            .mark_persistent_workspace_running(
                installation_id,
                tenant_id,
                ws_id,
                "http://127.0.0.1:8787",
                "op",
                || 150,
            )
            .unwrap();
        assert_eq!(running.generation, 9);

        // Checkpoint commits at `checkpoint_at` while pause (requested at `pause_req_at`) waits.
        store
            .record_persistent_workspace_checkpoint(
                installation_id,
                tenant_id,
                ws_id,
                Uuid::new_v4(),
                &capture_sha(1),
                128,
                "op",
                checkpoint_at,
            )
            .unwrap();

        let (paused, _) = store
            .mark_persistent_workspace_paused(
                installation_id,
                tenant_id,
                ws_id,
                "op",
                "operator_pause",
                pause_req_at,
            )
            .unwrap();
        assert_eq!(paused.state, PersistentWorkspaceStateV1::Paused);
        assert_eq!(paused.internal_ui_endpoint, None);
        assert_eq!(
            paused.updated_at, expected_updated_at,
            "FIAB-745: returned record backdated updated_at for pause={pause_req_at} ckpt={checkpoint_at}"
        );

        // Reopen DB from disk and verify persisted updated_at + checkpoint summary.
        drop(store);
        let reopened = open_store(dir.path(), installation_id, tenant_id);
        let loaded = reopened
            .get_persistent_workspace(installation_id, tenant_id, ws_id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.state, PersistentWorkspaceStateV1::Paused);
        assert_eq!(loaded.storage_bytes_used, 128);
        assert_eq!(
            loaded.updated_at, expected_updated_at,
            "FIAB-745: reopened DB backdated updated_at for pause={pause_req_at} ckpt={checkpoint_at}"
        );

        // Normal resume at t=900 advances generation to 10 and updates timestamp to 900.
        reopened
            .record_persistent_workspace_start_intent(installation_id, tenant_id, ws_id, "op", 900)
            .unwrap();
        let resumed = reopened
            .mark_persistent_workspace_running(
                installation_id,
                tenant_id,
                ws_id,
                "http://127.0.0.1:8788",
                "op",
                || 900,
            )
            .unwrap();
        assert_eq!(resumed.state, PersistentWorkspaceStateV1::Running);
        assert_eq!(resumed.generation, 10);
        assert_eq!(resumed.updated_at, 900);
    }

    // 2. Full overlapped AifmService test: pause requested at t=200 waits in backend while a
    //    checkpoint commits at t=220; pause completion must keep updated_at = 220 live & reopened.
    let svc_dir = new_private_dir();
    let svc_inst = Uuid::from_u128(0x74521);
    let svc_tenant = Uuid::from_u128(0x74522);
    let clock = Arc::new(ManualClock::new(100));
    let pause_gate = Arc::new(StepGate::default());
    let backend = Arc::new(InterleavingPwBackend {
        checkpoint_calls: AtomicUsize::new(0),
        gate: Arc::new(StepGate::default()),
        pause_gate: Some(Arc::clone(&pause_gate)),
        checkpoint_sizes: vec![256],
    });
    let (service, identity, state_dir) = build_service(
        svc_dir.path(),
        svc_inst,
        svc_tenant,
        Arc::clone(&clock),
        backend,
    );

    let ws = service
        .create_persistent_workspace(
            &identity,
            svc_inst,
            CreatePersistentWorkspaceRequestV1 {
                schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
                workspace_id: None,
                tenant_id: None,
                owner_principal_id: "alice".into(),
                owner_display_name: Some("Alice".into()),
                label: "Concurrent FIAB-745".into(),
                image_digest: IMAGE_DIGEST.into(),
                resources: PersistentWorkspaceResourcesV1::default(),
                idle_sleep_secs: 600,
                ttl_secs: 3600,
                runtime_kind: PersistentWorkspaceRuntimeKindV1::Docker,
                c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                    relay_url: "https://relay.example.invalid".into(),
                    model_profile_id: "default".into(),
                    guardport_url: "https://guard.example.invalid".into(),
                    mtls_secret_name: None,
                    return_url: None,
                    internal_ui_port: 8787,
                },
                data_workspace_id: None,
                data_workspace_slug: None,
            },
        )
        .unwrap();
    let ws_id = ws.workspace_id;
    clock.set(150);
    service
        .start_persistent_workspace(
            &identity,
            svc_inst,
            ws_id,
            PersistentWorkspaceActionRequestV1 {
                schema_version: None,
                reason: None,
                data_workspace_id: None,
            },
        )
        .unwrap();

    // Pause requested at t=200 enters backend.pause_workspace and blocks on pause_gate.
    clock.set(200);
    let svc_pause = Arc::clone(&service);
    let id_pause = identity.clone();
    let pause_thread = std::thread::spawn(move || {
        svc_pause.pause_persistent_workspace(
            &id_pause,
            svc_inst,
            ws_id,
            PersistentWorkspaceActionRequestV1 {
                schema_version: None,
                reason: Some("slow_pause".into()),
                data_workspace_id: None,
            },
        )
    });

    pause_gate.wait_for(1);

    // Checkpoint runs and commits at t=220 while pause is waiting for container stop.
    clock.set(220);
    service
        .checkpoint_persistent_workspace(&identity, svc_inst, ws_id)
        .unwrap();

    // Release pause confirmation (whose `now` was captured at t=200).
    pause_gate.advance(2);
    let paused_rec = pause_thread.join().unwrap().unwrap();
    assert_eq!(paused_rec.state, PersistentWorkspaceStateV1::Paused);
    assert_eq!(
        paused_rec.updated_at, 220,
        "FIAB-745: service pause confirmation must preserve checkpoint updated_at=220"
    );

    drop(service);
    let reopened = open_store(&state_dir, svc_inst, svc_tenant);
    let persisted = reopened
        .get_persistent_workspace(svc_inst, svc_tenant, ws_id)
        .unwrap()
        .unwrap();
    assert_eq!(persisted.state, PersistentWorkspaceStateV1::Paused);
    assert_eq!(persisted.updated_at, 220);
    assert_eq!(persisted.storage_bytes_used, 256);
}
