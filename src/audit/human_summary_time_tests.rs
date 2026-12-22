//! FIAB-170: The report is ordered by instant, including when a worker uses a different offset.
use super::{Connection, SummarySectionV1, WorkerV1, attention};
use crate::control::RuntimeStatusV1;
use crate::test_support::relay_admission_fixture::{inspection, parent_observation};
use serde_json::json;
use uuid::Uuid;

fn observed_worker(id: u128, at: &str) -> WorkerV1 {
    let key = Uuid::from_u128(id);
    let mut worker: WorkerV1 = serde_json::from_value(json!({
        "worker_id": key, "admission_operation_id": key, "request_id": key,
        "receipt": {"version":1,"request_id":key,"request_hash":"a".repeat(64),
                    "phase":"initial","audit_seq":1,"audit_hash":"b".repeat(64)},
        "launch": {"version":1,"session_id":key,"command":{"argv":["true"],"cwd":"/workspace"},
                   "profile":"observe","runtime_kind":"podman","authority_id":key,
                   "image_ref":"worker:fixture","image_id":format!("sha256:{}", "a".repeat(64)),
                   "network":"none","cpu_millis":1000,"memory_bytes":1073741824,
                   "pids_limit":256,"timeout_seconds":90,"security_preset":"fixed_sandbox_v2",
                   "restart_policy":"no","workspace_manifest_digest":"a".repeat(64),
                   "workspace_import_policy_version":1,"provider":"generic",
                   "capture_output":false,"credential_names":[]},
        "spec_hash":"a".repeat(64),"policy_hash":"b".repeat(64),
        "state":"terminal","quota_held":false,"revision":7,
        "attempt":{"attempt_id":key,"stable_name":format!("worker-{id}"),
                   "volume_name":format!("volume-{id}"),"container_id":"d".repeat(64)},
        "allocation_inconsistent":false
    }))
    .unwrap();
    worker.attempt.created_inspection = Some(inspection(&worker));
    let mut fact = parent_observation(
        &worker,
        RuntimeStatusV1::Exited,
        false,
        Some("2026-10-30T12:00:01Z"),
        Some(137),
    );
    fact.oom_killed = Some(true);
    fact.observed_at = at.into();
    worker.last_observation = Some(fact);
    worker
}

#[test]
fn latest_attention_instant_survives_the_fifty_item_cut() -> anyhow::Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute(
        "CREATE TABLE workers(worker_id TEXT PRIMARY KEY, snapshot_json TEXT)",
        [],
    )?;
    // The latest entry is 12:00:03 UTC, then one nanosecond past 12:00:02,
    // then 49 simultaneous facts at 12:00:02, ordered by subject id.
    for id in 1..=51 {
        let at = match id {
            51 => "2026-10-30T07:00:03-05:00",
            50 => "2026-10-30T12:00:02.000000001Z",
            1 => "2026-10-30T13:00:02+01:00",
            _ => "2026-10-30T12:00:02Z",
        };
        let row = observed_worker(id, at);
        db.execute(
            "INSERT INTO workers VALUES(?1,?2)",
            [&row.worker_id, &serde_json::to_string(&row)?],
        )?;
    }
    let SummarySectionV1::Ready { data, .. } = attention(&db, "2026-10-30T12:01:00Z", true, false)?
    else {
        panic!("report missing");
    };
    assert!(data.has_more);
    assert_eq!(data.by_kind["worker_oom_killed"], "51");
    let ids = data
        .items
        .iter()
        .map(|item| Uuid::parse_str(&item.subject_id).unwrap().as_u128())
        .collect::<Vec<_>>();
    assert_eq!(ids, [51, 50].into_iter().chain(1..=48).collect::<Vec<_>>());
    Ok(())
}
