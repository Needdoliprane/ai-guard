//! Ordering rules for the summary stored alongside the immutable workspace history.

pub(super) const CHECKPOINT: &str = "UPDATE persistent_workspaces
    SET (latest_checkpoint_sha256, latest_checkpoint_bytes) = (
        SELECT sha256, size_bytes FROM persistent_workspace_checkpoints
        WHERE workspace_id = ?3 AND installation_id = ?4 AND tenant_id = ?5
        ORDER BY created_at DESC, audit_seq DESC LIMIT 1
    ), storage_bytes_used = MAX(storage_bytes_used, ?1), updated_at = MAX(updated_at, ?2)
    WHERE workspace_id = ?3 AND installation_id = ?4 AND tenant_id = ?5";

#[test]
fn latest_checkpoint_follows_capture_time_then_audit_order() {
    use rusqlite::{Connection, params};
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE persistent_workspaces (
            workspace_id, installation_id, tenant_id, latest_checkpoint_sha256,
            latest_checkpoint_bytes, storage_bytes_used, updated_at);
         INSERT INTO persistent_workspaces VALUES ('w','i','t',NULL,NULL,0,10);
         CREATE TABLE persistent_workspace_checkpoints (
            workspace_id, installation_id, tenant_id, sha256, size_bytes, created_at, audit_seq);",
    )
    .unwrap();
    for (seq, at, size, hash, latest, bytes) in [
        (1, 200, 9, "first", "first", 9),
        (2, 100, 8, "late", "first", 9),
        (3, 200, 6, "same-second", "same-second", 6),
    ] {
        db.execute(
            "INSERT INTO persistent_workspace_checkpoints VALUES ('w','i','t',?1,?2,?3,?4)",
            params![hash, size, at, seq],
        )
        .unwrap();
        db.execute(CHECKPOINT, params![size, at, "w", "i", "t"])
            .unwrap();
        let summary: (String, i64, i64, i64) = db
            .query_row(
                "SELECT latest_checkpoint_sha256, latest_checkpoint_bytes,
                    storage_bytes_used, updated_at FROM persistent_workspaces",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(summary, (latest.to_owned(), bytes, 9, 200));
    }
}
