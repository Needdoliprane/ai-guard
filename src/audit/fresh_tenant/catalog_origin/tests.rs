use super::*;
use crate::audit::{
    AuditCapacityPolicyV1, Store, broker_checkpoint_migration, kubernetes_admission,
    kubernetes_session,
};
use crate::{model::Event, redaction::Redactor};
use rusqlite::{OpenFlags, params};
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::Path};

#[test]
fn catalog_origin_requires_exactly_one_source() -> anyhow::Result<()> {
    let receipt = json!({"seq": 1, "hash": "a".repeat(64)});
    for data in [
        json!({"first_receipt": receipt}),
        json!({"from_schema": 10}),
    ] {
        let (fields, origin) = CatalogOrigin::<10>::decode::<Value>(&data)?;
        assert_eq!(origin.encode(fields)?, data);
    }
    for data in [
        json!({}),
        json!({"from_schema": 11}),
        json!({"from_schema": null}),
        json!({"first_receipt": null}),
        json!({"from_schema": 10, "first_receipt": null}),
        json!({"from_schema": null, "first_receipt": receipt}),
        json!({"from_schema": 10, "first_receipt": receipt}),
        json!({"first_receipt": {"seq": 2, "hash": "a".repeat(64)}}),
        json!({"first_receipt": {"seq": 1, "hash": "invalid"}}),
        json!({"first_receipt": {"seq": 1, "hash": "a".repeat(64), "extra": 1}}),
    ] {
        assert!(
            CatalogOrigin::<10>::decode::<Value>(&data).is_err(),
            "{data}"
        );
    }
    Ok(())
}

fn fresh_store(path: &Path) -> anyhow::Result<Connection> {
    Store::create_fresh_owned_tenant(
        path,
        "tenant-a",
        uuid::Uuid::new_v4(),
        Redactor::new(vec![]),
        10_000,
        AuditCapacityPolicyV1::resolved(10_000),
    )?;
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

fn first_receipt(db: &Connection) -> anyhow::Result<Value> {
    let hash: String = db.query_row("SELECT hash FROM events WHERE seq=1", [], |row| row.get(0))?;
    Ok(json!({"seq": 1, "hash": hash}))
}

#[test]
fn fresh_catalog_replay_rejects_a_foreign_receipt_and_a_migrated_marker() -> anyhow::Result<()> {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
    let mut local = fresh_store(&directory.path().join("local.sqlite"))?;
    let foreign = fresh_store(&directory.path().join("foreign.sqlite"))?;
    let local_receipt = first_receipt(&local)?;
    let foreign_receipt = first_receipt(&foreign)?;
    assert_ne!(local_receipt, foreign_receipt);
    let (_, foreign_origin) =
        CatalogOrigin::<10>::decode::<Value>(&json!({"first_receipt": foreign_receipt}))?;
    assert!(foreign_origin.verify(&local).is_err());
    assert!(CatalogOrigin::<10>::migrated().verify(&local).is_err());

    type Replay = fn(&Connection) -> anyhow::Result<()>;
    for (kind, previous_schema, replay) in [
        (
            kubernetes_session::GENESIS_KIND,
            10,
            kubernetes_session::validate as Replay,
        ),
        (
            broker_checkpoint_migration::GENESIS_KIND,
            11,
            broker_checkpoint_migration::validate,
        ),
        (
            "control.kubernetes.create.recovery.genesis",
            12,
            kubernetes_admission::validate_recovery_marker,
        ),
    ] {
        replay(&local)?;
        let payload: String =
            local.query_row("SELECT payload FROM events WHERE kind=?1", [kind], |row| {
                row.get(0)
            })?;
        let original: Event = serde_json::from_str(&payload)?;
        assert_eq!(original.data["first_receipt"], local_receipt);
        assert!(original.data.get("from_schema").is_none());

        let duplicate = payload.replacen(
            "\"first_receipt\":",
            "\"first_receipt\":null,\"first_receipt\":",
            1,
        );
        assert_ne!(duplicate, payload);
        let tx = local.transaction()?;
        assert_eq!(
            tx.execute(
                "UPDATE events SET payload=?1 WHERE kind=?2",
                params![duplicate, kind]
            )?,
            1
        );
        assert!(
            format!("{:#}", replay(&tx).unwrap_err()).contains("duplicate JSON field"),
            "{kind}"
        );
        tx.rollback()?;

        for (field, value) in [
            ("first_receipt", foreign_receipt.clone()),
            ("from_schema", json!(previous_schema)),
        ] {
            let tx = local.transaction()?;
            let mut event = original.clone();
            let fields = event.data.as_object_mut().unwrap();
            fields.remove("first_receipt");
            fields.insert(field.into(), value);
            assert_eq!(
                tx.execute(
                    "UPDATE events SET payload=?1 WHERE kind=?2",
                    params![serde_json::to_string(&event)?, kind]
                )?,
                1
            );
            let error = replay(&tx).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("catalog origin differs from the durable tenant origin"),
                "{kind} {field}: {error:#}"
            );
            tx.rollback()?;
        }
        replay(&local)?;
    }
    Ok(())
}
