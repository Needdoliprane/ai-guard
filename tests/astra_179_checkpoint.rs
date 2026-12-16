#![cfg(unix)]

use agentsandbox::aifm::{
    DockerPersistentWorkspaceBackend, KubernetesPersistentWorkspaceBackend,
    PersistentWorkspaceBackend, PersistentWorkspaceRecordV1,
};
use serde_json::json;
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn checkpoint_completion_survives_diagnostics_and_keeps_archive_guards() {
    let dir = tempfile::tempdir().unwrap();
    let producer = dir.path().join("archive-producer");
    fs::write(
        &producer,
        r#"#!/bin/sh
exec python3 -I -B -c '
import os, signal, sys
signal.alarm(15 if "fixture-large" in sys.argv else 3)
os.write(2, b"d" * (512 * 1024))
if "fixture-large" in sys.argv:
    for _ in range(64):
        payload = memoryview(b"a" * (1024 * 1024))
        while payload:
            payload = payload[os.write(1, payload):]
    os.write(1, b"x")
else:
    os.write(1, b"fixture archive")
sys.exit(7 if "fixture-fail" in sys.argv else 0)
' "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&producer, fs::Permissions::from_mode(0o700)).unwrap();
    let docker = DockerPersistentWorkspaceBackend::new(
        producer.clone(),
        "synthetic".into(),
        "runsc".into(),
        dir.path().to_owned(),
        None,
    );
    let kubernetes = KubernetesPersistentWorkspaceBackend::new(
        producer,
        None,
        "synthetic".into(),
        "synthetic".into(),
        "synthetic".into(),
        "synthetic".into(),
        None,
    );
    let record: PersistentWorkspaceRecordV1 = serde_json::from_value(json!({
        "schema_version": "aifm.persistent-workspace.v1",
        "workspace_id": "00000000-0000-0000-0000-000000000001",
        "installation_id": "00000000-0000-0000-0000-000000000002",
        "tenant_id": "00000000-0000-0000-0000-000000000003",
        "owner_principal_id": "fixture",
        "owner_display_name": "Fixture",
        "label": "Fixture",
        "state": "RUNNING",
        "generation": 1,
        "runtime_kind": "docker",
        "image_digest": "synthetic",
        "image_ref": "synthetic",
        "volume_name": "synthetic",
        "workload_name": "fixture-ok",
        "ui_base_path": "/",
        "resources": {},
        "idle_sleep_secs": 60,
        "ttl_secs": 300,
        "c14_relay_config": {
            "relay_url": "https://relay.example.invalid",
            "model_profile_id": "synthetic",
            "guardport_url": "https://guard.example.invalid"
        },
        "storage_bytes_used": 0,
        "created_at": 1,
        "updated_at": 1,
        "last_active_at": 1,
        "expires_at": 300
    }))
    .unwrap();
    for (name, backend) in [
        ("docker", &docker as &dyn PersistentWorkspaceBackend),
        ("kubernetes", &kubernetes as &dyn PersistentWorkspaceBackend),
    ] {
        let path = dir.path().join(format!("{name}.archive"));
        let receipt = backend.checkpoint_workspace(&record, &path);
        let (_, size) =
            receipt.expect("small checkpoint completes despite ordinary diagnostic output");
        assert_eq!(size, 15);
        assert_eq!(fs::read(&path).unwrap(), b"fixture archive");
        assert!(backend.checkpoint_workspace(&record, &path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"fixture archive");
        let failure = dir.path().join(format!("{name}.partial"));
        for (marker, message, retryable) in [
            ("fixture-fail", "checkpoint tar exited non-zero", true),
            ("fixture-large", "checkpoint exceeds 64 MiB limit", false),
        ] {
            let mut failing = record.clone();
            failing.workload_name = marker.into();
            let error = backend
                .checkpoint_workspace(&failing, &failure)
                .unwrap_err();
            assert_eq!(error.message, message);
            assert_eq!(error.retryable, retryable);
            assert!(!failure.exists());
        }
    }
}
