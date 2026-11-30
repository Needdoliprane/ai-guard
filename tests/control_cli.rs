mod support;

use agentsandbox::{audit::Store, redaction::Redactor};

#[test]
fn effect_capability_keeps_the_format_and_runs_once() {
    let dir = support::private_tempdir();
    let data = dir.path().join("audit.sqlite");
    let store = Store::open_for_tenant(&data, "tenant-a", Redactor::new(vec![]), 100_000).unwrap();
    for (i, migrate) in [
        Store::migrate_control_v3,
        Store::migrate_identity_v4,
        Store::migrate_human_access_v5,
        Store::migrate_workload_v6,
        Store::migrate_human_brokers_v7,
        Store::migrate_kubernetes_create_v8,
        Store::migrate_kubernetes_policy_v9,
        Store::migrate_human_workers_v10,
        Store::migrate_kubernetes_session_reservations_v11,
        Store::migrate_broker_checkpoints_v12,
        Store::migrate_kubernetes_recovery_v13,
    ]
    .into_iter()
    .enumerate()
    {
        migrate(&store, &dir.path().join(format!("before-{}.sqlite", i + 3))).unwrap();
    }
    let head = store.head().unwrap();
    let backup = dir.path().join("before-effects.sqlite");
    let report = store.enable_kubernetes_session_effects_v1(&backup).unwrap();
    assert_eq!((report.from_version, report.to_version), (13, 13));
    assert_eq!(report.genesis_seq, head + 1);
    let archived =
        Store::open_existing_for_tenant(&backup, "tenant-a", Redactor::new(vec![]), 100_000)
            .unwrap();
    assert_eq!(archived.head().unwrap(), head);
    // A second run is refused and appends nothing.
    let again = dir.path().join("effects-again.sqlite");
    assert!(store.enable_kubernetes_session_effects_v1(&again).is_err());
    assert!(
        !again.exists(),
        "no backup when the capability is already enabled"
    );
    drop(store);
    let current =
        Store::open_existing_for_tenant(&data, "tenant-a", Redactor::new(vec![]), 100_000).unwrap();
    assert_eq!(current.head().unwrap(), head + 1);
    assert!(current.integrity().unwrap().valid);
}
