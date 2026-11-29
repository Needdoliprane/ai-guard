//! A selected opening of a union that also holds an owned MySQL source.
//! Pure: the MySQL Store targets an unreachable endpoint and is never opened.

use super::*;
use crate::mysql_storage::{
    MysqlCredentials, MysqlEndpoint, MysqlOwnedPreparationRequest, audit::MysqlAuditStore,
};
use crate::tenant_store::MysqlTenant;
use std::os::unix::fs::PermissionsExt;

fn binding(parent: &Directory, name: &str) -> SourceStorageBindingV1 {
    observe_human_storage_binding(&parent.path().join(name)).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_selected_opening_refuses_the_mysql_source_of_a_mixed_union() {
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let root = Directory::open_existing(temporary.path()).unwrap();
    let installation_id = Uuid::new_v4();
    let source_dir = root.persistent_child("source", true).unwrap().unwrap();
    let sqlite = source_dir
        .persistent_create("tenant.sqlite", b"filesystem fixture only")
        .unwrap();
    let file_source = HumanSourceDescriptorV1 {
        source_id: Uuid::from_u128(1),
        kind: HumanSourceKindV1::TenantStore,
        installation_id,
        durable_namespace_id: Uuid::from_u128(11),
        tenant_id: Some("tenant-sqlite".into()),
        storage_binding: binding(&source_dir, "tenant.sqlite"),
        required_format: 15,
        authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
            seq: 1,
            hash: "ab".repeat(32),
        },
    };
    let mysql_source = HumanMysqlSourceDescriptorV1 {
        source_id: Uuid::from_u128(2),
        installation_id,
        durable_namespace_id: Uuid::from_u128(12),
        tenant_id: "tenant-mysql".into(),
        storage_binding: MysqlSourceBindingV1 {
            server_uuid: Uuid::from_u128(9),
            schema: "tenant_mysql".into(),
            host: "localhost".into(),
            port: 1,
        },
        required_format: 15,
        authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
            seq: MYSQL_SOURCE_ANCHOR_SEQ,
            hash: "cd".repeat(32),
        },
    };
    let control = root
        .persistent_create("control.json", b"private config fixture")
        .unwrap();
    let credentials = root
        .persistent_create("credentials.json", b"private envelope fixture")
        .unwrap();
    let configuration = HumanAuthorityConfigurationV1 {
        control_config_revision: 1,
        public_config_digest: "ef".repeat(32),
        oidc: None,
        files: vec![
            HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::ControlConfiguration,
                storage_binding: binding(&root, "control.json"),
            },
            HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::TechnicalCredentials,
                storage_binding: binding(&root, "credentials.json"),
            },
        ],
    };
    let mut closure = HumanAuthorityClosureV1 {
        version: 1,
        installation_id,
        closure_id: Uuid::new_v4(),
        closure_revision: 1,
        closure_digest: String::new(),
        sources: vec![file_source.clone()],
        configuration: configuration.clone(),
        supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        mysql_sources: vec![mysql_source.clone()],
    };
    closure.closure_digest = closure.compute_digest().unwrap();
    let manifest = root
        .persistent_create("authority.json", &serde_json::to_vec(&closure).unwrap())
        .unwrap();

    let store = MysqlAuditStore::new(
        MysqlEndpoint {
            host: "localhost",
            port: 1,
            database: "tenant_mysql",
            username: "gateway_mysql",
        },
        MysqlCredentials {
            password: "fixture-password",
            ca_pem: b"-----BEGIN CERTIFICATE-----\n",
            client_identity: None,
        },
        "tenant-mysql",
        mysql_source.durable_namespace_id,
        Redactor::new(Vec::new()),
        100,
    )
    .unwrap()
    .with_owned_source(MysqlOwnedPreparationRequest {
        tenant_id: "tenant-mysql",
        namespace_id: mysql_source.durable_namespace_id,
        schema_version: 15,
        server_uuid: mysql_source.storage_binding.server_uuid,
        operation_id: Uuid::from_u128(3),
        installation_id,
        source_id: mysql_source.source_id,
    })
    .unwrap();
    let capacity = AuditCapacityPolicyV1::resolved(100);
    let options = BTreeMap::from([
        (
            file_source.source_id,
            HumanOwnedSourceOptions::TenantStore {
                redactor: Redactor::new(Vec::new()),
                max_events: 100,
                workload: WorkloadAuditPolicyV1::resolved(100, &capacity),
                capacity,
                retention: Default::default(),
            },
        ),
        (
            mysql_source.source_id,
            HumanOwnedSourceOptions::MysqlTenantStore {
                tenant: std::sync::Arc::new(MysqlTenant::new(
                    store,
                    tokio::runtime::Handle::current(),
                )),
            },
        ),
    ]);
    let request = HumanOwnedStartupRequest {
        manifest,
        configuration: HumanSourcesConfigurationV1::with_mysql_sources(
            vec![file_source],
            vec![mysql_source.clone()],
            configuration,
            vec![
                (HumanConfigurationFileKindV1::ControlConfiguration, control),
                (
                    HumanConfigurationFileKindV1::TechnicalCredentials,
                    credentials,
                ),
            ],
        )
        .unwrap(),
        sources: options,
    };

    // Selecting the MySQL id opens no file source and is refused before any
    // Store, file or MySQL session is opened.
    let refusal = OwnedStartupPreparation::acquire(request, false)
        .unwrap()
        .open_selected(Some(mysql_source.source_id), || Ok(()))
        .err()
        .expect("a selected MySQL id must be refused");
    assert_eq!(
        refusal.to_string(),
        "selected human source is not a file source of this union"
    );
    drop(sqlite);
    assert_eq!(
        std::fs::read(source_dir.path().join("tenant.sqlite")).unwrap(),
        b"filesystem fixture only"
    );
}
