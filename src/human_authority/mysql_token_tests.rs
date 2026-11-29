//! Retained capabilities of owned MySQL tenant sources, without any SQL.

use super::*;
use std::os::unix::fs::PermissionsExt;

struct MysqlFixture {
    _temporary: tempfile::TempDir,
    descriptor: HumanMysqlSourceDescriptorV1,
    configuration: HumanAuthorityConfigurationV1,
    manifest: PrivateFile,
    files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
}

fn binding(parent: &Directory, name: &str) -> SourceStorageBindingV1 {
    let (parent_device, parent_inode) = parent.physical_identity().unwrap();
    let (source_device, source_inode) = parent
        .private_entry(std::ffi::OsStr::new(name))
        .unwrap()
        .unwrap()
        .physical_identity();
    SourceStorageBindingV1 {
        parent_path: parent.path().to_owned(),
        file_name: name.to_owned(),
        parent_device,
        parent_inode,
        source_device,
        source_inode,
    }
}

impl MysqlFixture {
    fn new() -> Self {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let installation_id = Uuid::new_v4();
        let control = root
            .persistent_create("control.json", b"private config fixture")
            .unwrap();
        let credentials = root
            .persistent_create("credentials.json", b"secret-canary-do-not-log")
            .unwrap();
        let configuration = HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "cd".repeat(32),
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
        let descriptor = HumanMysqlSourceDescriptorV1 {
            source_id: Uuid::from_u128(7),
            installation_id,
            durable_namespace_id: Uuid::new_v4(),
            tenant_id: "tenant-mysql".into(),
            storage_binding: MysqlSourceBindingV1 {
                server_uuid: Uuid::from_u128(9),
                schema: "tenant_mysql".into(),
                host: "db.internal".into(),
                port: 3306,
            },
            required_format: 15,
            authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                seq: MYSQL_SOURCE_ANCHOR_SEQ,
                hash: "ab".repeat(32),
            },
        };
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: Vec::new(),
            configuration: configuration.clone(),
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: vec![descriptor.clone()],
        };
        closure.closure_digest = closure.compute_digest().unwrap();
        let manifest = root
            .persistent_create("authority.json", &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        Self {
            _temporary: temporary,
            descriptor,
            configuration,
            manifest,
            files: vec![
                (HumanConfigurationFileKindV1::ControlConfiguration, control),
                (
                    HumanConfigurationFileKindV1::TechnicalCredentials,
                    credentials,
                ),
            ],
        }
    }

    fn configured(
        &self,
        mysql_sources: Vec<HumanMysqlSourceDescriptorV1>,
    ) -> Result<HumanSourcesConfigurationV1, HumanAuthorityFailure> {
        HumanSourcesConfigurationV1::with_mysql_sources(
            Vec::new(),
            mysql_sources,
            self.configuration.clone(),
            self.files.clone(),
        )
    }

    fn acquire(&self) -> Result<OwnedHumanSources, HumanAuthorityFailure> {
        OwnedHumanSources::acquire(
            self.manifest.clone(),
            self.configured(vec![self.descriptor.clone()])?,
        )
    }
}

#[test]
fn a_mysql_source_token_is_issued_only_for_its_retained_descriptor() {
    let fixture = MysqlFixture::new();
    let owner = fixture.acquire().unwrap();
    let token = owner
        .mysql_source_token(fixture.descriptor.source_id)
        .unwrap();
    assert_eq!(token.source_id(), fixture.descriptor.source_id);
    assert_eq!(token.incarnation(), owner.incarnation());
    assert!(token.descriptor().unwrap() == &fixture.descriptor);
    assert!(token.closure().mysql_sources == vec![fixture.descriptor.clone()]);
    token.revalidate_authority().unwrap();

    // Neither an unknown identity nor the file-source API reaches it.
    assert_eq!(
        owner.mysql_source_token(Uuid::from_u128(8)).err(),
        Some(HumanAuthorityFailure::SourceMismatch)
    );
    assert_eq!(
        owner.source_token(fixture.descriptor.source_id).err(),
        Some(HumanAuthorityFailure::SourceMismatch)
    );
}

#[test]
fn the_epochs_refuse_a_mysql_token_of_another_owner_or_incarnation() {
    let first = MysqlFixture::new();
    let second = MysqlFixture::new();
    let first_owner = first.acquire().unwrap();
    let second_owner = second.acquire().unwrap();
    let first_token = first_owner
        .mysql_source_token(first.descriptor.source_id)
        .unwrap();
    let second_token = second_owner
        .mysql_source_token(second.descriptor.source_id)
        .unwrap();
    assert_ne!(first_token.incarnation(), second_token.incarnation());
    {
        let epoch = first_owner.try_write_epoch().unwrap();
        epoch.validate_mysql_source(&first_token).unwrap();
        assert_eq!(
            epoch.validate_mysql_source(&second_token).err(),
            Some(HumanAuthorityFailure::SourceMismatch)
        );
    }
    let epoch = second_owner.try_read_epoch().unwrap();
    epoch.validate_mysql_source(&second_token).unwrap();
    assert_eq!(
        epoch.validate_mysql_source(&first_token).err(),
        Some(HumanAuthorityFailure::SourceMismatch)
    );
    // The closure's directory lock excludes a second live owner.
    assert!(first.acquire().is_err());
}

#[test]
fn the_owner_refuses_a_configuration_that_differs_from_the_closure() {
    let fixture = MysqlFixture::new();
    for change in 0..4 {
        let mut configured = fixture.descriptor.clone();
        match change {
            0 => configured.storage_binding.port = 3307,
            1 => configured.storage_binding.host = "db2.internal".into(),
            2 => configured.storage_binding.server_uuid = Uuid::from_u128(10),
            _ => configured.authority_marker_receipt.hash = "cd".repeat(32),
        }
        let refused = OwnedHumanSources::acquire(
            fixture.manifest.clone(),
            fixture.configured(vec![configured]).unwrap(),
        );
        assert_eq!(
            refused.err(),
            Some(HumanAuthorityFailure::ConfigurationMismatch)
        );
    }
}
