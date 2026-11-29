use super::*;
use agentsandbox::human_authority::{HumanAuthorityMarkerReceiptV1, HumanStorageProfileV1};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
};
use uuid::Uuid;

const MAX_EVENTS: u64 = 10_000;
const CONTROL_REVISION: u64 = 1;

struct Fixture {
    _private: tempfile::TempDir,
    registry: PathBuf,
    envelope: PathBuf,
    manifest: PathBuf,
    initial_tenants: Vec<ConfiguredTenant>,
}

impl Fixture {
    fn new(formats: [u32; 2], limits: [Option<(u32, u32)>; 2]) -> Result<Self> {
        let private = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root = private.path().canonicalize()?;
        let write = |name: &str, bytes: &[u8]| -> Result<PathBuf> {
            let path = root.join(name);
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?
                .write_all(bytes)?;
            Ok(path)
        };
        let installation_id = Uuid::from_u128(1);
        let mut tenants = Vec::new();
        let mut sources = Vec::new();
        for (index, tenant_id) in ["tenant-a", "tenant-b"].into_iter().enumerate() {
            let data = format!("{tenant_id}.sqlite");
            let runner = format!("{tenant_id}-runner");
            let viewer = format!("{tenant_id}-viewer");
            // These files supply filesystem identities only. No Store is opened.
            let database = write(&data, b"synthetic retained source binding")?;
            write(
                &runner,
                format!("synthetic-private-credential-{runner}").as_bytes(),
            )?;
            write(
                &viewer,
                format!("synthetic-private-credential-{viewer}").as_bytes(),
            )?;
            let mut tenant = json!({
                "tenant_id": tenant_id,
                "data": data,
                "runner_token_file": runner,
                "viewer_token_file": viewer,
            });
            if let Some((open, retained)) = limits[index] {
                tenant["source16_egress_limits"] = json!({
                    "max_open_flows": open,
                    "max_retained_flows": retained,
                });
            }
            tenants.push(tenant);
            sources.push(HumanSourceDescriptorV1 {
                source_id: Uuid::from_u128(10 + index as u128),
                kind: HumanSourceKindV1::TenantStore,
                installation_id,
                durable_namespace_id: Uuid::from_u128(20 + index as u128),
                tenant_id: Some(tenant_id.into()),
                storage_binding: observe_human_storage_binding(&database)?,
                required_format: formats[index],
                authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                    seq: 1,
                    hash: "a".repeat(64),
                },
            });
        }
        let registry = write(
            "tenants.json",
            &serde_json::to_vec(&json!({"version": 1, "tenants": tenants}))?,
        )?;
        let envelope = write("technical.json", b"synthetic retained envelope")?;
        let initial_tenants = load_owned_tenants(&registry)?;
        let resolved = resolved_control(CONTROL_REVISION, MAX_EVENTS, &initial_tenants, None)?;
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id,
            closure_id: Uuid::from_u128(2),
            closure_revision: 1,
            closure_digest: String::new(),
            sources,
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: CONTROL_REVISION,
                public_config_digest: public_control_digest_v1(&resolved)?,
                oidc: None,
                files: vec![
                    HumanConfigurationFileV1 {
                        kind: HumanConfigurationFileKindV1::ControlConfiguration,
                        storage_binding: observe_human_storage_binding(&registry)?,
                    },
                    HumanConfigurationFileV1 {
                        kind: HumanConfigurationFileKindV1::TechnicalCredentials,
                        storage_binding: observe_human_storage_binding(&envelope)?,
                    },
                ],
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest()?;
        let manifest = write("manifest.json", &serde_json::to_vec(&closure)?)?;
        Ok(Self {
            _private: private,
            registry,
            envelope,
            manifest,
            initial_tenants,
        })
    }

    fn resolve(&self, tenants: &[ConfiguredTenant]) -> Result<ResolvedOwnedSources> {
        resolve_owned_sources(
            &self.manifest,
            &self.envelope,
            &self.registry,
            None,
            tenants,
            MAX_EVENTS,
            CONTROL_REVISION,
            None,
            Redactor::new(vec![]),
        )
    }
}

#[test]
fn private_sqlite16_limits_resolve_to_each_manifest_source_uuid() -> Result<()> {
    let fixture = Fixture::new([16, 16], [Some((7, 23)), Some((3, 11))])?;
    assert!(crate::gateway_config::load(&fixture.registry).is_err());
    let retained = PrivateFile::open(&fixture.registry, 1_048_576)?;
    assert!(
        crate::gateway_config::load_from_retained_registry(&retained, |_| {
            panic!("the offline loader must refuse E2 before reading credentials")
        })
        .is_err()
    );

    let resolved = fixture.resolve(&fixture.initial_tenants)?;
    let limits = &resolved.source16_egress_limits;
    assert_eq!(limits.len(), 2);
    assert_eq!(
        serde_json::to_value(limits[&Uuid::from_u128(10)])?,
        json!({"max_open_flows": 7, "max_retained_flows": 23})
    );
    assert_eq!(
        serde_json::to_value(limits[&Uuid::from_u128(11)])?,
        json!({"max_open_flows": 3, "max_retained_flows": 11})
    );
    assert!(resolved.into_startup_request().is_err());
    Ok(())
}

#[test]
fn sqlite_source_union_refuses_missing_extra_and_mixed_e2_inputs() -> Result<()> {
    for (formats, limits) in [
        ([16, 16], [Some((7, 23)), None]),
        ([15, 15], [Some((7, 23)), None]),
        ([16, 15], [Some((7, 23)), None]),
    ] {
        let fixture = Fixture::new(formats, limits)?;
        assert!(fixture.resolve(&fixture.initial_tenants).is_err());
    }

    let non_e2 = Fixture::new([15, 15], [None, None])?;
    assert!(
        non_e2
            .resolve(&non_e2.initial_tenants)?
            .source16_egress_limits
            .is_empty()
    );
    Ok(())
}

#[test]
fn sqlite16_limits_are_bound_to_both_private_reads_and_the_manifest_digest() -> Result<()> {
    let fixture = Fixture::new([16, 16], [Some((7, 23)), Some((3, 11))])?;
    fixture.resolve(&fixture.initial_tenants)?;
    let binding = observe_human_storage_binding(&fixture.registry)?;
    let mut registry: Value = serde_json::from_slice(&fs::read(&fixture.registry)?)?;
    registry["tenants"][1]["source16_egress_limits"]["max_open_flows"] = json!(4);
    fs::write(&fixture.registry, serde_json::to_vec(&registry)?)?;
    assert!(observe_human_storage_binding(&fixture.registry)? == binding);

    // First reject a change between reads, then a consistently edited registry
    // whose inode stayed the same but whose limits differ from the manifest.
    assert!(fixture.resolve(&fixture.initial_tenants).is_err());
    let changed = load_owned_tenants(&fixture.registry)?;
    assert!(fixture.resolve(&changed).is_err());
    Ok(())
}

/// G05 store16-open (M1): the serving owned gateway refuses a Store16
/// installation with its typed refusal before any source opens: no owner
/// lock, SQLite companion, incarnation or activation is written, so a
/// restarting gateway cannot consume audit capacity it will not serve.
#[test]
fn the_serving_gateway_refuses_store16_before_opening_any_source() -> Result<()> {
    let fixture = Fixture::new([16, 16], [Some((7, 23)), Some((3, 11))])?;
    let root = fixture
        .registry
        .parent()
        .context("fixture root")?
        .to_owned();
    let entries = || -> Result<Vec<(std::ffi::OsString, Vec<u8>)>> {
        let mut entries = fs::read_dir(&root)?
            .map(|entry| {
                let entry = entry?;
                Ok((entry.file_name(), fs::read(entry.path())?))
            })
            .collect::<Result<Vec<_>>>()?;
        entries.sort();
        Ok(entries)
    };
    let before = entries()?;
    let refused = fixture
        .resolve(&fixture.initial_tenants)?
        .open_owned_gateway(false)
        .err()
        .context("the serving gateway opened a Store16 installation")?;
    assert_eq!(
        refused.downcast_ref(),
        Some(&NativeStore16StartupRefusal::OwnedGatewayUnavailable)
    );
    assert_eq!(entries()?, before, "the refused start wrote nothing");
    Ok(())
}
