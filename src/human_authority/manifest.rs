//! Private, bounded expected bindings. These DTOs prove no SQLite marker.

use super::{HumanAuthorityFailure, OWNER_LOCK_NAME};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::PathBuf};
use uuid::Uuid;

pub const MAX_HUMAN_SOURCES: usize = 256;
pub const MAX_HUMAN_MANIFEST_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanSourceKindV1 {
    TenantStore,
    AuthenticationLedger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanStorageProfileV1 {
    LocalPosixFlockV1,
}

/// Private expected physical binding. The filename is one closed component.
/// Native identities are provenance, never authorization or SQLite receipts.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceStorageBindingV1 {
    pub parent_path: PathBuf,
    pub file_name: String,
    pub parent_device: u64,
    pub parent_inode: u64,
    pub source_device: u64,
    pub source_inode: u64,
}

impl SourceStorageBindingV1 {
    pub fn path(&self) -> PathBuf {
        self.parent_path.join(&self.file_name)
    }

    pub(crate) fn parent_identity(&self) -> (u64, u64) {
        (self.parent_device, self.parent_inode)
    }

    pub(crate) fn source_identity(&self) -> (u64, u64) {
        (self.source_device, self.source_inode)
    }

    pub(super) fn validate(&self) -> Result<(), HumanAuthorityFailure> {
        let normalized = crate::control_fs::absolute_path(&self.parent_path)
            .map_err(|_| HumanAuthorityFailure::InvalidManifest)?;
        if normalized != self.parent_path
            || self.parent_path.as_os_str().len() > 4096
            || !valid_source_filename(&self.file_name)
            || self.parent_inode == 0
            || self.source_inode == 0
        {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        Ok(())
    }
}

/// An expected receipt must still be verified by the modern source replay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanAuthorityMarkerReceiptV1 {
    pub seq: i64,
    pub hash: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSourceDescriptorV1 {
    pub source_id: Uuid,
    pub kind: HumanSourceKindV1,
    pub installation_id: Uuid,
    pub durable_namespace_id: Uuid,
    pub tenant_id: Option<String>,
    pub storage_binding: SourceStorageBindingV1,
    pub required_format: u32,
    pub authority_marker_receipt: HumanAuthorityMarkerReceiptV1,
}

/// Physical binding of an owned MySQL tenant source. Its exclusive lock is
/// the server's named lock held by the Store's dedicated session, not a file.
/// The pair server UUID and canonical schema names the physical target; the
/// host and port name the configured endpoint that must reach it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlSourceBindingV1 {
    pub server_uuid: Uuid,
    pub schema: String,
    pub host: String,
    pub port: u16,
}

impl MysqlSourceBindingV1 {
    fn validate(&self) -> Result<(), HumanAuthorityFailure> {
        let valid_schema = !self.schema.is_empty()
            && self.schema.chars().count() <= 64
            && !self.schema.contains(['\0', '/', '\\', '.'])
            && !["information_schema", "mysql", "performance_schema", "sys"]
                .iter()
                .any(|reserved| self.schema.eq_ignore_ascii_case(reserved));
        // The same server-name rule as the MySQL connection, which verifies
        // the certificate against this exact name.
        let valid_host = self.host.len() <= 253
            && tokio_rustls::rustls::pki_types::ServerName::try_from(self.host.as_str()).is_ok();
        if self.server_uuid.is_nil() || !valid_schema || !valid_host || self.port == 0 {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        Ok(())
    }

    /// The endpoint key compared without resolving aliases.
    fn endpoint_key(&self) -> (String, u16, &str) {
        (
            self.host.to_ascii_lowercase(),
            self.port,
            self.schema.as_str(),
        )
    }
}

/// The facts of one configured MySQL tenant target, compared with the source
/// that a closure binds.
pub struct MysqlSourceTargetV1<'a> {
    pub tenant_id: &'a str,
    pub source_id: Uuid,
    pub installation_id: Uuid,
    pub durable_namespace_id: Uuid,
    pub required_format: u32,
    pub server_uuid: Uuid,
    pub schema: &'a str,
    pub host: &'a str,
    pub port: u16,
}

impl HumanMysqlSourceDescriptorV1 {
    /// The one binding rule shared by the gateway registry check and the
    /// Store: every fact equal, the host compared without case and without
    /// resolving aliases. A difference is `StorageBindingMismatch`.
    pub fn require_target(
        &self,
        target: &MysqlSourceTargetV1<'_>,
    ) -> Result<(), HumanAuthorityFailure> {
        let binding = &self.storage_binding;
        if self.tenant_id == target.tenant_id
            && self.source_id == target.source_id
            && self.installation_id == target.installation_id
            && self.durable_namespace_id == target.durable_namespace_id
            && self.required_format == target.required_format
            && binding.server_uuid == target.server_uuid
            && binding.schema == target.schema
            && binding.host.eq_ignore_ascii_case(target.host)
            && binding.port == target.port
        {
            Ok(())
        } else {
            Err(HumanAuthorityFailure::StorageBindingMismatch)
        }
    }
}

/// A tenant source stored in an owned MySQL schema (formats 14 and 15). Its
/// authority marker receipt is the creation anchor of the publication, at
/// sequence 2. Only the native owned paths read these descriptors.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanMysqlSourceDescriptorV1 {
    pub source_id: Uuid,
    pub installation_id: Uuid,
    pub durable_namespace_id: Uuid,
    pub tenant_id: String,
    pub storage_binding: MysqlSourceBindingV1,
    pub required_format: u32,
    pub authority_marker_receipt: HumanAuthorityMarkerReceiptV1,
}

/// The MySQL fresh anchor follows the audit genesis.
pub const MYSQL_SOURCE_ANCHOR_SEQ: i64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanConfigurationFileKindV1 {
    ControlConfiguration,
    TechnicalCredentials,
    OidcConfiguration,
    OidcTrustBundle,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanConfigurationFileV1 {
    pub kind: HumanConfigurationFileKindV1,
    pub storage_binding: SourceStorageBindingV1,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanOidcConfigurationV1 {
    pub public_config_digest: String,
    pub mapping_revision: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanAuthorityConfigurationV1 {
    pub control_config_revision: u64,
    /// Digest of the public, resolved configuration only. Never secret bytes.
    pub public_config_digest: String,
    pub oidc: Option<HumanOidcConfigurationV1>,
    pub files: Vec<HumanConfigurationFileV1>,
}

impl HumanAuthorityConfigurationV1 {
    /// `technical_envelope` is true while the union holds a file tenant
    /// source: only those tenants still have runner/viewer credentials. A
    /// MySQL tenant source has none, so a union of MySQL tenants only has no
    /// envelope file (decision of 29 November).
    pub(crate) fn validate(&self, technical_envelope: bool) -> Result<(), HumanAuthorityFailure> {
        if self.control_config_revision == 0
            || !valid_digest(&self.public_config_digest)
            || self.files.is_empty()
            || self.files.len() > 4
        {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        let mut kinds = BTreeSet::new();
        let mut identities = BTreeSet::new();
        let mut previous = None;
        for file in &self.files {
            file.storage_binding.validate()?;
            if !kinds.insert(file.kind)
                || !identities.insert(file.storage_binding.source_identity())
                || previous.is_some_and(|kind| kind >= file.kind)
            {
                return Err(HumanAuthorityFailure::InvalidManifest);
            }
            previous = Some(file.kind);
        }
        let mut required = BTreeSet::from([HumanConfigurationFileKindV1::ControlConfiguration]);
        if technical_envelope {
            required.insert(HumanConfigurationFileKindV1::TechnicalCredentials);
        }
        if let Some(oidc) = &self.oidc {
            if oidc.mapping_revision == 0 || !valid_digest(&oidc.public_config_digest) {
                return Err(HumanAuthorityFailure::InvalidManifest);
            }
            required.insert(HumanConfigurationFileKindV1::OidcConfiguration);
            required.insert(HumanConfigurationFileKindV1::OidcTrustBundle);
        }
        if kinds != required {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        Ok(())
    }
}

/// Whether a union keeps runner/viewer credentials: only a file tenant source
/// (SQLite) has them.
pub(crate) fn has_file_tenant_source(sources: &[HumanSourceDescriptorV1]) -> bool {
    sources
        .iter()
        .any(|source| source.kind == HumanSourceKindV1::TenantStore)
}

/// Exact authority closure. This file is private and never a public event.
/// A successful parse is not a format check, owner or activation receipt.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanAuthorityClosureV1 {
    pub version: u32,
    pub installation_id: Uuid,
    pub closure_id: Uuid,
    pub closure_revision: u64,
    pub closure_digest: String,
    pub sources: Vec<HumanSourceDescriptorV1>,
    pub configuration: HumanAuthorityConfigurationV1,
    pub supported_storage_profile: HumanStorageProfileV1,
    /// Absent from a closure without MySQL sources, so file-only closures
    /// keep their exact bytes and digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mysql_sources: Vec<HumanMysqlSourceDescriptorV1>,
}

impl HumanAuthorityClosureV1 {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HumanAuthorityFailure> {
        if bytes.is_empty() || bytes.len() > MAX_HUMAN_MANIFEST_BYTES {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|_| HumanAuthorityFailure::InvalidManifest)?;
        manifest.validate_structure()?;
        if !valid_digest(&manifest.closure_digest)
            || manifest.compute_digest()? != manifest.closure_digest
        {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        Ok(manifest)
    }

    /// SHA256 of this typed canonical JSON with closure_digest set to empty.
    /// Sources and config kinds must already have their unique canonical order.
    /// Never log this private manifest, its bytes or credential-file digests.
    pub fn compute_digest(&self) -> Result<String, HumanAuthorityFailure> {
        self.validate_structure()?;
        let mut canonical = self.clone();
        canonical.closure_digest.clear();
        let bytes =
            serde_json::to_vec(&canonical).map_err(|_| HumanAuthorityFailure::InvalidManifest)?;
        if bytes.len() > MAX_HUMAN_MANIFEST_BYTES {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    fn validate_structure(&self) -> Result<(), HumanAuthorityFailure> {
        if self.version != 1
            || self.installation_id.is_nil()
            || self.closure_id.is_nil()
            || self.closure_revision == 0
        {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        self.configuration
            .validate(has_file_tenant_source(&self.sources))?;
        if !self.sources.is_empty() || self.mysql_sources.is_empty() {
            validate_sources(&self.sources, self.installation_id)?;
        }
        validate_mysql_sources(&self.mysql_sources, &self.sources, self.installation_id)?;
        let authentication_ledgers = self
            .sources
            .iter()
            .filter(|source| source.kind == HumanSourceKindV1::AuthenticationLedger)
            .count();
        if authentication_ledgers != usize::from(self.configuration.oidc.is_some()) {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        let source_inodes: BTreeSet<_> = self
            .sources
            .iter()
            .map(|source| source.storage_binding.source_identity())
            .collect();
        if self
            .configuration
            .files
            .iter()
            .any(|file| source_inodes.contains(&file.storage_binding.source_identity()))
        {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        Ok(())
    }
}

pub(crate) fn validate_sources(
    sources: &[HumanSourceDescriptorV1],
    installation_id: Uuid,
) -> Result<(), HumanAuthorityFailure> {
    if sources.is_empty() || sources.len() > MAX_HUMAN_SOURCES || installation_id.is_nil() {
        return Err(HumanAuthorityFailure::InvalidManifest);
    }
    let mut ids = BTreeSet::new();
    let mut namespaces = BTreeSet::new();
    let mut physical = BTreeSet::new();
    let mut tenants = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut previous = None;
    for source in sources {
        source.storage_binding.validate()?;
        if source.source_id.is_nil()
            || source.storage_binding.parent_device != source.storage_binding.source_device
            || source.durable_namespace_id.is_nil()
            || source.installation_id != installation_id
            || source.required_format == 0
            || source.required_format > i32::MAX as u32
            || source.authority_marker_receipt.seq <= 0
            || !valid_digest(&source.authority_marker_receipt.hash)
            || !ids.insert(source.source_id)
            || !namespaces.insert(source.durable_namespace_id)
            || !physical.insert(source.storage_binding.source_identity())
            || !paths.insert(source.storage_binding.path())
            || previous.is_some_and(|id| id >= source.source_id)
        {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        previous = Some(source.source_id);
        match (&source.kind, &source.tenant_id) {
            (HumanSourceKindV1::TenantStore, Some(tenant_id)) => {
                crate::tenancy::validate_tenant_id(tenant_id)
                    .map_err(|_| HumanAuthorityFailure::InvalidManifest)?;
                if !tenants.insert(tenant_id.as_str()) {
                    return Err(HumanAuthorityFailure::InvalidManifest);
                }
            }
            (HumanSourceKindV1::AuthenticationLedger, None) => {}
            _ => return Err(HumanAuthorityFailure::InvalidManifest),
        }
    }
    Ok(())
}

/// Validate MySQL tenant sources against each other and against the file
/// sources of the same closure. Identities, namespaces and tenants are unique
/// across both lists, and each physical target and endpoint appears once.
pub(crate) fn validate_mysql_sources(
    sources: &[HumanMysqlSourceDescriptorV1],
    file_sources: &[HumanSourceDescriptorV1],
    installation_id: Uuid,
) -> Result<(), HumanAuthorityFailure> {
    if sources.len() + file_sources.len() > MAX_HUMAN_SOURCES {
        return Err(HumanAuthorityFailure::InvalidManifest);
    }
    let mut ids: BTreeSet<_> = file_sources.iter().map(|s| s.source_id).collect();
    let mut namespaces: BTreeSet<_> = file_sources
        .iter()
        .map(|s| s.durable_namespace_id)
        .collect();
    let mut tenants: BTreeSet<_> = file_sources
        .iter()
        .filter_map(|s| s.tenant_id.as_deref())
        .collect();
    let mut targets = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut previous = None;
    for source in sources {
        source.storage_binding.validate()?;
        crate::tenancy::validate_tenant_id(&source.tenant_id)
            .map_err(|_| HumanAuthorityFailure::InvalidManifest)?;
        if source.source_id.is_nil()
            || source.durable_namespace_id.is_nil()
            || source.installation_id != installation_id
            || !matches!(source.required_format, 14 | 15)
            || source.authority_marker_receipt.seq != MYSQL_SOURCE_ANCHOR_SEQ
            || !valid_digest(&source.authority_marker_receipt.hash)
            || !ids.insert(source.source_id)
            || !namespaces.insert(source.durable_namespace_id)
            || !tenants.insert(source.tenant_id.as_str())
            || !targets.insert((
                source.storage_binding.server_uuid,
                source.storage_binding.schema.as_str(),
            ))
            || !endpoints.insert(source.storage_binding.endpoint_key())
            || previous.is_some_and(|id| id >= source.source_id)
        {
            return Err(HumanAuthorityFailure::InvalidManifest);
        }
        previous = Some(source.source_id);
    }
    Ok(())
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn valid_source_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name != OWNER_LOCK_NAME
        && name != ".ai-guard-sqlite-open.lock"
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

#[cfg(test)]
mod mysql_source_tests {
    use super::*;

    fn file_binding(name: &str, inode: u64) -> SourceStorageBindingV1 {
        SourceStorageBindingV1 {
            parent_path: PathBuf::from("/srv/ai-guard/installation"),
            file_name: name.into(),
            parent_device: 7,
            parent_inode: 70,
            source_device: 7,
            source_inode: inode,
        }
    }

    fn configuration(envelope: bool) -> HumanAuthorityConfigurationV1 {
        let mut files = vec![HumanConfigurationFileV1 {
            kind: HumanConfigurationFileKindV1::ControlConfiguration,
            storage_binding: file_binding("control.json", 71),
        }];
        if envelope {
            files.push(HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::TechnicalCredentials,
                storage_binding: file_binding("credentials.json", 72),
            });
        }
        HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "a".repeat(64),
            oidc: None,
            files,
        }
    }

    fn mysql_source(id: u128, tenant: &str, schema: &str) -> HumanMysqlSourceDescriptorV1 {
        HumanMysqlSourceDescriptorV1 {
            source_id: Uuid::from_u128(id),
            installation_id: Uuid::from_u128(1),
            durable_namespace_id: Uuid::from_u128(id + 100),
            tenant_id: tenant.into(),
            storage_binding: MysqlSourceBindingV1 {
                server_uuid: Uuid::from_u128(9),
                schema: schema.into(),
                host: "db.internal".into(),
                port: 3306,
            },
            required_format: 15,
            authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                seq: MYSQL_SOURCE_ANCHOR_SEQ,
                hash: "b".repeat(64),
            },
        }
    }

    fn closure(
        sources: Vec<HumanSourceDescriptorV1>,
        mysql_sources: Vec<HumanMysqlSourceDescriptorV1>,
    ) -> HumanAuthorityClosureV1 {
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: Uuid::from_u128(1),
            closure_id: Uuid::from_u128(2),
            closure_revision: 1,
            closure_digest: String::new(),
            configuration: configuration(has_file_tenant_source(&sources)),
            sources,
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources,
        };
        if let Ok(digest) = closure.compute_digest() {
            closure.closure_digest = digest;
        }
        closure
    }

    fn file_source(id: u128, tenant: &str) -> HumanSourceDescriptorV1 {
        HumanSourceDescriptorV1 {
            source_id: Uuid::from_u128(id),
            kind: HumanSourceKindV1::TenantStore,
            installation_id: Uuid::from_u128(1),
            durable_namespace_id: Uuid::from_u128(id + 100),
            tenant_id: Some(tenant.into()),
            storage_binding: file_binding("events.sqlite", 80 + id as u64),
            required_format: 15,
            authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                seq: 3,
                hash: "c".repeat(64),
            },
        }
    }

    #[test]
    fn a_file_only_closure_keeps_its_bytes_and_a_mysql_closure_binds_the_target() {
        let file_only = closure(vec![file_source(10, "tenant-a")], Vec::new());
        let bytes = serde_json::to_vec(&file_only).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("mysql_sources"));
        assert!(HumanAuthorityClosureV1::from_bytes(&bytes).is_ok());

        let mysql = closure(Vec::new(), vec![mysql_source(20, "tenant-b", "tenant_b")]);
        let bytes = serde_json::to_vec(&mysql).unwrap();
        let parsed = HumanAuthorityClosureV1::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.mysql_sources.len(), 1);

        // The digest covers the physical binding and the anchor receipt.
        for change in 0..5 {
            let mut changed = mysql.clone();
            let source = &mut changed.mysql_sources[0];
            match change {
                0 => source.storage_binding.server_uuid = Uuid::from_u128(10),
                1 => source.storage_binding.schema = "tenant_c".into(),
                2 => source.storage_binding.host = "db2.internal".into(),
                3 => source.storage_binding.port = 3307,
                _ => source.authority_marker_receipt.hash = "d".repeat(64),
            }
            let bytes = serde_json::to_vec(&changed).unwrap();
            assert!(HumanAuthorityClosureV1::from_bytes(&bytes).is_err());
        }
        let mixed = closure(
            vec![file_source(10, "tenant-a")],
            vec![mysql_source(20, "tenant-b", "tenant_b")],
        );
        assert!(mixed.compute_digest().is_ok());
    }

    #[test]
    fn only_a_union_with_a_file_tenant_has_a_technical_envelope() {
        let reparse = |closure: &HumanAuthorityClosureV1| {
            HumanAuthorityClosureV1::from_bytes(&serde_json::to_vec(closure).unwrap()).is_ok()
        };
        let mysql_only = closure(Vec::new(), vec![mysql_source(20, "tenant-b", "tenant_b")]);
        assert_eq!(mysql_only.configuration.files.len(), 1);
        assert!(reparse(&mysql_only));
        let mixed = closure(
            vec![file_source(10, "tenant-a")],
            vec![mysql_source(20, "tenant-b", "tenant_b")],
        );
        assert_eq!(mixed.configuration.files.len(), 2);
        assert!(reparse(&mixed));

        // A MySQL-only union refuses an envelope; a file tenant requires one.
        let mut with_envelope = mysql_only.clone();
        with_envelope.configuration = configuration(true);
        with_envelope.closure_digest = with_envelope.compute_digest().unwrap_or_default();
        assert!(!reparse(&with_envelope));
        let mut without_envelope = mixed.clone();
        without_envelope.configuration = configuration(false);
        without_envelope.closure_digest = without_envelope.compute_digest().unwrap_or_default();
        assert!(!reparse(&without_envelope));
    }

    #[test]
    fn mysql_sources_refuse_ambiguous_or_foreign_descriptors() {
        let valid = mysql_source(20, "tenant-b", "tenant_b");
        let check = |file: Vec<HumanSourceDescriptorV1>,
                     mysql: Vec<HumanMysqlSourceDescriptorV1>| {
            validate_mysql_sources(&mysql, &file, Uuid::from_u128(1))
        };
        assert!(check(Vec::new(), vec![valid.clone()]).is_ok());
        let mut refused = Vec::new();
        for change in 0..12 {
            let mut source = valid.clone();
            match change {
                0 => source.required_format = 16,
                1 => source.authority_marker_receipt.seq = 3,
                2 => source.storage_binding.schema = "mysql".into(),
                3 => source.storage_binding.port = 0,
                4 => source.storage_binding.server_uuid = Uuid::nil(),
                9 => source.storage_binding.host = "db internal".into(),
                10 => source.storage_binding.host = "db.internal/x".into(),
                11 => source.storage_binding.host = String::new(),
                5 => source.installation_id = Uuid::from_u128(3),
                6 => source.authority_marker_receipt.hash = "B".repeat(64),
                7 => source.tenant_id = "Tenant B".into(),
                _ => source.storage_binding.schema = "tenant.b".into(),
            }
            refused.push(check(Vec::new(), vec![source]).is_err());
        }
        assert!(refused.iter().all(|refused| *refused));
        // Across both lists: same tenant, same source identity or namespace.
        assert!(check(vec![file_source(10, "tenant-b")], vec![valid.clone()]).is_err());
        assert!(check(vec![file_source(20, "tenant-a")], vec![valid.clone()]).is_err());
        // The same physical target, or the same endpoint, appears once.
        let twin = mysql_source(21, "tenant-c", "tenant_b");
        assert!(check(Vec::new(), vec![valid.clone(), twin]).is_err());
        let mut other_server = mysql_source(21, "tenant-c", "tenant_b");
        other_server.storage_binding.server_uuid = Uuid::from_u128(11);
        assert!(check(Vec::new(), vec![valid.clone(), other_server]).is_err());
        // Canonical order by source identity.
        let later = mysql_source(21, "tenant-c", "tenant_c");
        assert!(check(Vec::new(), vec![valid.clone(), later.clone()]).is_ok());
        assert!(check(Vec::new(), vec![later, valid]).is_err());
    }
}
