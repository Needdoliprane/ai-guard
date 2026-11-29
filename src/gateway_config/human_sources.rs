//! One public configuration digest producer shared with future offline tools.
//! No DTO, digest, pathname or expected binding is a source authenticator.
use super::*;
#[cfg(test)]
use agentsandbox::human_authority::canonical_public_json_v1;
use agentsandbox::human_authority::startup::OWNED_STARTUP_REFUSED;
pub(crate) use agentsandbox::human_authority::{
    ResolvedHumanOidcPublicV1, public_control_digest_v1, public_oidc_digest_v1,
};
use agentsandbox::{
    api::validate_owned_technical_credentials_configuration,
    control_fs::{PrivateFile, absolute_path},
    human_authority::{
        HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
        HumanConfigurationFileV1, HumanMysqlSourceDescriptorV1, HumanOidcConfigurationV1,
        HumanSourceDescriptorV1, HumanSourceKindV1, HumanSourcesConfigurationV1,
        HumanTenantPublicPoliciesV1, ResolvedHumanControlPublicV1, canonical_control_bytes,
        migration::operator::parse_private_token_file,
        startup::{
            HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
            NativeStore16StartupRefusal, observe_human_storage_binding,
        },
    },
    redaction::Redactor,
};
#[cfg(test)]
use serde_json::Value;
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[cfg(test)]
const CONTROL_DOMAIN: &str = ResolvedHumanControlPublicV1::DIGEST_DOMAIN;
#[cfg(test)]
const OIDC_DOMAIN: &str = ResolvedHumanOidcPublicV1::DIGEST_DOMAIN;

#[cfg(unix)]
pub(crate) fn initialize_native_owned_sqlite(
    output: &Path,
    tenant_id: &str,
    initial_operator: Option<agentsandbox::operations::InitialOwnedOperator<'_>>,
) -> Result<agentsandbox::operations::FreshOwnedSqliteInstallation> {
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
    agentsandbox::operations::initialize_fresh_owned_sqlite(
        output,
        tenant_id,
        max_events,
        initial_operator,
        native_public_digest,
    )
}

#[cfg(unix)]
pub(crate) fn native_public_digest(registry: &PrivateFile, revision: u64) -> Result<String> {
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
    let (tenants, _) = load_owned_tenants_from_registry(registry)?;
    public_control_digest_v1(&resolved_control(revision, max_events, &tenants, None)?)
}

#[cfg(test)]
fn digest_public(domain: &str, bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain.as_bytes());
    digest.update([0]);
    digest.update(bytes);
    hex::encode(digest.finalize())
}

pub(crate) fn resolved_control(
    revision: u64,
    max_events: u64,
    tenants: &[ConfiguredTenant],
    oidc: Option<ResolvedHumanOidcPublicV1>,
) -> Result<ResolvedHumanControlPublicV1> {
    let policies = tenants.iter().map(|tenant| HumanTenantPublicPoliciesV1 {
        tenant_id: &tenant.tenant_id,
        worker_quota: &tenant.worker_quota,
        audit_capacity_policy: tenant.audit_capacity_policy.as_ref(),
        workload_audit_policy: tenant.workload_audit_policy.as_ref(),
        relay_retention_policy: tenant.relay_retention_policy.as_ref(),
        source16_egress_limits: tenant.source16_egress_limits,
        held_create_policy: tenant.held_create_policy.as_ref(),
        session_reservation_policy: tenant.session_reservation_policy.as_ref(),
        session_recovery_policy: tenant.session_recovery_policy.as_ref(),
        session_control_recovery_policy: tenant.session_control_recovery_policy.as_ref(),
    });
    ResolvedHumanControlPublicV1::resolve(revision, max_events, policies, oidc)
}

pub fn validate_human_mode(
    mode: &str,
    manifest: Option<&Path>,
    envelope: Option<&Path>,
    tenants: Option<&Path>,
    initialize_stores: bool,
    initialize_oidc: bool,
) -> Result<()> {
    match mode {
        "legacy" => anyhow::ensure!(
            manifest.is_none() && envelope.is_none(),
            "owned human references require explicit owned_sources mode"
        ),
        // The envelope is checked against the tenants once they are loaded:
        // a union of owned MySQL tenants only has none.
        "owned_sources" => {
            anyhow::ensure!(
                manifest.is_some() && tenants.is_some() && !initialize_stores && !initialize_oidc,
                "owned human sources require an existing manifest and tenant registry; initialization and automatic migration are refused"
            )
        }
        _ => anyhow::bail!("unknown human source mode"),
    }
    Ok(())
}

pub fn load_owned_tenants(path: &Path) -> Result<Vec<ConfiguredTenant>> {
    let result = (|| -> Result<_> {
        let file = PrivateFile::open(&absolute_path(path)?, 1_048_576)?;
        let (tenants, _) = load_owned_tenants_from_registry(&file)?;
        Ok(tenants)
    })();
    result.map_err(|error| {
        if error.is::<super::MysqlOwnedSourceDescriptorRequired>() {
            return super::MysqlOwnedSourceDescriptorRequired.into();
        }
        if error.is::<super::MysqlOwnedTechnicalCredentialRefused>() {
            return super::MysqlOwnedTechnicalCredentialRefused.into();
        }
        anyhow::anyhow!(
            "Owned human tenant configuration invalid or unavailable; preserve existing sources and check private configuration files"
        )
    })
}

fn load_owned_tenants_from_registry(
    registry: &PrivateFile,
) -> Result<(Vec<ConfiguredTenant>, Vec<PrivateFile>)> {
    let mut token_files = Vec::new();
    let tenants = super::load_retained_registry_for_profile(registry, true, |path| {
        let file = PrivateFile::open(&absolute_path(path)?, 1024)?;
        let token = parse_private_token_file(file.bytes())?;
        token_files.push(file);
        Ok(token)
    })?;
    for file in &token_files {
        file.revalidate()?;
    }
    registry.revalidate()?;
    Ok((tenants, token_files))
}

/// The opened union. The envelope is absent exactly when every tenant is an
/// owned MySQL tenant, which has no runner/viewer credential; a maintenance
/// opening always has it.
pub struct OwnedGatewaySources {
    pub bundle: HumanOwnedStartupBundle,
    pub credentials: Option<PrivateFile>,
}

/// An owned maintenance command met a MySQL tenant source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedMysqlMaintenanceUnavailable;
impl OwnedMysqlMaintenanceUnavailable {
    pub const fn code(self) -> &'static str {
        "owned_mysql_maintenance_unavailable"
    }
}
impl std::fmt::Display for OwnedMysqlMaintenanceUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: this owned maintenance command reads SQLite tenant sources only and refuses a union holding a MySQL tenant source, before any effect",
            self.code()
        )
    }
}
impl std::error::Error for OwnedMysqlMaintenanceUnavailable {}

/// The credential envelope was given for a union of owned MySQL tenants
/// only, or omitted while a tenant still has runner/viewer credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedEnvelopeSelectionRefused {
    RequiredForSqliteTenant,
    AbsentForMysqlOnlyUnion,
}
impl OwnedEnvelopeSelectionRefused {
    pub const fn code(self) -> &'static str {
        match self {
            Self::RequiredForSqliteTenant => "owned_envelope_required",
            Self::AbsentForMysqlOnlyUnion => "owned_envelope_refused",
        }
    }
}
impl std::fmt::Display for OwnedEnvelopeSelectionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {}",
            self.code(),
            match self {
                Self::RequiredForSqliteTenant => {
                    "a SQLite tenant keeps runner/viewer credentials; give --human-credentials-envelope"
                }
                Self::AbsentForMysqlOnlyUnion => {
                    "a union of owned MySQL tenants only has no runner/viewer envelope; remove --human-credentials-envelope"
                }
            }
        )
    }
}
impl std::error::Error for OwnedEnvelopeSelectionRefused {}

/// Owned OIDC was selected with an owned MySQL tenant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedMysqlOidcUnavailable;
impl OwnedMysqlOidcUnavailable {
    pub const fn code(self) -> &'static str {
        "owned_mysql_oidc_unavailable"
    }
}
impl std::fmt::Display for OwnedMysqlOidcUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: owned OIDC is not available with a MySQL tenant yet; start this union with local nominative identities",
            self.code()
        )
    }
}
impl std::error::Error for OwnedMysqlOidcUnavailable {}

/// Retained private files and resolved metadata, without an owner or database.
pub(crate) struct ResolvedOwnedSources {
    pub(crate) manifest: PrivateFile,
    pub(crate) configuration: HumanAuthorityConfigurationV1,
    pub(crate) files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    pub(crate) token_files: Vec<PrivateFile>,
    sources: Vec<HumanSourceDescriptorV1>,
    mysql_sources: Vec<HumanMysqlSourceDescriptorV1>,
    pub(crate) source16_egress_limits: BTreeMap<uuid::Uuid, Source16EgressLimitsV1>,
    options: BTreeMap<uuid::Uuid, HumanOwnedSourceOptions>,
    credentials: Option<PrivateFile>,
    gateway_oidc: Option<ResolvedHumanOidcPublicV1>,
}

impl ResolvedOwnedSources {
    /// Owned maintenance commands read SQLite tenant sources only.
    fn require_file_sources_only(&self) -> Result<()> {
        anyhow::ensure!(
            self.mysql_sources.is_empty(),
            OwnedMysqlMaintenanceUnavailable
        );
        Ok(())
    }

    /// Maintenance opening: SQLite tenant sources and their envelope only,
    /// without activating the serving execution authority (G11 F).
    pub(crate) fn open_maintenance(self) -> Result<OwnedGatewaySources> {
        self.require_file_sources_only()?;
        anyhow::ensure!(
            self.credentials.is_some(),
            "owned human credential envelope required"
        );
        self.open_union(false)
    }

    /// Gateway opening of the whole union, MySQL tenant sources included,
    /// activating each quiescent native SQLite source (G11 F). A Store16
    /// tenant is refused before any source opens, so a restarting gateway
    /// cannot append incarnations or activations it will not serve.
    pub(crate) fn open_owned_gateway(
        self,
        require_compose_binding: bool,
    ) -> Result<OwnedGatewaySources> {
        if !self.source16_egress_limits.is_empty() {
            return Err(NativeStore16StartupRefusal::OwnedGatewayUnavailable.into());
        }
        let opened = self.open_union(require_compose_binding)?;
        // G11 F: the serving gateway activates each quiescent native source;
        // a tenant left inactive is reported with its recovery action.
        for diagnostic in opened
            .bundle
            .activate_native_execution()
            .map_err(owned_startup_refused)?
        {
            eprintln!("{diagnostic}");
        }
        Ok(opened)
    }

    /// Shared opening of the retained union: acquires the physical owner locks,
    /// verifies every source and records one startup incarnation per source.
    fn open_union(mut self, require_compose_binding: bool) -> Result<OwnedGatewaySources> {
        if require_compose_binding {
            agentsandbox::operations::native_compose::verify_expected_local_source(&self.manifest)?;
        }
        let gateway_oidc = self.gateway_oidc.take();
        let (request, credentials, limits) =
            self.into_startup_parts().map_err(owned_startup_refused)?;
        let mut bundle = HumanOwnedStartupBundle::open_native_sqlite_with_limits(request, &limits)
            .map_err(owned_startup_refused)?;
        if let Some(public) = gateway_oidc {
            bundle = bundle
                .with_gateway_oidc(public)
                .map_err(owned_startup_refused)?;
        }
        Ok(OwnedGatewaySources {
            bundle,
            credentials,
        })
    }

    pub(crate) fn into_startup_request(self) -> Result<(HumanOwnedStartupRequest, PrivateFile)> {
        self.require_file_sources_only()?;
        anyhow::ensure!(
            self.source16_egress_limits.is_empty(),
            "Owned SQLite16 startup requires verification of the E2 catalogue and limits"
        );
        let (request, credentials, _) = self.into_startup_parts()?;
        Ok((
            request,
            credentials.context("owned human credential envelope required")?,
        ))
    }

    fn into_startup_parts(
        self,
    ) -> Result<(
        HumanOwnedStartupRequest,
        Option<PrivateFile>,
        BTreeMap<uuid::Uuid, Source16EgressLimitsV1>,
    )> {
        for file in &self.token_files {
            file.revalidate()?;
        }
        let configuration = HumanSourcesConfigurationV1::with_mysql_sources(
            self.sources,
            self.mysql_sources,
            self.configuration,
            self.files,
        )?;
        let request = HumanOwnedStartupRequest {
            manifest: self.manifest,
            configuration,
            sources: self.options,
        };
        Ok((request, self.credentials, self.source16_egress_limits))
    }

    /// Maintenance cannot rely on the later gateway credential registry.
    /// Check the same private envelope and independently read token roles here.
    pub(crate) fn validate_for_maintenance(&self, tenants: &[ConfiguredTenant]) -> Result<()> {
        self.require_file_sources_only()?;
        let credentials = self
            .credentials
            .as_ref()
            .context("owned human credential envelope required")?;
        let closure = HumanAuthorityClosureV1::from_bytes(self.manifest.bytes())?;
        HumanSourcesConfigurationV1::new(
            self.sources.clone(),
            self.configuration.clone(),
            self.files.clone(),
        )?;
        let configured = tenants
            .iter()
            .map(|tenant| {
                let technical = tenant.technical()?;
                Ok((
                    tenant.tenant_id.as_str(),
                    technical.runner_token.as_str(),
                    technical.viewer_token.as_str(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        validate_owned_technical_credentials_configuration(
            credentials.bytes(),
            &closure,
            &configured,
        )?;
        for file in &self.token_files {
            file.revalidate()?;
        }
        for (_, file) in &self.files {
            file.revalidate()?;
        }
        self.manifest.revalidate()
    }
}

/// Pure shared resolution from the retained private OIDC configuration and its
/// actual trust bundle. No authentication ledger, HTTP discovery or owner.
pub(crate) fn resolved_oidc(
    prepared: &super::PreparedOidcFile,
    mapping_revision: u64,
    redactor: &Redactor,
) -> Result<ResolvedHumanOidcPublicV1> {
    prepared
        .file
        .authentication_audit
        .policy
        .validate_for_installation(prepared.file.authentication_audit.installation_id, redactor)?;
    anyhow::ensure!(
        prepared.file.version == 2 && mapping_revision > 0,
        "owned OIDC requires explicit mapping revision and version2 capacity configuration"
    );
    let trust = prepared
        .trust
        .as_ref()
        .context("owned OIDC requires an explicit retained public trust bundle")?;
    let public = ResolvedHumanOidcPublicV1::from_retained_trust(
        &prepared.file.gateway,
        &prepared.file.authentication_audit.policy,
        prepared.file.authentication_audit.capacity_plan.as_ref(),
        mapping_revision,
        trust,
    )?;
    prepared.held.revalidate()?;
    Ok(public)
}

fn owned_startup_refused(error: anyhow::Error) -> anyhow::Error {
    if let Some(refusal) = error.downcast_ref::<NativeStore16StartupRefusal>() {
        return (*refusal).into();
    }
    // Named MySQL-tenant refusals carry no path or source bytes.
    if let Some(refusal) = error.downcast_ref::<OwnedMysqlOidcUnavailable>() {
        return (*refusal).into();
    }
    if let Some(refusal) = error.downcast_ref::<OwnedMysqlMaintenanceUnavailable>() {
        return (*refusal).into();
    }
    if let Some(refusal) = error.downcast_ref::<OwnedEnvelopeSelectionRefused>() {
        return (*refusal).into();
    }
    // A live owner (a running gateway) and a source that is not the one the
    // closure binds keep their typed failure as the root, without any path,
    // so that callers can name them.
    use agentsandbox::human_authority::HumanAuthorityFailure::{
        OwnerContended, StorageBindingMismatch,
    };
    for kept in [OwnerContended, StorageBindingMismatch] {
        if error
            .chain()
            .any(|cause| cause.downcast_ref() == Some(&kept))
        {
            return anyhow::Error::new(kept).context(OWNED_STARTUP_REFUSED);
        }
    }
    anyhow::anyhow!(OWNED_STARTUP_REFUSED)
}

/// Offline maintenance opening of SQLite tenant sources and their envelope.
/// Acquires every owner lock and records one startup incarnation per source,
/// without activating the serving execution authority (G11 F).
/// No ordinary Store/AuthLedger opener occurs here. Expected binding snapshots
/// are rechecked by acquire and the actual floor/CAS/retain source protocol.
#[allow(clippy::too_many_arguments)]
pub fn load_owned_sources(
    manifest_path: &Path,
    envelope_path: &Path,
    control_path: &Path,
    oidc_path: Option<&Path>,
    tenants: &[ConfiguredTenant],
    max_events: u64,
    control_revision: u64,
    mapping_revision: Option<u64>,
    redactor: Redactor,
) -> Result<OwnedGatewaySources> {
    let result = (|| -> Result<_> {
        resolve_owned_sources(
            manifest_path,
            envelope_path,
            control_path,
            oidc_path,
            tenants,
            max_events,
            control_revision,
            mapping_revision,
            redactor,
        )?
        .open_maintenance()
    })();
    result.map_err(owned_startup_refused)
}

/// Maintenance resolution: SQLite tenant sources with their envelope.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_owned_sources(
    manifest_path: &Path,
    envelope_path: &Path,
    control_path: &Path,
    oidc_path: Option<&Path>,
    tenants: &[ConfiguredTenant],
    max_events: u64,
    control_revision: u64,
    mapping_revision: Option<u64>,
    redactor: Redactor,
) -> Result<ResolvedOwnedSources> {
    // Named first, before the envelope rule or any file or Store.
    anyhow::ensure!(
        !tenants.iter().any(|tenant| tenant.storage.is_owned_mysql()),
        OwnedMysqlMaintenanceUnavailable
    );
    let resolved = resolve_owned_gateway_sources(
        manifest_path,
        Some(envelope_path),
        control_path,
        oidc_path,
        tenants,
        max_events,
        control_revision,
        mapping_revision,
        redactor,
    )?;
    resolved.require_file_sources_only()?;
    Ok(resolved)
}

/// Gateway resolution of the whole union. The envelope is given exactly when
/// a tenant still has runner/viewer credentials, i.e. is not owned MySQL.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_owned_gateway_sources(
    manifest_path: &Path,
    envelope_path: Option<&Path>,
    control_path: &Path,
    oidc_path: Option<&Path>,
    tenants: &[ConfiguredTenant],
    max_events: u64,
    control_revision: u64,
    mapping_revision: Option<u64>,
    redactor: Redactor,
) -> Result<ResolvedOwnedSources> {
    let result = (|| -> Result<_> {
        let technical_tenants = tenants
            .iter()
            .any(|tenant| !tenant.storage.is_owned_mysql());
        let mysql_tenants = tenants.iter().any(|tenant| tenant.storage.is_owned_mysql());
        anyhow::ensure!(
            envelope_path.is_some() == technical_tenants,
            if technical_tenants {
                OwnedEnvelopeSelectionRefused::RequiredForSqliteTenant
            } else {
                OwnedEnvelopeSelectionRefused::AbsentForMysqlOnlyUnion
            }
        );
        anyhow::ensure!(
            oidc_path.is_none() || !mysql_tenants,
            OwnedMysqlOidcUnavailable
        );
        let manifest = PrivateFile::open(
            &absolute_path(manifest_path)?,
            agentsandbox::human_authority::MAX_HUMAN_MANIFEST_BYTES as u64,
        )?;
        let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
        let control = PrivateFile::open(&absolute_path(control_path)?, 1_048_576)?;
        let credentials = envelope_path
            .map(|path| PrivateFile::open(&absolute_path(path)?, 1_048_576))
            .transpose()?;
        let (reloaded, token_files) = load_owned_tenants_from_registry(&control)?;
        anyhow::ensure!(
            tenants.len() == reloaded.len(),
            "tenant configuration changed"
        );
        let technical = |tenant: &ConfiguredTenant| {
            tenant.technical.as_ref().map(|technical| {
                (
                    technical.runner_token.clone(),
                    technical.viewer_token.clone(),
                )
            })
        };
        for tenant in tenants {
            let other = reloaded
                .iter()
                .find(|other| other.tenant_id == tenant.tenant_id)
                .context("tenant configuration changed")?;
            anyhow::ensure!(
                tenant.storage.same_target(&other.storage)?
                    && technical(tenant) == technical(other)
                    && tenant.source16_egress_limits == other.source16_egress_limits,
                "tenant configuration changed"
            );
        }
        let mut files = vec![(HumanConfigurationFileKindV1::ControlConfiguration, control)];
        if let Some(credentials) = &credentials {
            files.push((
                HumanConfigurationFileKindV1::TechnicalCredentials,
                credentials.clone(),
            ));
        }
        let (oidc_public, authentication) = match oidc_path {
            None => {
                anyhow::ensure!(
                    mapping_revision.is_none(),
                    "OIDC mapping revision without selected OIDC"
                );
                (None, None)
            }
            Some(path) => {
                let prepared = super::prepare_oidc_file(path)?;
                let revision = mapping_revision
                    .filter(|revision| *revision > 0)
                    .context("explicit OIDC mapping closure revision required")?;
                let public = resolved_oidc(&prepared, revision, &redactor)?;
                let trust = prepared
                    .trust
                    .clone()
                    .context("owned OIDC trust bundle required")?;
                let capacity_tenants = public
                    .capacity_plan()
                    .tenants
                    .iter()
                    .map(|tenant| tenant.tenant_id.as_str())
                    .collect::<BTreeSet<_>>();
                anyhow::ensure!(
                    capacity_tenants
                        == tenants
                            .iter()
                            .map(|tenant| tenant.tenant_id.as_str())
                            .collect(),
                    "OIDC tenant capacity union differs"
                );
                files.push((
                    HumanConfigurationFileKindV1::OidcConfiguration,
                    prepared.held,
                ));
                files.push((HumanConfigurationFileKindV1::OidcTrustBundle, trust));
                let capacity_plan = public.capacity_plan().clone();
                (
                    Some(public),
                    Some((
                        prepared.audit_path,
                        prepared.file.authentication_audit.installation_id,
                        prepared.file.authentication_audit.policy,
                        capacity_plan,
                    )),
                )
            }
        };
        let public = resolved_control(control_revision, max_events, &reloaded, oidc_public)?;
        // Compare the first read's fully resolved public values too. A loader
        // race cannot apply policies from a different admitted configuration.
        anyhow::ensure!(
            canonical_control_bytes(&public)?
                == canonical_control_bytes(&resolved_control(
                    control_revision,
                    max_events,
                    tenants,
                    public.oidc().cloned()
                )?)?,
            "resolved control configuration changed"
        );
        let oidc_configuration = match public.oidc() {
            Some(oidc) => Some(HumanOidcConfigurationV1 {
                public_config_digest: public_oidc_digest_v1(oidc)?,
                mapping_revision: oidc.mapping_revision(),
            }),
            None => None,
        };
        let configuration = HumanAuthorityConfigurationV1 {
            control_config_revision: control_revision,
            public_config_digest: public_control_digest_v1(&public)?,
            oidc: oidc_configuration,
            files: files
                .iter()
                .map(|(kind, file)| {
                    Ok(HumanConfigurationFileV1 {
                        kind: *kind,
                        storage_binding: observe_human_storage_binding(file.path())?,
                    })
                })
                .collect::<Result<_>>()?,
        };
        anyhow::ensure!(
            closure.configuration == configuration,
            "owned human configuration differs from retained manifest"
        );
        let mut sources = Vec::new();
        let mut options = BTreeMap::new();
        let mut source16_egress_limits = BTreeMap::new();
        let sqlite16 = closure.sources.iter().any(|source| {
            source.kind == HumanSourceKindV1::TenantStore && source.required_format == 16
        });
        let mut seen = BTreeSet::new();
        let mut auth_seen = false;
        for expected in &closure.sources {
            let mut descriptor = expected.clone();
            let option = match expected.kind {
                HumanSourceKindV1::TenantStore => {
                    let tenant = tenants
                        .iter()
                        .find(|tenant| {
                            Some(tenant.tenant_id.as_str()) == expected.tenant_id.as_deref()
                        })
                        .context("configured human tenant source absent")?;
                    match (
                        sqlite16,
                        expected.required_format,
                        tenant.source16_egress_limits,
                    ) {
                        (true, 16, Some(limits)) => {
                            source16_egress_limits.insert(expected.source_id, limits);
                        }
                        (true, 16, None) => anyhow::bail!(
                            "SQLite16 requires explicit E2 limits for every tenant Store"
                        ),
                        (false, 14 | 15, None) => {}
                        (false, 14 | 15, Some(_)) => {
                            anyhow::bail!("E2 limits require a SQLite16 tenant Store")
                        }
                        _ => anyhow::bail!(
                            "installed SQLite formats differ from the selected profile"
                        ),
                    }
                    anyhow::ensure!(
                        seen.insert(tenant.tenant_id.clone()),
                        "duplicate tenant in the human source union"
                    );
                    descriptor.storage_binding =
                        observe_human_storage_binding(tenant.storage.sqlite_path()?)?;
                    let (capacity, workload, retention) = public
                        .tenant_store_policies(&tenant.tenant_id)
                        .context("resolved tenant policy absent")?;
                    HumanOwnedSourceOptions::TenantStore {
                        redactor: redactor.clone(),
                        max_events,
                        capacity: capacity.clone(),
                        workload: workload.clone(),
                        retention: retention.clone(),
                    }
                }
                HumanSourceKindV1::AuthenticationLedger => {
                    let (path, installation, policy, capacity_plan) = authentication
                        .as_ref()
                        .context("unexpected authentication source")?;
                    anyhow::ensure!(
                        !auth_seen
                            && expected.required_format == 5
                            && expected.installation_id == *installation,
                        "authentication source selection differs"
                    );
                    auth_seen = true;
                    descriptor.storage_binding = observe_human_storage_binding(path)?;
                    HumanOwnedSourceOptions::AuthenticationLedger {
                        redactor: redactor.clone(),
                        policy: policy.clone(),
                        capacity_plan: capacity_plan.clone(),
                    }
                }
            };
            anyhow::ensure!(
                descriptor == *expected,
                "configured physical source differs"
            );
            options.insert(descriptor.source_id, option);
            sources.push(descriptor);
        }
        #[cfg(not(feature = "mysql-storage"))]
        let mysql_sources: Vec<HumanMysqlSourceDescriptorV1> = Vec::new();
        #[cfg(not(feature = "mysql-storage"))]
        anyhow::ensure!(
            closure.mysql_sources.is_empty(),
            "MySQL tenant sources require a gateway built with MySQL storage"
        );
        #[cfg(feature = "mysql-storage")]
        let mut mysql_sources = Vec::new();
        #[cfg(feature = "mysql-storage")]
        for expected in &closure.mysql_sources {
            let tenant = tenants
                .iter()
                .find(|tenant| tenant.tenant_id == expected.tenant_id)
                .context("configured human tenant source absent")?;
            let super::ConfiguredStorage::Mysql(target) = &tenant.storage else {
                anyhow::bail!("configured physical source differs");
            };
            // The private registry and the retained closure name the same
            // target and identities; the Store checks them again on opening.
            target.require_closure_binding(&tenant.tenant_id, expected)?;
            anyhow::ensure!(
                seen.insert(tenant.tenant_id.clone()),
                "duplicate tenant in the human source union"
            );
            let store = target.owned_store(
                &tenant.tenant_id,
                &redactor,
                max_events,
                tenant.audit_capacity_policy.clone(),
            )?;
            let handle = tokio::runtime::Handle::try_current()
                .context("owned MySQL tenant sources open inside the gateway runtime")?;
            options.insert(
                expected.source_id,
                HumanOwnedSourceOptions::MysqlTenantStore {
                    tenant: std::sync::Arc::new(agentsandbox::tenant_store::MysqlTenant::new(
                        store, handle,
                    )),
                },
            );
            mysql_sources.push(expected.clone());
        }
        anyhow::ensure!(
            seen == tenants
                .iter()
                .map(|tenant| tenant.tenant_id.clone())
                .collect()
                && auth_seen == authentication.is_some(),
            "incomplete human source union"
        );
        for (_, file) in &files {
            file.revalidate()?;
        }
        manifest.revalidate()?;
        Ok(ResolvedOwnedSources {
            manifest,
            configuration,
            files,
            sources,
            mysql_sources,
            source16_egress_limits,
            options,
            credentials,
            token_files,
            gateway_oidc: public.oidc().cloned(),
        })
    })();
    result.map_err(owned_startup_refused)
}

#[cfg(test)]
mod tests;
