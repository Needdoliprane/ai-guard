//! First installation at the final SQLite paths, published by the closure directory.
use super::{installation, storage::*, *};
use crate::{
    api::{EnvelopeExpectationsV1, TechnicalCredentialInput, TechnicalCredentialRoleV1},
    audit::Store,
    control_fs::{Directory, PrivateFile, publication::PublicationFailure},
    diagnostics::gateway_files::decode_tenant_registry,
    human_authority::{
        HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
        HumanConfigurationFileV1, HumanOidcConfigurationV1, HumanSourceDescriptorV1,
        HumanSourceKindV1, HumanSourcesConfigurationV1, HumanStorageProfileV1,
        HumanTenantPublicPoliciesV1, MAX_HUMAN_MANIFEST_BYTES, MAX_HUMAN_SOURCES,
        ResolvedHumanControlPublicV1, ResolvedHumanOidcPublicV1, SourceStorageBindingV1,
        migration::operator::{observe_private_file_binding, parse_private_token_file},
        public_control_digest_v1, public_oidc_digest_v1,
        startup::{
            HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
            observe_human_storage_binding,
        },
        valid_digest,
    },
    oidc::OidcTransportModeV1,
};
use std::{collections::BTreeMap, path::Path};

#[cfg(test)]
type PublicationProbe = fn(&Directory, &PrivateFile, &HumanAuthorityClosureV1) -> Result<()>;

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_BEFORE_CLOSURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static BEFORE_CLOSURE_SETUP_OWNER: std::cell::Cell<Option<PublicationProbe>> = const { std::cell::Cell::new(None) };
    pub(super) static BEFORE_CLOSURE_PUBLICATION: std::cell::Cell<Option<PublicationProbe>> = const { std::cell::Cell::new(None) };
}

pub(super) fn selected(manifest: &SetupManifest) -> bool {
    manifest.version == 2
        && matches!(
            manifest.gateway.provider.transport,
            OidcTransportModeV1::HttpsOnly
        )
}

fn redactor(material: &SecretMaterial) -> Redactor {
    Redactor::new(
        material
            .tenants
            .iter()
            .flat_map(|tenant| [tenant.runner.clone(), tenant.viewer.clone()])
            .collect(),
    )
}

pub(super) fn preflight(preparation: &Preparation, material: &SecretMaterial) -> Result<()> {
    let manifest = &preparation.manifest;
    ensure!(
        manifest.ca_bundle_pem.is_some(),
        "V2 HTTPS setup requires an explicit public CA bundle in ca_bundle_pem"
    );
    ensure!(
        selected(manifest) && manifest.tenants.len() < MAX_HUMAN_SOURCES,
        "invalid native OIDC source union"
    );
    AuthenticationAudit::validate_fresh_owned_source(
        preparation.installation_id,
        &manifest.authentication_policy,
        manifest
            .capacity_plan
            .as_ref()
            .context("native authentication plan missing")?,
        &redactor(material),
    )?;
    bytes(preparation).context("native setup intention exceeds its bound")?;
    bytes(material).context("native setup credential material exceeds its bound")?;
    let registry = bytes(&installation::registry(preparation))
        .context("native setup tenant registry exceeds its bound")?;
    decode_tenant_registry(&registry)?;
    bytes(&installation::oidc_configuration(preparation)?)
        .context("native setup OIDC configuration exceeds its bound")?;
    check_output_sizes(preparation)
}

const SIZING_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn binding_size_bound(path: &Path) -> Result<SourceStorageBindingV1> {
    let parent = path
        .parent()
        .context("native setup source parent missing")?;
    ensure!(
        parent.to_str().is_some() && parent.as_os_str().len() <= 4096,
        "native setup source parent cannot be encoded"
    );
    Ok(SourceStorageBindingV1 {
        parent_path: parent.to_owned(),
        file_name: path
            .file_name()
            .and_then(|leaf| leaf.to_str())
            .context("native setup source name cannot be encoded")?
            .to_owned(),
        parent_device: u64::MAX,
        parent_inode: u64::MAX,
        source_device: u64::MAX,
        source_inode: u64::MAX,
    })
}

fn check_output_sizes(preparation: &Preparation) -> Result<()> {
    let native = settings(preparation)?;
    let root = &preparation.final_path;
    let id = Uuid::nil();
    // Only serialization sizes are used here. No descriptor or receipt is
    // constructed. UUIDs and hexadecimal hashes have fixed widths.
    let source = |path: &Path, tenant: Option<&str>, kind, format, max_sequence| {
        let binding = binding_size_bound(path)?;
        Ok::<_, anyhow::Error>(serde_json::json!({
            "source_id": id,
            "kind": kind,
            "installation_id": preparation.installation_id,
            "durable_namespace_id": id,
            "tenant_id": tenant,
            "storage_binding": binding,
            "required_format": format,
            "authority_marker_receipt": {"seq": max_sequence, "hash": SIZING_HASH}
        }))
    };
    let mut sources = Vec::new();
    let mut tenants = Vec::new();
    for tenant in &preparation.manifest.tenants {
        sources.push(source(
            &tenant_database(root, &tenant.tenant_id),
            Some(tenant.tenant_id.as_str()),
            HumanSourceKindV1::TenantStore,
            15,
            MAX_EVENTS,
        )?);
        // Authorization starts at revision zero and advances once for each
        // account or membership mutation. Fresh audit sequences are contiguously
        // allocated and bounded by the Store's physical event limit.
        let mutations = 2 * tenant.identities.len();
        let receipt = serde_json::json!({
            "version": 1,
            "operation_id": id,
            "input_hash": SIZING_HASH,
            "authorization_revision": mutations,
            "audit_seq": MAX_EVENTS,
            "audit_hash": SIZING_HASH
        });
        tenants.push(serde_json::json!({
            "tenant_id": tenant.tenant_id,
            "control_namespace_uuid": id,
            "receipts": vec![receipt; mutations]
        }));
    }
    sources.push(source(
        &root.join("authentication.sqlite"),
        None,
        HumanSourceKindV1::AuthenticationLedger,
        5,
        3,
    )?);
    use HumanConfigurationFileKindV1::*;
    let files = [
        (ControlConfiguration, "tenants.json"),
        (TechnicalCredentials, "technical-credentials.json"),
        (OidcConfiguration, "oidc.json"),
        (OidcTrustBundle, "ca-bundle.pem"),
    ]
    .into_iter()
    .map(|(kind, name)| {
        Ok(HumanConfigurationFileV1 {
            kind,
            storage_binding: binding_size_bound(&root.join(name))?,
        })
    })
    .collect::<Result<_>>()?;
    let mut closure = serde_json::to_value(HumanAuthorityClosureV1 {
        version: 1,
        installation_id: preparation.installation_id,
        closure_id: native.closure_id,
        closure_revision: 1,
        closure_digest: SIZING_HASH.to_owned(),
        sources: Vec::new(),
        configuration: HumanAuthorityConfigurationV1 {
            control_config_revision: native.control_revision,
            public_config_digest: SIZING_HASH.to_owned(),
            oidc: Some(HumanOidcConfigurationV1 {
                public_config_digest: SIZING_HASH.to_owned(),
                mapping_revision: native.mapping_revision,
            }),
            files,
        },
        supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        mysql_sources: Vec::new(),
    })?;
    closure["sources"] = serde_json::Value::Array(sources);
    ensure!(
        serde_json::to_vec(&closure)?.len() <= MAX_HUMAN_MANIFEST_BYTES,
        "native setup closure exceeds its bound"
    );
    bytes(&serde_json::json!({
        "version": preparation.version,
        "installation_id": preparation.installation_id,
        "closure_id": native.closure_id,
        "closure_digest": SIZING_HASH,
        "input_sha256": preparation.input_sha256,
        "tenants": tenants
    }))
    .context("native setup completion exceeds its bound")?;
    Ok(())
}

fn settings(preparation: &Preparation) -> Result<&NativeOwnedPreparation> {
    let native = preparation
        .native_owned
        .as_ref()
        .context("native setup intent required")?;
    ensure!(
        preparation.version == 3
            && native.control_revision == 1
            && native.mapping_revision == 1
            && !native.closure_id.is_nil()
            && selected(&preparation.manifest),
        "invalid native setup intent"
    );
    Ok(native)
}

fn existing_child(root: &Directory, name: &str) -> Result<Directory> {
    root.persistent_child(name, false)?
        .context("required native setup directory missing")
}

fn exact_file(directory: &Directory, name: &str, expected: &[u8]) -> Result<PrivateFile> {
    let file = directory.read_private_file(name, expected.len() as u64)?;
    ensure!(
        file.bytes() == expected,
        "retained native setup file differs"
    );
    Ok(file)
}

fn write_configuration(
    root: &Directory,
    preparation: &Preparation,
    material: &SecretMaterial,
) -> Result<()> {
    let tenants = root.exclusive_child("tenants")?;
    for tenant in &material.tenants {
        let directory = tenants.exclusive_child(&tenant.tenant_id)?;
        for (name, token) in [("runner", &tenant.runner), ("viewer", &tenant.viewer)] {
            save(&directory, name, token.as_bytes())?;
        }
    }
    save(
        root,
        "tenants.json",
        &bytes(&installation::registry(preparation))?,
    )?;
    let pem = preparation
        .manifest
        .ca_bundle_pem
        .as_deref()
        .context("native OIDC requires explicit public trust")?;
    save(root, "ca-bundle.pem", pem.as_bytes())?;
    save(
        root,
        "oidc.json",
        &bytes(&installation::oidc_configuration(preparation)?)?,
    )?;
    Ok(())
}

struct Inputs {
    registry: PrivateFile,
    oidc: PrivateFile,
    trust: PrivateFile,
    tokens: Vec<PrivateFile>,
    public: ResolvedHumanControlPublicV1,
    redactor: Redactor,
}

impl Inputs {
    fn load(
        root: &Directory,
        preparation: &Preparation,
        material: &SecretMaterial,
    ) -> Result<Self> {
        let native = settings(preparation)?;
        let manifest = &preparation.manifest;
        let registry = exact_file(
            root,
            "tenants.json",
            &bytes(&installation::registry(preparation))?,
        )?;
        let registered = decode_tenant_registry(registry.bytes())?;
        let oidc = exact_file(
            root,
            "oidc.json",
            &bytes(&installation::oidc_configuration(preparation)?)?,
        )?;
        let pem = manifest
            .ca_bundle_pem
            .as_deref()
            .context("native OIDC trust missing")?;
        let trust = exact_file(root, "ca-bundle.pem", pem.as_bytes())?;
        let redactor = redactor(material);
        manifest
            .authentication_policy
            .validate_for_installation(preparation.installation_id, &redactor)?;
        let oidc_public = ResolvedHumanOidcPublicV1::from_retained_trust(
            &manifest.gateway,
            &manifest.authentication_policy,
            manifest.capacity_plan.as_ref(),
            native.mapping_revision,
            &trust,
        )?;
        let public = ResolvedHumanControlPublicV1::resolve(
            native.control_revision,
            MAX_EVENTS,
            registered
                .tenants
                .iter()
                .map(|tenant| HumanTenantPublicPoliciesV1 {
                    tenant_id: &tenant.tenant_id,
                    worker_quota: &tenant.worker_quota,
                    audit_capacity_policy: tenant.audit_capacity_policy.as_ref(),
                    workload_audit_policy: tenant.workload_audit_policy.as_ref(),
                    relay_retention_policy: tenant.relay_retention_policy.as_ref(),
                    source16_egress_limits: None,
                    held_create_policy: tenant.held_create_policy.as_ref(),
                    session_reservation_policy: tenant.session_reservation_policy.as_ref(),
                    session_recovery_policy: tenant.session_recovery_policy.as_ref(),
                    session_control_recovery_policy: tenant
                        .session_control_recovery_policy
                        .as_ref(),
                }),
            Some(oidc_public),
        )?;
        let tenants = existing_child(root, "tenants")?;
        let mut tokens = Vec::new();
        for tenant in &material.tenants {
            let directory = existing_child(&tenants, &tenant.tenant_id)?;
            for (name, value) in [("runner", &tenant.runner), ("viewer", &tenant.viewer)] {
                let file = exact_file(&directory, name, value.as_bytes())?;
                ensure!(
                    parse_private_token_file(file.bytes())? == *value,
                    "native technical credential differs"
                );
                tokens.push(file);
            }
        }
        Ok(Self {
            registry,
            oidc,
            trust,
            tokens,
            public,
            redactor,
        })
    }

    fn envelope(&self, preparation: &Preparation, material: &SecretMaterial) -> Result<Vec<u8>> {
        let native = settings(preparation)?;
        ensure!(
            material.tenants.len() == native.credential_ids.len(),
            "native credential count differs"
        );
        let mut inputs = Vec::new();
        let mut order = Vec::new();
        for (tenant, ids) in material.tenants.iter().zip(&native.credential_ids) {
            ensure!(
                tenant.tenant_id == ids.tenant_id,
                "native credential tenant differs"
            );
            order.push(tenant.tenant_id.clone());
            for (role, credential_id, token) in [
                (
                    TechnicalCredentialRoleV1::Runner,
                    ids.runner,
                    tenant.runner.as_str(),
                ),
                (
                    TechnicalCredentialRoleV1::Viewer,
                    ids.viewer,
                    tenant.viewer.as_str(),
                ),
            ] {
                inputs.push(TechnicalCredentialInput {
                    tenant_id: &tenant.tenant_id,
                    role,
                    credential_id,
                    generation: 1,
                    token,
                });
            }
        }
        let expected = EnvelopeExpectationsV1::from_configured_inputs(
            preparation.installation_id,
            native.closure_id,
            1,
            public_control_digest_v1(&self.public)?,
            &order,
            &inputs,
        )?;
        crate::api::prepare_envelope_configuration(&expected, &inputs)
    }

    fn files(&self, envelope: &PrivateFile) -> Vec<(HumanConfigurationFileKindV1, PrivateFile)> {
        use HumanConfigurationFileKindV1::*;
        vec![
            (ControlConfiguration, self.registry.clone()),
            (TechnicalCredentials, envelope.clone()),
            (OidcConfiguration, self.oidc.clone()),
            (OidcTrustBundle, self.trust.clone()),
        ]
    }

    fn configuration(
        &self,
        preparation: &Preparation,
        envelope: &PrivateFile,
    ) -> Result<HumanAuthorityConfigurationV1> {
        let oidc = self.public.oidc().context("native OIDC policy missing")?;
        for token in &self.tokens {
            token.revalidate()?;
        }
        Ok(HumanAuthorityConfigurationV1 {
            control_config_revision: settings(preparation)?.control_revision,
            public_config_digest: public_control_digest_v1(&self.public)?,
            oidc: Some(HumanOidcConfigurationV1 {
                public_config_digest: public_oidc_digest_v1(oidc)?,
                mapping_revision: oidc.mapping_revision(),
            }),
            files: self
                .files(envelope)
                .iter()
                .map(|(kind, file)| {
                    Ok(HumanConfigurationFileV1 {
                        kind: *kind,
                        storage_binding: observe_private_file_binding(file)?,
                    })
                })
                .collect::<Result<_>>()?,
        })
    }

    fn options(
        &self,
        preparation: &Preparation,
        sources: &[HumanSourceDescriptorV1],
    ) -> Result<BTreeMap<Uuid, HumanOwnedSourceOptions>> {
        sources
            .iter()
            .map(|source| {
                let option = match source.kind {
                    HumanSourceKindV1::TenantStore => {
                        let (capacity, workload, retention) = source
                            .tenant_id
                            .as_deref()
                            .and_then(|id| self.public.tenant_store_policies(id))
                            .context("native tenant policies missing")?;
                        HumanOwnedSourceOptions::TenantStore {
                            redactor: self.redactor.clone(),
                            max_events: MAX_EVENTS,
                            capacity: capacity.clone(),
                            workload: workload.clone(),
                            retention: retention.clone(),
                        }
                    }
                    HumanSourceKindV1::AuthenticationLedger => {
                        HumanOwnedSourceOptions::AuthenticationLedger {
                            redactor: self.redactor.clone(),
                            policy: preparation.manifest.authentication_policy.clone(),
                            capacity_plan: self
                                .public
                                .oidc()
                                .context("native OIDC policy missing")?
                                .capacity_plan()
                                .clone(),
                        }
                    }
                };
                Ok((source.source_id, option))
            })
            .collect()
    }
}

fn tenant_database(root: &Path, tenant: &str) -> PathBuf {
    root.join("tenants").join(tenant).join("audit.sqlite")
}

fn create_sources(
    root: &Directory,
    preparation: &Preparation,
    inputs: &Inputs,
) -> Result<Vec<HumanSourceDescriptorV1>> {
    let mut sources = Vec::new();
    for tenant in &preparation.manifest.tenants {
        let (capacity, _, _) = inputs
            .public
            .tenant_store_policies(&tenant.tenant_id)
            .context("native tenant capacity missing")?;
        sources.push(Store::create_fresh_owned_tenant(
            &tenant_database(root.path(), &tenant.tenant_id),
            &tenant.tenant_id,
            preparation.installation_id,
            inputs.redactor.clone(),
            MAX_EVENTS,
            capacity.clone(),
        )?);
    }
    let authentication = AuthenticationAudit::create_fresh_owned_source(
        &root.path().join("authentication.sqlite"),
        preparation.installation_id,
        preparation.manifest.authentication_policy.clone(),
        inputs
            .public
            .oidc()
            .context("native OIDC policy missing")?
            .capacity_plan()
            .clone(),
        inputs.redactor.clone(),
    )?;
    sources.push(authentication.descriptor().clone());
    sources.sort_by_key(|source| source.source_id);
    Ok(sources)
}

fn check_sources(
    root: &Directory,
    preparation: &Preparation,
    closure: &HumanAuthorityClosureV1,
) -> Result<()> {
    let native = settings(preparation)?;
    let mut tenants: BTreeSet<_> = preparation
        .manifest
        .tenants
        .iter()
        .map(|tenant| tenant.tenant_id.as_str())
        .collect();
    ensure!(
        closure.installation_id == preparation.installation_id
            && closure.closure_id == native.closure_id
            && closure.closure_revision == 1
            && closure.sources.len() == tenants.len() + 1,
        "native closure differs from the installation intent"
    );
    for source in &closure.sources {
        let path = match (source.kind, source.tenant_id.as_deref()) {
            (HumanSourceKindV1::TenantStore, Some(id))
                if source.required_format == 15 && tenants.remove(id) =>
            {
                tenant_database(root.path(), id)
            }
            (HumanSourceKindV1::AuthenticationLedger, None)
                if source.required_format == 5 && source.authority_marker_receipt.seq == 3 =>
            {
                root.path().join("authentication.sqlite")
            }
            _ => anyhow::bail!("native source union differs"),
        };
        ensure!(
            source.installation_id == preparation.installation_id
                && source.storage_binding == observe_human_storage_binding(&path)?,
            "native source binding differs"
        );
    }
    ensure!(tenants.is_empty(), "native tenant source missing");
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    version: u32,
    installation_id: Uuid,
    closure_id: Uuid,
    closure_digest: String,
    input_sha256: String,
    tenants: Vec<installation::TenantCompletion>,
}

impl Completion {
    fn check(&self, preparation: &Preparation, closure: &HumanAuthorityClosureV1) -> Result<()> {
        ensure!(
            self.version == 3
                && self.installation_id == closure.installation_id
                && self.closure_id == closure.closure_id
                && self.closure_digest == closure.closure_digest
                && self.input_sha256 == preparation.input_sha256
                && self.tenants.len() == preparation.manifest.tenants.len(),
            "native receipt differs from its closure"
        );
        for ((tenant, operations), issued) in preparation
            .manifest
            .tenants
            .iter()
            .zip(&preparation.operations)
            .zip(&self.tenants)
        {
            let source = tenant_source(closure, &tenant.tenant_id)?;
            let namespace = source.durable_namespace_id.to_string();
            ensure!(
                issued.tenant_id == tenant.tenant_id && issued.control_namespace_uuid == namespace,
                "native tenant receipt differs from its source"
            );
            let actor = PrincipalRefV1::trusted_control(
                preparation.installation_id,
                crate::identity::TrustedControlComponentV1::Installer,
            );
            let mut receipts = issued.receipts.iter();
            let mut prior_seq = source.authority_marker_receipt.seq;
            for (identity, ids) in tenant.identities.iter().zip(&operations.identities) {
                for mutation in installation::identity_mutations(tenant, identity, ids, &actor) {
                    let receipt = receipts.next().context("native identity receipt missing")?;
                    ensure!(
                        receipt.version == 1
                            && receipt.operation_id == mutation.operation_id
                            && receipt.input_hash == mutation.input_hash()?
                            && receipt.authorization_revision > 0
                            && receipt.audit_seq > prior_seq
                            && valid_digest(&receipt.audit_hash),
                        "native identity receipt differs from its intended mutation"
                    );
                    prior_seq = receipt.audit_seq;
                }
            }
            ensure!(
                receipts.next().is_none(),
                "unexpected native identity receipt"
            );
        }
        Ok(())
    }
}

fn tenant_source<'a>(
    closure: &'a HumanAuthorityClosureV1,
    id: &str,
) -> Result<&'a HumanSourceDescriptorV1> {
    closure
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some(id))
        .context("native identity tenant absent")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionSeal {
    version: u32,
    completion: SourceStorageBindingV1,
    completion_sha256: String,
    intention_sha256: String,
}

fn provision(
    preparation: &Preparation,
    closure: &HumanAuthorityClosureV1,
    bundle: &HumanOwnedStartupBundle,
) -> Result<Completion> {
    let mut completed = Vec::new();
    for (tenant, operations) in preparation
        .manifest
        .tenants
        .iter()
        .zip(&preparation.operations)
    {
        let descriptor = tenant_source(closure, &tenant.tenant_id)?;
        let source = bundle.owner.source_token(descriptor.source_id)?;
        let store = bundle
            .stores
            .get(&descriptor.source_id)
            .context("native identity Store absent")?;
        let namespace = descriptor.durable_namespace_id.to_string();
        let actor = PrincipalRefV1::trusted_control(
            preparation.installation_id,
            crate::identity::TrustedControlComponentV1::Installer,
        );
        let mut receipts = Vec::new();
        for (identity, ids) in tenant.identities.iter().zip(&operations.identities) {
            for mutation in installation::identity_mutations(tenant, identity, ids, &actor) {
                let epoch = bundle.owner.try_write_epoch()?;
                receipts.push(store.mutate_identity_scoped(&epoch, &source, &mutation)?);
            }
        }
        completed.push(installation::TenantCompletion {
            tenant_id: tenant.tenant_id.clone(),
            control_namespace_uuid: namespace,
            receipts,
        });
    }
    Ok(Completion {
        version: 3,
        installation_id: preparation.installation_id,
        closure_id: closure.closure_id,
        closure_digest: closure.closure_digest.clone(),
        input_sha256: preparation.input_sha256.clone(),
        tenants: completed,
    })
}

pub(super) fn complete(
    root: &Directory,
    preparation: &Preparation,
    material: &SecretMaterial,
) -> Result<PathBuf> {
    let native = settings(preparation)?;
    root.require_absent_child("closure")?;
    let intent = exact_file(root, "preparation.json", &bytes(preparation)?)?;
    write_configuration(root, preparation, material)?;
    let inputs = Inputs::load(root, preparation, material)?;
    let envelope = save(
        root,
        "technical-credentials.json",
        &inputs.envelope(preparation, material)?,
    )?;
    let mut closure = HumanAuthorityClosureV1 {
        version: 1,
        installation_id: preparation.installation_id,
        closure_id: native.closure_id,
        closure_revision: 1,
        closure_digest: String::new(),
        sources: create_sources(root, preparation, &inputs)?,
        configuration: inputs.configuration(preparation, &envelope)?,
        supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        mysql_sources: Vec::new(),
    };
    closure.closure_digest = closure.compute_digest()?;
    check_sources(root, preparation, &closure)?;
    let stage = root.exclusive_child(&format!("closure-stage-{}", closure.closure_id))?;
    let manifest = save(&stage, "manifest.json", &serde_json::to_vec(&closure)?)?;
    let request = HumanOwnedStartupRequest {
        manifest: manifest.clone(),
        configuration: HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            inputs.files(&envelope),
        )?,
        sources: inputs.options(preparation, &closure.sources)?,
    };
    #[cfg(test)]
    if let Some(probe) = BEFORE_CLOSURE_SETUP_OWNER.with(|hook| hook.take()) {
        probe(root, &manifest, &closure)?;
    }
    let bundle = HumanOwnedStartupBundle::open_native_oidc_setup(request, &stage)?;
    let receipt = provision(preparation, &closure, &bundle)?;
    receipt.check(preparation, &closure)?;
    let completion = save(root, "completion.json", &bytes(&receipt)?)?;
    let seal = save(
        &stage,
        "setup-completion.json",
        &bytes(&CompletionSeal {
            version: 1,
            completion: observe_private_file_binding(&completion)?,
            completion_sha256: completion.digest().to_owned(),
            intention_sha256: intent.digest().to_owned(),
        })?,
    )?;
    // Closing the bundle stops admission and closes every SQLite connection.
    // This same Owner holds the source parents' lock files through raw file
    // synchronization, exclusive publication and final confirmation.
    let publication_owner = bundle.owner.clone();
    drop(bundle);
    sync_tree(root)?;
    ensure!(
        inputs.configuration(preparation, &envelope)? == closure.configuration,
        "native configuration changed before publication"
    );
    check_sources(root, preparation, &closure)?;
    for retained in [&manifest, &completion, &seal, &intent] {
        retained.revalidate()?;
    }
    #[cfg(test)]
    if FAIL_BEFORE_CLOSURE.with(|flag| flag.replace(false)) {
        anyhow::bail!("fixture stopped before native setup publication");
    }
    #[cfg(test)]
    if let Some(probe) = BEFORE_CLOSURE_PUBLICATION.with(|hook| hook.take()) {
        probe(root, &manifest, &closure)?;
    }
    match root.publish_child_exclusive(&stage, "closure") {
        Ok(()) => {}
        Err(PublicationFailure::NotPublished) => {
            anyhow::bail!("native setup closure was not published")
        }
        Err(PublicationFailure::DurabilityUnknown) => {
            anyhow::bail!("native setup closure publication durability is unknown")
        }
    }
    let confirmed = confirm_published(root, preparation, material);
    drop(publication_owner);
    confirmed
}

pub(super) fn confirm_published(
    root: &Directory,
    preparation: &Preparation,
    material: &SecretMaterial,
) -> Result<PathBuf> {
    let published = existing_child(root, "closure").context(
        "native setup is incomplete; preserve the directory and choose a new destination",
    )?;
    let native = settings(preparation)?;
    root.require_absent_child(&format!("closure-stage-{}", native.closure_id))?;
    let manifest = published.read_private_file("manifest.json", MAX_HUMAN_MANIFEST_BYTES as u64)?;
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
    let intent = exact_file(root, "preparation.json", &bytes(preparation)?)?;
    let completion = root.read_private_file("completion.json", MAX_RECOVERY)?;
    let seal_file = published.read_private_file("setup-completion.json", MAX_RECOVERY)?;
    let seal: CompletionSeal = serde_json::from_slice(seal_file.bytes())
        .map_err(|_| anyhow::anyhow!("invalid native completion seal"))?;
    ensure!(
        seal.version == 1
            && seal.intention_sha256 == intent.digest()
            && seal.completion_sha256 == completion.digest()
            && seal.completion == observe_private_file_binding(&completion)?,
        "native completion differs from its publication"
    );
    let receipt: Completion = serde_json::from_slice(completion.bytes())
        .map_err(|_| anyhow::anyhow!("invalid native completion receipt"))?;
    receipt.check(preparation, &closure)?;
    check_sources(root, preparation, &closure)?;
    let inputs = Inputs::load(root, preparation, material)?;
    let envelope = exact_file(
        root,
        "technical-credentials.json",
        &inputs.envelope(preparation, material)?,
    )?;
    ensure!(
        inputs.configuration(preparation, &envelope)? == closure.configuration,
        "published native configuration differs"
    );
    for retained in [&manifest, &completion, &seal_file, &intent] {
        retained.revalidate()?;
    }
    // A visible directory can follow an uncertain rename. Acknowledge only
    // after synchronizing its ancestry; confirming never opens either database.
    published.durable_bootstrap()?;
    Ok(root.path().to_owned())
}

#[cfg(test)]
pub(crate) fn prepare_owned_gateway_fixture(
    path: &std::path::Path,
    manifest: serde_json::Value,
) -> anyhow::Result<()> {
    let manifest: SetupManifestV2 = serde_json::from_value(manifest)?;
    storage::prepare(manifest, path)?;
    Ok(())
}

/// Open a newly prepared test installation with its retained, validated inputs.
#[cfg(test)]
pub(crate) fn open_owned_gateway_fixture(path: &Path) -> Result<crate::api::GatewayState> {
    let (bundle, credentials, material, redactor) = open_owned_fixture_bundle(path)?;
    let tokens = material
        .tenants
        .into_iter()
        .map(|tenant| (tenant.tenant_id, tenant.runner, tenant.viewer))
        .collect();
    crate::api::GatewayState::for_owned_human_sources(
        bundle,
        credentials,
        tokens,
        crate::policy::Policy::default(),
        None,
        redactor,
    )
}

/// Open the same prepared test installation as the offline maintenance
/// union, with the digests of its technical credentials that a new broker
/// bearer must not collide with. The gateway must not be open meanwhile.
#[cfg(test)]
pub(crate) fn open_owned_maintenance_fixture(
    path: &Path,
) -> Result<(HumanOwnedStartupBundle, Vec<[u8; 32]>)> {
    use sha2::{Digest, Sha256};
    let (bundle, _credentials, material, _redactor) = open_owned_fixture_bundle(path)?;
    let digests = material
        .tenants
        .iter()
        .flat_map(|tenant| [tenant.runner.as_bytes(), tenant.viewer.as_bytes()])
        .map(|token| Sha256::digest(token).into())
        .collect();
    Ok((bundle, digests))
}

#[cfg(test)]
fn open_owned_fixture_bundle(
    path: &Path,
) -> Result<(
    HumanOwnedStartupBundle,
    PrivateFile,
    SecretMaterial,
    Redactor,
)> {
    let root = Directory::open_existing(path)?;
    let preparation: Preparation = serde_json::from_slice(
        root.read_private_file("preparation.json", MAX_RECOVERY)?
            .bytes(),
    )?;
    let material: SecretMaterial = serde_json::from_slice(
        root.read_private_file("secret-material.json", MAX_RECOVERY)?
            .bytes(),
    )?;
    confirm_published(&root, &preparation, &material)?;
    let directory = existing_child(&root, "closure")?;
    let manifest = directory.read_private_file("manifest.json", MAX_HUMAN_MANIFEST_BYTES as u64)?;
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
    let inputs = Inputs::load(&root, &preparation, &material)?;
    let credentials = root.read_private_file("technical-credentials.json", MAX_RECOVERY)?;
    let configuration = HumanSourcesConfigurationV1::new(
        closure.sources.clone(),
        inputs.configuration(&preparation, &credentials)?,
        inputs.files(&credentials),
    )?;
    let request = HumanOwnedStartupRequest {
        manifest,
        configuration,
        sources: inputs.options(&preparation, &closure.sources)?,
    };
    let bundle = HumanOwnedStartupBundle::open_native_sqlite(request)?.with_gateway_oidc(
        inputs
            .public
            .oidc()
            .context("test provider missing")?
            .clone(),
    )?;
    Ok((bundle, credentials, material, inputs.redactor))
}
