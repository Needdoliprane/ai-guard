//! Test-only native owned installation. Every tenant is a fresh Store15 created
//! by `Store::create_fresh_owned_tenant`; the optional authentication ledger is
//! a fresh Auth5 source. The nominative account, its local credentials and its
//! memberships are written through the scoped identity entry under a real write
//! epoch of the actual owner. No conversion, adoption or historical format is
//! used, and nothing here is reachable from a product build.
//!
//! Identity changes carry the declared installer of this installation
//! (`TrustedControl` `Installer`), the only control actor a native Store admits.
//! One current product requirement is confined to this file so that its
//! removal stays mechanical: `GatewayState::for_owned_human_sources` still
//! requires the runner/viewer technical envelope (written here with the
//! production preparer); it leaves with the human-read capacities (R19, R20).
use super::startup::{
    HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
    observe_human_storage_binding,
};
use super::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
    HumanConfigurationFileV1, HumanOidcConfigurationV1, HumanSourceDescriptorV1, HumanSourceKindV1,
    HumanSourcesConfigurationV1, HumanSourcesWriteEpoch, HumanStorageProfileV1, OwnedSourceToken,
};
use crate::{
    api::{
        EnvelopeExpectationsV1, TechnicalCredentialInput, TechnicalCredentialRoleV1,
        prepare_envelope_configuration,
    },
    audit::{
        AuditCapacityPolicyV1, HumanSourceAccess, Store, WorkloadAuditPolicyV1,
        authentication::{
            ApprovedAuthenticationClientV1, AuthenticationAudit, AuthenticationAuditPolicyV1,
            AuthenticationCapacityPlanV1, AuthenticationCapacityV1, AuthenticationTenantCapacityV1,
        },
    },
    control_fs::{Directory, PrivateFile},
    identity::{
        HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, IdentityMutationV1, IdentityReceiptV1,
        LocalCredentialV1, MembershipV1, PrincipalRefV1, TrustedControlComponentV1,
    },
    model::{Event, StoredEvent},
    redaction::Redactor,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, os::unix::fs::PermissionsExt};
use uuid::Uuid;

pub(crate) const TENANTS: [&str; 2] = ["A", "B"];
pub(crate) const MAX_EVENTS: u64 = 10_000;

/// A fresh native installation for tenants A and B and one local person.
pub(crate) struct NativeFixture {
    _temporary: tempfile::TempDir,
    closure: HumanAuthorityClosureV1,
    manifest: PrivateFile,
    files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    policy: AuthenticationAuditPolicyV1,
    capacity: AuthenticationCapacityPlanV1,
    account: PrincipalRefV1,
    max_events: u64,
}

/// One opened owned union with direct access to its native Stores.
pub(crate) struct NativeOpened(pub(crate) HumanOwnedStartupBundle);

impl NativeOpened {
    pub(crate) fn owner(&self) -> &super::OwnedHumanSources {
        &self.0.owner
    }

    pub(crate) fn source_id(&self, tenant: &str) -> Uuid {
        self.0
            .owner
            .closure()
            .sources
            .iter()
            .find(|source| source.tenant_id.as_deref() == Some(tenant))
            .expect("fixture tenant source")
            .source_id
    }

    pub(crate) fn store(&self, tenant: &str) -> &Store {
        self.0
            .stores
            .get(&self.source_id(tenant))
            .expect("fixture tenant Store")
    }

    /// Run `work` under the actual owner's write epoch and this tenant's
    /// retained source token.
    pub(crate) fn write<T>(
        &self,
        tenant: &str,
        work: impl FnOnce(&Store, &HumanSourcesWriteEpoch, &OwnedSourceToken) -> T,
    ) -> T {
        let source = self.owner().source_token(self.source_id(tenant)).unwrap();
        let epoch = self.owner().try_write_epoch().unwrap();
        work(self.store(tenant), &epoch, &source)
    }

    /// Run `work` with a scoped read access to this tenant's Store.
    pub(crate) fn read<T>(
        &self,
        tenant: &str,
        work: impl FnOnce(&Store, &HumanSourceAccess<'_>) -> T,
    ) -> T {
        let source = self.owner().source_token(self.source_id(tenant)).unwrap();
        let epoch = self.owner().try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        work(self.store(tenant), &access)
    }

    /// Commit one installer identity change through the scoped identity entry.
    pub(crate) fn mutate_identity(
        &self,
        tenant: &str,
        change: IdentityChangeV1,
    ) -> IdentityReceiptV1 {
        self.write(tenant, |store, epoch, source| {
            store
                .mutate_identity_scoped(
                    epoch,
                    source,
                    &installer_change(self.owner().closure().installation_id, change),
                )
                .unwrap()
        })
    }

    /// Append ordinary fixture events through the test-only fixture seeder.
    /// This is fixture setup, never evidence of native event ingestion (R7).
    pub(crate) fn seed_events(&self, tenant: &str, events: Vec<Event>) -> Vec<StoredEvent> {
        self.write(tenant, |store, epoch, source| {
            store
                .seed_fixture_events_scoped(epoch, source, events)
                .unwrap()
        })
    }
}

fn technical_token(tenant: &str, role: &str) -> String {
    format!("synthetic-{tenant}-{role}-credential-long-enough")
}

fn redactor() -> Redactor {
    Redactor::new(
        TENANTS
            .into_iter()
            .flat_map(|tenant| ["runner", "viewer"].map(|role| technical_token(tenant, role)))
            .collect(),
    )
}

fn child(parent: &Directory, name: &str) -> Directory {
    parent
        .persistent_child(name, true)
        .expect("private fixture directory")
        .expect("new private fixture directory")
}

/// The declared installer of the installation that created the Stores; no
/// bearer is presented and no role assignment is attached to the account.
fn installer_change(installation: Uuid, change: IdentityChangeV1) -> IdentityMutationV1 {
    IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor: PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::Installer),
        change,
    }
}

impl NativeFixture {
    /// Tenants A and B, a fresh Auth5 ledger and the OIDC configuration files.
    pub(crate) fn new_owned() -> Self {
        Self::create(true, MAX_EVENTS)
    }

    /// Tenants A and B without any authentication ledger or OIDC selection.
    pub(crate) fn new_owned_local() -> Self {
        Self::create(false, MAX_EVENTS)
    }

    /// The same local installation with another audit event bound per
    /// tenant, so that a test can reach a tenant's absolute capacity.
    pub(crate) fn new_owned_local_with_max_events(max_events: u64) -> Self {
        Self::create(false, max_events)
    }

    /// The descriptor of a tenant source of the closure, without opening it.
    pub(crate) fn source(&self, tenant: &str) -> &HumanSourceDescriptorV1 {
        self.closure
            .sources
            .iter()
            .find(|source| source.tenant_id.as_deref() == Some(tenant))
            .expect("fixture tenant source")
    }

    /// The local bearer of the fixture person for this tenant's credential.
    pub(crate) fn bearer(tenant: &str) -> String {
        format!(
            "aigh1_{}",
            if tenant == "A" { "11" } else { "22" }.repeat(32)
        )
    }

    pub(crate) fn bearer_digest(tenant: &str) -> [u8; 32] {
        Sha256::digest(Self::bearer(tenant).as_bytes()).into()
    }

    pub(crate) fn principal(&self) -> &PrincipalRefV1 {
        &self.account
    }

    fn create(oidc: bool, max_events: u64) -> Self {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let installation = Uuid::new_v4();
        let closure_id = Uuid::new_v4();
        let account = PrincipalRefV1::HumanLocal {
            installation_id: installation.to_string(),
            account_id: Uuid::new_v4().to_string(),
        };
        let mut sources: Vec<HumanSourceDescriptorV1> = TENANTS
            .into_iter()
            .map(|tenant| {
                let parent = child(&root, &format!("tenant-{tenant}"));
                let capacity = AuditCapacityPolicyV1::resolved(max_events);
                Store::create_fresh_owned_tenant(
                    &parent.path().join("tenant.sqlite"),
                    tenant,
                    installation,
                    redactor(),
                    max_events,
                    capacity,
                )
                .unwrap()
            })
            .collect();
        let policy = AuthenticationAuditPolicyV1 {
            max_records: 128,
            max_serialized_bytes: 3_000_000,
            approved_clients: vec![ApprovedAuthenticationClientV1 {
                issuer: "https://identity.example.test/realm".into(),
                client_id: "synthetic-public-client".into(),
            }],
        };
        let capacity = AuthenticationCapacityPlanV1 {
            version: 1,
            unscoped: AuthenticationCapacityV1 {
                max_records: 24,
                max_serialized_bytes: 500_000,
            },
            tenants: TENANTS
                .into_iter()
                .map(|tenant| AuthenticationTenantCapacityV1 {
                    tenant_id: tenant.into(),
                    capacity: AuthenticationCapacityV1 {
                        max_records: 32,
                        max_serialized_bytes: 1_000_000,
                    },
                })
                .collect(),
        };
        if oidc {
            let parent = child(&root, "authentication");
            let fresh = AuthenticationAudit::create_fresh_owned_source(
                &parent.path().join("authentication.sqlite"),
                installation,
                policy.clone(),
                capacity.clone(),
                redactor(),
            )
            .unwrap();
            sources.push(fresh.descriptor().clone());
        }
        sources.sort_by_key(|source| source.source_id);
        let configuration = child(&root, "configuration");
        let public_config_digest = "ab".repeat(32);
        let inputs: Vec<_> = TENANTS
            .into_iter()
            .flat_map(|tenant| {
                [
                    (TechnicalCredentialRoleV1::Runner, "runner"),
                    (TechnicalCredentialRoleV1::Viewer, "viewer"),
                ]
                .map(|(role, name)| (tenant, role, technical_token(tenant, name)))
            })
            .collect();
        let inputs: Vec<_> = inputs
            .iter()
            .map(|(tenant, role, token)| TechnicalCredentialInput {
                tenant_id: tenant,
                role: *role,
                credential_id: Uuid::new_v4(),
                generation: 1,
                token,
            })
            .collect();
        let expectations = EnvelopeExpectationsV1::from_configured_inputs(
            installation,
            closure_id,
            1,
            public_config_digest.clone(),
            &TENANTS.map(String::from),
            &inputs,
        )
        .unwrap();
        let envelope = prepare_envelope_configuration(&expectations, &inputs).unwrap();
        let mut files = vec![
            (
                HumanConfigurationFileKindV1::ControlConfiguration,
                configuration
                    .persistent_create("control.json", b"private synthetic resolved configuration")
                    .unwrap(),
            ),
            (
                HumanConfigurationFileKindV1::TechnicalCredentials,
                configuration
                    .persistent_create("technical-credentials.json", &envelope)
                    .unwrap(),
            ),
        ];
        if oidc {
            files.push((
                HumanConfigurationFileKindV1::OidcConfiguration,
                configuration
                    .persistent_create("oidc.json", b"private synthetic OIDC configuration")
                    .unwrap(),
            ));
            files.push((
                HumanConfigurationFileKindV1::OidcTrustBundle,
                configuration
                    .persistent_create("trust.pem", b"private synthetic trust configuration")
                    .unwrap(),
            ));
        }
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: installation,
            closure_id,
            closure_revision: 1,
            closure_digest: String::new(),
            sources,
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest,
                oidc: oidc.then(|| HumanOidcConfigurationV1 {
                    public_config_digest: "cd".repeat(32),
                    mapping_revision: 1,
                }),
                files: files
                    .iter()
                    .map(|(kind, file)| HumanConfigurationFileV1 {
                        kind: *kind,
                        storage_binding: observe_human_storage_binding(file.path()).unwrap(),
                    })
                    .collect(),
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest().unwrap();
        let manifest = configuration
            .persistent_create("manifest.json", &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        let fixture = Self {
            _temporary: temporary,
            closure,
            manifest,
            files,
            policy,
            capacity,
            account,
            max_events,
        };
        let opened = fixture.open();
        for tenant in TENANTS {
            fixture.seed_person(&opened, tenant);
        }
        drop(opened);
        fixture
    }

    /// The same account, an active local credential and a metadata/content
    /// membership in this tenant, each committed by the scoped identity entry.
    fn seed_person(&self, opened: &NativeOpened, tenant: &str) {
        let account = HumanAccountV1 {
            version: 1,
            principal: self.account.clone(),
            display_name: "Synthetic local person".into(),
            revision: 1,
            active: true,
        };
        let credential = LocalCredentialV1 {
            version: 1,
            credential_id: Uuid::new_v4().to_string(),
            principal: self.account.clone(),
            sha256_digest: hex::encode(Self::bearer_digest(tenant)),
            revision: 1,
            active: true,
            expires_at: None,
        };
        let membership = MembershipV1 {
            version: 1,
            membership_id: Uuid::new_v4().to_string(),
            principal: self.account.clone(),
            tenant_id: tenant.into(),
            organization_scope: "synthetic-org".into(),
            revision: 1,
            active: true,
            capabilities: BTreeSet::from([
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadContent,
            ]),
        };
        for change in [
            IdentityChangeV1::Account {
                expected_revision: 0,
                account,
            },
            IdentityChangeV1::Credential {
                expected_revision: 0,
                binding: credential,
            },
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership,
            },
        ] {
            opened.mutate_identity(tenant, change);
        }
    }

    /// Commit one installer identity change in this tenant, then release the
    /// owner. See [`NativeOpened::mutate_identity`].
    pub(crate) fn mutate_identity(
        &self,
        tenant: &str,
        change: IdentityChangeV1,
    ) -> IdentityReceiptV1 {
        self.open().mutate_identity(tenant, change)
    }

    /// Seed ordinary fixture events in this tenant, then release the owner.
    /// See [`NativeOpened::seed_events`].
    pub(crate) fn seed_events(&self, tenant: &str, events: Vec<Event>) -> Vec<StoredEvent> {
        self.open().seed_events(tenant, events)
    }

    /// The current local credential of the fixture person in this tenant.
    pub(crate) fn local_credential(&self, tenant: &str) -> LocalCredentialV1 {
        self.open().read(tenant, |store, access| {
            store
                .local_credential_binding_scoped(access, &Self::bearer_digest(tenant))
                .unwrap()
                .expect("fixture credential")
        })
    }

    /// Open the native owned union through the production native opener.
    pub(crate) fn open(&self) -> NativeOpened {
        let (request, _, _) = self.owned_request();
        NativeOpened(HumanOwnedStartupBundle::open_native_sqlite(request).unwrap())
    }

    pub(crate) fn owned_startup(
        &self,
    ) -> (
        HumanOwnedStartupBundle,
        PrivateFile,
        Vec<(String, String, String)>,
    ) {
        let (request, credentials, tokens) = self.owned_request();
        (
            HumanOwnedStartupBundle::open_native_sqlite(request).unwrap(),
            credentials,
            tokens,
        )
    }

    pub(crate) fn owned_request(
        &self,
    ) -> (
        HumanOwnedStartupRequest,
        PrivateFile,
        Vec<(String, String, String)>,
    ) {
        let sources = self
            .closure
            .sources
            .iter()
            .map(|source| {
                let options = match source.kind {
                    HumanSourceKindV1::TenantStore => {
                        let capacity = AuditCapacityPolicyV1::resolved(self.max_events);
                        HumanOwnedSourceOptions::TenantStore {
                            redactor: redactor(),
                            max_events: self.max_events,
                            workload: WorkloadAuditPolicyV1::resolved(self.max_events, &capacity),
                            capacity,
                            retention: Default::default(),
                        }
                    }
                    HumanSourceKindV1::AuthenticationLedger => {
                        HumanOwnedSourceOptions::AuthenticationLedger {
                            redactor: redactor(),
                            policy: self.policy.clone(),
                            capacity_plan: self.capacity.clone(),
                        }
                    }
                };
                (source.source_id, options)
            })
            .collect();
        let request = HumanOwnedStartupRequest {
            manifest: self.manifest.clone(),
            configuration: HumanSourcesConfigurationV1::new(
                self.closure.sources.clone(),
                self.closure.configuration.clone(),
                self.files.clone(),
            )
            .unwrap(),
            sources,
        };
        let credentials = self
            .files
            .iter()
            .find(|(kind, _)| *kind == HumanConfigurationFileKindV1::TechnicalCredentials)
            .unwrap()
            .1
            .clone();
        let tokens = TENANTS
            .into_iter()
            .map(|tenant| {
                (
                    tenant.to_owned(),
                    technical_token(tenant, "runner"),
                    technical_token(tenant, "viewer"),
                )
            })
            .collect();
        (request, credentials, tokens)
    }
}
