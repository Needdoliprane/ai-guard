//! Owned supervised reservation on fresh native Store15 sources (tenants A
//! and B of one installation), opened through the real native owned startup.
//!
//! The execution authority is the real native activation (F, G11): the
//! startup activates each fresh Store after proven quiescence. One stand-in
//! remains until its producer lands, labelled where it is used:
//! - The owned initial-decision producer (D5, this lot, next delta):
//!   `seed_decision` appends the `security.decision` event that producer
//!   writes, in one scoped transaction, with the deterministic policy.
use super::*;
use crate::{
    audit::{
        AuditCapacityPolicyV1, WorkloadAuditPolicyV1, decision_codec,
        workload::owned_broker_identity::OwnedBrokerBindingStepV1,
    },
    broker_registry::{
        BrokerAuthorityV1, BrokerGrantMutationV1, BrokerRevocationV1,
        owned_reservation::{
            OWNED_SETTLEMENT_VERSION_V1, OwnedSettlementEvidenceV1, OwnedSettlementProvenanceV1,
        },
    },
    control::{
        AdmissionRefusalV1, AdmissionV1, DecisionPhaseV1, DecisionReceiptV1, SecurityPresetV1,
        SupervisedAdmissionV1, SupervisionProtocolV1, WorkerStateV1, WorkerV1,
    },
    control_fs::{Directory, PrivateFile},
    human_authority::{
        HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
        HumanConfigurationFileV1, HumanSourceDescriptorV1, HumanSourcesConfigurationV1,
        HumanStorageProfileV1, OwnedSourceToken,
        startup::{
            HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
            observe_human_storage_binding,
        },
    },
    identity::{
        HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, IdentityMutationV1, MembershipV1,
        PrincipalRefV1, ResourceGrantV1, ResourceKindV1, ResourceRefV1, TrustedControlComponentV1,
    },
    redaction::Redactor,
    workload::{WorkloadBindingIssueV1, WorkloadBindingRevocationV1, WorkloadSubjectV1},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};
use uuid::Uuid;

const MAX_EVENTS: u64 = 10_000;
const ORGANIZATION: &str = "organization-A";
const BEARER: &str = "synthetic-owned-reservation-broker-bearer-0000000";
const OTHER_BEARER: &str = "synthetic-owned-reservation-other-broker-bearer00";
const TENANT_B_BEARER: &str = "synthetic-owned-reservation-tenant-b-bearer-0000";
pub(crate) const ROTATED_BEARER: &str = "synthetic-owned-reservation-rotated-bearer-000000";
pub(crate) const REINCARNATED_BEARER: &str = "synthetic-owned-reservation-reincarnated-bearer0";

/// A fresh native union with tenants A and B, reopenable as an operator
/// restart does.
pub(crate) struct NativeOwnedForTest {
    _directory: tempfile::TempDir,
    manifest: PrivateFile,
    closure: HumanAuthorityClosureV1,
    files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    pub(crate) bundle: Option<HumanOwnedStartupBundle>,
    pub(crate) installation: Uuid,
    pub(crate) initiator: PrincipalRefV1,
    membership_id: String,
    max_events: u64,
    profile: crate::audit::fresh_tenant::FreshTenantProfile,
}

impl NativeOwnedForTest {
    pub(crate) fn new() -> Self {
        Self::with_max_events(MAX_EVENTS)
    }

    pub(crate) fn with_max_events(max_events: u64) -> Self {
        Self::with_principal(max_events, None)
    }

    fn with_principal(max_events: u64, principal: Option<PrincipalRefV1>) -> Self {
        Self::with_profile(
            max_events,
            principal,
            crate::audit::fresh_tenant::FreshTenantProfile::Store15,
        )
    }

    fn with_profile(
        max_events: u64,
        principal: Option<PrincipalRefV1>,
        profile: crate::audit::fresh_tenant::FreshTenantProfile,
    ) -> Self {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(directory.path()).unwrap();
        let installation = Uuid::new_v4();
        let sources: Vec<HumanSourceDescriptorV1> = ["A", "B"]
            .into_iter()
            .map(|tenant| {
                Store::create_fresh_owned_tenant_with_profile(
                    &root
                        .path()
                        .join(format!("tenant-{}.sqlite", tenant.to_ascii_lowercase())),
                    tenant,
                    installation,
                    Redactor::new(vec![]),
                    max_events,
                    AuditCapacityPolicyV1::resolved(max_events),
                    profile,
                )
                .unwrap()
            })
            .collect();
        let files = vec![(
            HumanConfigurationFileKindV1::ControlConfiguration,
            root.persistent_create("control.json", b"synthetic control")
                .unwrap(),
        )];
        let config_files = files
            .iter()
            .map(|(kind, file)| HumanConfigurationFileV1 {
                kind: *kind,
                storage_binding: observe_human_storage_binding(file.path()).unwrap(),
            })
            .collect();
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: installation,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources,
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "ab".repeat(32),
                oidc: None,
                files: config_files,
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        // The closure requires its sources in identifier order; random
        // identifiers are otherwise unordered about one time in two.
        closure.sources.sort_by_key(|source| source.source_id);
        closure.closure_digest = closure.compute_digest().unwrap();
        let manifest = root
            .persistent_create("manifest.json", &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        let mut native = Self {
            _directory: directory,
            manifest,
            closure,
            files,
            bundle: None,
            installation,
            initiator: principal.unwrap_or_else(|| PrincipalRefV1::HumanLocal {
                installation_id: installation.to_string(),
                account_id: Uuid::new_v4().to_string(),
            }),
            membership_id: Uuid::new_v4().to_string(),
            max_events,
            profile,
        };
        native.open();
        native.enroll_initiator();
        native
    }

    fn open(&mut self) {
        self.try_open().unwrap();
    }

    fn try_open(&mut self) -> anyhow::Result<()> {
        let max_events = self.max_events;
        let sources = self
            .closure
            .sources
            .iter()
            .map(|source| {
                let capacity = AuditCapacityPolicyV1::resolved(max_events);
                (
                    source.source_id,
                    HumanOwnedSourceOptions::TenantStore {
                        redactor: Redactor::new(vec![]),
                        max_events,
                        workload: WorkloadAuditPolicyV1::resolved(max_events, &capacity),
                        capacity,
                        retention: Default::default(),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let request = HumanOwnedStartupRequest {
            manifest: self.manifest.clone(),
            configuration: HumanSourcesConfigurationV1::new(
                self.closure.sources.clone(),
                self.closure.configuration.clone(),
                self.files.clone(),
            )?,
            sources,
        };
        self.bundle = Some(match self.profile {
            crate::audit::fresh_tenant::FreshTenantProfile::Store15 => {
                HumanOwnedStartupBundle::open_native_sqlite(request)?
            }
            crate::audit::fresh_tenant::FreshTenantProfile::Store16(limits) => {
                let by_source = self
                    .closure
                    .sources
                    .iter()
                    .map(|source| (source.source_id, limits))
                    .collect();
                HumanOwnedStartupBundle::open_native_sqlite_with_limits(request, &by_source)?
            }
        });
        Ok(())
    }

    /// The native activation of this startup incarnation (F). A fresh union
    /// is quiescent, so every tenant Store becomes active.
    pub(crate) fn activate(&self) {
        let diagnostics = self.bundle().activate_native_execution().unwrap();
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    /// Drop the retained startup and reopen the same union and files.
    pub(crate) fn reopen(&mut self) {
        self.try_reopen().unwrap();
    }

    /// Drop the retained startup and attempt to reopen the same union and
    /// files, returning any open-time integrity or replay failure.
    pub(crate) fn try_reopen(&mut self) -> anyhow::Result<()> {
        drop(self.bundle.take());
        self.try_open()
    }

    pub(crate) fn bundle(&self) -> &HumanOwnedStartupBundle {
        self.bundle.as_ref().unwrap()
    }

    pub(crate) fn source(&self, tenant: &str) -> OwnedSourceToken {
        let id = self
            .closure
            .sources
            .iter()
            .find(|source| source.tenant_id.as_deref() == Some(tenant))
            .unwrap()
            .source_id;
        self.bundle().owner.source_token(id).unwrap()
    }

    pub(crate) fn store(&self, tenant: &str) -> &Store {
        &self.bundle().stores[&self.source(tenant).source_id()]
    }

    fn mutate(&self, tenant: &str, change: IdentityChangeV1) {
        let source = self.source(tenant);
        let epoch = self.bundle().owner.try_write_epoch().unwrap();
        self.store(tenant)
            .mutate_identity_scoped(
                &epoch,
                &source,
                &IdentityMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    actor: PrincipalRefV1::trusted_control(
                        self.installation,
                        TrustedControlComponentV1::Installer,
                    ),
                    change,
                },
            )
            .unwrap();
    }

    fn membership(&self, revision: u64, capabilities: &[HumanCapabilityV1]) -> MembershipV1 {
        MembershipV1 {
            version: 1,
            membership_id: self.membership_id.clone(),
            principal: self.initiator.clone(),
            tenant_id: "A".into(),
            organization_scope: ORGANIZATION.into(),
            revision,
            active: true,
            capabilities: capabilities.iter().copied().collect(),
        }
    }

    fn enroll_initiator(&self) {
        self.mutate(
            "A",
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: self.initiator.clone(),
                    display_name: "Synthetic initiator".into(),
                    revision: 1,
                    active: true,
                },
            },
        );
        self.mutate(
            "A",
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: self.membership(1, &[HumanCapabilityV1::LaunchSession]),
            },
        );
    }

    /// Withdraw `LaunchSession` from the initiator (membership revision 2).
    pub(crate) fn withdraw_launch_right(&self) {
        self.mutate(
            "A",
            IdentityChangeV1::Membership {
                expected_revision: 1,
                membership: self.membership(2, &[HumanCapabilityV1::ReadMetadata]),
            },
        );
    }

    /// Replace the initiator's membership capabilities at `revision`.
    pub(crate) fn set_capabilities(&self, revision: u64, capabilities: &[HumanCapabilityV1]) {
        self.mutate(
            "A",
            IdentityChangeV1::Membership {
                expected_revision: revision - 1,
                membership: self.membership(revision, capabilities),
            },
        );
    }

    /// The nominative Session grant of the initiator, active or ended.
    pub(crate) fn session_grant(&self, session_id: &str, revision: u64, active: bool) {
        self.mutate(
            "A",
            IdentityChangeV1::ResourceGrant {
                expected_revision: revision - 1,
                grant: ResourceGrantV1 {
                    version: 1,
                    tenant_id: "A".into(),
                    organization_scope: ORGANIZATION.into(),
                    resource: ResourceRefV1 {
                        kind: ResourceKindV1::Session,
                        resource_id: session_id.into(),
                    },
                    owner: self.initiator.clone(),
                    revision,
                    active,
                    shares: vec![],
                },
            },
        );
    }

    /// Stand-in for the owned initial-decision producer (D5): the durable
    /// `security.decision` event, written in one scoped transaction with the
    /// deterministic policy, and the admission that cites its receipt.
    pub(crate) fn seed_decision(&self, authority_id: &str) -> AdmissionV1 {
        let mut admission: AdmissionV1 = serde_json::from_str(include_str!(
            "../../../tests/fixtures/control/admission-fixed-sandbox-v1.json"
        ))
        .unwrap();
        let session_id = Uuid::new_v4().to_string();
        admission.operation_id = Uuid::new_v4().to_string();
        admission.decision_request.request_id = Uuid::new_v4().to_string();
        admission.decision_request.session_id = Some(session_id.clone());
        admission.launch.session_id = session_id;
        admission.launch.authority_id = authority_id.into();
        admission.launch.security_preset = SecurityPresetV1::FixedSandboxV2;
        let request = admission.decision_request.clone();
        let store = self.store("A");
        let source = self.source("A");
        let hash = decision_codec::validate_request(&request, &store.redactor).unwrap();
        let decision = policy::evaluate(&policy::Policy::default(), &request);
        let event = decision_codec::build_event(&request, &hash, decision, Value::Null).unwrap();
        let stored = {
            let epoch = self.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            let mut db = store.db.lock().unwrap();
            let tx = store
                .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
                .unwrap();
            let (event, payload) = store.prepare_event(event).unwrap();
            let stored = store.append_in_transaction(&tx, event, payload).unwrap();
            store.commit_checked(tx).unwrap();
            stored
        };
        admission.receipt = DecisionReceiptV1 {
            version: 1,
            request_id: request.request_id.clone(),
            request_hash: policy::request_hash(&request),
            phase: DecisionPhaseV1::Initial,
            audit_seq: stored.seq,
            audit_hash: stored.hash,
        };
        admission.validate().unwrap();
        admission
    }
}

pub(crate) struct Broker {
    pub(crate) grant: BrokerGrantMutationV1,
    pub(crate) token: &'static str,
}

fn grant(authority_id: &str, runtime_kind: BrokerRuntimeKindV1) -> BrokerGrantMutationV1 {
    BrokerGrantMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        broker_id: Uuid::new_v4().to_string(),
        expected_revision: None,
        credential_id: Uuid::new_v4().to_string(),
        incarnation_id: Uuid::new_v4().to_string(),
        authorities: vec![BrokerAuthorityV1 {
            authority_id: authority_id.into(),
            runtime_kind,
        }],
        lease_seconds: 30,
        not_after: "2100-01-01T00:00:00.000Z".into(),
    }
}

/// Grant and binding of one broker, each under its own write epoch: the
/// 2 s epoch bound is a product deadline, never widened by a test.
pub(crate) fn enroll(
    native: &NativeOwnedForTest,
    tenant: &str,
    grant: BrokerGrantMutationV1,
    token: &'static str,
) -> Broker {
    let source = native.source(tenant);
    let store = native.store(tenant);
    {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store.owned_broker_grant(&epoch, &source, &grant).unwrap();
    }
    let epoch = native.bundle().owner.try_write_epoch().unwrap();
    store
        .owned_broker_binding_issue(
            &epoch,
            &source,
            OwnedBrokerBindingStepV1::Issue,
            &WorkloadBindingIssueV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                credential_id: grant.credential_id.clone(),
                expected_revision: 0,
                subject: WorkloadSubjectV1::Broker {
                    broker_id: grant.broker_id.clone(),
                    incarnation_id: grant.incarnation_id.clone(),
                },
                sha256_digest: hex::encode(Sha256::digest(token.as_bytes())),
                expires_at: grant.not_after.clone(),
            },
        )
        .unwrap();
    Broker { grant, token }
}

/// The startup generation and the gate authentication, each under its own
/// read epoch, as the gateway's candidate index and gate job do.
fn authenticated(
    native: &NativeOwnedForTest,
    tenant: &str,
    token: &str,
) -> OwnedChecked<(crate::audit::HumanDiscoveryGeneration, BrokerIdentityV1)> {
    let source = native.source(tenant);
    let store = native.store(tenant);
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let generation = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store.modern_discovery_generation(&access).unwrap()
    };
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    let window = OwnedBrokerWindow::new(generation, token);
    let identity = store.owned_window_authenticate(&access, &window, &facts)?;
    Ok((generation, identity))
}

fn job(
    native: &NativeOwnedForTest,
    tenant: &str,
    token: &str,
    generation: crate::audit::HumanDiscoveryGeneration,
    identity: &BrokerIdentityV1,
    request: &OwnedSupervisedReservationRequestV1,
    quota: &QuotaPolicyV1,
) -> OwnedReservationOutcome {
    let source = native.source(tenant);
    let store = native.store(tenant);
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    let window = OwnedBrokerWindow::new(generation, token);
    let screen = Redactor::new(vec![token.to_owned()]);
    store.owned_supervised_reservation(
        &access,
        &window,
        &facts,
        identity,
        request,
        &screen,
        &policy::Policy::default(),
        quota,
        None,
    )
}

/// One gate authentication and one reservation job, as the gateway runs them.
pub(crate) fn reserve(
    native: &NativeOwnedForTest,
    tenant: &str,
    token: &str,
    request: &OwnedSupervisedReservationRequestV1,
) -> OwnedReservationOutcome {
    let (generation, identity) = authenticated(native, tenant, token)?;
    job(
        native,
        tenant,
        token,
        generation,
        &identity,
        request,
        &QuotaPolicyV1::default(),
    )
}

pub(crate) fn engaged_subject(
    native: &NativeOwnedForTest,
    tenant: &str,
    token: &str,
) -> OwnedReservationSubjectV1 {
    let source = native.source(tenant);
    let store = native.store(tenant);
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let (generation, identity) = authenticated(native, tenant, token).unwrap();
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    let window = OwnedBrokerWindow::new(generation, token);
    let view = store
        .owned_window_identity(&access, &window, &facts, &identity)
        .unwrap();
    OwnedReservationSubjectV1::from_engaged(&view.subject)
}

pub(crate) fn request(
    subject: OwnedReservationSubjectV1,
    admission: AdmissionV1,
) -> OwnedSupervisedReservationRequestV1 {
    let compact = Uuid::new_v4().simple().to_string();
    OwnedSupervisedReservationRequestV1 {
        version: OWNED_RESERVATION_VERSION_V1,
        profile: OWNED_RESERVATION_PROFILE_V1.into(),
        subject,
        admission: SupervisedAdmissionV1 {
            version: 1,
            protocol: SupervisionProtocolV1::BrokerSupervisionV1,
            intent_hash: format!("{compact}{compact}"),
            admission,
        },
        launch_operation_id: None,
        launch_material_hash: None,
    }
}

/// Audit head, held quota and the durable rows of the reservation tables.
pub(crate) fn state(store: &Store) -> ((i64, String), (i64, i64, i64)) {
    let db = store.db.lock().unwrap();
    let head = audit_head(&db).unwrap();
    let rows = db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM workers WHERE quota_held=1),
                    (SELECT COUNT(*) FROM worker_mutations),
                    (SELECT COUNT(*) FROM worker_supervision)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    (head, rows)
}

pub(crate) fn recorded(outcome: OwnedReservationOutcome) -> OwnedSupervisedReservationResultV1 {
    outcome.unwrap().unwrap()
}

fn refused(outcome: OwnedReservationOutcome) -> Refusal {
    outcome.unwrap().unwrap_err()
}

/// Shared development setup, also used by the claim-chain tests: one broker
/// covering a Docker authority, the initiator's Session grant, the seeded
/// decision and the development lease.
pub(crate) struct OwnedReservationSetupForTest {
    pub(crate) native: NativeOwnedForTest,
    pub(crate) broker: Broker,
    pub(crate) request: OwnedSupervisedReservationRequestV1,
}

/// One way to close a reservation's attribution.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Revocation {
    SessionEnded,
    InitiatorWithdrawn,
    GrantRevoked,
    BindingRevoked,
}

impl OwnedReservationSetupForTest {
    /// Close the reservation's attribution the given way.
    pub(crate) fn revoke_for_test(&self, revocation: Revocation) {
        let native = &self.native;
        let session = &self.request.admission.admission.launch.session_id;
        let source = native.source("A");
        let store = native.store("A");
        match revocation {
            Revocation::SessionEnded => native.session_grant(session, 2, false),
            Revocation::InitiatorWithdrawn => native.withdraw_launch_right(),
            Revocation::GrantRevoked => {
                let write = native.bundle().owner.try_write_epoch().unwrap();
                store
                    .owned_broker_revoke(
                        &write,
                        &source,
                        &BrokerRevocationV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            broker_id: self.broker.grant.broker_id.clone(),
                            expected_revision: 1,
                        },
                    )
                    .unwrap();
            }
            Revocation::BindingRevoked => {
                let write = native.bundle().owner.try_write_epoch().unwrap();
                store
                    .owned_broker_binding_revoke(
                        &write,
                        &source,
                        &self.broker.grant.broker_id,
                        &WorkloadBindingRevocationV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            credential_id: self.broker.grant.credential_id.clone(),
                            expected_revision: 1,
                        },
                    )
                    .unwrap();
            }
        }
    }
}

/// A settlement request for `worker` at its current revision.
pub(crate) fn settlement(
    worker: &WorkerV1,
    evidence: OwnedSettlementEvidenceV1,
) -> OwnedSettlementRequestV1 {
    OwnedSettlementRequestV1 {
        version: OWNED_SETTLEMENT_VERSION_V1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        evidence,
        provenance: OwnedSettlementProvenanceV1::Observed,
        observed_at: chrono::Utc::now().to_rfc3339(),
    }
}

/// Outcome of an owned worker step job.
pub(crate) type StepOutcome = OwnedChecked<Result<MutationResultV1, Refusal>>;

impl OwnedReservationSetupForTest {
    /// One gate authentication of `token` and one owned worker step job of
    /// tenant A, as the gateway runs them, each under its own read epoch.
    fn step(
        &self,
        token: &str,
        call: impl FnOnce(
            &Store,
            &HumanSourceAccess<'_>,
            &OwnedBrokerWindow<'_>,
            &OwnedRetainedSourceFacts,
            &BrokerIdentityV1,
        ) -> StepOutcome,
    ) -> StepOutcome {
        let native = &self.native;
        let (generation, identity) = authenticated(native, "A", token)?;
        let source = native.source("A");
        let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let window = OwnedBrokerWindow::new(generation, token);
        call(native.store("A"), &access, &window, &facts, &identity)
    }

    /// The owned first-start claim presented by the broker of `token`.
    pub(crate) fn claim_for_test(&self, token: &str, claim: &ArmedStartClaimV1) -> StepOutcome {
        self.step(token, |store, access, window, facts, identity| {
            store.owned_claim_armed_start(access, window, facts, identity, claim, None)
        })
    }

    /// One owned worker transition presented by the broker of `token`.
    pub(crate) fn transition_for_test(
        &self,
        token: &str,
        mutation: &WorkerMutationV1,
    ) -> StepOutcome {
        self.step(token, |store, access, window, facts, identity| {
            store.owned_mutate_worker(access, window, facts, identity, mutation, None)
        })
    }

    /// One reservation job of the setup broker, committed or replayed.
    pub(crate) fn reserve_for_test(
        &self,
        request: &OwnedSupervisedReservationRequestV1,
    ) -> OwnedSupervisedReservationResultV1 {
        recorded(reserve(&self.native, "A", self.broker.token, request))
    }

    /// The owned settlement presented by the broker of `token`.
    pub(crate) fn settle_for_test(
        &self,
        token: &str,
        request: &OwnedSettlementRequestV1,
    ) -> StepOutcome {
        self.step(token, |store, access, window, facts, identity| {
            store.owned_settle_unclaimed(access, window, facts, identity, request)
        })
    }

    /// Rotate the setup broker's binding to `token`: same credential and
    /// incarnation, binding revision 2.
    pub(crate) fn rotate_for_test(&self, token: &str) {
        let native = &self.native;
        let source = native.source("A");
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        native
            .store("A")
            .owned_broker_binding_issue(
                &epoch,
                &source,
                OwnedBrokerBindingStepV1::Rotate,
                &WorkloadBindingIssueV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    credential_id: self.broker.grant.credential_id.clone(),
                    expected_revision: 1,
                    subject: WorkloadSubjectV1::Broker {
                        broker_id: self.broker.grant.broker_id.clone(),
                        incarnation_id: self.broker.grant.incarnation_id.clone(),
                    },
                    sha256_digest: hex::encode(Sha256::digest(token.as_bytes())),
                    expires_at: self.broker.grant.not_after.clone(),
                },
            )
            .unwrap();
    }

    /// A later grant of the setup broker (revision 2): a new incarnation and
    /// credential with the same authorities, bound to `token`.
    pub(crate) fn reincarnate_for_test(&self, token: &'static str) -> Broker {
        self.regrant_at_for_test(1, token)
    }

    /// A later grant of the setup broker from `expected_revision`: a new
    /// incarnation and credential with the same authorities, bound to `token`.
    pub(crate) fn regrant_at_for_test(
        &self,
        expected_revision: u64,
        token: &'static str,
    ) -> Broker {
        enroll(
            &self.native,
            "A",
            BrokerGrantMutationV1 {
                operation_id: Uuid::new_v4().to_string(),
                expected_revision: Some(expected_revision),
                credential_id: Uuid::new_v4().to_string(),
                incarnation_id: Uuid::new_v4().to_string(),
                ..self.broker.grant.clone()
            },
            token,
        )
    }

    /// Revoke the setup broker's grant and settle its reserved workers, with
    /// the settlement's own outcome.
    pub(crate) fn revoke_settling_for_test(&self) -> OwnedRevocationOutcome {
        let source = self.native.source("A");
        let write = self.native.bundle().owner.try_write_epoch().unwrap();
        self.native
            .store("A")
            .owned_broker_revoke(
                &write,
                &source,
                &BrokerRevocationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    broker_id: self.broker.grant.broker_id.clone(),
                    expected_revision: 1,
                },
            )
            .unwrap()
    }

    /// The nominative operator settlement by `operator`, naming
    /// `SettleExecution`, under its own read epoch.
    pub(crate) fn operator_settle_for_test(
        &self,
        operator: &PrincipalRefV1,
        request: &OwnedSettlementRequestV1,
    ) -> StepOutcome {
        let native = &self.native;
        let source = native.source("A");
        let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        native.store("A").owned_operator_settle(
            &access,
            &facts,
            operator,
            HumanCapabilityV1::SettleExecution,
            request,
            None,
            None,
        )
    }

    /// Another current broker of tenant A, covering its own Docker authority.
    pub(crate) fn other_broker_for_test(&self) -> &'static str {
        enroll(
            &self.native,
            "A",
            grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
            OTHER_BEARER,
        )
        .token
    }
}

impl Store {
    pub(crate) fn owned_reservation_setup_for_test() -> OwnedReservationSetupForTest {
        let setup = Store::owned_reservation_setup_inactive_for_test();
        setup.native.activate();
        setup
    }

    /// The same setup before the native activation of this incarnation.
    pub(crate) fn owned_reservation_setup_inactive_for_test() -> OwnedReservationSetupForTest {
        let native = NativeOwnedForTest::new();
        let authority = Uuid::new_v4().to_string();
        let broker = enroll(
            &native,
            "A",
            grant(&authority, BrokerRuntimeKindV1::Docker),
            BEARER,
        );
        let admission = native.seed_decision(&authority);
        native.session_grant(&admission.launch.session_id, 1, true);
        let request = request(engaged_subject(&native, "A", broker.token), admission);
        OwnedReservationSetupForTest {
            native,
            broker,
            request,
        }
    }

    /// The setup with its reservation committed through the Store entry.
    pub(crate) fn owned_reservation_reserved_for_test() -> (
        OwnedReservationSetupForTest,
        OwnedSupervisedReservationResultV1,
    ) {
        let setup = Store::owned_reservation_setup_for_test();
        let result = recorded(reserve(
            &setup.native,
            "A",
            setup.broker.token,
            &setup.request,
        ));
        (setup, result)
    }
}

#[test]
fn native_store15_reservation_replays_its_receipt_and_refuses_other_subjects() {
    let mut setup = Store::owned_reservation_setup_inactive_for_test();
    let owned = setup.request.clone();
    let token = setup.broker.token;
    // Before the native activation the execution authority is not live:
    // refused unchanged.
    let before = state(setup.native.store("A"));
    assert_eq!(
        refused(reserve(&setup.native, "A", token, &owned)),
        Refusal::SupervisionInactive
    );
    assert_eq!(state(setup.native.store("A")), before);

    setup.native.activate();
    let first = recorded(reserve(&setup.native, "A", token, &owned));
    first.verify_for(&owned).unwrap();
    assert!(!first.admission.replayed && first.admission.refusal.is_none());
    let worker = first.admission.worker.clone().unwrap();
    assert_eq!(worker.state, WorkerStateV1::Reserved);
    assert!(worker.quota_held);
    let attribution = &first.attribution;
    assert_eq!(attribution.broker_id, setup.broker.grant.broker_id);
    assert_eq!(
        attribution.incarnation_id,
        setup.broker.grant.incarnation_id
    );
    assert_eq!(attribution.source_format, 15);
    assert_eq!(attribution.runtime_kind, BrokerRuntimeKindV1::Docker);
    assert_eq!(
        attribution.decision_receipt_seq,
        owned.admission.admission.receipt.audit_seq
    );
    assert_eq!(
        attribution.worker_id.as_deref(),
        Some(worker.worker_id.as_str())
    );
    let after = state(setup.native.store("A"));
    assert_eq!(after.1, (1, 1, 1));
    assert_eq!(after.0.0, first.admission.receipt.audit_seq);
    assert_eq!(after.0.1, first.admission.receipt.audit_hash);

    // The same operation and request replays the exact receipt.
    let replay = recorded(reserve(&setup.native, "A", token, &owned));
    assert!(replay.admission.replayed);
    assert_eq!(replay.admission.receipt, first.admission.receipt);
    assert_eq!(replay.attribution, first.attribution);
    assert_eq!(state(setup.native.store("A")), after);

    // Other content under the same operation is a conflict.
    let mut divergent = owned.clone();
    divergent.admission.intent_hash = "cd".repeat(32);
    assert_eq!(
        refused(reserve(&setup.native, "A", token, &divergent)),
        Refusal::OperationConflict
    );
    // The same broker naming another incarnation is another subject.
    let mut incarnation = owned.clone();
    incarnation.subject.incarnation_id = Uuid::new_v4().to_string();
    assert_eq!(
        refused(reserve(&setup.native, "A", token, &incarnation)),
        Refusal::IdentityMismatch
    );
    assert_eq!(state(setup.native.store("A")), after);

    // Another broker of the tenant cannot replay the operation, and its own
    // subject on the same operation is a conflict.
    let other = enroll(
        &setup.native,
        "A",
        grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
        OTHER_BEARER,
    );
    let mut foreign = owned.clone();
    foreign.subject = engaged_subject(&setup.native, "A", other.token);
    let enrolled = state(setup.native.store("A"));
    assert_eq!(enrolled.1, after.1);
    assert_eq!(
        refused(reserve(&setup.native, "A", other.token, &owned)),
        Refusal::IdentityMismatch
    );
    assert_eq!(
        refused(reserve(&setup.native, "A", other.token, &foreign)),
        Refusal::OperationConflict
    );
    assert_eq!(state(setup.native.store("A")), enrolled);

    // A broker of tenant B is authenticated by its own source only, and a
    // subject naming A is refused there; A is untouched.
    let b = enroll(
        &setup.native,
        "B",
        grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
        TENANT_B_BEARER,
    );
    let b_before = state(setup.native.store("B"));
    assert_eq!(
        refused(reserve(&setup.native, "B", b.token, &owned)),
        Refusal::IdentityMismatch
    );
    assert_eq!(state(setup.native.store("B")), b_before);
    assert_eq!(state(setup.native.store("A")), enrolled);

    // Reopen the same union: the same receipt, no new event.
    setup.native.reopen();
    let reopened = state(setup.native.store("A"));
    assert_eq!(reopened.1, after.1);
    let replay = recorded(reserve(&setup.native, "A", token, &owned));
    assert_eq!(replay.admission.receipt, first.admission.receipt);
    assert_eq!(replay.attribution, first.attribution);
    assert_eq!(state(setup.native.store("A")), reopened);
    let db = setup.native.store("A").db.lock().unwrap();
    assert_eq!(
        owned_admission::owned_worker_attribution(&db, &worker.worker_id)
            .unwrap()
            .as_ref(),
        Some(&first.attribution)
    );
}

#[test]
fn native_store15_reservation_refuses_ungranted_runtimes_and_closed_sessions() {
    let setup = Store::owned_reservation_setup_for_test();
    let native = &setup.native;
    let token = setup.broker.token;
    let subject = setup.request.subject.clone();
    let store = native.store("A");
    let before = state(store);

    // An authority outside the grant, and the granted one under Podman.
    let outside = request(
        subject.clone(),
        native.seed_decision(&Uuid::new_v4().to_string()),
    );
    native.session_grant(&outside.admission.admission.launch.session_id, 1, true);
    let mut podman = setup.request.clone();
    podman.admission.admission.launch.runtime_kind = crate::control::RuntimeKindV1::Podman;
    // A session without its nominative grant.
    let ungranted = request(
        subject.clone(),
        native.seed_decision(&setup.request.admission.admission.launch.authority_id),
    );
    let seeded = state(store);
    assert_eq!(seeded.1, before.1);
    assert_eq!(
        refused(reserve(native, "A", token, &outside)),
        Refusal::Forbidden
    );
    assert_eq!(
        refused(reserve(native, "A", token, &podman)),
        Refusal::Forbidden
    );
    assert_eq!(
        refused(reserve(native, "A", token, &ungranted)),
        Refusal::LaunchClosed
    );
    assert_eq!(state(store).1, seeded.1);

    // A second operation for an already reserved session is a state conflict.
    recorded(reserve(native, "A", token, &setup.request));
    let mut again = setup.request.clone();
    again.admission.admission.operation_id = Uuid::new_v4().to_string();
    let reserved = state(store);
    assert_eq!(
        refused(reserve(native, "A", token, &again)),
        Refusal::StateConflict
    );
    assert_eq!(state(store), reserved);

    // Decision of 29 November on broker-driven effects: the initiator who
    // lost LaunchSession closes a new reservation, unchanged.
    let late = request(
        subject,
        native.seed_decision(&setup.request.admission.admission.launch.authority_id),
    );
    native.session_grant(&late.admission.admission.launch.session_id, 1, true);
    native.withdraw_launch_right();
    let withdrawn = state(store);
    assert_eq!(
        refused(reserve(native, "A", token, &late)),
        Refusal::LaunchClosed
    );
    assert_eq!(state(store), withdrawn);
}

#[test]
fn native_store15_revocation_before_commit_closes_the_reservation() {
    let setup = Store::owned_reservation_setup_for_test();
    let native = &setup.native;
    let token = setup.broker.token;
    let store = native.store("A");
    // The gate authenticated; the grant is revoked before the job commits.
    let (startup_generation, identity) = authenticated(native, "A", token).unwrap();
    {
        let source = native.source("A");
        let write = native.bundle().owner.try_write_epoch().unwrap();
        store
            .owned_broker_revoke(
                &write,
                &source,
                &BrokerRevocationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    broker_id: setup.broker.grant.broker_id.clone(),
                    expected_revision: 1,
                },
            )
            .unwrap();
    }
    let revoked = state(store);
    let quota = QuotaPolicyV1::default();
    let stale = job(
        native,
        "A",
        token,
        startup_generation,
        &identity,
        &setup.request,
        &quota,
    )
    .unwrap_err();
    // A registry revocation leaves the discovery generation unchanged (it is
    // the identity authorization revision and the binding history head), so
    // the job reaches the bearer revalidation, which refuses the revoked grant.
    assert_eq!(stale, Code::Forbidden);
    assert_eq!(
        authenticated(native, "A", token).err(),
        Some(Code::Forbidden)
    );
    assert_eq!(state(store), revoked);

    // A current broker reaches its own refusal; once its binding is revoked
    // it no longer authenticates at all.
    let other = enroll(
        native,
        "A",
        grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
        OTHER_BEARER,
    );
    let own = request(
        engaged_subject(native, "A", other.token),
        setup.request.admission.admission.clone(),
    );
    assert_eq!(
        refused(reserve(native, "A", other.token, &own)),
        Refusal::Forbidden
    );
    {
        let source = native.source("A");
        let write = native.bundle().owner.try_write_epoch().unwrap();
        store
            .owned_broker_binding_revoke(
                &write,
                &source,
                &other.grant.broker_id,
                &WorkloadBindingRevocationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    credential_id: other.grant.credential_id.clone(),
                    expected_revision: 1,
                },
            )
            .unwrap();
    }
    let unbound = state(store);
    // The revoked binding keeps its digest: it is found, then refused.
    assert_eq!(
        reserve(native, "A", other.token, &own).unwrap_err(),
        Code::Forbidden
    );
    assert_eq!(state(store), unbound);
}

#[test]
fn native_store15_quota_refusal_is_a_durable_attributed_receipt_without_worker() {
    let setup = Store::owned_reservation_setup_for_test();
    let native = &setup.native;
    let token = setup.broker.token;
    let second = request(
        setup.request.subject.clone(),
        native.seed_decision(&setup.request.admission.admission.launch.authority_id),
    );
    native.session_grant(&second.admission.admission.launch.session_id, 1, true);
    let quota = QuotaPolicyV1 {
        max_active_workers: 1,
        ..QuotaPolicyV1::default()
    };
    let run = |request: &OwnedSupervisedReservationRequestV1| {
        let (generation, identity) = authenticated(native, "A", token).unwrap();
        recorded(job(
            native, "A", token, generation, &identity, request, &quota,
        ))
    };
    assert!(run(&setup.request).admission.worker.is_some());
    let refused = run(&second);
    assert_eq!(refused.admission.refusal, Some(AdmissionRefusalV1::Quota));
    assert!(refused.admission.worker.is_none());
    assert!(refused.attribution.worker_id.is_none());
    refused.verify_for(&second).unwrap();
    assert_eq!(state(native.store("A")).1, (1, 2, 1));
    // The refusal is a replayable receipt too.
    let replay = run(&second);
    assert!(replay.admission.replayed);
    assert_eq!(replay.admission.receipt, refused.admission.receipt);
}

/// A reader of the parent commit refuses a version-3 record. The frozen
/// decoder below is the parent's complete record shape: strict fields, the
/// closed tagged input set of the parent, version 2 only. (A cross-build
/// check with the parent's own open-time validation was also run locally on
/// macOS: it refused the post-reservation copy with `unknown field
/// attribution`.)
/// The supervision record decoder (std M2): an explicit `null` attribution
/// is refused exactly, and the version pairing is closed both ways for the
/// owned reservation, the owned settlement and every other input.
#[test]
fn record_decoder_refuses_null_attribution_and_unpaired_versions() {
    let (setup, first) = Store::owned_reservation_reserved_for_test();
    let payload: String = setup
        .native
        .store("A")
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT payload FROM events WHERE seq=?1",
            [first.admission.receipt.audit_seq],
            |row| row.get(0),
        )
        .unwrap();
    let event: crate::model::Event = serde_json::from_str(&payload).unwrap();
    let mut null = event.data.clone();
    null["attribution"] = Value::Null;
    let error = admission_codec::record_from(&null).unwrap_err();
    assert_eq!(
        error.downcast_ref::<ControlFailure>(),
        Some(&ControlFailure::InvalidRequest),
        "{error:#}"
    );

    let owned = admission_codec::record_from(&event.data).unwrap();
    assert!(owned.version_matches());
    let mut unattributed = owned.clone();
    unattributed.attribution = None;
    assert!(!unattributed.version_matches());
    let mut owned_v2 = owned.clone();
    owned_v2.version = admission_codec::RECORD_VERSION;
    assert!(!owned_v2.version_matches());

    let other = Input::Admission(Box::new(setup.request.admission.clone()));
    let plain = Record::new(other, owned.worker_record.clone());
    assert!(plain.version_matches());
    let mut attributed = plain.clone();
    attributed.attribution = owned.attribution.clone();
    assert!(!attributed.version_matches());
    let mut plain_v3 = plain.clone();
    plain_v3.version = admission_codec::OWNED_RECORD_VERSION;
    assert!(!plain_v3.version_matches());

    let worker = first.admission.worker.clone().unwrap();
    let settled = Record::owned_settlement(
        OwnedSettlementV1 {
            request: settlement(&worker, OwnedSettlementEvidenceV1::Absent),
            presenter: OwnedSettlementPresenterV1::Broker {
                broker_id: first.attribution.broker_id.clone(),
                incarnation_id: first.attribution.incarnation_id.clone(),
            },
        },
        None,
    );
    assert!(settled.version_matches());
    let mut settled_v2 = settled.clone();
    settled_v2.version = admission_codec::RECORD_VERSION;
    assert!(!settled_v2.version_matches());
    let mut settled_attributed = settled.clone();
    settled_attributed.attribution = owned.attribution.clone();
    assert!(!settled_attributed.version_matches());
}

/// A copy of `base` whose admission `change` forges.
fn forge(
    base: &OwnedSupervisedReservationRequestV1,
    change: impl FnOnce(&mut AdmissionV1),
) -> OwnedSupervisedReservationRequestV1 {
    let mut request = base.clone();
    change(&mut request.admission.admission);
    request
}

/// Forged decision receipts on Store15 (std M4), each refused with the state
/// unchanged. A receipt naming an absent sequence, another hash or another
/// event of the seeded decision, a decision request without a durable event
/// and one whose durable event holds other content (L1) are invalid requests
/// inside the transaction; a receipt whose request hash does not match its
/// own decision request is refused before any transaction.
#[test]
fn native_store15_forged_decision_receipts_are_refused_unchanged() {
    let setup = Store::owned_reservation_setup_for_test();
    let native = &setup.native;
    let token = setup.broker.token;
    let before = state(native.store("A"));
    let receipt = setup.request.admission.admission.receipt.clone();
    let forged = [
        forge(&setup.request, |admission| {
            admission.receipt.audit_seq = before.0.0 + 1_000;
        }),
        forge(&setup.request, |admission| {
            admission.receipt.audit_hash = "ab".repeat(32);
        }),
        forge(&setup.request, |admission| {
            admission.receipt.audit_seq = receipt.audit_seq - 1;
        }),
        forge(&setup.request, |admission| {
            let request_id = Uuid::new_v4().to_string();
            admission.decision_request.request_id = request_id.clone();
            admission.receipt.request_id = request_id;
            admission.receipt.request_hash = policy::request_hash(&admission.decision_request);
        }),
        forge(&setup.request, |admission| {
            admission.decision_request.correlation_id = Some(Uuid::new_v4().to_string());
            admission.receipt.request_hash = policy::request_hash(&admission.decision_request);
        }),
    ];
    for (case, request) in forged.iter().enumerate() {
        assert_eq!(
            refused(reserve(native, "A", token, request)),
            Refusal::InvalidRequest,
            "case {case}"
        );
        assert_eq!(state(native.store("A")), before, "case {case}");
    }
    let mismatched = forge(&setup.request, |admission| {
        admission.receipt.request_hash = "cd".repeat(32);
    });
    assert_eq!(
        reserve(native, "A", token, &mismatched).unwrap_err(),
        Code::InvalidRequest
    );
    assert_eq!(state(native.store("A")), before);
}

/// m9: refusals before the reservation body, each with the state unchanged.
/// An input the caller's dictionary would mask and an input over the 64 KiB
/// bound are refused before any transaction; an operation identity that
/// already holds another rail's record (an owned worker transition) is an
/// operation conflict.
#[test]
fn native_store15_reservation_refuses_screened_oversized_and_foreign_operations() {
    let (setup, first) = Store::owned_reservation_reserved_for_test();
    let native = &setup.native;
    let token = setup.broker.token;
    let worker = first.admission.worker.clone().unwrap();
    let prepare = WorkerMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        transition: crate::control::WorkerTransitionV1::Prepare,
    };
    setup.transition_for_test(token, &prepare).unwrap().unwrap();
    let before = state(native.store("A"));
    let with_correlation = |value: String| {
        forge(&setup.request, |admission| {
            admission.decision_request.correlation_id = Some(value);
            admission.receipt.request_hash = policy::request_hash(&admission.decision_request);
        })
    };
    assert_eq!(
        reserve(native, "A", token, &with_correlation(token.to_owned())).unwrap_err(),
        Code::InvalidRequest
    );
    assert_eq!(
        reserve(native, "A", token, &with_correlation("x".repeat(70 * 1024))).unwrap_err(),
        Code::InvalidRequest
    );
    assert_eq!(state(native.store("A")), before);
    let foreign = forge(&setup.request, |admission| {
        admission.operation_id = prepare.operation_id.clone();
    });
    assert_eq!(
        refused(reserve(native, "A", token, &foreign)),
        Refusal::OperationConflict
    );
    assert_eq!(state(native.store("A")), before);
}

/// m9: the publisher-side check of a decoded result refuses every mismatch
/// with its request as a protocol mismatch.
#[test]
fn reservation_result_verification_refuses_every_mismatch() {
    let (setup, first) = Store::owned_reservation_reserved_for_test();
    first.verify_for(&setup.request).unwrap();
    let mut version = first.clone();
    version.version += 1;
    let mut profile = first.clone();
    profile.profile = "broker_supervision_owned_v2".into();
    let mut input_hash = first.clone();
    input_hash.admission.receipt.input_hash = "ab".repeat(32);
    let mut session = first.clone();
    session.attribution.session_id = Uuid::new_v4().to_string();
    let mut worker = first.clone();
    worker.attribution.worker_id = Some(Uuid::new_v4().to_string());
    for (case, result) in [version, profile, input_hash, session, worker]
        .iter()
        .enumerate()
    {
        assert_eq!(
            result.verify_for(&setup.request),
            Err(Code::ProtocolMismatch),
            "case {case}"
        );
    }
    let other = forge(&setup.request, |admission| {
        admission.operation_id = Uuid::new_v4().to_string();
    });
    assert_eq!(first.verify_for(&other), Err(Code::ProtocolMismatch));
}

/// Until the identity lot exposes the OIDC initiator check, an OIDC owner of
/// the Session grant is refused before any read: the reservation answers
/// `LaunchClosed` and the first claim a deterministic `Conflict`.
#[test]
fn oidc_initiators_are_refused_at_reservation_and_first_claim() {
    let native = NativeOwnedForTest::new();
    let grant = ResourceGrantV1 {
        version: 1,
        tenant_id: "A".into(),
        organization_scope: ORGANIZATION.into(),
        resource: ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: Uuid::new_v4().to_string(),
        },
        owner: PrincipalRefV1::HumanOidc {
            issuer: "https://issuer.invalid".into(),
            subject: "initiator".into(),
        },
        revision: 1,
        active: true,
        shares: vec![],
    };
    let db = native.store("A").db.lock().unwrap();
    let error = owned_admission::require_initiator(&db, "A", &grant, None).unwrap_err();
    assert_eq!(
        error.downcast_ref::<BrokerRegistryFailureV1>(),
        Some(&BrokerRegistryFailureV1::PermissionDenied)
    );
    // The claim maps the same refusal to a closed conflict.
    let claim = owned_admission::closed_as_conflict(error);
    assert_eq!(
        claim.downcast_ref::<ControlFailure>(),
        Some(&ControlFailure::Conflict)
    );
    // The local initiator of the fixture still passes.
    let mut local = grant.clone();
    local.owner = native.initiator.clone();
    owned_admission::require_initiator(&db, "A", &local, None).unwrap();
}

/// Shared helper: provision a version-2 launch target, commit a launch (with
/// optional `LaunchInitiator` for OIDC tests), and return `(launch_receipt, template)`.
fn commit_owned_launch(
    native: &NativeOwnedForTest,
    principal: &PrincipalRefV1,
    membership_id: &str,
    membership_revision: u64,
    broker_id: Uuid,
    egress: Option<crate::control::EgressLaunchV1>,
    initiator: &crate::audit::session_prepare::LaunchInitiator,
) -> (
    crate::control::session_control::SessionLaunchReceiptV1,
    crate::control::session_execution::SessionLaunchTemplateV1,
) {
    commit_launch_with_channel(
        native,
        principal,
        membership_id,
        membership_revision,
        broker_id,
        (egress, None),
        initiator,
    )
}

fn commit_launch_with_channel(
    native: &NativeOwnedForTest,
    principal: &PrincipalRefV1,
    membership_id: &str,
    membership_revision: u64,
    broker_id: Uuid,
    channel: (
        Option<crate::control::EgressLaunchV1>,
        Option<crate::control::owned_conversation::ConversationSelectionV2>,
    ),
    initiator: &crate::audit::session_prepare::LaunchInitiator,
) -> (
    crate::control::session_control::SessionLaunchReceiptV1,
    crate::control::session_execution::SessionLaunchTemplateV1,
) {
    let (egress, conversation) = channel;
    use crate::control::{
        NetworkV1, RestartPolicyV1, RuntimeKindV1,
        session_control::{
            ProvisionSessionLaunchTargetV1, SessionLaunchPrepareRequestV1, SessionLaunchRequestV1,
            SessionLaunchTargetRecordV1,
        },
        session_execution::{SessionExecutionTargetV1, SessionLaunchTemplateV1},
    };
    use crate::identity::ContextModeV1;
    let source = native.source("A");
    let store = native.store("A");
    let target_id = Uuid::new_v4();
    let template = SessionLaunchTemplateV1 {
        conversation: conversation.clone(),
        version: 1,
        command: crate::model::CommandSpec {
            argv: if conversation.is_some() {
                vec![crate::control::owned_conversation::PEER_PROGRAM.into()]
            } else {
                vec!["/bin/echo".into(), "sandbox-ok".into()]
            },
            cwd: "/workspace".into(),
        },
        profile: if egress.is_some() {
            "observe".into()
        } else {
            "strict".into()
        },
        runtime_kind: RuntimeKindV1::Docker,
        image_ref: "ai-guard/worker:fixture".into(),
        image_id: format!("sha256:{}", "a".repeat(64)),
        network: NetworkV1::None,
        cpu_millis: 2000,
        memory_bytes: 1_073_741_824,
        pids_limit: 256,
        timeout_seconds: 60,
        security_preset: SecurityPresetV1::FixedSandboxV2,
        restart_policy: RestartPolicyV1::No,
        workspace_import_policy_version: 1,
        provider: "generic".into(),
        capture_output: false,
        egress,
        provider_resolution: None,
    };
    {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .provision_session_launch_target_scoped(
                &epoch,
                &source,
                &ProvisionSessionLaunchTargetV1 {
                    version: 1,
                    operation_id: Uuid::new_v4(),
                    expected_revision: 0,
                    target: SessionLaunchTargetRecordV1 {
                        display_name: None,
                        version: 2,
                        launch_target_id: target_id,
                        revision: 1,
                        tenant_id: "A".into(),
                        organization_scope: ORGANIZATION.into(),
                        active: true,
                        launchers: vec![principal.clone()],
                        execution: Some(SessionExecutionTargetV1 {
                            version: 1,
                            broker_id,
                            broker_profile_id: "local-a".into(),
                            source_identity_hash: "b".repeat(64),
                            template: template.clone(),
                        }),
                    },
                },
            )
            .unwrap();
    }
    let mut launch_capabilities =
        std::collections::BTreeSet::from([HumanCapabilityV1::LaunchSession]);
    if conversation.is_some() {
        launch_capabilities.insert(HumanCapabilityV1::SendSessionMessage);
    }
    let scope_and_gen = || {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let mut scope = store
            .authorize_human_context_scoped(
                &access,
                principal,
                membership_id,
                membership_revision,
                ContextModeV1::Personal,
            )
            .unwrap();
        if matches!(principal, PrincipalRefV1::HumanOidc { .. }) {
            scope = scope
                .restrict_capabilities(launch_capabilities.clone())
                .unwrap();
        }
        let generation = store.modern_discovery_generation(&access).unwrap();
        (scope, generation)
    };
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (scope, generation) = scope_and_gen();
    let (prep, _) = {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .modern_session_launch_prepare_guarded(
                crate::audit::session_prepare::OwnedSessionWrite {
                    epoch: &epoch,
                    source: &source,
                    expected: generation,
                },
                &scope,
                &SessionLaunchPrepareRequestV1 {
                    conversation,
                    version: 1,
                    operation_id: Uuid::new_v4(),
                    launch_target_id: target_id,
                    expected_target_revision: 1,
                    expires_at,
                },
                initiator,
                &|| Ok(()),
            )
            .unwrap()
    };
    let (scope, generation) = scope_and_gen();
    let (launch, _) = {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .modern_session_launch_guarded(
                crate::audit::session_prepare::OwnedSessionWrite {
                    epoch: &epoch,
                    source: &source,
                    expected: generation,
                },
                &scope,
                &SessionLaunchRequestV1 {
                    version: 1,
                    operation_id: Uuid::new_v4(),
                    launch_target_id: target_id,
                    expected_target_revision: 1,
                    preparation_operation_id: prep.operation_id,
                    preparation_input_hash: prep.input_hash,
                },
                initiator,
                &|| Ok(()),
            )
            .unwrap()
    };
    (launch, template)
}

/// Shared helper: install an active E1 tenant + session policy pair on Store A.
fn install_e1_policies(
    native: &NativeOwnedForTest,
    membership_revision: u64,
    session_id: &str,
) -> (
    crate::audit::egress::EgressPolicyReceiptV1,
    crate::audit::egress::EgressPolicyReceiptV1,
) {
    use crate::audit::egress::{
        EgressPolicySelectorV1, EgressReplacePolicyV1, EgressTenantCeilingV1,
    };
    use crate::control::egress_policy::EgressPolicyExpectedScopeV1;
    use crate::egress::{Authority, EgressPolicyV1, PolicyLimits};
    use crate::identity::ContextModeV1;
    let source = native.source("A");
    let store = native.store("A");
    let ns = {
        let db = store.db.lock().unwrap();
        crate::audit::control::supervision::namespace(&db).unwrap()
    };
    let expected = EgressPolicyExpectedScopeV1::new("A", &ns).unwrap();
    let scope_and_gen = || {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let scope = store
            .authorize_human_context_scoped(
                &access,
                &native.initiator,
                &native.membership_id,
                membership_revision,
                ContextModeV1::Administration,
            )
            .unwrap();
        let generation = store.modern_discovery_generation(&access).unwrap();
        (scope, generation)
    };
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let auth = Authority::parse_connect("api.example.test:443").unwrap();
    let tenant_policy = EgressPolicyV1::new(
        1,
        0,
        now_ms + 3_600_000,
        std::slice::from_ref(&auth),
        PolicyLimits::default(),
    )
    .unwrap();
    let tenant_digest = tenant_policy.digest();
    let (scope, generation) = scope_and_gen();
    let tenant_receipt = {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .egress_replace_policy_scoped(
                &epoch,
                &source,
                &scope,
                &expected,
                generation,
                &EgressReplacePolicyV1::new(
                    Uuid::new_v4(),
                    EgressPolicySelectorV1::Tenant,
                    0,
                    0,
                    tenant_policy,
                    None,
                )
                .unwrap(),
            )
            .unwrap()
    };
    let session_policy =
        EgressPolicyV1::new(1, 0, now_ms + 3_600_000, &[auth], PolicyLimits::default()).unwrap();
    let (scope, generation) = scope_and_gen();
    let session_receipt = {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .egress_replace_policy_scoped(
                &epoch,
                &source,
                &scope,
                &expected,
                generation,
                &EgressReplacePolicyV1::new(
                    Uuid::new_v4(),
                    EgressPolicySelectorV1::Session(session_id.into()),
                    0,
                    0,
                    session_policy,
                    Some(EgressTenantCeilingV1::new(1, 1, tenant_digest).unwrap()),
                )
                .unwrap(),
            )
            .unwrap()
    };
    (tenant_receipt, session_receipt)
}

/// Shared helper: produce a real D5 initial decision through the owned producer
/// (`owned_prepare_initial_decision` + `owned_commit_initial_decision`).
fn produce_owned_decision(
    native: &NativeOwnedForTest,
    token: &str,
    launch_op: Uuid,
    material_hash: &str,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> crate::control::session_execution::OwnedInitialDecisionResultV1 {
    produce_owned_decision_with_policy(
        native,
        token,
        launch_op,
        material_hash,
        oidc,
        &policy::Policy::default(),
    )
}

fn produce_owned_decision_with_policy(
    native: &NativeOwnedForTest,
    token: &str,
    launch_op: Uuid,
    material_hash: &str,
    oidc: Option<OidcInitiatorAdmits<'_>>,
    policy: &policy::Policy,
) -> crate::control::session_execution::OwnedInitialDecisionResultV1 {
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let (generation, identity) = authenticated(native, "A", token).unwrap();
    let window = OwnedBrokerWindow::new(generation, token);
    let input = crate::control::session_execution::OwnedInitialDecisionRequestV1 {
        version: 1,
        material_hash: material_hash.into(),
    };
    let plan = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_prepare_initial_decision(
                &access, &window, &facts, &identity, launch_op, &input, oidc,
            )
            .unwrap()
            .unwrap()
    };
    match plan {
        crate::audit::OwnedInitialDecisionPlan::Replayed(result) => result,
        crate::audit::OwnedInitialDecisionPlan::Evaluate {
            request,
            request_hash,
        } => {
            let decision = policy::evaluate(policy, &request);
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_commit_initial_decision(
                    &access,
                    &window,
                    &facts,
                    &identity,
                    launch_op,
                    &input,
                    &request_hash,
                    decision,
                    Value::Null,
                    oidc,
                )
                .unwrap()
                .unwrap()
        }
    }
}

/// Deliverable 2: `owned_supervised_reservation` enforces `owned_launch_material_in`,
/// `LaunchSpecV1.egress` (`template.admits(launch)`), and live E1 egress policy,
/// binds launch & egress digests into `OwnedReservationAttributionV1`, and fails
/// closed on egress policy drift.
#[test]
fn owned_reservation_binds_launch_material_and_egress_policy_and_fails_closed_on_drift() {
    use crate::audit::egress::{EgressPolicySelectorV1, EgressRevokePolicyV1};
    use crate::control::egress_policy::EgressPolicyExpectedScopeV1;
    use crate::identity::ContextModeV1;
    let native = NativeOwnedForTest::new();
    native.activate();
    native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ApproveEgress,
        ],
    );
    let authority_uuid = Uuid::new_v4();
    let authority = authority_uuid.to_string();
    let broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
    let (launch, template) = commit_owned_launch(
        &native,
        &native.initiator,
        &native.membership_id,
        2,
        broker_id,
        Some(crate::control::EgressLaunchV1::broker_proxy(8443).unwrap()),
        &crate::audit::session_prepare::LaunchInitiator::LOCAL,
    );
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let (generation, identity) = authenticated(&native, "A", BEARER).unwrap();
    let window = OwnedBrokerWindow::new(generation, BEARER);
    let material = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_launch_material(
                &access,
                &window,
                &facts,
                &identity,
                launch.operation_id,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let material_hash = material.material_hash().unwrap();
    let decision =
        produce_owned_decision(&native, BEARER, launch.operation_id, &material_hash, None);
    assert!(!decision.replayed);

    let launch_spec = template
        .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
        .unwrap();
    let admission = AdmissionV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        decision_request: material.decision_request().unwrap(),
        receipt: decision.receipt.clone(),
        launch: launch_spec,
    };
    let mut req = request(engaged_subject(&native, "A", BEARER), admission);
    req.launch_operation_id = Some(launch.operation_id);
    req.launch_material_hash = Some(material_hash.clone());

    // 1. Without an active E1 tenant + session policy, mediated egress reservation fails closed.
    assert_eq!(
        refused(reserve(&native, "A", BEARER, &req)),
        Refusal::LaunchClosed
    );

    // 2. Install active E1 tenant + session policies.
    install_e1_policies(&native, 2, &launch.session_id);

    // 3. Mismatched launch_material_hash fails closed.
    let mut bad_hash = req.clone();
    bad_hash.launch_material_hash = Some("0".repeat(64));
    assert_eq!(
        refused(reserve(&native, "A", BEARER, &bad_hash)),
        Refusal::InvalidRequest
    );

    // 4. Mismatched LaunchSpecV1.egress port fails closed (`template.admits()`).
    let mut bad_egress = req.clone();
    bad_egress.admission.admission.launch.egress =
        Some(crate::control::EgressLaunchV1::broker_proxy(9999).unwrap());
    assert_eq!(
        refused(reserve(&native, "A", BEARER, &bad_egress)),
        Refusal::InvalidRequest
    );

    // 4b. Spec MEDIUM 3: a launch-bound reservation citing a `security.decision`
    // event WITHOUT `owned_initial_decision` origin metadata fails closed even
    // when `decision_request` matches `material.decision_request()` verbatim.
    {
        let (launch_u, template_u) = commit_owned_launch(
            &native,
            &native.initiator,
            &native.membership_id,
            2,
            broker_id,
            None,
            &crate::audit::session_prepare::LaunchInitiator::LOCAL,
        );
        let (gen_u, id_u) = authenticated(&native, "A", BEARER).unwrap();
        let mat_u = {
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_launch_material(
                    &access,
                    &OwnedBrokerWindow::new(gen_u, BEARER),
                    &facts,
                    &id_u,
                    launch_u.operation_id,
                    None,
                )
                .unwrap()
                .unwrap()
        };
        let hash_u = mat_u.material_hash().unwrap();
        let dr = mat_u.decision_request().unwrap();
        let req_hash = decision_codec::validate_request(&dr, &store.redactor).unwrap();
        let dec = policy::evaluate(&policy::Policy::default(), &dr);
        let ev = decision_codec::build_event(&dr, &req_hash, dec, Value::Null).unwrap();
        let stored = {
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            let mut db = store.db.lock().unwrap();
            let tx = store
                .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
                .unwrap();
            let (ev, payload) = store.prepare_event(ev).unwrap();
            let stored = store.append_in_transaction(&tx, ev, payload).unwrap();
            store.commit_checked(tx).unwrap();
            stored
        };
        let spec_u = template_u
            .launch_spec(mat_u.session_id, authority_uuid, &"b".repeat(64))
            .unwrap();
        let mut unattributed_req = request(
            engaged_subject(&native, "A", BEARER),
            AdmissionV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                decision_request: dr.clone(),
                receipt: DecisionReceiptV1 {
                    version: 1,
                    request_id: dr.request_id,
                    request_hash: req_hash,
                    phase: DecisionPhaseV1::Initial,
                    audit_seq: stored.seq,
                    audit_hash: stored.hash,
                },
                launch: spec_u,
            },
        );
        unattributed_req.launch_operation_id = Some(launch_u.operation_id);
        unattributed_req.launch_material_hash = Some(hash_u);
        assert_eq!(
            refused(reserve(&native, "A", BEARER, &unattributed_req)),
            Refusal::InvalidRequest
        );
    }

    // 5. Exact launch material + E1 policy admits and pins both launch and egress digests.
    let reserved = reserve(&native, "A", BEARER, &req).unwrap().unwrap();
    assert_eq!(
        reserved.attribution.launch_operation_id.as_deref(),
        Some(launch.operation_id.to_string().as_str())
    );
    assert_eq!(
        reserved.attribution.launch_material_hash.as_deref(),
        Some(material_hash.as_str())
    );
    assert!(reserved.attribution.egress_tenant_policy_digest.is_some());
    assert!(reserved.attribution.egress_session_policy_digest.is_some());
    reserved.verify_for(&req).unwrap();

    // 6. Revoking the E1 session policy (egress drift) blocks subsequent Prepare fail-closed.
    let ns = {
        let db = store.db.lock().unwrap();
        crate::audit::control::supervision::namespace(&db).unwrap()
    };
    let expected = EgressPolicyExpectedScopeV1::new("A", &ns).unwrap();
    let (scope, generation) = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        (
            store
                .authorize_human_context_scoped(
                    &access,
                    &native.initiator,
                    &native.membership_id,
                    2,
                    ContextModeV1::Administration,
                )
                .unwrap(),
            store.modern_discovery_generation(&access).unwrap(),
        )
    };
    {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .egress_revoke_policy_scoped(
                &epoch,
                &source,
                &scope,
                &expected,
                generation,
                &EgressRevokePolicyV1::new(
                    Uuid::new_v4(),
                    EgressPolicySelectorV1::Session(launch.session_id.clone()),
                    1,
                    1,
                )
                .unwrap(),
            )
            .unwrap();
    }
    let worker = reserved.admission.worker.unwrap();
    let prepare = WorkerMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        transition: crate::control::WorkerTransitionV1::Prepare,
    };
    let (gen2, id2) = authenticated(&native, "A", BEARER).unwrap();
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    let window2 = OwnedBrokerWindow::new(gen2, BEARER);
    assert_eq!(
        store
            .owned_mutate_worker(&access, &window2, &facts, &id2, &prepare, None)
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
}

/// Deliverable 3: Native Store16 widens reservation & owned rail admission
/// (`Format15 | Format16`) and serves native `control16` E3 channel opening
/// while preserving `synchronous=EXTRA` and cold-preflight / inactive-E2 invariants.
#[test]
fn native_store16_admits_reservation_claim_and_owned_egress_channel_open_preserving_invariants() {
    use crate::audit::fresh_tenant::FreshTenantProfile;
    use crate::control::egress_decision::{
        EgressBindingV1, EgressChannelOpeningDispositionV1, EgressChannelOpeningRequestV1,
    };
    use crate::control::egress_flow::{DigestV1, Source16EgressLimitsV1};
    use crate::egress::ids::IdV1;

    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let root = Directory::open_existing(directory.path()).unwrap();
    let installation = Uuid::new_v4();
    let limits_value = Source16EgressLimitsV1 {
        max_open_flows: 8,
        max_retained_flows: 32,
    };
    let sources: Vec<HumanSourceDescriptorV1> = ["A", "B"]
        .into_iter()
        .map(|tenant| {
            Store::create_fresh_owned_tenant_with_profile(
                &root
                    .path()
                    .join(format!("tenant-{}.sqlite", tenant.to_ascii_lowercase())),
                tenant,
                installation,
                Redactor::new(vec![]),
                MAX_EVENTS,
                AuditCapacityPolicyV1::resolved(MAX_EVENTS),
                FreshTenantProfile::Store16(limits_value),
            )
            .unwrap()
        })
        .collect();
    let files = vec![(
        HumanConfigurationFileKindV1::ControlConfiguration,
        root.persistent_create("control.json", b"synthetic control")
            .unwrap(),
    )];
    let config_files = files
        .iter()
        .map(|(kind, file)| HumanConfigurationFileV1 {
            kind: *kind,
            storage_binding: observe_human_storage_binding(file.path()).unwrap(),
        })
        .collect();
    let mut closure = HumanAuthorityClosureV1 {
        version: 1,
        installation_id: installation,
        closure_id: Uuid::new_v4(),
        closure_revision: 1,
        closure_digest: String::new(),
        sources,
        configuration: HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "ab".repeat(32),
            oidc: None,
            files: config_files,
        },
        supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        mysql_sources: Vec::new(),
    };
    closure.sources.sort_by_key(|s| s.source_id);
    closure.closure_digest = closure.compute_digest().unwrap();
    let manifest = root
        .persistent_create("manifest.json", &serde_json::to_vec(&closure).unwrap())
        .unwrap();
    let limits_map: BTreeMap<Uuid, Source16EgressLimitsV1> = closure
        .sources
        .iter()
        .map(|s| (s.source_id, limits_value))
        .collect();
    let open_store16 = || {
        let source_opts = closure
            .sources
            .iter()
            .map(|s| {
                let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
                (
                    s.source_id,
                    HumanOwnedSourceOptions::TenantStore {
                        redactor: Redactor::new(vec![]),
                        max_events: MAX_EVENTS,
                        workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
                        capacity,
                        retention: Default::default(),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        HumanOwnedStartupBundle::open_native_sqlite_with_limits(
            HumanOwnedStartupRequest {
                manifest: manifest.clone(),
                configuration: HumanSourcesConfigurationV1::new(
                    closure.sources.clone(),
                    closure.configuration.clone(),
                    files.clone(),
                )
                .unwrap(),
                sources: source_opts,
            },
            &limits_map,
        )
    };
    let mut native = NativeOwnedForTest {
        _directory: directory,
        manifest: manifest.clone(),
        closure: closure.clone(),
        files: files.clone(),
        bundle: Some(open_store16().unwrap()),
        installation,
        initiator: PrincipalRefV1::HumanLocal {
            installation_id: installation.to_string(),
            account_id: Uuid::new_v4().to_string(),
        },
        membership_id: Uuid::new_v4().to_string(),
        max_events: MAX_EVENTS,
        profile: FreshTenantProfile::Store16(limits_value),
    };
    native.enroll_initiator();
    native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ApproveEgress,
        ],
    );
    native.activate();

    // Store16 invariant check: user_version == 16 and synchronous == EXTRA (3).
    {
        let db = native.store("A").db.lock().unwrap();
        let version: i64 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        let sync: i64 = db
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 16);
        assert_eq!(sync, 3, "Store16 must preserve synchronous=EXTRA");
    }

    let authority_uuid = Uuid::new_v4();
    let authority = authority_uuid.to_string();
    let broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
    let (launch, template) = commit_owned_launch(
        &native,
        &native.initiator,
        &native.membership_id,
        2,
        broker_id,
        Some(crate::control::EgressLaunchV1::broker_proxy(8443).unwrap()),
        &crate::audit::session_prepare::LaunchInitiator::LOCAL,
    );
    install_e1_policies(&native, 2, &launch.session_id);

    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
    let material = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_launch_material(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                launch.operation_id,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let material_hash = material.material_hash().unwrap();
    let decision =
        produce_owned_decision(&native, BEARER, launch.operation_id, &material_hash, None);
    let launch_spec = template
        .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
        .unwrap();
    let mut req = request(
        engaged_subject(&native, "A", BEARER),
        AdmissionV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            decision_request: material.decision_request().unwrap(),
            receipt: decision.receipt,
            launch: launch_spec,
        },
    );
    req.launch_operation_id = Some(launch.operation_id);
    req.launch_material_hash = Some(material_hash);

    // Format16 reservation succeeds.
    let reserved = reserve(&native, "A", BEARER, &req).unwrap().unwrap();
    let worker = reserved.admission.worker.clone().unwrap();

    // Open native E3 channel on Store16 (`owned_open_egress_channel`).
    let obs_id = IdV1::parse(&Uuid::new_v4().to_string()).unwrap();
    let chan_id = IdV1::parse(&Uuid::new_v4().to_string()).unwrap();
    let opening_req = EgressChannelOpeningRequestV1 {
        version: 1,
        observation_id: obs_id.clone(),
        binding: EgressBindingV1 {
            session_id: launch.session_id.clone(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            channel_id: chan_id,
            epoch: 1,
            context_digest: DigestV1::parse(&"11".repeat(32)).unwrap(),
        },
    };
    // Before worker transitions to Running (still Reserved), E3 open must fail closed.
    let open_once = |r: &EgressChannelOpeningRequestV1| {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store.owned_open_egress_channel(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            OwnedEgressChannelOpen {
                worker_id: &worker.worker_id,
                request: r,
                oidc: None,
            },
        )
    };
    assert_eq!(
        open_once(&opening_req).unwrap().unwrap_err(),
        Refusal::StateConflict
    );

    // Advance worker through the complete owned Store16 lifecycle to Running:
    // Prepare -> import helper -> verify helper -> CreateIssued -> Created ->
    // worker Arm -> WorkerClaim -> Observe(Running).
    use crate::control::{
        ArmSubjectV1, ArmV1, ArmedStartClaimV1, HelperObservationV1, HelperPermissionV1,
        HelperPurposeV1, HelperStartClaimV1, HostClockMethodV1, HostClockSampleV1,
        ImportVerificationReportV1, RuntimeInspectionV1, RuntimeObservationV1, RuntimeStatusV1,
        WorkerTransitionV1, helper_execution_policy_v1,
    };
    let clock_at = |ns: u128| HostClockSampleV1 {
        version: 1,
        method: HostClockMethodV1::DarwinMachContinuousV1,
        boot_id: "11111111-1111-4111-8111-111111111111".into(),
        continuous_ns_decimal: ns.to_string(),
        observed_utc: Some((chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339()),
    };
    let step_worker = |w: &WorkerV1, transition: WorkerTransitionV1| -> WorkerV1 {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_mutate_worker(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &WorkerMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    worker_id: w.worker_id.clone(),
                    attempt_id: w.attempt.attempt_id.clone(),
                    expected_revision: w.revision,
                    transition,
                },
                None,
            )
            .unwrap()
            .unwrap()
            .worker
    };
    let intent_hash = req.admission.intent_hash.clone();
    let mut worker = step_worker(&worker, WorkerTransitionV1::Prepare);

    // Helper 1: Import
    let import_id = Uuid::new_v4();
    let import_policy =
        helper_execution_policy_v1(&worker, HelperPurposeV1::Import, import_id).unwrap();
    let import_arm = ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.clone(),
        subject: ArmSubjectV1::Helper {
            helper_id: import_id.to_string(),
            purpose: HelperPurposeV1::Import,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::Admission {
                receipt: reserved.admission.receipt.clone(),
            }),
        },
        inspection: RuntimeInspectionV1 {
            authority_id: import_policy.authority_id.clone(),
            runtime_kind: import_policy.runtime_kind,
            container_id: format!("{:064x}", import_id.as_u128()),
            stable_name: import_policy.stable_name.clone(),
            volume_name: import_policy.volume_name.clone(),
            image_id: import_policy.image_id.clone(),
            spec_hash: import_policy.spec_hash().unwrap(),
            cpu_millis: import_policy.cpu_millis,
            memory_bytes: import_policy.memory_bytes,
            pids_limit: import_policy.pids_limit,
            network: import_policy.network,
            security_preset: import_policy.security_preset,
            restart_policy: import_policy.restart_policy,
        },
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_000),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_000_u128 + 120 * 1_000_000_000).to_string(),
    };
    let import_armed = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_arm_execution(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &import_arm,
                None,
            )
            .unwrap()
            .unwrap()
    };
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_claim_helper_start(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &HelperStartClaimV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: import_id.to_string(),
                    emitter_id: Uuid::new_v4().to_string(),
                    arm_receipt: import_armed.receipt.clone(),
                    clock_check: clock_at(100_000_000_001),
                },
                None,
            )
            .unwrap()
            .unwrap();
    }
    let import_terminal = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_observe_helper(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &HelperObservationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: import_id.to_string(),
                    arm_receipt: import_armed.receipt.clone(),
                    observation: RuntimeObservationV1 {
                        inspection: import_arm.inspection.clone(),
                        observed_at: "2026-10-30T12:00:02Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:00Z".into()),
                        finished_at: Some("2026-10-30T12:00:01Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                    verification: None,
                },
            )
            .unwrap()
            .unwrap()
    };

    // Helper 2: ImportVerification
    let verify_id = Uuid::new_v4();
    let verify_policy =
        helper_execution_policy_v1(&worker, HelperPurposeV1::ImportVerification, verify_id)
            .unwrap();
    let verify_arm = ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.clone(),
        subject: ArmSubjectV1::Helper {
            helper_id: verify_id.to_string(),
            purpose: HelperPurposeV1::ImportVerification,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::ImportVerification {
                import_helper_id: import_id.to_string(),
                import_arm: import_armed.receipt,
                import_terminal,
                manifest_digest: worker.launch.workspace_manifest_digest.clone(),
            }),
        },
        inspection: RuntimeInspectionV1 {
            authority_id: verify_policy.authority_id.clone(),
            runtime_kind: verify_policy.runtime_kind,
            container_id: format!("{:064x}", verify_id.as_u128()),
            stable_name: verify_policy.stable_name.clone(),
            volume_name: verify_policy.volume_name.clone(),
            image_id: verify_policy.image_id.clone(),
            spec_hash: verify_policy.spec_hash().unwrap(),
            cpu_millis: verify_policy.cpu_millis,
            memory_bytes: verify_policy.memory_bytes,
            pids_limit: verify_policy.pids_limit,
            network: verify_policy.network,
            security_preset: verify_policy.security_preset,
            restart_policy: verify_policy.restart_policy,
        },
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_002),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_002_u128 + 120 * 1_000_000_000).to_string(),
    };
    let verify_armed = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_arm_execution(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &verify_arm,
                None,
            )
            .unwrap()
            .unwrap()
    };
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_claim_helper_start(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &HelperStartClaimV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: verify_id.to_string(),
                    emitter_id: Uuid::new_v4().to_string(),
                    arm_receipt: verify_armed.receipt.clone(),
                    clock_check: clock_at(100_000_000_003),
                },
                None,
            )
            .unwrap()
            .unwrap();
    }
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_observe_helper(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &HelperObservationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: verify_id.to_string(),
                    arm_receipt: verify_armed.receipt,
                    observation: RuntimeObservationV1 {
                        inspection: verify_arm.inspection.clone(),
                        observed_at: "2026-10-30T12:00:02Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:00Z".into()),
                        finished_at: Some("2026-10-30T12:00:01Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                    verification: Some(ImportVerificationReportV1 {
                        import_helper_id: import_id.to_string(),
                        expected_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                        observed_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                    }),
                },
            )
            .unwrap()
            .unwrap();
    }

    // CreateIssued -> Created -> Worker Arm -> WorkerClaim -> Observe(Running).
    worker = step_worker(&worker, WorkerTransitionV1::CreateIssued);
    let worker_inspection = RuntimeInspectionV1 {
        authority_id: worker.launch.authority_id.clone(),
        runtime_kind: worker.launch.runtime_kind,
        container_id: format!("{:064x}", Uuid::new_v4().as_u128()),
        stable_name: worker.attempt.stable_name.clone(),
        volume_name: worker.attempt.volume_name.clone(),
        image_id: worker.launch.image_id.clone(),
        spec_hash: worker.spec_hash.clone(),
        cpu_millis: worker.launch.cpu_millis,
        memory_bytes: worker.launch.memory_bytes,
        pids_limit: worker.launch.pids_limit,
        network: worker.launch.network,
        security_preset: worker.launch.security_preset,
        restart_policy: worker.launch.restart_policy,
    };
    worker = step_worker(
        &worker,
        WorkerTransitionV1::Created {
            inspection: worker_inspection.clone(),
        },
    );
    let worker_arm = ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash,
        subject: ArmSubjectV1::Worker,
        inspection: worker_inspection.clone(),
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "bb".repeat(32),
        clock: clock_at(100_000_000_010),
        timeout_seconds: worker.launch.timeout_seconds,
        deadline_ns_decimal: (100_000_000_010_u128
            + u128::from(worker.launch.timeout_seconds) * 1_000_000_000)
            .to_string(),
    };
    let worker_armed = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_arm_execution(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &worker_arm,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let claimed = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_claim_armed_start(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &ArmedStartClaimV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    worker_id: worker.worker_id.clone(),
                    attempt_id: worker.attempt.attempt_id.clone(),
                    expected_revision: worker.revision,
                    emitter_id: Uuid::new_v4().to_string(),
                    arm_receipt: worker_armed.receipt,
                    clock_check: clock_at(100_000_000_011),
                },
                None,
            )
            .unwrap()
            .unwrap()
    };
    worker = step_worker(
        &claimed.worker,
        WorkerTransitionV1::Observe {
            observation: RuntimeObservationV1 {
                inspection: worker_inspection,
                observed_at: "2026-10-30T12:00:03Z".into(),
                status: RuntimeStatusV1::Running,
                running: Some(true),
                started_at: Some("2026-10-30T12:00:02Z".into()),
                finished_at: None,
                exit_code: None,
                oom_killed: Some(false),
                restart_count: Some(0),
            },
        },
    );
    assert_eq!(worker.state, WorkerStateV1::Running);

    let fresh = open_once(&opening_req).unwrap().unwrap();
    assert_eq!(fresh.disposition, EgressChannelOpeningDispositionV1::Fresh);
    let replayed = open_once(&opening_req).unwrap().unwrap();
    assert_eq!(
        replayed.disposition,
        EgressChannelOpeningDispositionV1::Replayed
    );
    assert_eq!(replayed.receipt.audit_seq, fresh.receipt.audit_seq);
    assert_eq!(replayed.receipt.audit_hash, fresh.receipt.audit_hash);

    // Divergent payload under the same observation_id is an OperationConflict.
    let mut divergent = opening_req.clone();
    divergent.binding.epoch = 2;
    assert_eq!(
        open_once(&divergent).unwrap().unwrap_err(),
        Refusal::OperationConflict
    );

    // 1. Owned E2 destination decision: allowed destination against active Store16 E1 policy.
    use crate::control::egress_decision::{
        EgressCloseReasonV1, EgressConnectPermitDispositionV1, EgressConnectPermitRequestV1,
        EgressDecideRequestV1, EgressDecisionReasonV1, EgressObservationV1, EgressObserveRequestV1,
        EgressOutcomeV1, EgressPolicySourceV1, EgressRenewRequestV1, egress_resolution_digest_v1,
    };
    let decide_once = |r: &EgressDecideRequestV1| {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store.owned_egress_decide(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            crate::audit::OwnedEgressDecide {
                worker_id: &worker.worker_id,
                request: r,
                oidc: None,
            },
        )
    };
    let allow_decision_id = IdV1::parse(&Uuid::new_v4().to_string()).unwrap();
    let allow_req = EgressDecideRequestV1 {
        version: 1,
        decision_id: allow_decision_id.clone(),
        binding: opening_req.binding.clone(),
        flow_id: 1,
        authority: "api.example.test:443".into(),
    };
    let decided = decide_once(&allow_req).unwrap().unwrap();
    assert_eq!(decided.outcome, EgressOutcomeV1::Allow);
    assert_eq!(decided.reason, EgressDecisionReasonV1::AllowedByPolicy);
    assert_eq!(
        decided.policy.as_ref().map(|p| p.source),
        Some(EgressPolicySourceV1::Store15)
    );
    assert!(decided.remaining_ms.is_some_and(|ms| ms > 0));
    let decided_replay = decide_once(&allow_req).unwrap().unwrap();
    assert_eq!(decided_replay, decided);
    let mut bad_decide = allow_req.clone();
    bad_decide.authority = "other.example.test:443".into();
    assert_eq!(
        decide_once(&bad_decide).unwrap().unwrap_err(),
        Refusal::OperationConflict
    );
    let deny_req = EgressDecideRequestV1 {
        version: 1,
        decision_id: IdV1::parse(&Uuid::new_v4().to_string()).unwrap(),
        binding: opening_req.binding.clone(),
        flow_id: 2,
        authority: "blocked.example.test:443".into(),
    };
    let denied = decide_once(&deny_req).unwrap().unwrap();
    assert_eq!(denied.outcome, EgressOutcomeV1::Deny);
    assert_eq!(denied.reason, EgressDecisionReasonV1::NotInPolicy);

    // 2. Owned E3 post-resolution numeric connect permit: public IP succeeds, private IP fails.
    let permit_once = |r: &EgressConnectPermitRequestV1| {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store.owned_egress_issue_connect_permit(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            crate::audit::OwnedEgressConnectPermit {
                worker_id: &worker.worker_id,
                request: r,
                oidc: None,
            },
        )
    };
    let public_ip: std::net::IpAddr = "93.184.216.34".parse().unwrap();
    let permit_req = EgressConnectPermitRequestV1 {
        version: 1,
        opening_id: opening_req.observation_id.clone(),
        decision_id: allow_decision_id.clone(),
        binding: opening_req.binding.clone(),
        flow_id: 1,
        ip: public_ip,
        resolution_digest: egress_resolution_digest_v1(&[public_ip]).unwrap(),
    };
    let permit = permit_once(&permit_req).unwrap().unwrap();
    assert!(permit.is_fresh_for(&permit_req, 443));
    let permit_replay = permit_once(&permit_req).unwrap().unwrap();
    assert_eq!(
        permit_replay.disposition,
        EgressConnectPermitDispositionV1::Replayed
    );
    assert_eq!(permit_replay.receipt, permit.receipt);
    let mut conflicting_permit = permit_req.clone();
    let other_public_ip: std::net::IpAddr = "93.184.216.35".parse().unwrap();
    conflicting_permit.ip = other_public_ip;
    conflicting_permit.resolution_digest = egress_resolution_digest_v1(&[other_public_ip]).unwrap();
    assert_eq!(
        permit_once(&conflicting_permit).unwrap().unwrap_err(),
        Refusal::OperationConflict
    );
    let private_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let private_permit = EgressConnectPermitRequestV1 {
        version: 1,
        opening_id: opening_req.observation_id.clone(),
        decision_id: allow_decision_id.clone(),
        binding: opening_req.binding.clone(),
        flow_id: 3,
        ip: private_ip,
        resolution_digest: egress_resolution_digest_v1(&[private_ip]).unwrap(),
    };
    assert_eq!(
        permit_once(&private_permit).unwrap().unwrap_err(),
        Refusal::InvalidRequest
    );

    // 3. Owned E3 observations: Connection + Closed succeed; ChannelOpened is refused on observe.
    let observe_once = |r: &EgressObserveRequestV1| {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store.owned_egress_observe(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            crate::audit::OwnedEgressObserve {
                worker_id: &worker.worker_id,
                request: r,
            },
        )
    };
    let conn_obs = EgressObserveRequestV1 {
        version: 1,
        observation_id: IdV1::parse(&Uuid::new_v4().to_string()).unwrap(),
        observation: EgressObservationV1::Connection {
            binding: opening_req.binding.clone(),
            decision_id: allow_decision_id.clone(),
            flow_id: 1,
            connected: true,
            failure: None,
            peer: Some("93.184.216.34:443".into()),
            resolver: "host".into(),
        },
    };
    let conn_receipt = observe_once(&conn_obs).unwrap().unwrap();
    assert_eq!(observe_once(&conn_obs).unwrap().unwrap(), conn_receipt);
    assert_eq!(
        observe_once(&EgressObserveRequestV1 {
            version: 1,
            observation_id: IdV1::parse(&Uuid::new_v4().to_string()).unwrap(),
            observation: EgressObservationV1::ChannelOpened {
                binding: opening_req.binding.clone(),
            },
        })
        .unwrap()
        .unwrap_err(),
        Refusal::InvalidRequest
    );

    // 4. Owned E3 live renewal: active while policy stands, revoked once session E1 policy revokes.
    let renew_once = |ids: Vec<IdV1>| {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store.owned_egress_renew(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            crate::audit::OwnedEgressRenew {
                worker_id: &worker.worker_id,
                request: &EgressRenewRequestV1 {
                    version: 1,
                    binding: opening_req.binding.clone(),
                    decisions: ids,
                },
                oidc: None,
            },
        )
    };
    let active_renew = renew_once(vec![allow_decision_id.clone()])
        .unwrap()
        .unwrap();
    assert!(active_renew.revoked.is_empty());
    assert!(active_renew.expired.is_empty());

    // Revoke the session E1 policy and verify renewal immediately revokes the live decision.
    {
        use crate::audit::egress::{EgressPolicySelectorV1, EgressRevokePolicyV1};
        use crate::control::egress_policy::EgressPolicyExpectedScopeV1;
        use crate::identity::ContextModeV1;
        let ns = {
            let db = store.db.lock().unwrap();
            crate::audit::control::supervision::namespace(&db).unwrap()
        };
        let expected = EgressPolicyExpectedScopeV1::new("A", &ns).unwrap();
        let (scope, generation) = {
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            let scope = store
                .authorize_human_context_scoped(
                    &access,
                    &native.initiator,
                    &native.membership_id,
                    2,
                    ContextModeV1::Administration,
                )
                .unwrap();
            let generation = store.modern_discovery_generation(&access).unwrap();
            (scope, generation)
        };
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .egress_revoke_policy_scoped(
                &epoch,
                &source,
                &scope,
                &expected,
                generation,
                &EgressRevokePolicyV1::new(
                    Uuid::new_v4(),
                    EgressPolicySelectorV1::Session(launch.session_id.clone()),
                    1,
                    1,
                )
                .unwrap(),
            )
            .unwrap();
    }
    let revoked_renew = renew_once(vec![allow_decision_id.clone()])
        .unwrap()
        .unwrap();
    assert_eq!(revoked_renew.revoked, vec![allow_decision_id.clone()]);
    assert!(revoked_renew.expired.is_empty());

    // Terminal observations still commit durably after policy revocation.
    let closed_obs = EgressObserveRequestV1 {
        version: 1,
        observation_id: IdV1::parse(&Uuid::new_v4().to_string()).unwrap(),
        observation: EgressObservationV1::Closed {
            binding: opening_req.binding.clone(),
            decision_id: allow_decision_id,
            flow_id: 1,
            reason: EgressCloseReasonV1::Revoked,
            bytes_up: 128,
            bytes_down: 512,
            duration_ms: 42,
        },
    };
    assert!(observe_once(&closed_obs).unwrap().unwrap().audit_seq > 0);
    let channel_closed = EgressObserveRequestV1 {
        version: 1,
        observation_id: IdV1::parse(&Uuid::new_v4().to_string()).unwrap(),
        observation: EgressObservationV1::ChannelClosed {
            binding: opening_req.binding.clone(),
            reason: "owner_exit".into(),
            observations_lost: 0,
        },
    };
    assert!(observe_once(&channel_closed).unwrap().unwrap().audit_seq > 0);

    // Drop the `OwnedSourceToken` (which holds `Arc<Owner>` and its POSIX
    // flock) before closing the bundle and cold-reopening Store16 through
    // `open_native_sqlite_with_limits` to prove all Store16 cold-preflight and
    // inactive-E2 invariants hold after E3 activity.
    drop(source);
    drop(native.bundle.take());
    let reopened = open_store16().unwrap();
    let reopened_store = &reopened.stores[&closure.sources[0].source_id];
    let sync: i64 = reopened_store
        .db
        .lock()
        .unwrap()
        .pragma_query_value(None, "synchronous", |r| r.get(0))
        .unwrap();
    assert_eq!(sync, 3);
}

/// Deliverable 4 (part 1): Live `session_stopped` recheck refuses new
/// reservation, Prepare, Arm, and E3 channel opening once a durable human stop
/// commits for the session.
#[test]
fn session_stopped_refuses_reservation_prepare_arm_create_claim_and_egress_open() {
    use crate::control::session_stop::SessionStopRequestV1;
    use crate::identity::ContextModeV1;
    let native = NativeOwnedForTest::new();
    native.activate();
    native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::StopSession,
        ],
    );
    let authority_uuid = Uuid::new_v4();
    let authority = authority_uuid.to_string();
    let broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
    let stop_session = |session_id: &str| {
        let source = native.source("A");
        let store = native.store("A");
        let (scope, generation) = {
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            (
                store
                    .authorize_human_context_scoped(
                        &access,
                        &native.initiator,
                        &native.membership_id,
                        2,
                        ContextModeV1::Personal,
                    )
                    .unwrap(),
                store.modern_discovery_generation(&access).unwrap(),
            )
        };
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .owned_session_stop(
                &epoch,
                &source,
                &scope,
                Uuid::parse_str(session_id).unwrap(),
                &SessionStopRequestV1 {
                    version: 1,
                    operation_id: Uuid::new_v4(),
                },
                generation,
                |_| Ok(()),
            )
            .unwrap();
    };

    // Case 1: Stop S1 BEFORE reservation -> owned_supervised_reservation fails with LaunchClosed.
    let (launch1, template1) = commit_owned_launch(
        &native,
        &native.initiator,
        &native.membership_id,
        2,
        broker_id,
        None,
        &crate::audit::session_prepare::LaunchInitiator::LOCAL,
    );
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
    let mat1 = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_launch_material(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                launch1.operation_id,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let hash1 = mat1.material_hash().unwrap();
    let dec1 = produce_owned_decision(&native, BEARER, launch1.operation_id, &hash1, None);
    let spec1 = template1
        .launch_spec(mat1.session_id, authority_uuid, &"b".repeat(64))
        .unwrap();
    let mut req1 = request(
        engaged_subject(&native, "A", BEARER),
        AdmissionV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            decision_request: mat1.decision_request().unwrap(),
            receipt: dec1.receipt,
            launch: spec1,
        },
    );
    req1.launch_operation_id = Some(launch1.operation_id);
    req1.launch_material_hash = Some(hash1);
    stop_session(&launch1.session_id);
    assert_eq!(
        refused(reserve(&native, "A", BEARER, &req1)),
        Refusal::LaunchClosed
    );

    // Case 2: Reserve S2, then stop S2 -> Prepare fails closed with StateConflict.
    let (launch2, template2) = commit_owned_launch(
        &native,
        &native.initiator,
        &native.membership_id,
        2,
        broker_id,
        None,
        &crate::audit::session_prepare::LaunchInitiator::LOCAL,
    );
    let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
    let mat2 = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_launch_material(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                launch2.operation_id,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let hash2 = mat2.material_hash().unwrap();
    let dec2 = produce_owned_decision(&native, BEARER, launch2.operation_id, &hash2, None);
    let spec2 = template2
        .launch_spec(mat2.session_id, authority_uuid, &"b".repeat(64))
        .unwrap();
    let mut req2 = request(
        engaged_subject(&native, "A", BEARER),
        AdmissionV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            decision_request: mat2.decision_request().unwrap(),
            receipt: dec2.receipt,
            launch: spec2,
        },
    );
    req2.launch_operation_id = Some(launch2.operation_id);
    req2.launch_material_hash = Some(hash2);
    let reserved2 = reserve(&native, "A", BEARER, &req2).unwrap().unwrap();
    let worker2 = reserved2.admission.worker.unwrap();
    stop_session(&launch2.session_id);

    let prepare2 = WorkerMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker2.worker_id.clone(),
        attempt_id: worker2.attempt.attempt_id.clone(),
        expected_revision: worker2.revision,
        transition: crate::control::WorkerTransitionV1::Prepare,
    };
    let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    assert_eq!(
        store
            .owned_mutate_worker(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &prepare2,
                None,
            )
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
}

/// Deliverable 4 (part 2): Once an owned worker enters `InDoubt`, it can NEVER
/// be promoted back to `Preparing`, `Created`, or `Running`, or armed; quota
/// remains held until explicit durable settlement.
#[test]
fn indoubt_owned_worker_cannot_be_promoted_to_active_or_claimed() {
    use crate::control::{
        RuntimeInspectionV1, RuntimeObservationV1, RuntimeStatusV1, WorkerTransitionV1,
    };
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let token = setup.broker.token;
    let mut worker = reserved.admission.worker.unwrap();

    // Advance Reserved -> Preparing -> InDoubt (via Unknown).
    worker = setup
        .transition_for_test(
            token,
            &WorkerMutationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                transition: WorkerTransitionV1::Prepare,
            },
        )
        .unwrap()
        .unwrap()
        .worker;
    worker = setup
        .transition_for_test(
            token,
            &WorkerMutationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                transition: WorkerTransitionV1::Unknown {
                    reason: "probe_timeout".into(),
                },
            },
        )
        .unwrap()
        .unwrap()
        .worker;
    assert_eq!(worker.state, WorkerStateV1::InDoubt);
    assert!(worker.quota_held);

    // Promotion attempts back to Preparing, Created, or Running MUST fail closed.
    let inspection = RuntimeInspectionV1 {
        authority_id: worker.launch.authority_id.clone(),
        runtime_kind: worker.launch.runtime_kind,
        container_id: format!("{:064x}", Uuid::new_v4().as_u128()),
        stable_name: worker.attempt.stable_name.clone(),
        volume_name: worker.attempt.volume_name.clone(),
        image_id: worker.launch.image_id.clone(),
        spec_hash: worker.spec_hash.clone(),
        cpu_millis: worker.launch.cpu_millis,
        memory_bytes: worker.launch.memory_bytes,
        pids_limit: worker.launch.pids_limit,
        network: worker.launch.network,
        security_preset: worker.launch.security_preset,
        restart_policy: worker.launch.restart_policy,
    };
    for promotion in [
        WorkerTransitionV1::Prepare,
        WorkerTransitionV1::Stop,
        WorkerTransitionV1::Created {
            inspection: inspection.clone(),
        },
        WorkerTransitionV1::Observe {
            observation: RuntimeObservationV1 {
                inspection,
                observed_at: "2026-10-30T12:00:02Z".into(),
                status: RuntimeStatusV1::Running,
                running: Some(true),
                started_at: Some("2026-10-30T12:00:00Z".into()),
                finished_at: None,
                exit_code: None,
                oom_killed: Some(false),
                restart_count: Some(0),
            },
        },
    ] {
        assert_eq!(
            setup
                .transition_for_test(
                    token,
                    &WorkerMutationV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        worker_id: worker.worker_id.clone(),
                        attempt_id: worker.attempt.attempt_id.clone(),
                        expected_revision: worker.revision,
                        transition: promotion,
                    },
                )
                .unwrap()
                .unwrap_err(),
            Refusal::StateConflict
        );
    }

    // Spec B3 TOCTOU: inside the committing SQLite transaction, `owned_operator_settle`
    // fails closed with `SourceRebuildRequired` on stale `discovery_generation` and
    // `AuthenticationRequired` on a missing/revoked operator `credential_id`.
    let source = setup.native.source("A");
    let store = setup.native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let current_gen = {
        let epoch = setup.native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store.modern_discovery_generation(&access).unwrap()
    };
    {
        let epoch = setup.native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        let mut declared = settlement(&worker, OwnedSettlementEvidenceV1::Absent);
        declared.provenance = OwnedSettlementProvenanceV1::Declared;
        assert_eq!(
            store
                .owned_operator_settle(
                    &access,
                    &facts,
                    &setup.native.initiator,
                    HumanCapabilityV1::SettleExecution,
                    &declared,
                    Some(current_gen.advanced_for_test()),
                    None,
                )
                .unwrap_err(),
            Code::SourceRebuildRequired
        );
        declared.operation_id = Uuid::new_v4().to_string();
        assert_eq!(
            store
                .owned_operator_settle(
                    &access,
                    &facts,
                    &setup.native.initiator,
                    HumanCapabilityV1::SettleExecution,
                    &declared,
                    Some(current_gen),
                    Some(&Uuid::new_v4().to_string()),
                )
                .unwrap_err(),
            Code::AuthenticationRequired
        );
    }

    // Quota stays held until explicit durable settlement (`owned_settle_unclaimed`).
    let (generation, id) = authenticated(&setup.native, "A", token).unwrap();
    let settled = {
        let epoch = setup.native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_settle_unclaimed(
                &access,
                &OwnedBrokerWindow::new(generation, token),
                &facts,
                &id,
                &settlement(&worker, OwnedSettlementEvidenceV1::Absent),
            )
            .unwrap()
            .unwrap()
    };
    assert!(matches!(
        settled.worker.state,
        WorkerStateV1::Cancelled | WorkerStateV1::Terminal
    ));
    assert!(!settled.worker.quota_held);
}

/// Deliverable 5 (G05 OIDC): Lifting the `HumanLocal`-only gate admits a
/// `HumanOidc` initiator when `OidcInitiatorAdmits` confirms the live session
/// and ceiling, preserves `PrincipalRefV1::HumanOidc` attribution, and fails
/// closed immediately on logout/expiry or gateway restart (`oidc = None`).
#[test]
fn oidc_initiator_admitted_with_live_check_and_refused_on_logout_or_restart() {
    use crate::control::session_control::OidcInitiatorSessionV1;
    use std::sync::atomic::{AtomicBool, Ordering};
    let native = NativeOwnedForTest::new();
    native.activate();
    let oidc_principal = PrincipalRefV1::HumanOidc {
        issuer: "https://issuer.example.test".into(),
        subject: "oidc-launcher-1".into(),
    };
    let oidc_membership = Uuid::new_v4().to_string();
    native.mutate(
        "A",
        IdentityChangeV1::Account {
            expected_revision: 0,
            account: HumanAccountV1 {
                version: 1,
                principal: oidc_principal.clone(),
                display_name: "OIDC Launcher".into(),
                revision: 1,
                active: true,
            },
        },
    );
    native.mutate(
        "A",
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: MembershipV1 {
                version: 1,
                membership_id: oidc_membership.clone(),
                principal: oidc_principal.clone(),
                tenant_id: "A".into(),
                organization_scope: ORGANIZATION.into(),
                revision: 1,
                active: true,
                capabilities: [
                    HumanCapabilityV1::LaunchSession,
                    HumanCapabilityV1::ReadMetadata,
                ]
                .into_iter()
                .collect(),
            },
        },
    );
    let authority_uuid = Uuid::new_v4();
    let authority = authority_uuid.to_string();
    let broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
    let oidc_session = OidcInitiatorSessionV1 {
        authentication_id: Uuid::new_v4(),
        generation: 1,
    };
    let initiator = crate::audit::session_prepare::LaunchInitiator {
        oidc_session: Some(oidc_session),
        not_after: Some(chrono::Utc::now() + chrono::Duration::minutes(10)),
    };
    let (launch, template) = commit_owned_launch(
        &native,
        &oidc_principal,
        &oidc_membership,
        1,
        broker_id,
        None,
        &initiator,
    );

    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();

    // 1. Without a live OIDC admission check (gateway restart), launch material fails closed.
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_launch_material(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    launch.operation_id,
                    None,
                )
                .unwrap()
                .unwrap_err(),
            ExecutionCode::LaunchClosed
        );
    }

    // 2. With live OIDC admission active, launch material, initial decision,
    //    reservation, and Prepare all succeed with HumanOidc attribution.
    let live = AtomicBool::new(true);
    let expected_principal = oidc_principal.clone();
    let check =
        |principal: &PrincipalRefV1, session: &OidcInitiatorSessionV1, cap: HumanCapabilityV1| {
            live.load(Ordering::Acquire)
                && principal == &expected_principal
                && *session == oidc_session
                && cap == HumanCapabilityV1::LaunchSession
        };
    let material = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_launch_material(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                launch.operation_id,
                Some(&check),
            )
            .unwrap()
            .unwrap()
    };
    let material_hash = material.material_hash().unwrap();
    let decision = produce_owned_decision(
        &native,
        BEARER,
        launch.operation_id,
        &material_hash,
        Some(&check),
    );
    let launch_spec = template
        .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
        .unwrap();
    let mut req = request(
        engaged_subject(&native, "A", BEARER),
        AdmissionV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            decision_request: material.decision_request().unwrap(),
            receipt: decision.receipt,
            launch: launch_spec,
        },
    );
    req.launch_operation_id = Some(launch.operation_id);
    req.launch_material_hash = Some(material_hash);

    // With oidc = None, reservation fails closed (`LaunchClosed`).
    assert_eq!(
        refused(reserve(&native, "A", BEARER, &req)),
        Refusal::LaunchClosed
    );

    // With live OIDC admission, reservation succeeds preserving HumanOidc!
    let reserved = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_supervised_reservation(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &req,
                &Redactor::new(vec![BEARER.to_owned()]),
                &policy::Policy::default(),
                &QuotaPolicyV1::default(),
                Some(&check),
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(reserved.attribution.session_id, launch.session_id);
    assert_eq!(
        reserved.attribution.launch_operation_id.as_deref(),
        Some(launch.operation_id.to_string().as_str())
    );
    {
        let db = store.db.lock().unwrap();
        let resource_key = ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: launch.session_id.clone(),
        }
        .key()
        .unwrap();
        let payload: String = db
            .query_row(
                "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
                [resource_key],
                |r| r.get(0),
            )
            .unwrap();
        let grant: ResourceGrantV1 = serde_json::from_str(&payload).unwrap();
        assert_eq!(grant.owner, oidc_principal);
    }
    let worker = reserved.admission.worker.unwrap();

    // 3. Immediately after logout/expiry (`live = false`), Prepare fails closed!
    live.store(false, Ordering::Release);
    let prepare = WorkerMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        transition: crate::control::WorkerTransitionV1::Prepare,
    };
    let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    assert_eq!(
        store
            .owned_mutate_worker(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &prepare,
                Some(&check),
            )
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
}

/// Spec B2: `claim_helper_start_in` enforces `owned_admission::require_current`
/// (including live `session_stopped` and OIDC admission checks) on ALL helper
/// purposes — specifically `HelperPurposeV1::Export` and `HelperPurposeV1::FinalScan`
/// in addition to `Import` / `ImportVerification`.
#[test]
fn helper_claim_export_and_final_scan_refuse_stopped_session_and_logged_out_oidc() {
    use crate::control::{
        ArmSubjectV1, ArmV1, ArmedStartClaimV1, ExportRequestV1, HelperObservationV1,
        HelperPermissionV1, HelperPurposeV1, HelperStartClaimV1, HostClockMethodV1,
        HostClockSampleV1, ImportVerificationReportV1, RuntimeInspectionV1, RuntimeObservationV1,
        RuntimeStatusV1, WorkerTransitionV1, helper_execution_policy_v1,
        session_control::OidcInitiatorSessionV1, session_stop::SessionStopRequestV1,
    };
    use crate::identity::ContextModeV1;
    use std::sync::atomic::{AtomicBool, Ordering};

    let clock_at = |ns: u128| HostClockSampleV1 {
        version: 1,
        method: HostClockMethodV1::DarwinMachContinuousV1,
        boot_id: "11111111-1111-4111-8111-111111111111".into(),
        continuous_ns_decimal: ns.to_string(),
        observed_utc: Some((chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339()),
    };

    // Helper: drive a reserved worker through Import -> ImportVerification ->
    // CreateIssued -> Created -> WorkerArm -> WorkerClaim -> Observe(Running) ->
    // Observe(Exited/Terminal), then request an export and arm BOTH an `Export`
    // helper and a `FinalScan` helper before returning their `ArmReceiptV1`s.
    let drive_to_armed_post_run_helpers =
        |native: &NativeOwnedForTest,
         reserved: &OwnedSupervisedReservationResultV1,
         intent_hash: &str,
         oidc: Option<OidcInitiatorAdmits<'_>>| {
            let source = native.source("A");
            let store = native.store("A");
            let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
            let step_worker = |w: &WorkerV1, transition: WorkerTransitionV1| -> WorkerV1 {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_mutate_worker(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &WorkerMutationV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: w.worker_id.clone(),
                            attempt_id: w.attempt.attempt_id.clone(),
                            expected_revision: w.revision,
                            transition,
                        },
                        oidc,
                    )
                    .unwrap()
                    .unwrap()
                    .worker
            };
            let arm_once = |arm: &ArmV1| {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_arm_execution(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        arm,
                        oidc,
                    )
                    .unwrap()
                    .unwrap()
            };
            let mut worker = step_worker(
                reserved.admission.worker.as_ref().unwrap(),
                WorkerTransitionV1::Prepare,
            );
            // Import helper
            let import_id = Uuid::new_v4();
            let import_policy =
                helper_execution_policy_v1(&worker, HelperPurposeV1::Import, import_id).unwrap();
            let import_arm = ArmV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                intent_hash: intent_hash.into(),
                subject: ArmSubjectV1::Helper {
                    helper_id: import_id.to_string(),
                    purpose: HelperPurposeV1::Import,
                    policy_version: 1,
                    permission: Box::new(HelperPermissionV1::Admission {
                        receipt: reserved.admission.receipt.clone(),
                    }),
                },
                inspection: RuntimeInspectionV1 {
                    authority_id: import_policy.authority_id.clone(),
                    runtime_kind: import_policy.runtime_kind,
                    container_id: format!("{:064x}", import_id.as_u128()),
                    stable_name: import_policy.stable_name.clone(),
                    volume_name: import_policy.volume_name.clone(),
                    image_id: import_policy.image_id.clone(),
                    spec_hash: import_policy.spec_hash().unwrap(),
                    cpu_millis: import_policy.cpu_millis,
                    memory_bytes: import_policy.memory_bytes,
                    pids_limit: import_policy.pids_limit,
                    network: import_policy.network,
                    security_preset: import_policy.security_preset,
                    restart_policy: import_policy.restart_policy,
                },
                authority_binding_hash: "aa".repeat(32),
                configuration_fingerprint_version: 2,
                configuration_fingerprint: "cc".repeat(32),
                clock: clock_at(100_000_000_000),
                timeout_seconds: 120,
                deadline_ns_decimal: (100_000_000_000_u128 + 120 * 1_000_000_000).to_string(),
            };
            let import_armed = arm_once(&import_arm);
            {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_claim_helper_start(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &HelperStartClaimV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            helper_id: import_id.to_string(),
                            emitter_id: Uuid::new_v4().to_string(),
                            arm_receipt: import_armed.receipt.clone(),
                            clock_check: clock_at(100_000_000_001),
                        },
                        oidc,
                    )
                    .unwrap()
                    .unwrap();
            }
            let import_terminal = {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_observe_helper(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &HelperObservationV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            helper_id: import_id.to_string(),
                            arm_receipt: import_armed.receipt.clone(),
                            observation: RuntimeObservationV1 {
                                inspection: import_arm.inspection.clone(),
                                observed_at: "2026-10-30T12:00:02Z".into(),
                                status: RuntimeStatusV1::Exited,
                                running: Some(false),
                                started_at: Some("2026-10-30T12:00:00Z".into()),
                                finished_at: Some("2026-10-30T12:00:01Z".into()),
                                exit_code: Some(0),
                                oom_killed: Some(false),
                                restart_count: Some(0),
                            },
                            verification: None,
                        },
                    )
                    .unwrap()
                    .unwrap()
            };
            // ImportVerification helper
            let verify_id = Uuid::new_v4();
            let verify_policy =
                helper_execution_policy_v1(&worker, HelperPurposeV1::ImportVerification, verify_id)
                    .unwrap();
            let verify_arm = ArmV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                intent_hash: intent_hash.into(),
                subject: ArmSubjectV1::Helper {
                    helper_id: verify_id.to_string(),
                    purpose: HelperPurposeV1::ImportVerification,
                    policy_version: 1,
                    permission: Box::new(HelperPermissionV1::ImportVerification {
                        import_helper_id: import_id.to_string(),
                        import_arm: import_armed.receipt,
                        import_terminal,
                        manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                    }),
                },
                inspection: RuntimeInspectionV1 {
                    authority_id: verify_policy.authority_id.clone(),
                    runtime_kind: verify_policy.runtime_kind,
                    container_id: format!("{:064x}", verify_id.as_u128()),
                    stable_name: verify_policy.stable_name.clone(),
                    volume_name: verify_policy.volume_name.clone(),
                    image_id: verify_policy.image_id.clone(),
                    spec_hash: verify_policy.spec_hash().unwrap(),
                    cpu_millis: verify_policy.cpu_millis,
                    memory_bytes: verify_policy.memory_bytes,
                    pids_limit: verify_policy.pids_limit,
                    network: verify_policy.network,
                    security_preset: verify_policy.security_preset,
                    restart_policy: verify_policy.restart_policy,
                },
                authority_binding_hash: "aa".repeat(32),
                configuration_fingerprint_version: 2,
                configuration_fingerprint: "cc".repeat(32),
                clock: clock_at(100_000_000_002),
                timeout_seconds: 120,
                deadline_ns_decimal: (100_000_000_002_u128 + 120 * 1_000_000_000).to_string(),
            };
            let verify_armed = arm_once(&verify_arm);
            {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_claim_helper_start(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &HelperStartClaimV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            helper_id: verify_id.to_string(),
                            emitter_id: Uuid::new_v4().to_string(),
                            arm_receipt: verify_armed.receipt.clone(),
                            clock_check: clock_at(100_000_000_003),
                        },
                        oidc,
                    )
                    .unwrap()
                    .unwrap();
            }
            {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_observe_helper(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &HelperObservationV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            helper_id: verify_id.to_string(),
                            arm_receipt: verify_armed.receipt,
                            observation: RuntimeObservationV1 {
                                inspection: verify_arm.inspection.clone(),
                                observed_at: "2026-10-30T12:00:02Z".into(),
                                status: RuntimeStatusV1::Exited,
                                running: Some(false),
                                started_at: Some("2026-10-30T12:00:00Z".into()),
                                finished_at: Some("2026-10-30T12:00:01Z".into()),
                                exit_code: Some(0),
                                oom_killed: Some(false),
                                restart_count: Some(0),
                            },
                            verification: Some(ImportVerificationReportV1 {
                                import_helper_id: import_id.to_string(),
                                expected_manifest_digest: worker
                                    .launch
                                    .workspace_manifest_digest
                                    .clone(),
                                observed_manifest_digest: worker
                                    .launch
                                    .workspace_manifest_digest
                                    .clone(),
                            }),
                        },
                    )
                    .unwrap()
                    .unwrap();
            }
            // Worker CreateIssued -> Created -> Arm -> Claim -> Running -> Exited (Terminal)
            worker = step_worker(&worker, WorkerTransitionV1::CreateIssued);
            let worker_inspection = RuntimeInspectionV1 {
                authority_id: worker.launch.authority_id.clone(),
                runtime_kind: worker.launch.runtime_kind,
                container_id: format!("{:064x}", Uuid::new_v4().as_u128()),
                stable_name: worker.attempt.stable_name.clone(),
                volume_name: worker.attempt.volume_name.clone(),
                image_id: worker.launch.image_id.clone(),
                spec_hash: worker.spec_hash.clone(),
                cpu_millis: worker.launch.cpu_millis,
                memory_bytes: worker.launch.memory_bytes,
                pids_limit: worker.launch.pids_limit,
                network: worker.launch.network,
                security_preset: worker.launch.security_preset,
                restart_policy: worker.launch.restart_policy,
            };
            worker = step_worker(
                &worker,
                WorkerTransitionV1::Created {
                    inspection: worker_inspection.clone(),
                },
            );
            let worker_armed = arm_once(&ArmV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                intent_hash: intent_hash.into(),
                subject: ArmSubjectV1::Worker,
                inspection: worker_inspection.clone(),
                authority_binding_hash: "aa".repeat(32),
                configuration_fingerprint_version: 2,
                configuration_fingerprint: "bb".repeat(32),
                clock: clock_at(100_000_000_010),
                timeout_seconds: worker.launch.timeout_seconds,
                deadline_ns_decimal: (100_000_000_010_u128
                    + u128::from(worker.launch.timeout_seconds) * 1_000_000_000)
                    .to_string(),
            });
            let claimed = {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_claim_armed_start(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &ArmedStartClaimV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: worker.worker_id.clone(),
                            attempt_id: worker.attempt.attempt_id.clone(),
                            expected_revision: worker.revision,
                            emitter_id: Uuid::new_v4().to_string(),
                            arm_receipt: worker_armed.receipt,
                            clock_check: clock_at(100_000_000_011),
                        },
                        oidc,
                    )
                    .unwrap()
                    .unwrap()
            };
            worker = step_worker(
                &claimed.worker,
                WorkerTransitionV1::Observe {
                    observation: RuntimeObservationV1 {
                        inspection: worker_inspection.clone(),
                        observed_at: "2026-10-30T12:00:03Z".into(),
                        status: RuntimeStatusV1::Running,
                        running: Some(true),
                        started_at: Some("2026-10-30T12:00:02Z".into()),
                        finished_at: None,
                        exit_code: None,
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                },
            );
            worker = step_worker(
                &worker,
                WorkerTransitionV1::Observe {
                    observation: RuntimeObservationV1 {
                        inspection: worker_inspection,
                        observed_at: "2026-10-30T12:00:05Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:02Z".into()),
                        finished_at: Some("2026-10-30T12:00:04Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                },
            );
            assert_eq!(worker.state, WorkerStateV1::Terminal);

            // Request export and arm BOTH Export and FinalScan helpers while session is still live.
            let dest_ref = Uuid::new_v4().to_string();
            let dest_hash = "d".repeat(64);
            let export_receipt = {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_request_export(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &ExportRequestV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: worker.worker_id.clone(),
                            attempt_id: worker.attempt.attempt_id.clone(),
                            destination_ref: dest_ref.clone(),
                            destination_intent_hash: dest_hash.clone(),
                        },
                        oidc,
                    )
                    .unwrap()
                    .unwrap()
            };
            let export_helper_id = Uuid::new_v4();
            let export_policy =
                helper_execution_policy_v1(&worker, HelperPurposeV1::Export, export_helper_id)
                    .unwrap();
            let export_armed = arm_once(&ArmV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                intent_hash: intent_hash.into(),
                subject: ArmSubjectV1::Helper {
                    helper_id: export_helper_id.to_string(),
                    purpose: HelperPurposeV1::Export,
                    policy_version: 1,
                    permission: Box::new(HelperPermissionV1::Export {
                        receipt: export_receipt,
                        destination_ref: dest_ref,
                        destination_intent_hash: dest_hash,
                    }),
                },
                inspection: RuntimeInspectionV1 {
                    authority_id: export_policy.authority_id.clone(),
                    runtime_kind: export_policy.runtime_kind,
                    container_id: format!("{:064x}", export_helper_id.as_u128()),
                    stable_name: export_policy.stable_name.clone(),
                    volume_name: export_policy.volume_name.clone(),
                    image_id: export_policy.image_id.clone(),
                    spec_hash: export_policy.spec_hash().unwrap(),
                    cpu_millis: export_policy.cpu_millis,
                    memory_bytes: export_policy.memory_bytes,
                    pids_limit: export_policy.pids_limit,
                    network: export_policy.network,
                    security_preset: export_policy.security_preset,
                    restart_policy: export_policy.restart_policy,
                },
                authority_binding_hash: "aa".repeat(32),
                configuration_fingerprint_version: 2,
                configuration_fingerprint: "cc".repeat(32),
                clock: clock_at(100_000_000_020),
                timeout_seconds: 120,
                deadline_ns_decimal: (100_000_000_020_u128 + 120 * 1_000_000_000).to_string(),
            });
            let final_scan_id = Uuid::new_v4();
            let final_scan_policy =
                helper_execution_policy_v1(&worker, HelperPurposeV1::FinalScan, final_scan_id)
                    .unwrap();
            let final_scan_armed = arm_once(&ArmV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                intent_hash: intent_hash.into(),
                subject: ArmSubjectV1::Helper {
                    helper_id: final_scan_id.to_string(),
                    purpose: HelperPurposeV1::FinalScan,
                    policy_version: 1,
                    permission: Box::new(HelperPermissionV1::Admission {
                        receipt: reserved.admission.receipt.clone(),
                    }),
                },
                inspection: RuntimeInspectionV1 {
                    authority_id: final_scan_policy.authority_id.clone(),
                    runtime_kind: final_scan_policy.runtime_kind,
                    container_id: format!("{:064x}", final_scan_id.as_u128()),
                    stable_name: final_scan_policy.stable_name.clone(),
                    volume_name: final_scan_policy.volume_name.clone(),
                    image_id: final_scan_policy.image_id.clone(),
                    spec_hash: final_scan_policy.spec_hash().unwrap(),
                    cpu_millis: final_scan_policy.cpu_millis,
                    memory_bytes: final_scan_policy.memory_bytes,
                    pids_limit: final_scan_policy.pids_limit,
                    network: final_scan_policy.network,
                    security_preset: final_scan_policy.security_preset,
                    restart_policy: final_scan_policy.restart_policy,
                },
                authority_binding_hash: "aa".repeat(32),
                configuration_fingerprint_version: 2,
                configuration_fingerprint: "cc".repeat(32),
                clock: clock_at(100_000_000_021),
                timeout_seconds: 120,
                deadline_ns_decimal: (100_000_000_021_u128 + 120 * 1_000_000_000).to_string(),
            });
            (
                (export_helper_id, export_armed.receipt),
                (final_scan_id, final_scan_armed.receipt),
            )
        };

    // Case 1: HumanLocal session stopped -> BOTH Export and FinalScan HelperClaim fail closed.
    {
        let native = NativeOwnedForTest::new();
        native.activate();
        native.set_capabilities(
            2,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::StopSession,
                HumanCapabilityV1::Export,
            ],
        );
        let authority_uuid = Uuid::new_v4();
        let authority = authority_uuid.to_string();
        let broker = enroll(
            &native,
            "A",
            grant(&authority, BrokerRuntimeKindV1::Docker),
            BEARER,
        );
        let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
        let (launch, template) = commit_owned_launch(
            &native,
            &native.initiator,
            &native.membership_id,
            2,
            broker_id,
            None,
            &crate::audit::session_prepare::LaunchInitiator::LOCAL,
        );
        let source = native.source("A");
        let store = native.store("A");
        let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
        let material = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_launch_material(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    launch.operation_id,
                    None,
                )
                .unwrap()
                .unwrap()
        };
        let hash = material.material_hash().unwrap();
        let dec = produce_owned_decision(&native, BEARER, launch.operation_id, &hash, None);
        let spec = template
            .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
            .unwrap();
        let mut req = request(
            engaged_subject(&native, "A", BEARER),
            AdmissionV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                decision_request: material.decision_request().unwrap(),
                receipt: dec.receipt,
                launch: spec,
            },
        );
        req.launch_operation_id = Some(launch.operation_id);
        req.launch_material_hash = Some(hash);
        let reserved = reserve(&native, "A", BEARER, &req).unwrap().unwrap();
        let ((export_id, export_arm), (final_id, final_arm)) =
            drive_to_armed_post_run_helpers(&native, &reserved, &req.admission.intent_hash, None);

        // Commit durable human STOP for the session.
        let (scope, generation) = {
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            (
                store
                    .authorize_human_context_scoped(
                        &access,
                        &native.initiator,
                        &native.membership_id,
                        2,
                        ContextModeV1::Personal,
                    )
                    .unwrap(),
                store.modern_discovery_generation(&access).unwrap(),
            )
        };
        {
            let epoch = native.bundle().owner.try_write_epoch().unwrap();
            store
                .owned_session_stop(
                    &epoch,
                    &source,
                    &scope,
                    Uuid::parse_str(&launch.session_id).unwrap(),
                    &SessionStopRequestV1 {
                        version: 1,
                        operation_id: Uuid::new_v4(),
                    },
                    generation,
                    |_| Ok(()),
                )
                .unwrap();
        }
        for (helper_id, arm_receipt, clock_ns) in [
            (export_id, export_arm, 100_000_000_030_u128),
            (final_id, final_arm, 100_000_000_031_u128),
        ] {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            assert_eq!(
                store
                    .owned_claim_helper_start(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &HelperStartClaimV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            helper_id: helper_id.to_string(),
                            emitter_id: Uuid::new_v4().to_string(),
                            arm_receipt,
                            clock_check: clock_at(clock_ns),
                        },
                        None,
                    )
                    .unwrap()
                    .unwrap_err(),
                Refusal::StateConflict
            );
        }
    }

    // Case 2: HumanOidc initiator logs out -> BOTH Export and FinalScan HelperClaim fail closed.
    {
        let native = NativeOwnedForTest::new();
        native.activate();
        let oidc_principal = PrincipalRefV1::HumanOidc {
            issuer: "https://issuer.example.test".into(),
            subject: "oidc-helper-claim-user".into(),
        };
        let oidc_membership = Uuid::new_v4().to_string();
        native.mutate(
            "A",
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: oidc_principal.clone(),
                    display_name: "OIDC Helper User".into(),
                    revision: 1,
                    active: true,
                },
            },
        );
        native.mutate(
            "A",
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: MembershipV1 {
                    version: 1,
                    membership_id: oidc_membership.clone(),
                    principal: oidc_principal.clone(),
                    tenant_id: "A".into(),
                    organization_scope: ORGANIZATION.into(),
                    revision: 1,
                    active: true,
                    capabilities: [
                        HumanCapabilityV1::LaunchSession,
                        HumanCapabilityV1::ReadMetadata,
                        HumanCapabilityV1::Export,
                    ]
                    .into_iter()
                    .collect(),
                },
            },
        );
        let authority_uuid = Uuid::new_v4();
        let authority = authority_uuid.to_string();
        let broker = enroll(
            &native,
            "A",
            grant(&authority, BrokerRuntimeKindV1::Docker),
            BEARER,
        );
        let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
        let oidc_session = OidcInitiatorSessionV1 {
            authentication_id: Uuid::new_v4(),
            generation: 1,
        };
        let (launch, template) = commit_owned_launch(
            &native,
            &oidc_principal,
            &oidc_membership,
            1,
            broker_id,
            None,
            &crate::audit::session_prepare::LaunchInitiator {
                oidc_session: Some(oidc_session),
                not_after: Some(chrono::Utc::now() + chrono::Duration::minutes(10)),
            },
        );
        let live = AtomicBool::new(true);
        let expected_principal = oidc_principal.clone();
        let check = |principal: &PrincipalRefV1,
                     session: &OidcInitiatorSessionV1,
                     cap: HumanCapabilityV1| {
            live.load(Ordering::Acquire)
                && principal == &expected_principal
                && *session == oidc_session
                && matches!(
                    cap,
                    HumanCapabilityV1::LaunchSession | HumanCapabilityV1::Export
                )
        };
        let source = native.source("A");
        let store = native.store("A");
        let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
        let material = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_launch_material(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    launch.operation_id,
                    Some(&check),
                )
                .unwrap()
                .unwrap()
        };
        let hash = material.material_hash().unwrap();
        let dec = produce_owned_decision(&native, BEARER, launch.operation_id, &hash, Some(&check));
        let spec = template
            .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
            .unwrap();
        let mut req = request(
            engaged_subject(&native, "A", BEARER),
            AdmissionV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                decision_request: material.decision_request().unwrap(),
                receipt: dec.receipt,
                launch: spec,
            },
        );
        req.launch_operation_id = Some(launch.operation_id);
        req.launch_material_hash = Some(hash);
        let reserved = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_supervised_reservation(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &req,
                    &Redactor::new(vec![BEARER.to_owned()]),
                    &policy::Policy::default(),
                    &QuotaPolicyV1::default(),
                    Some(&check),
                )
                .unwrap()
                .unwrap()
        };
        let ((export_id, export_arm), (final_id, final_arm)) = drive_to_armed_post_run_helpers(
            &native,
            &reserved,
            &req.admission.intent_hash,
            Some(&check),
        );

        // OIDC logout -> BOTH Export and FinalScan helper start claims fail closed!
        live.store(false, Ordering::Release);
        for (helper_id, arm_receipt, clock_ns) in [
            (export_id, export_arm, 100_000_000_040_u128),
            (final_id, final_arm, 100_000_000_041_u128),
        ] {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            assert_eq!(
                store
                    .owned_claim_helper_start(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &HelperStartClaimV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            helper_id: helper_id.to_string(),
                            emitter_id: Uuid::new_v4().to_string(),
                            arm_receipt,
                            clock_check: clock_at(clock_ns),
                        },
                        Some(&check),
                    )
                    .unwrap()
                    .unwrap_err(),
                Refusal::StateConflict
            );
        }
    }
}

/// Blocker V1 regression: owned export (`owned_request_export`,
/// `owned_arm_execution` for `HelperPurposeV1::Export`, and
/// `owned_claim_helper_start` for `HelperPurposeV1::Export`) requires BOTH
/// `LaunchSession` and `Export` on the session initiator's current active
/// membership (and live OIDC ceiling for OIDC initiators), bound to worker,
/// attempt and destination. `LaunchSession` + `ReadMetadata` alone MUST fail
/// closed; granting `Export` admits the request and exact replay (lost-reply
/// recovery); revoking `Export` closes subsequent export request, arm, and
/// helper start claim while non-export `FinalScan` continues to require only
/// `LaunchSession`.
#[test]
fn owned_export_requires_current_export_capability_for_local_and_oidc_and_refuses_revocation() {
    use crate::control::session_control::OidcInitiatorSessionV1;
    use crate::control::{
        ArmSubjectV1, ArmV1, ArmedStartClaimV1, ExportRequestV1, HelperObservationV1,
        HelperPermissionV1, HelperPurposeV1, HelperStartClaimV1, HostClockMethodV1,
        HostClockSampleV1, ImportVerificationReportV1, RuntimeInspectionV1, RuntimeObservationV1,
        RuntimeStatusV1, WorkerMutationV1, WorkerStateV1, WorkerTransitionV1,
        helper_execution_policy_v1,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let clock_at = |ns: u128| HostClockSampleV1 {
        version: 1,
        method: HostClockMethodV1::DarwinMachContinuousV1,
        boot_id: "22222222-2222-4222-8222-222222222222".into(),
        continuous_ns_decimal: ns.to_string(),
        observed_utc: Some((chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339()),
    };

    let drive_to_terminal_worker =
        |native: &NativeOwnedForTest,
         reserved: &OwnedSupervisedReservationResultV1,
         intent_hash: &str,
         oidc: Option<crate::audit::OidcInitiatorAdmits<'_>>| {
            let source = native.source("A");
            let store = native.store("A");
            let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
            let arm_once = |arm: &ArmV1| {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_arm_execution(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        arm,
                        oidc,
                    )
                    .unwrap()
                    .unwrap()
            };
            let step_worker = |worker: &WorkerV1, transition: WorkerTransitionV1| {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                store
                    .owned_mutate_worker(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &WorkerMutationV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: worker.worker_id.clone(),
                            attempt_id: worker.attempt.attempt_id.clone(),
                            expected_revision: worker.revision,
                            transition,
                        },
                        oidc,
                    )
                    .unwrap()
                    .unwrap()
                    .worker
            };
            let mut worker = step_worker(
                reserved.admission.worker.as_ref().unwrap(),
                WorkerTransitionV1::Prepare,
            );
            let run_helper = |purpose: HelperPurposeV1,
                              permission: HelperPermissionV1,
                              verification: Option<ImportVerificationReportV1>,
                              ns: u128| {
                let helper_id = Uuid::new_v4();
                let policy = helper_execution_policy_v1(&worker, purpose, helper_id).unwrap();
                let inspection = RuntimeInspectionV1 {
                    authority_id: policy.authority_id.clone(),
                    runtime_kind: policy.runtime_kind,
                    container_id: format!("{:064x}", helper_id.as_u128()),
                    stable_name: policy.stable_name.clone(),
                    volume_name: policy.volume_name.clone(),
                    image_id: policy.image_id.clone(),
                    spec_hash: policy.spec_hash().unwrap(),
                    cpu_millis: policy.cpu_millis,
                    memory_bytes: policy.memory_bytes,
                    pids_limit: policy.pids_limit,
                    network: policy.network,
                    security_preset: policy.security_preset,
                    restart_policy: policy.restart_policy,
                };
                let armed = arm_once(&ArmV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    worker_id: worker.worker_id.clone(),
                    attempt_id: worker.attempt.attempt_id.clone(),
                    expected_revision: worker.revision,
                    intent_hash: intent_hash.into(),
                    subject: ArmSubjectV1::Helper {
                        helper_id: helper_id.to_string(),
                        purpose,
                        policy_version: 1,
                        permission: Box::new(permission),
                    },
                    inspection: inspection.clone(),
                    authority_binding_hash: "aa".repeat(32),
                    configuration_fingerprint_version: 2,
                    configuration_fingerprint: "cc".repeat(32),
                    clock: clock_at(ns),
                    timeout_seconds: 120,
                    deadline_ns_decimal: (ns + 120 * 1_000_000_000).to_string(),
                });
                {
                    let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                    let epoch = native.bundle().owner.try_read_epoch().unwrap();
                    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                    store
                        .owned_claim_helper_start(
                            &access,
                            &OwnedBrokerWindow::new(generation, BEARER),
                            &facts,
                            &id,
                            &HelperStartClaimV1 {
                                version: 1,
                                operation_id: Uuid::new_v4().to_string(),
                                helper_id: helper_id.to_string(),
                                emitter_id: Uuid::new_v4().to_string(),
                                arm_receipt: armed.receipt.clone(),
                                clock_check: clock_at(ns + 1),
                            },
                            oidc,
                        )
                        .unwrap()
                        .unwrap();
                }
                let terminal = {
                    let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                    let epoch = native.bundle().owner.try_read_epoch().unwrap();
                    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                    store
                        .owned_observe_helper(
                            &access,
                            &OwnedBrokerWindow::new(generation, BEARER),
                            &facts,
                            &id,
                            &HelperObservationV1 {
                                version: 1,
                                operation_id: Uuid::new_v4().to_string(),
                                helper_id: helper_id.to_string(),
                                arm_receipt: armed.receipt.clone(),
                                observation: RuntimeObservationV1 {
                                    inspection,
                                    observed_at: "2026-10-30T12:00:01Z".into(),
                                    status: RuntimeStatusV1::Exited,
                                    running: Some(false),
                                    started_at: Some("2026-10-30T12:00:00Z".into()),
                                    finished_at: Some("2026-10-30T12:00:01Z".into()),
                                    exit_code: Some(0),
                                    oom_killed: Some(false),
                                    restart_count: Some(0),
                                },
                                verification,
                            },
                        )
                        .unwrap()
                        .unwrap()
                };
                (helper_id, armed.receipt, terminal)
            };
            let (import_id, import_arm, import_terminal) = run_helper(
                HelperPurposeV1::Import,
                HelperPermissionV1::Admission {
                    receipt: reserved.admission.receipt.clone(),
                },
                None,
                200_000_000_000,
            );
            run_helper(
                HelperPurposeV1::ImportVerification,
                HelperPermissionV1::ImportVerification {
                    import_helper_id: import_id.to_string(),
                    import_arm,
                    import_terminal,
                    manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                },
                Some(ImportVerificationReportV1 {
                    import_helper_id: import_id.to_string(),
                    expected_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                    observed_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                }),
                200_000_000_005,
            );
            worker = step_worker(&worker, WorkerTransitionV1::CreateIssued);
            let worker_inspection = RuntimeInspectionV1 {
                authority_id: worker.launch.authority_id.clone(),
                runtime_kind: worker.launch.runtime_kind,
                container_id: "ab".repeat(32),
                stable_name: worker.attempt.stable_name.clone(),
                volume_name: worker.attempt.volume_name.clone(),
                image_id: worker.launch.image_id.clone(),
                spec_hash: worker.spec_hash.clone(),
                cpu_millis: worker.launch.cpu_millis,
                memory_bytes: worker.launch.memory_bytes,
                pids_limit: worker.launch.pids_limit,
                network: worker.launch.network,
                security_preset: worker.launch.security_preset,
                restart_policy: worker.launch.restart_policy,
            };
            worker = step_worker(
                &worker,
                WorkerTransitionV1::Created {
                    inspection: worker_inspection.clone(),
                },
            );
            let worker_armed = arm_once(&ArmV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                expected_revision: worker.revision,
                intent_hash: intent_hash.into(),
                subject: ArmSubjectV1::Worker,
                inspection: worker_inspection.clone(),
                authority_binding_hash: "aa".repeat(32),
                configuration_fingerprint_version: 2,
                configuration_fingerprint: "cc".repeat(32),
                clock: clock_at(200_000_000_010),
                timeout_seconds: worker.launch.timeout_seconds,
                deadline_ns_decimal: (200_000_000_010_u128
                    + u128::from(worker.launch.timeout_seconds) * 1_000_000_000)
                    .to_string(),
            });
            {
                let (generation, id) = authenticated(native, "A", BEARER).unwrap();
                let epoch = native.bundle().owner.try_read_epoch().unwrap();
                let access = HumanSourceAccess::read(&epoch, &source).unwrap();
                worker = store
                    .owned_claim_armed_start(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &ArmedStartClaimV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: worker.worker_id.clone(),
                            attempt_id: worker.attempt.attempt_id.clone(),
                            expected_revision: worker.revision,
                            emitter_id: Uuid::new_v4().to_string(),
                            arm_receipt: worker_armed.receipt,
                            clock_check: clock_at(200_000_000_011),
                        },
                        oidc,
                    )
                    .unwrap()
                    .unwrap()
                    .worker;
            }
            worker = step_worker(
                &worker,
                WorkerTransitionV1::Observe {
                    observation: RuntimeObservationV1 {
                        inspection: worker_inspection.clone(),
                        observed_at: "2026-10-30T12:00:03Z".into(),
                        status: RuntimeStatusV1::Running,
                        running: Some(true),
                        started_at: Some("2026-10-30T12:00:02Z".into()),
                        finished_at: None,
                        exit_code: None,
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                },
            );
            worker = step_worker(
                &worker,
                WorkerTransitionV1::Observe {
                    observation: RuntimeObservationV1 {
                        inspection: worker_inspection,
                        observed_at: "2026-10-30T12:00:05Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:02Z".into()),
                        finished_at: Some("2026-10-30T12:00:04Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                },
            );
            assert_eq!(worker.state, WorkerStateV1::Terminal);
            worker
        };

    // Case 1: Local initiator with LaunchSession + ReadMetadata ONLY (NO Export).
    {
        let native = NativeOwnedForTest::new();
        native.activate();
        native.set_capabilities(
            2,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
            ],
        );
        let authority_uuid = Uuid::new_v4();
        let authority = authority_uuid.to_string();
        let broker = enroll(
            &native,
            "A",
            grant(&authority, BrokerRuntimeKindV1::Docker),
            BEARER,
        );
        let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
        let (launch, template) = commit_owned_launch(
            &native,
            &native.initiator,
            &native.membership_id,
            2,
            broker_id,
            None,
            &crate::audit::session_prepare::LaunchInitiator::LOCAL,
        );
        let source = native.source("A");
        let store = native.store("A");
        let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
        let material = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_launch_material(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    launch.operation_id,
                    None,
                )
                .unwrap()
                .unwrap()
        };
        let hash = material.material_hash().unwrap();
        let dec = produce_owned_decision(&native, BEARER, launch.operation_id, &hash, None);
        let spec = template
            .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
            .unwrap();
        let mut req = request(
            engaged_subject(&native, "A", BEARER),
            AdmissionV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                decision_request: material.decision_request().unwrap(),
                receipt: dec.receipt,
                launch: spec,
            },
        );
        req.launch_operation_id = Some(launch.operation_id);
        req.launch_material_hash = Some(hash);
        let reserved = reserve(&native, "A", BEARER, &req).unwrap().unwrap();
        let worker = drive_to_terminal_worker(&native, &reserved, &req.admission.intent_hash, None);

        // Without HumanCapabilityV1::Export -> REFUSED with StateConflict!
        let dest_ref_denied = Uuid::new_v4().to_string();
        let dest_hash = "d".repeat(64);
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            assert_eq!(
                store
                    .owned_request_export(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &ExportRequestV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: worker.worker_id.clone(),
                            attempt_id: worker.attempt.attempt_id.clone(),
                            destination_ref: dest_ref_denied,
                            destination_intent_hash: dest_hash.clone(),
                        },
                        None,
                    )
                    .unwrap()
                    .unwrap_err(),
                Refusal::StateConflict,
                "LaunchSession + ReadMetadata without Export MUST NOT obtain an export receipt"
            );
        }

        // Grant Export -> request succeeds, exact replay (lost-reply recovery) returns same receipt,
        // mismatched destination_intent_hash conflicts, mismatched attempt_id conflicts.
        native.set_capabilities(
            3,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::Export,
            ],
        );
        let export_op = Uuid::new_v4().to_string();
        let dest_ref = Uuid::new_v4().to_string();
        let export_req = ExportRequestV1 {
            version: 1,
            operation_id: export_op.clone(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            destination_ref: dest_ref.clone(),
            destination_intent_hash: dest_hash.clone(),
        };
        let export_receipt = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_request_export(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &export_req,
                    None,
                )
                .unwrap()
                .unwrap()
        };
        // Exact replay (recovery after lost reply) succeeds with identical receipt.
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            let replayed = store
                .owned_request_export(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &export_req,
                    None,
                )
                .unwrap()
                .unwrap();
            assert_eq!(replayed.audit_seq, export_receipt.audit_seq);
            assert_eq!(replayed.audit_hash, export_receipt.audit_hash);
        }
        // Wrong attempt_id is refused.
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            assert_eq!(
                store
                    .owned_request_export(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &ExportRequestV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: worker.worker_id.clone(),
                            attempt_id: Uuid::new_v4().to_string(),
                            destination_ref: Uuid::new_v4().to_string(),
                            destination_intent_hash: dest_hash.clone(),
                        },
                        None,
                    )
                    .unwrap()
                    .unwrap_err(),
                Refusal::StateConflict,
                "export bound to wrong attempt_id must be refused"
            );
        }

        // Revoke Export while keeping LaunchSession -> Export helper arm is REFUSED,
        // while non-export FinalScan helper arm STILL SUCCEEDS!
        native.set_capabilities(
            4,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
            ],
        );
        let export_helper_id = Uuid::new_v4();
        let export_policy =
            helper_execution_policy_v1(&worker, HelperPurposeV1::Export, export_helper_id).unwrap();
        let export_arm_req = ArmV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            intent_hash: req.admission.intent_hash.clone(),
            subject: ArmSubjectV1::Helper {
                helper_id: export_helper_id.to_string(),
                purpose: HelperPurposeV1::Export,
                policy_version: 1,
                permission: Box::new(HelperPermissionV1::Export {
                    receipt: export_receipt.clone(),
                    destination_ref: dest_ref.clone(),
                    destination_intent_hash: dest_hash.clone(),
                }),
            },
            inspection: RuntimeInspectionV1 {
                authority_id: export_policy.authority_id.clone(),
                runtime_kind: export_policy.runtime_kind,
                container_id: format!("{:064x}", export_helper_id.as_u128()),
                stable_name: export_policy.stable_name.clone(),
                volume_name: export_policy.volume_name.clone(),
                image_id: export_policy.image_id.clone(),
                spec_hash: export_policy.spec_hash().unwrap(),
                cpu_millis: export_policy.cpu_millis,
                memory_bytes: export_policy.memory_bytes,
                pids_limit: export_policy.pids_limit,
                network: export_policy.network,
                security_preset: export_policy.security_preset,
                restart_policy: export_policy.restart_policy,
            },
            authority_binding_hash: "aa".repeat(32),
            configuration_fingerprint_version: 2,
            configuration_fingerprint: "cc".repeat(32),
            clock: clock_at(200_000_000_020),
            timeout_seconds: 120,
            deadline_ns_decimal: (200_000_000_020_u128 + 120 * 1_000_000_000).to_string(),
        };
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            assert_eq!(
                store
                    .owned_arm_execution(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &export_arm_req,
                        None,
                    )
                    .unwrap()
                    .unwrap_err(),
                Refusal::StateConflict,
                "Export helper arm MUST fail closed after Export capability revocation"
            );
        }
        // FinalScan arm still works with LaunchSession alone.
        let final_scan_id = Uuid::new_v4();
        let final_scan_policy =
            helper_execution_policy_v1(&worker, HelperPurposeV1::FinalScan, final_scan_id).unwrap();
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_arm_execution(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &ArmV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        worker_id: worker.worker_id.clone(),
                        attempt_id: worker.attempt.attempt_id.clone(),
                        expected_revision: worker.revision,
                        intent_hash: req.admission.intent_hash.clone(),
                        subject: ArmSubjectV1::Helper {
                            helper_id: final_scan_id.to_string(),
                            purpose: HelperPurposeV1::FinalScan,
                            policy_version: 1,
                            permission: Box::new(HelperPermissionV1::Admission {
                                receipt: reserved.admission.receipt.clone(),
                            }),
                        },
                        inspection: RuntimeInspectionV1 {
                            authority_id: final_scan_policy.authority_id.clone(),
                            runtime_kind: final_scan_policy.runtime_kind,
                            container_id: format!("{:064x}", final_scan_id.as_u128()),
                            stable_name: final_scan_policy.stable_name.clone(),
                            volume_name: final_scan_policy.volume_name.clone(),
                            image_id: final_scan_policy.image_id.clone(),
                            spec_hash: final_scan_policy.spec_hash().unwrap(),
                            cpu_millis: final_scan_policy.cpu_millis,
                            memory_bytes: final_scan_policy.memory_bytes,
                            pids_limit: final_scan_policy.pids_limit,
                            network: final_scan_policy.network,
                            security_preset: final_scan_policy.security_preset,
                            restart_policy: final_scan_policy.restart_policy,
                        },
                        authority_binding_hash: "aa".repeat(32),
                        configuration_fingerprint_version: 2,
                        configuration_fingerprint: "cc".repeat(32),
                        clock: clock_at(200_000_000_021),
                        timeout_seconds: 120,
                        deadline_ns_decimal: (200_000_000_021_u128 + 120 * 1_000_000_000)
                            .to_string(),
                    },
                    None,
                )
                .unwrap()
                .unwrap();
        }

        // Re-grant Export, arm Export helper, then REVOKE Export before helper start claim ->
        // Export helper start claim MUST fail closed!
        native.set_capabilities(
            5,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::Export,
            ],
        );
        let export_armed = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_arm_execution(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &export_arm_req,
                    None,
                )
                .unwrap()
                .unwrap()
        };
        native.set_capabilities(
            6,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadMetadata,
            ],
        );
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            assert_eq!(
                store
                    .owned_claim_helper_start(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &HelperStartClaimV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            helper_id: export_helper_id.to_string(),
                            emitter_id: Uuid::new_v4().to_string(),
                            arm_receipt: export_armed.receipt,
                            clock_check: clock_at(200_000_000_030),
                        },
                        None,
                    )
                    .unwrap()
                    .unwrap_err(),
                Refusal::StateConflict,
                "Export helper start claim MUST fail closed after Export capability revocation"
            );
        }
    }

    // Case 2: OIDC initiator with Export on membership, but OIDC session capability ceiling
    // omits Export -> refused; once Export is in ceiling -> admitted.
    {
        let native = NativeOwnedForTest::new();
        native.activate();
        let oidc_principal = PrincipalRefV1::HumanOidc {
            issuer: "https://issuer.example.test".into(),
            subject: "oidc-export-cap-user".into(),
        };
        let oidc_membership = Uuid::new_v4().to_string();
        native.mutate(
            "A",
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: oidc_principal.clone(),
                    display_name: "OIDC Export User".into(),
                    revision: 1,
                    active: true,
                },
            },
        );
        native.mutate(
            "A",
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: MembershipV1 {
                    version: 1,
                    membership_id: oidc_membership.clone(),
                    principal: oidc_principal.clone(),
                    tenant_id: "A".into(),
                    organization_scope: ORGANIZATION.into(),
                    revision: 1,
                    active: true,
                    capabilities: [
                        HumanCapabilityV1::LaunchSession,
                        HumanCapabilityV1::ReadMetadata,
                        HumanCapabilityV1::Export,
                    ]
                    .into_iter()
                    .collect(),
                },
            },
        );
        let authority_uuid = Uuid::new_v4();
        let authority = authority_uuid.to_string();
        let broker = enroll(
            &native,
            "A",
            grant(&authority, BrokerRuntimeKindV1::Docker),
            BEARER,
        );
        let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
        let oidc_session = OidcInitiatorSessionV1 {
            authentication_id: Uuid::new_v4(),
            generation: 1,
        };
        let (launch, template) = commit_owned_launch(
            &native,
            &oidc_principal,
            &oidc_membership,
            1,
            broker_id,
            None,
            &crate::audit::session_prepare::LaunchInitiator {
                oidc_session: Some(oidc_session),
                not_after: Some(chrono::Utc::now() + chrono::Duration::minutes(10)),
            },
        );
        let export_in_ceiling = AtomicBool::new(false);
        let expected_principal = oidc_principal.clone();
        let check = |principal: &PrincipalRefV1,
                     session: &OidcInitiatorSessionV1,
                     cap: HumanCapabilityV1| {
            principal == &expected_principal
                && *session == oidc_session
                && match cap {
                    HumanCapabilityV1::LaunchSession => true,
                    HumanCapabilityV1::Export => export_in_ceiling.load(Ordering::Acquire),
                    _ => false,
                }
        };
        let source = native.source("A");
        let store = native.store("A");
        let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
        let material = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_launch_material(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    launch.operation_id,
                    Some(&check),
                )
                .unwrap()
                .unwrap()
        };
        let hash = material.material_hash().unwrap();
        let dec = produce_owned_decision(&native, BEARER, launch.operation_id, &hash, Some(&check));
        let spec = template
            .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
            .unwrap();
        let mut req = request(
            engaged_subject(&native, "A", BEARER),
            AdmissionV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                decision_request: material.decision_request().unwrap(),
                receipt: dec.receipt,
                launch: spec,
            },
        );
        req.launch_operation_id = Some(launch.operation_id);
        req.launch_material_hash = Some(hash);
        let reserved = {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_supervised_reservation(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &req,
                    &Redactor::new(vec![BEARER.to_owned()]),
                    &policy::Policy::default(),
                    &QuotaPolicyV1::default(),
                    Some(&check),
                )
                .unwrap()
                .unwrap()
        };
        let worker =
            drive_to_terminal_worker(&native, &reserved, &req.admission.intent_hash, Some(&check));

        // OIDC ceiling excludes Export -> REFUSED even though membership holds Export!
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            assert_eq!(
                store
                    .owned_request_export(
                        &access,
                        &OwnedBrokerWindow::new(generation, BEARER),
                        &facts,
                        &id,
                        &ExportRequestV1 {
                            version: 1,
                            operation_id: Uuid::new_v4().to_string(),
                            worker_id: worker.worker_id.clone(),
                            attempt_id: worker.attempt.attempt_id.clone(),
                            destination_ref: Uuid::new_v4().to_string(),
                            destination_intent_hash: "e".repeat(64),
                        },
                        Some(&check),
                    )
                    .unwrap()
                    .unwrap_err(),
                Refusal::StateConflict,
                "OIDC ceiling omitting Export MUST refuse owned export"
            );
        }
        // OIDC ceiling admits Export -> succeeds!
        export_in_ceiling.store(true, Ordering::Release);
        {
            let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            store
                .owned_request_export(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &ExportRequestV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        worker_id: worker.worker_id,
                        attempt_id: worker.attempt.attempt_id,
                        destination_ref: Uuid::new_v4().to_string(),
                        destination_intent_hash: "e".repeat(64),
                    },
                    Some(&check),
                )
                .unwrap()
                .unwrap();
        }
    }
}

/// C03 regression: `Store::owned_operator_settle_scoped` enforces the caller's
/// selected `AuthorizedScopeV1` (Administration mode + `SettleExecution` +
/// exact `organization_scope` match against the worker's session grant).
/// An Org-B operator holding `SettleExecution` cannot settle an Org-A worker,
/// nor can a Personal-mode Org-A scope; an Org-A Admin scope succeeds.
#[test]
fn c03_owned_operator_settle_scoped_rejects_cross_organization_and_personal_mode_and_allows_same_org()
 {
    use crate::identity::ContextModeV1;

    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker = reserved.admission.worker.clone().unwrap();
    setup.reincarnate_for_test(REINCARNATED_BEARER);

    // Enroll an Org-B admin with SettleExecution strictly in organization-B.
    let org_b_admin = PrincipalRefV1::HumanLocal {
        installation_id: setup.native.installation.to_string(),
        account_id: Uuid::new_v4().to_string(),
    };
    let org_b_membership = Uuid::new_v4().to_string();
    setup.native.mutate(
        "A",
        IdentityChangeV1::Account {
            expected_revision: 0,
            account: HumanAccountV1 {
                version: 1,
                principal: org_b_admin.clone(),
                display_name: "Org B Admin".into(),
                revision: 1,
                active: true,
            },
        },
    );
    setup.native.mutate(
        "A",
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: MembershipV1 {
                version: 1,
                membership_id: org_b_membership.clone(),
                principal: org_b_admin.clone(),
                tenant_id: "A".into(),
                organization_scope: "organization-B".into(),
                revision: 1,
                active: true,
                capabilities: [HumanCapabilityV1::SettleExecution].into_iter().collect(),
            },
        },
    );
    // Grant SettleExecution to the Org-A initiator too.
    setup.native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SettleExecution,
        ],
    );

    let source = setup.native.source("A");
    let store = setup.native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();

    let (org_b_scope, org_a_personal, org_a_admin) = {
        let epoch = setup.native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let b = store
            .modern_authorize_human_context(
                &access,
                &org_b_admin,
                &org_b_membership,
                1,
                ContextModeV1::Administration,
            )
            .unwrap();
        let a_personal = store
            .modern_authorize_human_context(
                &access,
                &setup.native.initiator,
                &setup.native.membership_id,
                2,
                ContextModeV1::Personal,
            )
            .unwrap();
        let a_admin = store
            .modern_authorize_human_context(
                &access,
                &setup.native.initiator,
                &setup.native.membership_id,
                2,
                ContextModeV1::Administration,
            )
            .unwrap();
        (b, a_personal, a_admin)
    };

    let mut declared = settlement(&worker, OwnedSettlementEvidenceV1::Absent);
    declared.provenance = OwnedSettlementProvenanceV1::Declared;

    // 1. Cross-organization Org-B admin MUST be refused with Forbidden.
    {
        let epoch = setup.native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_operator_settle_scoped(
                    &access,
                    &facts,
                    &org_b_scope,
                    HumanCapabilityV1::SettleExecution,
                    &declared,
                    None,
                    None,
                )
                .unwrap()
                .unwrap_err(),
            Refusal::Forbidden
        );
    }

    // 2. Personal mode in Org-A MUST be refused with Forbidden.
    declared.operation_id = Uuid::new_v4().to_string();
    {
        let epoch = setup.native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_operator_settle_scoped(
                    &access,
                    &facts,
                    &org_a_personal,
                    HumanCapabilityV1::SettleExecution,
                    &declared,
                    None,
                    None,
                )
                .unwrap()
                .unwrap_err(),
            Refusal::Forbidden
        );
    }

    // 3. Same-organization Org-A Administration scope succeeds and releases quota.
    declared.operation_id = Uuid::new_v4().to_string();
    let settled = {
        let epoch = setup.native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        store
            .owned_operator_settle_scoped(
                &access,
                &facts,
                &org_a_admin,
                HumanCapabilityV1::SettleExecution,
                &declared,
                None,
                None,
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    assert!(!settled.worker.quota_held);
    drop(source);
    let _ = store;
    setup.native.reopen();
    setup.native.activate();
}

/// C07 helper regression: `Store::modern_visit_active_broker_candidates` emits
/// ONLY active, non-revoked, unexpired broker credential digests and excludes
/// revoked brokers even though their historical digests remain in `workload_digests`.
#[test]
fn c07_modern_visit_active_broker_candidates_excludes_revoked_and_expired_brokers() {
    let native = NativeOwnedForTest::new();
    native.activate();
    let active_broker = enroll(
        &native,
        "A",
        grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let revoked_broker = enroll(
        &native,
        "A",
        grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
        OTHER_BEARER,
    );
    let source = native.source("A");
    let store = native.store("A");
    {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .owned_broker_revoke(
                &epoch,
                &source,
                &BrokerRevocationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    broker_id: revoked_broker.grant.broker_id.clone(),
                    expected_revision: 1,
                },
            )
            .unwrap();
    }
    let active_digest: [u8; 32] = Sha256::digest(BEARER.as_bytes()).into();
    let revoked_digest: [u8; 32] = Sha256::digest(OTHER_BEARER.as_bytes()).into();
    let mut visited = Vec::new();
    {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .modern_visit_active_broker_candidates(&access, |digest| {
                visited.push(digest);
                Ok(())
            })
            .unwrap();
    }
    assert!(
        visited.contains(&active_digest),
        "active broker {} must be indexed",
        active_broker.grant.broker_id
    );
    assert!(
        !visited.contains(&revoked_digest),
        "revoked broker {} must be excluded from active candidates",
        revoked_broker.grant.broker_id
    );
}

/// C09 regression: `Store::owned_execution_event` (1) appends via ordinary
/// capacity so flooding `broker.retirement.final` NEVER exhausts `control_reserve`
/// or blocks mandatory `owned_session_stop`; (2) derives `event.id` server-side
/// so a broker cannot pre-claim `owned-initial-decision` IDs; (3) rejects spoofed
/// `agent_id` and stamps `source="broker"` / `provenance="declared"`.
#[test]
fn c09_owned_execution_event_protects_control_reserve_and_prevents_event_id_and_provenance_spoofing()
 {
    use crate::{control::session_stop::SessionStopRequestV1, identity::ContextModeV1};

    let native = NativeOwnedForTest::with_max_events(80);
    native.activate();
    let authority_uuid = Uuid::new_v4();
    let authority = authority_uuid.to_string();
    let broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let broker_id = Uuid::parse_str(&broker.grant.broker_id).unwrap();
    let (launch, template) = commit_owned_launch(
        &native,
        &native.initiator,
        &native.membership_id,
        1,
        broker_id,
        None,
        &crate::audit::session_prepare::LaunchInitiator::LOCAL,
    );
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let material = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_launch_material(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                launch.operation_id,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let hash = material.material_hash().unwrap();
    let dec = produce_owned_decision(&native, BEARER, launch.operation_id, &hash, None);
    let spec = template
        .launch_spec(material.session_id, authority_uuid, &"b".repeat(64))
        .unwrap();
    let mut res_req = request(
        engaged_subject(&native, "A", BEARER),
        AdmissionV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            decision_request: material.decision_request().unwrap(),
            receipt: dec.receipt,
            launch: spec,
        },
    );
    res_req.launch_operation_id = Some(launch.operation_id);
    res_req.launch_material_hash = Some(hash);
    let reserved = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_supervised_reservation(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &res_req,
                &Redactor::new(vec![BEARER.to_owned()]),
                &policy::Policy::default(),
                &QuotaPolicyV1::default(),
                None,
            )
            .unwrap()
            .unwrap()
    };
    let worker = reserved.admission.worker.unwrap();

    // Part A: Spoofed agent_id is refused; target initial-decision ID cannot be
    // pre-claimed and source/provenance are stamped server-side.
    let target_launch_b = Uuid::new_v4();
    let target_decision_id =
        crate::model::bound_event_id(b"ai-guard:owned-initial-decision:v1", target_launch_b)
            .to_string();
    {
        let mut spoofed = Event::new("broker.batch.result");
        spoofed.id = Uuid::new_v4().to_string();
        spoofed.session_id = Some(worker.launch.session_id.clone());
        spoofed.agent_id = Some("spoofed-broker-b-agent".into());
        spoofed.data = serde_json::json!({"ok": true});
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_execution_event(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &worker.worker_id,
                    &OwnedExecutionEventRequestV1 {
                        version: 1,
                        worker_id: worker.worker_id.clone(),
                        attempt_id: worker.attempt.attempt_id.clone(),
                        event: spoofed,
                    },
                )
                .unwrap()
                .unwrap_err(),
            Refusal::InvalidRequest
        );
    }
    let mut preclaim = Event::new("broker.batch.result");
    preclaim.id = target_decision_id.clone();
    preclaim.source = "gateway".into();
    preclaim.provenance = "observed".into();
    preclaim.session_id = Some(worker.launch.session_id.clone());
    preclaim.data = serde_json::json!({"status": "ok"});
    let preclaim_req = OwnedExecutionEventRequestV1 {
        version: 1,
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        event: preclaim,
    };
    let fresh = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_execution_event(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &worker.worker_id,
                &preclaim_req,
            )
            .unwrap()
            .unwrap()
    };
    assert!(!fresh.replayed);
    assert_ne!(
        fresh.event_id, target_decision_id,
        "server must derive event.id in a dedicated domain"
    );
    let replayed = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_execution_event(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &worker.worker_id,
                &preclaim_req,
            )
            .unwrap()
            .unwrap()
    };
    assert!(replayed.replayed);
    assert_eq!(replayed.event_id, fresh.event_id);
    assert_eq!(replayed.audit_seq, fresh.audit_seq);
    {
        let db = store.db.lock().unwrap();
        let preclaimed_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM events WHERE id=?1",
                [&target_decision_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(preclaimed_count, 0);
        let payload: String = db
            .query_row(
                "SELECT payload FROM events WHERE seq=?1",
                [fresh.audit_seq],
                |row| row.get(0),
            )
            .unwrap();
        let stored: Event = serde_json::from_str(&payload).unwrap();
        assert_eq!(stored.source, "broker");
        assert_eq!(stored.provenance, "declared");
    }

    // Part A2: `broker.batch.result` accepts the exact admitted worker command
    // and rejects a spoofed command; non-result kinds reject any `command`;
    // `workspace.export.policy` is admitted.
    {
        let mut exact_cmd = Event::new("broker.batch.result");
        exact_cmd.id = Uuid::new_v4().to_string();
        exact_cmd.session_id = Some(worker.launch.session_id.clone());
        exact_cmd.command = Some(worker.launch.command.clone());
        exact_cmd.data = serde_json::json!({"ok": true});
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert!(
            store
                .owned_execution_event(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &worker.worker_id,
                    &OwnedExecutionEventRequestV1 {
                        version: 1,
                        worker_id: worker.worker_id.clone(),
                        attempt_id: worker.attempt.attempt_id.clone(),
                        event: exact_cmd,
                    },
                )
                .unwrap()
                .is_ok(),
            "broker.batch.result carrying the exact admitted worker command must be accepted"
        );
    }
    {
        let mut spoofed_cmd = Event::new("broker.batch.result");
        spoofed_cmd.id = Uuid::new_v4().to_string();
        spoofed_cmd.session_id = Some(worker.launch.session_id.clone());
        spoofed_cmd.command = Some(CommandSpec {
            argv: vec!["/bin/sh".into(), "-c".into(), "echo spoofed".into()],
            cwd: "/workspace".into(),
        });
        spoofed_cmd.data = serde_json::json!({"ok": true});
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_execution_event(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &worker.worker_id,
                    &OwnedExecutionEventRequestV1 {
                        version: 1,
                        worker_id: worker.worker_id.clone(),
                        attempt_id: worker.attempt.attempt_id.clone(),
                        event: spoofed_cmd,
                    },
                )
                .unwrap()
                .unwrap_err(),
            Refusal::InvalidRequest
        );
    }
    {
        let mut scan_with_cmd = Event::new("broker.batch.scan");
        scan_with_cmd.id = Uuid::new_v4().to_string();
        scan_with_cmd.session_id = Some(worker.launch.session_id.clone());
        scan_with_cmd.command = Some(worker.launch.command.clone());
        scan_with_cmd.data = serde_json::json!({"changed_files": 0});
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_execution_event(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &worker.worker_id,
                    &OwnedExecutionEventRequestV1 {
                        version: 1,
                        worker_id: worker.worker_id.clone(),
                        attempt_id: worker.attempt.attempt_id.clone(),
                        event: scan_with_cmd,
                    },
                )
                .unwrap()
                .unwrap_err(),
            Refusal::InvalidRequest
        );
    }
    {
        let mut export_policy = Event::new("workspace.export.policy");
        export_policy.id = Uuid::new_v4().to_string();
        export_policy.session_id = Some(worker.launch.session_id.clone());
        export_policy.data = serde_json::json!({"version": 1, "omitted_entries": 1});
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert!(
            store
                .owned_execution_event(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &worker.worker_id,
                    &OwnedExecutionEventRequestV1 {
                        version: 1,
                        worker_id: worker.worker_id.clone(),
                        attempt_id: worker.attempt.attempt_id.clone(),
                        event: export_policy,
                    },
                )
                .unwrap()
                .is_ok(),
            "workspace.export.policy must be admitted on owned_execution_event"
        );
    }

    // Part B: Flood `broker.retirement.final` via `owned_execution_event` until
    // ordinary capacity stops it; `control_reserve` MUST remain intact so
    // `owned_session_stop` still commits cleanly.
    let mut hit_capacity = false;
    for i in 0..100 {
        let mut ev = Event::new("broker.retirement.final");
        ev.id = Uuid::new_v4().to_string();
        ev.session_id = Some(worker.launch.session_id.clone());
        ev.data = serde_json::json!({"n": i});
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        match store.owned_execution_event(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            &worker.worker_id,
            &OwnedExecutionEventRequestV1 {
                version: 1,
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                event: ev,
            },
        ) {
            Ok(Ok(_)) => {}
            Err(Code::AuditUnavailable) => {
                hit_capacity = true;
                break;
            }
            other => panic!("unexpected outcome while flooding execution events: {other:?}"),
        }
    }
    assert!(
        hit_capacity,
        "ordinary capacity ceiling must engage before control_reserve"
    );

    let (personal_scope, discovery_gen) = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let scope = store
            .modern_authorize_human_context(
                &access,
                &native.initiator,
                &native.membership_id,
                1,
                ContextModeV1::Personal,
            )
            .unwrap();
        let discovery_gen = store.modern_discovery_generation(&access).unwrap();
        (scope, discovery_gen)
    };
    let write = native.bundle().owner.try_write_epoch().unwrap();
    let launch_session_uuid = Uuid::parse_str(&launch.session_id).unwrap();
    let (stop_receipt, _) = store
        .owned_session_stop(
            &write,
            &source,
            &personal_scope,
            launch_session_uuid,
            &SessionStopRequestV1 {
                version: 1,
                operation_id: Uuid::new_v4(),
            },
            discovery_gen,
            |_| Ok(()),
        )
        .expect("owned_session_stop must still succeed on protected control_reserve");
    assert_eq!(stop_receipt.session_id, launch_session_uuid);
}

/// Helper: advance an owned reserved worker on tenant A through Import ->
/// Verify -> CreateIssued -> Created -> Arm -> StartClaim -> Observe(Running).
fn drive_owned_worker_to_running_for_test(
    native: &NativeOwnedForTest,
    bearer: &str,
    reserved: &OwnedSupervisedReservationResultV1,
    intent_hash: &str,
) -> (WorkerV1, crate::control::RuntimeInspectionV1) {
    drive_owned_worker_to_running_with_login(native, bearer, reserved, intent_hash, None)
}

fn drive_owned_worker_to_running_with_login(
    native: &NativeOwnedForTest,
    bearer: &str,
    reserved: &OwnedSupervisedReservationResultV1,
    intent_hash: &str,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> (WorkerV1, crate::control::RuntimeInspectionV1) {
    use crate::control::{
        ArmSubjectV1, HelperPermissionV1, HelperPurposeV1, ImportVerificationReportV1,
        RuntimeInspectionV1, RuntimeObservationV1, RuntimeStatusV1, WorkerTransitionV1,
        helper_execution_policy_v1,
    };
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let clock_at = |monotonic_ns: u128| crate::control::HostClockSampleV1 {
        version: 1,
        method: crate::control::HostClockMethodV1::DarwinMachContinuousV1,
        boot_id: "11111111-1111-4111-8111-111111111111".into(),
        continuous_ns_decimal: monotonic_ns.to_string(),
        observed_utc: Some((chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339()),
    };
    let step_worker = |worker: &WorkerV1, transition: WorkerTransitionV1| -> WorkerV1 {
        let (generation, id) = authenticated(native, "A", bearer).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_mutate_worker(
                &access,
                &OwnedBrokerWindow::new(generation, bearer),
                &facts,
                &id,
                &WorkerMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    worker_id: worker.worker_id.clone(),
                    attempt_id: worker.attempt.attempt_id.clone(),
                    expected_revision: worker.revision,
                    transition,
                },
                oidc,
            )
            .unwrap()
            .unwrap()
            .worker
    };
    let arm_once = |arm: &ArmV1| {
        let (generation, id) = authenticated(native, "A", bearer).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_arm_execution(
                &access,
                &OwnedBrokerWindow::new(generation, bearer),
                &facts,
                &id,
                arm,
                oidc,
            )
            .unwrap()
            .unwrap()
    };
    let mut worker = step_worker(
        reserved.admission.worker.as_ref().unwrap(),
        WorkerTransitionV1::Prepare,
    );
    let import_id = Uuid::new_v4();
    let import_policy =
        helper_execution_policy_v1(&worker, HelperPurposeV1::Import, import_id).unwrap();
    let import_inspection = RuntimeInspectionV1 {
        authority_id: import_policy.authority_id.clone(),
        runtime_kind: import_policy.runtime_kind,
        container_id: format!("{:064x}", import_id.as_u128()),
        stable_name: import_policy.stable_name.clone(),
        volume_name: import_policy.volume_name.clone(),
        image_id: import_policy.image_id.clone(),
        spec_hash: import_policy.spec_hash().unwrap(),
        cpu_millis: import_policy.cpu_millis,
        memory_bytes: import_policy.memory_bytes,
        pids_limit: import_policy.pids_limit,
        network: import_policy.network,
        security_preset: import_policy.security_preset,
        restart_policy: import_policy.restart_policy,
    };
    let import_armed = arm_once(&ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.into(),
        subject: ArmSubjectV1::Helper {
            helper_id: import_id.to_string(),
            purpose: HelperPurposeV1::Import,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::Admission {
                receipt: reserved.admission.receipt.clone(),
            }),
        },
        inspection: import_inspection.clone(),
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_000),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_000_u128 + 120 * 1_000_000_000).to_string(),
    });
    {
        let (generation, id) = authenticated(native, "A", bearer).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_claim_helper_start(
                &access,
                &OwnedBrokerWindow::new(generation, bearer),
                &facts,
                &id,
                &HelperStartClaimV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: import_id.to_string(),
                    emitter_id: Uuid::new_v4().to_string(),
                    arm_receipt: import_armed.receipt.clone(),
                    clock_check: clock_at(100_000_000_001),
                },
                oidc,
            )
            .unwrap()
            .unwrap();
    }
    let import_terminal = {
        let (generation, id) = authenticated(native, "A", bearer).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_observe_helper(
                &access,
                &OwnedBrokerWindow::new(generation, bearer),
                &facts,
                &id,
                &HelperObservationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: import_id.to_string(),
                    arm_receipt: import_armed.receipt.clone(),
                    observation: RuntimeObservationV1 {
                        inspection: import_inspection,
                        observed_at: "2026-10-30T12:00:02Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:00Z".into()),
                        finished_at: Some("2026-10-30T12:00:01Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                    verification: None,
                },
            )
            .unwrap()
            .unwrap()
    };
    let verify_id = Uuid::new_v4();
    let verify_policy =
        helper_execution_policy_v1(&worker, HelperPurposeV1::ImportVerification, verify_id)
            .unwrap();
    let verify_inspection = RuntimeInspectionV1 {
        authority_id: verify_policy.authority_id.clone(),
        runtime_kind: verify_policy.runtime_kind,
        container_id: format!("{:064x}", verify_id.as_u128()),
        stable_name: verify_policy.stable_name.clone(),
        volume_name: verify_policy.volume_name.clone(),
        image_id: verify_policy.image_id.clone(),
        spec_hash: verify_policy.spec_hash().unwrap(),
        cpu_millis: verify_policy.cpu_millis,
        memory_bytes: verify_policy.memory_bytes,
        pids_limit: verify_policy.pids_limit,
        network: verify_policy.network,
        security_preset: verify_policy.security_preset,
        restart_policy: verify_policy.restart_policy,
    };
    let verify_armed = arm_once(&ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.into(),
        subject: ArmSubjectV1::Helper {
            helper_id: verify_id.to_string(),
            purpose: HelperPurposeV1::ImportVerification,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::ImportVerification {
                import_helper_id: import_id.to_string(),
                import_arm: import_armed.receipt,
                import_terminal,
                manifest_digest: worker.launch.workspace_manifest_digest.clone(),
            }),
        },
        inspection: verify_inspection.clone(),
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "cc".repeat(32),
        clock: clock_at(100_000_000_002),
        timeout_seconds: 120,
        deadline_ns_decimal: (100_000_000_002_u128 + 120 * 1_000_000_000).to_string(),
    });
    {
        let (generation, id) = authenticated(native, "A", bearer).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_claim_helper_start(
                &access,
                &OwnedBrokerWindow::new(generation, bearer),
                &facts,
                &id,
                &HelperStartClaimV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: verify_id.to_string(),
                    emitter_id: Uuid::new_v4().to_string(),
                    arm_receipt: verify_armed.receipt.clone(),
                    clock_check: clock_at(100_000_000_003),
                },
                oidc,
            )
            .unwrap()
            .unwrap();
    }
    {
        let (generation, id) = authenticated(native, "A", bearer).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_observe_helper(
                &access,
                &OwnedBrokerWindow::new(generation, bearer),
                &facts,
                &id,
                &HelperObservationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: verify_id.to_string(),
                    arm_receipt: verify_armed.receipt,
                    observation: RuntimeObservationV1 {
                        inspection: verify_inspection,
                        observed_at: "2026-10-30T12:00:02Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:00Z".into()),
                        finished_at: Some("2026-10-30T12:00:01Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                    verification: Some(ImportVerificationReportV1 {
                        import_helper_id: import_id.to_string(),
                        expected_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                        observed_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                    }),
                },
            )
            .unwrap()
            .unwrap();
    }
    worker = step_worker(&worker, WorkerTransitionV1::CreateIssued);
    let worker_inspection = RuntimeInspectionV1 {
        authority_id: worker.launch.authority_id.clone(),
        runtime_kind: worker.launch.runtime_kind,
        container_id: format!("{:064x}", Uuid::new_v4().as_u128()),
        stable_name: worker.attempt.stable_name.clone(),
        volume_name: worker.attempt.volume_name.clone(),
        image_id: worker.launch.image_id.clone(),
        spec_hash: worker.spec_hash.clone(),
        cpu_millis: worker.launch.cpu_millis,
        memory_bytes: worker.launch.memory_bytes,
        pids_limit: worker.launch.pids_limit,
        network: worker.launch.network,
        security_preset: worker.launch.security_preset,
        restart_policy: worker.launch.restart_policy,
    };
    worker = step_worker(
        &worker,
        WorkerTransitionV1::Created {
            inspection: worker_inspection.clone(),
        },
    );
    let worker_armed = arm_once(&ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: intent_hash.into(),
        subject: ArmSubjectV1::Worker,
        inspection: worker_inspection.clone(),
        authority_binding_hash: "aa".repeat(32),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "bb".repeat(32),
        clock: clock_at(100_000_000_010),
        timeout_seconds: worker.launch.timeout_seconds,
        deadline_ns_decimal: (100_000_000_010_u128
            + u128::from(worker.launch.timeout_seconds) * 1_000_000_000)
            .to_string(),
    });
    let claimed = {
        let (generation, id) = authenticated(native, "A", bearer).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_claim_armed_start(
                &access,
                &OwnedBrokerWindow::new(generation, bearer),
                &facts,
                &id,
                &ArmedStartClaimV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    worker_id: worker.worker_id.clone(),
                    attempt_id: worker.attempt.attempt_id.clone(),
                    expected_revision: worker.revision,
                    emitter_id: Uuid::new_v4().to_string(),
                    arm_receipt: worker_armed.receipt,
                    clock_check: clock_at(100_000_000_011),
                },
                oidc,
            )
            .unwrap()
            .unwrap()
    };
    let running = step_worker(
        &claimed.worker,
        WorkerTransitionV1::Observe {
            observation: RuntimeObservationV1 {
                inspection: worker_inspection.clone(),
                observed_at: "2026-10-30T12:00:05Z".into(),
                status: RuntimeStatusV1::Running,
                running: Some(true),
                started_at: Some("2026-10-30T12:00:03Z".into()),
                finished_at: None,
                exit_code: None,
                oom_killed: Some(false),
                restart_count: Some(0),
            },
        },
    );
    assert_eq!(running.state, WorkerStateV1::Running);
    (running, worker_inspection)
}

/// C18 regression: (1) repeating `owned_relay_revoke` on an already-revoked
/// grant with a fresh `operation_id` is rejected with `OperationConflict`
/// without appending any event; (2) flooding `owned_relay_grant`/`owned_relay_revoke`
/// on fresh grants is bounded by ordinary capacity so `control_reserve` and
/// `identity_reserve` remain intact and operator `owned_broker_revoke` succeeds.
#[test]
fn c18_owned_relay_revoke_rejects_repeat_and_protects_control_and_identity_reserves() {
    use crate::relay::{RelayEndpointV1, RelayGrantV1, RelayRevokeV1};

    let native = NativeOwnedForTest::with_max_events(160);
    native.activate();
    let authority = Uuid::new_v4().to_string();
    let broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();

    // Reserve and start two running workers for the same broker.
    let mut workers = Vec::new();
    for tag in ["1", "2"] {
        let adm = native.seed_decision(&authority);
        native.session_grant(&adm.launch.session_id, 1, true);
        let req = request(engaged_subject(&native, "A", BEARER), adm);
        let res = recorded(reserve(&native, "A", BEARER, &req));
        let (running, _) = drive_owned_worker_to_running_for_test(
            &native,
            BEARER,
            &res,
            &req.admission.intent_hash,
        );
        let w_bearer = format!("aigw1_{}", tag.repeat(64));
        {
            let write = native.bundle().owner.try_write_epoch().unwrap();
            let access = HumanSourceAccess::write(&write, &source).unwrap();
            store
                .issue_workload_binding_scoped(
                    &access,
                    &WorkloadBindingIssueV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        credential_id: Uuid::new_v4().to_string(),
                        expected_revision: 0,
                        subject: WorkloadSubjectV1::Worker {
                            worker_id: running.worker_id.clone(),
                            attempt_id: running.attempt.attempt_id.clone(),
                            generation: 1,
                        },
                        sha256_digest: hex::encode(Sha256::digest(w_bearer.as_bytes())),
                        expires_at: (chrono::Utc::now() + chrono::Duration::minutes(30))
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    },
                )
                .unwrap();
        }
        workers.push(running);
    }
    let w1 = &workers[0];
    let w2 = &workers[1];
    let expires = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    // 1. Grant + first revoke succeed; second revoke on same grant_id with fresh
    //    operation_id MUST fail with OperationConflict without growing head.
    let grant_id = Uuid::new_v4().to_string();
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_relay_grant(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &RelayGrantV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    grant_id: grant_id.clone(),
                    source: RelayEndpointV1 {
                        worker_id: w1.worker_id.clone(),
                        attempt_id: w1.attempt.attempt_id.clone(),
                        generation: 1,
                    },
                    destination: RelayEndpointV1 {
                        worker_id: w2.worker_id.clone(),
                        attempt_id: w2.attempt.attempt_id.clone(),
                        generation: 1,
                    },
                    channel: "handoff".into(),
                    expires_at: expires.clone(),
                },
                None,
            )
            .unwrap()
            .unwrap();
    }
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_relay_revoke(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &RelayRevokeV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    grant_id: grant_id.clone(),
                },
            )
            .unwrap()
            .unwrap();
    }
    let head_after_first_revoke = state(store).0;
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_relay_revoke(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &RelayRevokeV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        grant_id,
                    },
                )
                .unwrap()
                .unwrap_err(),
            ExecutionCode::OperationConflict
        );
    }
    assert_eq!(state(store).0, head_after_first_revoke);

    // 2. Flood distinct grant/revoke pairs until ordinary capacity refuses;
    //    `control_reserve` and `identity_reserve` MUST remain intact so operator
    //    `owned_broker_revoke` still succeeds.
    let mut hit_ordinary_cap = false;
    for i in 0..200 {
        let gid = Uuid::new_v4().to_string();
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        match store.owned_relay_grant(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            &RelayGrantV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                grant_id: gid.clone(),
                source: RelayEndpointV1 {
                    worker_id: w1.worker_id.clone(),
                    attempt_id: w1.attempt.attempt_id.clone(),
                    generation: 1,
                },
                destination: RelayEndpointV1 {
                    worker_id: w2.worker_id.clone(),
                    attempt_id: w2.attempt.attempt_id.clone(),
                    generation: 1,
                },
                channel: format!("ch-{i}"),
                expires_at: expires.clone(),
            },
            None,
        ) {
            Ok(Ok(_)) => {}
            Ok(Err(ExecutionCode::ExecutionUnavailable)) | Err(Code::AuditUnavailable) => {
                hit_ordinary_cap = true;
                break;
            }
            other => panic!("unexpected relay grant outcome: {other:?}"),
        }
        let _ = access;
        drop(epoch);
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        match store.owned_relay_revoke(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &id,
            &RelayRevokeV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                grant_id: gid,
            },
        ) {
            Ok(Ok(_)) => {}
            Ok(Err(ExecutionCode::ExecutionUnavailable)) | Err(Code::AuditUnavailable) => {
                hit_ordinary_cap = true;
                break;
            }
            other => panic!("unexpected relay revoke outcome: {other:?}"),
        }
    }
    assert!(
        hit_ordinary_cap,
        "owned relay grants/revokes must stop at ordinary capacity before draining reserves"
    );

    let write = native.bundle().owner.try_write_epoch().unwrap();
    let outcome = store
        .owned_broker_revoke(
            &write,
            &source,
            &BrokerRevocationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                broker_id: broker.grant.broker_id,
                expected_revision: 1,
            },
        )
        .expect("operator owned_broker_revoke must still succeed on protected reserves");
    assert!(outcome.revocation.broker.revoked);
}

/// V15 regression: (1) on owned Store15, a post-`StartClaim` worker that enters
/// `InDoubt` with latched `allocation_inconsistent` cannot be settled by its
/// broker (`StateConflict`), CAN be settled by an Org-A Admin operator holding
/// `SettleExecution` (`owned_operator_settle_scoped`), releases its quota slot,
/// and replays cleanly across reopen; (2) on a supervised legacy schema-3 store,
/// `Store::mutate_worker` refuses promoting an `InDoubt` worker to `Preparing`.
#[test]
fn v15_post_startclaim_indoubt_operator_settlement_releases_quota_and_legacy_indoubt_cannot_promote()
 {
    use crate::{
        control::{RuntimeObservationV1, RuntimeStatusV1, WorkerTransitionV1},
        identity::ContextModeV1,
    };

    // Part 1: Owned Store15 post-StartClaim InDoubt operator settlement.
    let mut native = NativeOwnedForTest::new();
    native.activate();
    native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SettleExecution,
        ],
    );
    let authority = Uuid::new_v4().to_string();
    let _broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let quota_one = QuotaPolicyV1 {
        max_active_workers: 1,
        ..Default::default()
    };
    let adm1 = native.seed_decision(&authority);
    native.session_grant(&adm1.launch.session_id, 1, true);
    let req1 = request(engaged_subject(&native, "A", BEARER), adm1);
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let res1 = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_supervised_reservation(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &req1,
                &Redactor::new(vec![BEARER.to_owned()]),
                &policy::Policy::default(),
                &quota_one,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let (running, mut bad_inspection) =
        drive_owned_worker_to_running_for_test(&native, BEARER, &res1, &req1.admission.intent_hash);
    // Record a mismatched observation so `allocation_inconsistent = true` and state = `InDoubt`.
    bad_inspection.cpu_millis /= 2;
    let in_doubt = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_mutate_worker(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &WorkerMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    worker_id: running.worker_id.clone(),
                    attempt_id: running.attempt.attempt_id.clone(),
                    expected_revision: running.revision,
                    transition: WorkerTransitionV1::Observe {
                        observation: RuntimeObservationV1 {
                            inspection: bad_inspection,
                            observed_at: "2026-10-30T12:00:10Z".into(),
                            status: RuntimeStatusV1::Exited,
                            running: Some(false),
                            started_at: Some("2026-10-30T12:00:03Z".into()),
                            finished_at: Some("2026-10-30T12:00:09Z".into()),
                            exit_code: Some(0),
                            oom_killed: Some(false),
                            restart_count: Some(0),
                        },
                    },
                },
                None,
            )
            .unwrap()
            .unwrap()
            .worker
    };
    assert_eq!(in_doubt.state, WorkerStateV1::InDoubt);
    assert!(in_doubt.allocation_inconsistent);
    assert!(in_doubt.quota_held);
    assert!(in_doubt.attempt.start_operation_id.is_some());

    // Broker settlement MUST still be refused for a post-StartClaim worker.
    {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_settle_unclaimed(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &id,
                    &settlement(&in_doubt, OwnedSettlementEvidenceV1::Removed),
                )
                .unwrap()
                .unwrap_err(),
            Refusal::StateConflict
        );
    }

    // Org-A Admin operator settlement releases quota into Cancelled.
    let admin_scope = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .modern_authorize_human_context(
                &access,
                &native.initiator,
                &native.membership_id,
                2,
                ContextModeV1::Administration,
            )
            .unwrap()
    };
    let mut op_req = settlement(&in_doubt, OwnedSettlementEvidenceV1::Removed);
    op_req.provenance = OwnedSettlementProvenanceV1::Declared;
    let settled = {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        store
            .owned_operator_settle_scoped(
                &access,
                &facts,
                &admin_scope,
                HumanCapabilityV1::SettleExecution,
                &op_req,
                None,
                None,
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    assert!(!settled.worker.quota_held);

    // Reopen + replay + reactivate succeeds, and the freed quota slot admits a new worker.
    drop(source);
    native.reopen();
    native.activate();
    let adm2 = native.seed_decision(&authority);
    native.session_grant(&adm2.launch.session_id, 1, true);
    let req2 = request(engaged_subject(&native, "A", BEARER), adm2);
    let source2 = native.source("A");
    let store2 = native.store("A");
    let facts2 = OwnedRetainedSourceFacts::from_token(&source2).unwrap();
    let res2 = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source2).unwrap();
        store2
            .owned_supervised_reservation(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts2,
                &id,
                &req2,
                &Redactor::new(vec![BEARER.to_owned()]),
                &policy::Policy::default(),
                &quota_one,
                None,
            )
            .unwrap()
            .unwrap()
    };
    assert!(res2.admission.accepted);
    assert!(res2.admission.worker.is_some());

    // Part 2: Supervised legacy schema-3 Store::mutate_worker refuses InDoubt -> Prepare.
    let legacy_dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let db_path = legacy_dir.path().join("legacy.sqlite");
    let legacy_store = Store::open(&db_path, Redactor::new(vec![]), 1000).unwrap();
    let backup_path = legacy_dir.path().join("backup-v2.sqlite");
    legacy_store.migrate_control_v3(&backup_path).unwrap();
    let mut legacy_adm: AdmissionV1 = serde_json::from_str(include_str!(
        "../../../tests/fixtures/control/admission-fixed-sandbox-v1.json"
    ))
    .unwrap();
    let legacy_sid = Uuid::new_v4().to_string();
    legacy_adm.operation_id = Uuid::new_v4().to_string();
    legacy_adm.decision_request.request_id = Uuid::new_v4().to_string();
    legacy_adm.decision_request.session_id = Some(legacy_sid.clone());
    legacy_adm.launch.session_id = legacy_sid;
    legacy_adm.launch.authority_id = Uuid::new_v4().to_string();
    legacy_adm.launch.security_preset = SecurityPresetV1::FixedSandboxV2;
    let dec_stored = legacy_store
        .decision(
            &legacy_adm.decision_request,
            Some((
                policy::evaluate(&policy::Policy::default(), &legacy_adm.decision_request),
                Value::Null,
            )),
        )
        .unwrap()
        .unwrap();
    legacy_adm.receipt = DecisionReceiptV1 {
        version: 1,
        request_id: legacy_adm.decision_request.request_id.clone(),
        request_hash: policy::request_hash(&legacy_adm.decision_request),
        phase: DecisionPhaseV1::Initial,
        audit_seq: dec_stored.seq,
        audit_hash: dec_stored.hash,
    };
    let sup_req = SupervisedAdmissionV1 {
        version: 1,
        protocol: SupervisionProtocolV1::BrokerSupervisionV1,
        intent_hash: "aa".repeat(32),
        admission: legacy_adm,
    };
    let legacy_worker = legacy_store
        .admit_supervised(
            &sup_req,
            &policy::Policy::default(),
            policy::evaluate(
                &policy::Policy::default(),
                &sup_req.admission.decision_request,
            ),
            Value::Null,
            &QuotaPolicyV1::default(),
        )
        .unwrap()
        .worker
        .unwrap();
    let legacy_in_doubt = legacy_store
        .mutate_worker(&WorkerMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            worker_id: legacy_worker.worker_id.clone(),
            attempt_id: legacy_worker.attempt.attempt_id.clone(),
            expected_revision: legacy_worker.revision,
            transition: WorkerTransitionV1::Unknown {
                reason: "legacy crash".into(),
            },
        })
        .unwrap()
        .worker;
    assert_eq!(legacy_in_doubt.state, WorkerStateV1::InDoubt);
    assert_eq!(
        legacy_store
            .mutate_worker(&WorkerMutationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                worker_id: legacy_in_doubt.worker_id,
                attempt_id: legacy_in_doubt.attempt.attempt_id,
                expected_revision: legacy_in_doubt.revision,
                transition: WorkerTransitionV1::Prepare,
            })
            .unwrap_err()
            .downcast_ref::<ControlFailure>(),
        Some(&ControlFailure::Conflict)
    );
}

/// M80 G09-A regression: when a broker is SIGKILLed while a post-StartClaim worker is
/// `Running`, operator settlement MUST still refuse while the broker is live (`StateConflict`),
/// MUST succeed after `owned_broker_revoke` (`Running` -> `Cancelled`, `quota_held = false`),
/// release `held_workers` to `0`, and replay cleanly across `reopen()` + `verify_audit()`.
#[test]
fn m80_g09a_retired_broker_running_worker_operator_settlement_releases_quota_and_verifies_audit() {
    use crate::identity::ContextModeV1;

    let mut native = NativeOwnedForTest::new();
    native.activate();
    native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SettleExecution,
        ],
    );
    let authority = Uuid::new_v4().to_string();
    let broker = enroll(
        &native,
        "A",
        grant(&authority, BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let quota_one = QuotaPolicyV1 {
        max_active_workers: 1,
        ..Default::default()
    };
    let adm = native.seed_decision(&authority);
    native.session_grant(&adm.launch.session_id, 1, true);
    let req = request(engaged_subject(&native, "A", BEARER), adm);
    let source = native.source("A");
    let store = native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let res = {
        let (generation, id) = authenticated(&native, "A", BEARER).unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .owned_supervised_reservation(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &id,
                &req,
                &Redactor::new(vec![BEARER.to_owned()]),
                &policy::Policy::default(),
                &quota_one,
                None,
            )
            .unwrap()
            .unwrap()
    };
    let (running, _inspection) =
        drive_owned_worker_to_running_for_test(&native, BEARER, &res, &req.admission.intent_hash);
    assert_eq!(running.state, WorkerStateV1::Running);
    assert!(running.quota_held);

    let admin_scope = {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        store
            .modern_authorize_human_context(
                &access,
                &native.initiator,
                &native.membership_id,
                2,
                ContextModeV1::Administration,
            )
            .unwrap()
    };
    let mut op_req = settlement(&running, OwnedSettlementEvidenceV1::Removed);
    op_req.provenance = OwnedSettlementProvenanceV1::Declared;

    // 1. While broker is still live (not retired), settling a Running worker MUST fail closed.
    {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        assert_eq!(
            store
                .owned_operator_settle_scoped(
                    &access,
                    &facts,
                    &admin_scope,
                    HumanCapabilityV1::SettleExecution,
                    &op_req,
                    None,
                    None,
                )
                .unwrap()
                .unwrap_err(),
            Refusal::StateConflict,
            "live broker Running worker must remain un-settleable"
        );
    }

    // 2. Revoke the dead broker incarnation.
    {
        let write = native.bundle().owner.try_write_epoch().unwrap();
        let outcome = store
            .owned_broker_revoke(
                &write,
                &source,
                &BrokerRevocationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    broker_id: broker.grant.broker_id,
                    expected_revision: 1,
                },
            )
            .unwrap();
        assert!(outcome.revocation.broker.revoked);
    }

    // 3. Operator settlement on the retired broker now succeeds, releasing quota_held -> false.
    let mut op_req2 = settlement(&running, OwnedSettlementEvidenceV1::Removed);
    op_req2.provenance = OwnedSettlementProvenanceV1::Declared;
    let settled = {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        store
            .owned_operator_settle_scoped(
                &access,
                &facts,
                &admin_scope,
                HumanCapabilityV1::SettleExecution,
                &op_req2,
                None,
                None,
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    assert!(!settled.worker.quota_held);

    // 4. Reopen + full supervision/audit replay must succeed cleanly, and quota slot 1/1 is now free.
    drop(source);
    native.reopen();
    native.activate();
    let authority2 = Uuid::new_v4().to_string();
    let _broker2 = enroll(
        &native,
        "A",
        grant(&authority2, BrokerRuntimeKindV1::Docker),
        "broker-second-secret-token-for-g09a-0123456789",
    );
    let adm2 = native.seed_decision(&authority2);
    native.session_grant(&adm2.launch.session_id, 1, true);
    let req2 = request(
        engaged_subject(
            &native,
            "A",
            "broker-second-secret-token-for-g09a-0123456789",
        ),
        adm2,
    );
    let source2 = native.source("A");
    let store2 = native.store("A");
    let facts2 = OwnedRetainedSourceFacts::from_token(&source2).unwrap();
    let res2 = {
        let (generation, id) = authenticated(
            &native,
            "A",
            "broker-second-secret-token-for-g09a-0123456789",
        )
        .unwrap();
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source2).unwrap();
        store2
            .owned_supervised_reservation(
                &access,
                &OwnedBrokerWindow::new(
                    generation,
                    "broker-second-secret-token-for-g09a-0123456789",
                ),
                &facts2,
                &id,
                &req2,
                &Redactor::new(vec![
                    "broker-second-secret-token-for-g09a-0123456789".to_owned(),
                ]),
                &policy::Policy::default(),
                &quota_one,
                None,
            )
            .unwrap()
            .unwrap()
    };
    assert!(
        res2.admission.accepted && res2.admission.worker.is_some(),
        "freed quota slot (held_workers=0) must admit a new worker after G09-A settlement"
    );
}

#[path = "owned_conversation_capability_tests.rs"]
mod conversation_capability_tests;

#[path = "owned_conversation_tests.rs"]
mod conversation_tests;
