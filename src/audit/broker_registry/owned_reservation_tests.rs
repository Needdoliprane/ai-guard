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
}

impl NativeOwnedForTest {
    pub(crate) fn new() -> Self {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(directory.path()).unwrap();
        let installation = Uuid::new_v4();
        let sources: Vec<HumanSourceDescriptorV1> = ["A", "B"]
            .into_iter()
            .map(|tenant| {
                Store::create_fresh_owned_tenant(
                    &root
                        .path()
                        .join(format!("tenant-{}.sqlite", tenant.to_ascii_lowercase())),
                    tenant,
                    installation,
                    Redactor::new(vec![]),
                    MAX_EVENTS,
                    AuditCapacityPolicyV1::resolved(MAX_EVENTS),
                )
                .unwrap()
            })
            .collect();
        let files = vec![
            (
                HumanConfigurationFileKindV1::ControlConfiguration,
                root.persistent_create("control.json", b"synthetic control")
                    .unwrap(),
            ),
            (
                HumanConfigurationFileKindV1::TechnicalCredentials,
                root.persistent_create("technical.json", b"synthetic technical configuration")
                    .unwrap(),
            ),
        ];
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
            initiator: PrincipalRefV1::HumanLocal {
                installation_id: installation.to_string(),
                account_id: Uuid::new_v4().to_string(),
            },
            membership_id: Uuid::new_v4().to_string(),
        };
        native.open();
        native.enroll_initiator();
        native
    }

    fn open(&mut self) {
        self.try_open().unwrap();
    }

    fn try_open(&mut self) -> anyhow::Result<()> {
        let sources = self
            .closure
            .sources
            .iter()
            .map(|source| {
                let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
                (
                    source.source_id,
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
        self.bundle = Some(HumanOwnedStartupBundle::open_native_sqlite(
            HumanOwnedStartupRequest {
                manifest: self.manifest.clone(),
                configuration: HumanSourcesConfigurationV1::new(
                    self.closure.sources.clone(),
                    self.closure.configuration.clone(),
                    self.files.clone(),
                )
                .unwrap(),
                sources,
            },
        )?);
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
            store.owned_claim_armed_start(access, window, facts, identity, claim)
        })
    }

    /// One owned worker transition presented by the broker of `token`.
    pub(crate) fn transition_for_test(
        &self,
        token: &str,
        mutation: &WorkerMutationV1,
    ) -> StepOutcome {
        self.step(token, |store, access, window, facts, identity| {
            store.owned_mutate_worker(access, window, facts, identity, mutation)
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
    let error = owned_admission::require_initiator(&db, "A", &grant).unwrap_err();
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
    owned_admission::require_initiator(&db, "A", &local).unwrap();
}
