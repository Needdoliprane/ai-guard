use super::*;
use crate::control::{AdmissionV1, SecurityPresetV1, SupervisionProtocolV1};
use uuid::Uuid;

fn subject() -> OwnedReservationSubjectV1 {
    OwnedReservationSubjectV1 {
        installation_id: Uuid::new_v4().to_string(),
        closure_id: Uuid::new_v4().to_string(),
        tenant_id: "A".into(),
        control_namespace_uuid: Uuid::new_v4().to_string(),
        source_id: Uuid::new_v4().to_string(),
        source_format: 15,
        broker_id: Uuid::new_v4().to_string(),
        incarnation_id: Uuid::new_v4().to_string(),
        credential_id: Uuid::new_v4().to_string(),
        grant_revision: 1,
    }
}

fn request() -> OwnedSupervisedReservationRequestV1 {
    let mut admission: AdmissionV1 = serde_json::from_str(include_str!(
        "../../tests/fixtures/control/admission-fixed-sandbox-v1.json"
    ))
    .unwrap();
    admission.operation_id = Uuid::new_v4().to_string();
    admission.launch.authority_id = Uuid::new_v4().to_string();
    admission.launch.security_preset = SecurityPresetV1::FixedSandboxV2;
    OwnedSupervisedReservationRequestV1 {
        version: OWNED_RESERVATION_VERSION_V1,
        profile: OWNED_RESERVATION_PROFILE_V1.into(),
        subject: subject(),
        admission: SupervisedAdmissionV1 {
            version: 1,
            protocol: SupervisionProtocolV1::BrokerSupervisionV1,
            intent_hash: "ab".repeat(32),
            admission,
        },
        launch_operation_id: None,
        launch_material_hash: None,
    }
}

#[test]
fn request_hash_engages_the_subject_and_refuses_a_broker_claimed_approval() {
    let request = request();
    let hash = request.input_hash().unwrap();
    // Another incarnation presenting the same operation is another request.
    let mut other = request.clone();
    other.subject.incarnation_id = Uuid::new_v4().to_string();
    assert_ne!(other.input_hash().unwrap(), hash);
    // The domain is distinct from the runner rail's supervised admission.
    assert_ne!(request.admission.input_hash().unwrap(), hash);

    // A well-formed approved phase still belongs to the nominative review.
    let mut approved = request.clone();
    let decision = &mut approved.admission.admission.decision_request;
    decision.human_approved = true;
    let hash = crate::policy::request_hash(decision);
    decision.approval_hash = Some(hash.clone());
    approved.admission.admission.receipt.request_hash = hash;
    approved.admission.admission.receipt.phase = crate::control::DecisionPhaseV1::Approved;
    approved.admission.validate().unwrap();
    assert_eq!(approved.validate(), Err(Code::Forbidden));
    let mut profile = request.clone();
    profile.profile = "broker_supervision_owned_v2".into();
    assert_eq!(profile.validate(), Err(Code::ProtocolMismatch));
    // Format15 and Format16 are admitted; Format14 is refused by reservation
    // policy and Format17 is unknown.
    assert!(!admits_sqlite_reservation(OwnedSourceFormatV2::Format14));
    assert!(admits_sqlite_reservation(OwnedSourceFormatV2::Format15));
    assert!(admits_sqlite_reservation(OwnedSourceFormatV2::Format16));
    let mut format16 = request.clone();
    format16.subject.source_format = 16;
    assert_eq!(format16.validate(), Ok(()));
    let mut format17 = request.clone();
    format17.subject.source_format = 17;
    assert_eq!(format17.validate(), Err(Code::MigrationRequired));
    // Launch binding fields must be paired.
    let mut half_bound = request;
    half_bound.launch_operation_id = Some(Uuid::new_v4());
    assert_eq!(half_bound.validate(), Err(Code::InvalidRequest));
}
