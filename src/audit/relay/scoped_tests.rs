//! Scoped relay operations on native Stores keep source selection separate from
//! worker authority and refuse unscoped or foreign access without mutating.
use super::*;
use crate::human_authority::{HumanAuthorityFailure, native_fixture::NativeFixture};
use uuid::Uuid;

#[test]
fn owned_relay_revoke_validates_source_before_lookup_and_leaves_unknown_grant_unwritten() {
    let fixture = NativeFixture::new_owned_local();
    let bundle = fixture.open();
    let a = bundle.source_id("A");
    let token = bundle.owner().source_token(a).unwrap();
    let other = bundle.owner().source_token(bundle.source_id("B")).unwrap();
    let store = bundle.store("A");
    let epoch = bundle.owner().try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &token).unwrap();
    let foreign = HumanSourceAccess::read(&epoch, &other).unwrap();
    let input = RelayRevokeV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        grant_id: Uuid::new_v4().to_string(),
    };
    let head = audit_head(&store.db.lock().unwrap()).unwrap();
    for error in [
        store.relay_retention_status(4).unwrap_err(),
        store
            .relay_retention_status_scoped(&foreign, 4)
            .unwrap_err(),
        store.relay_revoke(&input).unwrap_err(),
        store.relay_revoke_scoped(&foreign, &input).unwrap_err(),
    ] {
        assert_eq!(
            error.downcast_ref::<review_authority::ReviewAuthorityFailure>(),
            Some(&review_authority::ReviewAuthorityFailure::Required)
        );
    }
    let status = store.relay_retention_status_scoped(&access, 4).unwrap();
    assert_eq!(status.tenant.retained.messages, 0);
    assert_eq!(status.grants_total, 0);
    assert_eq!(
        store
            .relay_revoke_scoped(&access, &input)
            .unwrap_err()
            .downcast_ref::<RelayFailure>(),
        Some(&RelayFailure::NotFound)
    );
    assert_eq!(audit_head(&store.db.lock().unwrap()).unwrap(), head);
    assert!(store.permanently_healthy());
}

#[test]
fn expired_relay_access_refuses_without_creating_a_mutation_or_latching_source() {
    let fixture = NativeFixture::new_owned_local();
    let bundle = fixture.open();
    let source_id = bundle.source_id("A");
    let store = bundle.store("A");
    let token = bundle.owner().source_token(source_id).unwrap();
    let epoch = bundle.owner().try_write_epoch().unwrap();
    let access = HumanSourceAccess::write(&epoch, &token).unwrap();
    let input = RelayRevokeV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        grant_id: Uuid::new_v4().to_string(),
    };
    let head = audit_head(&store.db.lock().unwrap()).unwrap();
    std::thread::sleep(
        epoch
            .test_deadline()
            .saturating_duration_since(std::time::Instant::now()),
    );
    assert_eq!(
        store
            .relay_revoke_scoped(&access, &input)
            .unwrap_err()
            .downcast_ref::<HumanAuthorityFailure>(),
        Some(&HumanAuthorityFailure::EpochExpired)
    );
    assert_eq!(audit_head(&store.db.lock().unwrap()).unwrap(), head);
    assert!(store.permanently_healthy());
}
