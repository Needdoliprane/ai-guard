use super::*;

#[test]
fn one_stop_identifier_per_session_and_closed_request_bounds() {
    let session = Uuid::new_v4();
    assert_eq!(stop_event_id(session), stop_event_id(session));
    assert_ne!(stop_event_id(session), stop_event_id(Uuid::new_v4()));
    assert!(uuid(&stop_event_id(session)).is_ok());
    let request = SessionStopRequestV1 {
        version: 1,
        operation_id: Uuid::new_v4(),
    };
    request.validate().unwrap();
    for refused in [
        SessionStopRequestV1 {
            version: 2,
            ..request.clone()
        },
        SessionStopRequestV1 {
            operation_id: Uuid::nil(),
            ..request.clone()
        },
    ] {
        assert!(refused.validate().is_err());
    }
    assert!(
        serde_json::from_value::<SessionStopRequestV1>(serde_json::json!({
            "version": 1,
            "operation_id": Uuid::new_v4(),
            "session_id": session,
        }))
        .is_err(),
        "the session comes from the path only"
    );
    for (after_seq, limit, valid) in [
        (None, 1, true),
        (Some(1), MAX_STOP_INBOX_PAGE, true),
        (None, 0, false),
        (None, MAX_STOP_INBOX_PAGE + 1, false),
        (Some(0), 1, false),
    ] {
        let request = OwnedStopInboxRequestV1 {
            version: 1,
            after_seq,
            limit,
        };
        assert_eq!(request.validate().is_ok(), valid, "{after_seq:?} {limit}");
    }
    assert_eq!(
        serde_json::to_value(SessionStopBasisV1::StopSession).unwrap(),
        serde_json::json!("stop_session")
    );
}
