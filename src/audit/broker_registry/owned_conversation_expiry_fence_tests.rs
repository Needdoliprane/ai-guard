use super::*;
use crate::control::session_control::SessionConversationClosureV2;

#[test]
fn owned_conversation_observed_expiry_rejects_new_delivery_after_a_clock_recovery_and_reopen() {
    let mut f = Fixture::with_profile(
        MAX_EVENTS,
        None,
        crate::audit::fresh_tenant::FreshTenantProfile::Store15,
        Some(chrono::Duration::minutes(5)),
    );
    let link = f.bind();
    let original = f.send(link.input_epoch, "one outstanding message").unwrap();
    let store = f.native.store("A");
    store.advance_test_clock(305);
    assert_eq!(
        f.read().closed_reason,
        Some(SessionConversationClosureV2::Expired)
    );
    store.advance_test_clock(-305);

    // Time is still later than the last genuine journal event, and this
    // broker's enrollment is admissible at the recovered wall clock.
    let queued = f.send(link.input_epoch, "a new message after the observed expiry");
    let reserved = f.call(&reserve_request(&link)).ok();
    assert!(
        queued.is_err() && !reserved.is_some_and(|reply| reply.content.is_some()),
        "an epoch already presented as expired accepted new application work"
    );
    assert_eq!(f.count(crate::audit::session_message::ENQUEUED_KIND), 1);
    assert_eq!(f.read().messages[0].operation_id, original);
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        0
    );
    assert_eq!(
        f.read().closed_reason,
        Some(SessionConversationClosureV2::Expired)
    );
    f.native.reopen();
    assert_eq!(
        f.read().closed_reason,
        Some(SessionConversationClosureV2::Expired)
    );
    assert!(
        f.send(link.input_epoch, "new work after reopening")
            .is_err()
    );
    assert_eq!(
        f.count(crate::audit::session_message::CONVERSATION_CLOSED_KIND),
        1
    );
    assert_eq!(f.count(crate::audit::session_message::ACKNOWLEDGED_KIND), 0);
}

#[test]
fn owned_conversation_deadline_read_never_publishes_an_uncommitted_expiry() {
    use crate::audit::session_message::{self, expiry::Inspection};
    let f = Fixture::new();
    f.native.store("A").advance_test_clock(3600);
    let expired_preparation = f.read();
    assert_eq!(
        expired_preparation.status,
        crate::control::session_control::SessionConversationStatusV1::Prepared
    );
    assert_eq!(expired_preparation.input_epoch, 0);
    assert!(expired_preparation.closed_reason.is_none());
    assert_eq!(f.count(session_message::CONVERSATION_CLOSED_KIND), 0);
    f.native.store("A").advance_test_clock(-3600);
    let link = f.bind();
    let store = f.native.store("A");
    store.advance_test_clock(3600);
    {
        let source = f.native.source("A");
        let epoch = f.native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let admin = f.scope(ContextModeV1::Administration);
        assert!(
            store
                .inspect_session_conversation(&access, &admin, &link.session_id.to_string())
                .is_err()
        );
    }
    assert_eq!(f.count(session_message::CONVERSATION_CLOSED_KIND), 0);
    store.db.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER refuse_epoch_expiry BEFORE INSERT ON main.events WHEN NEW.kind='control.session_message.conversation_closed'
         BEGIN SELECT RAISE(ABORT,'fixture closure unavailable'); END;"
    ).unwrap();
    assert!(f.read_checked().is_err());
    assert_eq!(f.count(session_message::CONVERSATION_CLOSED_KIND), 0);
    store
        .db
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.refuse_epoch_expiry")
        .unwrap();
    // STOP enters before the maintenance writer: the clock witness cannot
    // replace its reason, take its protected capacity or publish a second fact.
    let source = f.native.source("A");
    let scope = f.scope(ContextModeV1::Personal);
    let elapsed = {
        let epoch = f.native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let Inspection::Elapsed(elapsed) = store
            .inspect_session_conversation(&access, &scope, &link.session_id.to_string())
            .unwrap()
        else {
            panic!("expiry observation missing")
        };
        elapsed
    };
    f.stop();
    {
        let epoch = f.native.bundle().owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &source).unwrap();
        let expected = store.modern_discovery_generation(&access).unwrap();
        store
            .record_observed_conversation_expiry(&epoch, &source, expected, &elapsed)
            .unwrap();
    }
    assert_eq!(
        f.read().closed_reason,
        Some(SessionConversationClosureV2::Stop)
    );
    assert_eq!(f.count(session_message::CONVERSATION_CLOSED_KIND), 0);
    assert_eq!(f.count(session_message::EMISSION_ISSUED_KIND), 0);
}

#[test]
fn owned_conversation_recovery_only_reader_cannot_create_an_expiry_receipt() {
    let mut f = Fixture::new();
    f.bind();
    f.native.reopen();
    f.native.store("A").advance_test_clock(3600);
    assert!(f.read_checked().is_err());
    assert_eq!(
        f.count(crate::audit::session_message::CONVERSATION_CLOSED_KIND),
        0
    );
}
