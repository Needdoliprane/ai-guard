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

#[test]
fn owned_conversation_first_private_read_or_reservation_or_personal_send_seals_one_epoch() {
    use crate::audit::session_message::{
        CONVERSATION_CLOSED_KIND, EMISSION_ISSUED_KIND, SessionMessageFailureV1,
    };
    for first in ["private_read", "reserve", "personal_send"] {
        let mut f = Fixture::with_profile(
            MAX_EVENTS,
            None,
            crate::audit::fresh_tenant::FreshTenantProfile::Store15,
            Some(chrono::Duration::days(1)),
        );
        let link = f.bind();
        f.send(link.input_epoch, "a queued instruction").unwrap();
        let store = f.native.store("A");
        let elapsed = chrono::Duration::minutes(11);
        assert!(
            crate::broker_registry::parse_time(&f.broker.grant.not_after).unwrap()
                > store.control_now() + elapsed
        );
        store.advance_test_clock(elapsed.num_seconds());
        let query = state_request(&link, None);
        let reserve = reserve_request(&link);
        let mut stale = link.clone();
        stale.input_epoch += 1;
        assert_eq!(
            f.call(&state_request(&stale, None)).unwrap_err(),
            E::StateConflict
        );
        assert!(f.send(stale.input_epoch, "a stale form").is_err());
        assert_eq!(f.count(CONVERSATION_CLOSED_KIND), 0);
        store.db.lock().unwrap().execute_batch(
            "CREATE TEMP TRIGGER deny_first_expiry BEFORE INSERT ON main.events WHEN NEW.kind='control.session_message.conversation_closed'
             BEGIN SELECT RAISE(ABORT,'expiry audit unavailable'); END;"
        ).unwrap();
        match first {
            "private_read" => {
                assert!(f.call(&query).is_err());
            }
            "reserve" => {
                assert_ne!(f.call(&reserve).unwrap_err(), E::LaunchClosed);
            }
            _ => {
                let error = f
                    .send(link.input_epoch, "while audit is unavailable")
                    .unwrap_err();
                assert_ne!(
                    error.downcast_ref::<SessionMessageFailureV1>(),
                    Some(&SessionMessageFailureV1::BindingExpired)
                );
            }
        }
        assert_eq!(f.count(CONVERSATION_CLOSED_KIND), 0);
        assert_eq!(f.count(EMISSION_ISSUED_KIND), 0);
        store
            .db
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER temp.deny_first_expiry")
            .unwrap();
        let seq = match first {
            "private_read" => {
                let read = f.call(&query).unwrap();
                assert_eq!(
                    read.receipt.closed,
                    Some(ConversationCloseReasonV2::Expired)
                );
                assert!(read.content.is_none());
                Some(read.receipt.audit_seq)
            }
            "reserve" => {
                assert_eq!(f.call(&reserve).unwrap_err(), E::LaunchClosed);
                None
            }
            _ => {
                let error = f
                    .send(link.input_epoch, "new work during expiry")
                    .unwrap_err();
                assert_eq!(
                    error.downcast_ref::<SessionMessageFailureV1>(),
                    Some(&SessionMessageFailureV1::BindingExpired)
                );
                None
            }
        };
        // Drop the reply. The original owner never sends an explicit close.
        store.advance_test_clock(-elapsed.num_seconds());
        assert_eq!(f.count(CONVERSATION_CLOSED_KIND), 1, "{first}");
        assert_eq!(f.call(&reserve).unwrap_err(), E::LaunchClosed);
        assert!(f.send(link.input_epoch, "new work after rollback").is_err());
        let durable = f.call(&query).unwrap().receipt;
        assert_eq!(durable.closed, Some(ConversationCloseReasonV2::Expired));
        let replayed = f.call(&query).unwrap();
        assert_eq!(replayed.receipt, durable);
        assert!(replayed.content.is_none());
        assert_eq!(f.count(crate::audit::session_message::ENQUEUED_KIND), 1);
        assert!(seq.is_none_or(|s| durable.audit_seq == s));
        assert_eq!(f.count(EMISSION_ISSUED_KIND), 0);
        f.native.reopen();
        assert_eq!(
            f.read().closed_reason,
            Some(SessionConversationClosureV2::Expired)
        );
        assert_eq!(f.count(CONVERSATION_CLOSED_KIND), 1);
    }
}

#[test]
fn owned_conversation_private_state_withholds_a_closure_if_sqlite_cannot_commit() {
    let f = Fixture::new();
    let link = f.bind();
    let store = f.native.store("A");
    store.advance_test_clock(660);
    // The audit INSERT succeeds. The deferred foreign key fails only when
    // SQLite attempts to commit the transaction that includes its closure.
    store.db.lock().unwrap().execute_batch(
        "CREATE TEMP TABLE expiry_parent(id INTEGER PRIMARY KEY);
         CREATE TEMP TABLE expiry_deferred(id INTEGER REFERENCES expiry_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TEMP TRIGGER fail_expiry_commit AFTER INSERT ON main.events
         WHEN NEW.kind='control.session_message.conversation_closed'
         BEGIN INSERT INTO expiry_deferred VALUES(1); END;"
    ).unwrap();
    assert_eq!(
        f.call(&state_request(&link, None)).unwrap_err(),
        E::ResponseWithheld
    );
    assert_eq!(
        f.count(crate::audit::session_message::CONVERSATION_CLOSED_KIND),
        0
    );
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        0
    );
}
