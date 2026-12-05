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
    assert_eq!(f.count(crate::audit::session_message::ENQUEUED_KIND), 0);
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
