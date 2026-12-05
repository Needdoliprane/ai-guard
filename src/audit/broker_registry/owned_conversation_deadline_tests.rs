use super::*;
use crate::{
    audit::{
        broker_registry::owned_supervision::OwnedProof,
        control::supervision::owned_admission::presented_attribution,
        session_message::owned::ConversationActor,
    },
    control::session_control::{SessionConversationClosureV2, SessionConversationStatusV1},
};

/// Persist the original shape of an operation and its linked business projection.
/// That writer kept the authenticated session deadline even for a shorter grant.
/// Both pieces are appended normally. No retained event or hash is edited.
fn write_previous_deadline(
    f: &Fixture,
    request: &OwnedConversationRequestV2,
    session_deadline: &str,
) -> ConversationReceiptV2 {
    let source = f.native.source("A");
    let store = f.native.store("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let (generation, identity) = authenticated(&f.native, "A", BEARER).unwrap();
    let window = OwnedBrokerWindow::new(generation, BEARER);
    let epoch = f.native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    store
        .owned_business(
            &access,
            &OwnedProof::Windowed(&window, &identity),
            true,
            |tx, clock| {
                let current = store.owned_current(tx, clock, &facts, &identity)?;
                let attribution = presented_attribution(
                    tx,
                    &f.worker.worker_id,
                    (&current.broker.broker_id, &current.broker.incarnation_id),
                )
                .unwrap();
                let worker = crate::audit::control::load_worker(tx, &f.worker.worker_id)
                    .unwrap()
                    .unwrap();
                let actor = ConversationActor {
                    worker: &worker,
                    attribution: &attribution,
                    oidc: None,
                    grant_not_after: session_deadline,
                };
                Ok(store
                    .apply_conversation_in(tx, clock, &actor, request)
                    .unwrap()
                    .expect("historical open or state has a receipt")
                    .receipt)
            },
        )
        .unwrap()
}

fn projected_deadline(f: &Fixture) -> String {
    f.native
        .store("A")
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT json_extract(binding_json,'$.expires_at') FROM session_conversations WHERE session_id=?1",
            [f.open.session_id.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

fn rotate(f: &Fixture, replacement_deadline: &str) {
    let replacement = enroll(
        &f.native,
        "A",
        BrokerGrantMutationV1 {
            operation_id: Uuid::new_v4().to_string(),
            expected_revision: Some(1),
            incarnation_id: Uuid::new_v4().to_string(),
            credential_id: Uuid::new_v4().to_string(),
            not_after: replacement_deadline.to_owned(),
            ..f.broker.grant.clone()
        },
        ROTATED_BEARER,
    );
    assert_ne!(
        replacement.grant.incarnation_id,
        f.broker.grant.incarnation_id
    );
}

#[test]
fn owned_conversation_rotation_keeps_the_older_openings_grant_and_reason() {
    let f = Fixture::with_profile(
        MAX_EVENTS,
        None,
        crate::audit::fresh_tenant::FreshTenantProfile::Store15,
        Some(chrono::Duration::minutes(5)),
    );
    let session_deadline = f.read().expires_at;
    let grant = &f.broker.grant.not_after;
    let open = OwnedConversationRequestV2::Open(f.open.clone());
    let original = write_previous_deadline(&f, &open, &session_deadline);
    assert_eq!(original.expires_at, session_deadline);
    assert_ne!(&session_deadline, grant);
    rotate(&f, &session_deadline);
    for advance in [0, 305] {
        f.native.store("A").advance_test_clock(advance);
        let view = f.read();
        assert_eq!(
            view.closed_reason,
            Some(SessionConversationClosureV2::BrokerRotated)
        );
        assert_eq!(&view.expires_at, grant);
        assert_eq!(projected_deadline(&f), session_deadline);
    }
    assert_eq!(
        f.count(crate::audit::session_message::CONVERSATION_CLOSED_KIND),
        0
    );
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        0
    );
}

#[test]
fn owned_conversation_archived_and_new_closures_keep_the_original_grant_across_rotation() {
    const OPERATION_KIND: &str = "control.session_message.owned_operation";
    for old_close in [true, false] {
        let f = Fixture::with_profile(
            MAX_EVENTS,
            None,
            crate::audit::fresh_tenant::FreshTenantProfile::Store15,
            Some(chrono::Duration::minutes(5)),
        );
        let session_deadline = f.read().expires_at;
        let grant = &f.broker.grant.not_after;
        assert!(
            crate::broker_registry::parse_time(&session_deadline).unwrap()
                > crate::broker_registry::parse_time(grant).unwrap()
        );
        let open = OwnedConversationRequestV2::Open(f.open.clone());
        let old_open = write_previous_deadline(&f, &open, &session_deadline);
        assert_eq!(old_open.expires_at, session_deadline);
        assert_eq!(projected_deadline(&f), session_deadline);
        assert_eq!(&f.read().expires_at, grant);

        let close = state_request(&old_open.link, Some(ConversationCloseReasonV2::ChannelLost));
        let closed = if old_close {
            write_previous_deadline(&f, &close, &session_deadline)
        } else {
            f.call(&close).unwrap().receipt
        };
        let stored_deadline = if old_close { &session_deadline } else { grant };
        assert_eq!(&closed.expires_at, stored_deadline);
        assert_eq!(&projected_deadline(&f), stored_deadline);
        // Historical mutation replays remain byte-for-byte identical.
        assert_eq!(f.call(&open).unwrap().receipt, old_open);
        assert_eq!(f.call(&close).unwrap().receipt, closed);
        assert_eq!(&f.read().expires_at, grant);

        rotate(&f, &session_deadline);
        let operations = f.count(OPERATION_KIND);
        let view = f.read();
        assert_eq!(view.status, SessionConversationStatusV1::Closed);
        assert_eq!(
            view.closed_reason,
            Some(SessionConversationClosureV2::ChannelLost)
        );
        assert_eq!(&view.expires_at, grant);
        assert_eq!(&projected_deadline(&f), stored_deadline);
        assert_eq!(operations, f.count(OPERATION_KIND));
        assert_eq!(
            f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
            0
        );
    }
}
