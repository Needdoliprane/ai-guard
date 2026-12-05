//! Two logins for one real owned tenant account. The gateway supplies the
//! effective session check at each Store boundary.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn owned_conversation_revalidates_the_sending_login_independently_of_the_launch_login() {
    for withdraw_after_intent in [false, true] {
        let principal = PrincipalRefV1::HumanOidc {
            issuer: "https://issuer.example.test".into(),
            subject: "conversation-owner".into(),
        };
        let login = || OidcInitiatorSessionV1 {
            authentication_id: Uuid::new_v4(),
            generation: 1,
        };
        let launched_as = login();
        let sent_as = login();
        let f = Fixture::with_login(MAX_EVENTS, Some((principal.clone(), launched_as)));
        let sending_session_active = AtomicBool::new(true);
        let admits =
            |subject: &PrincipalRefV1, session: &OidcInitiatorSessionV1, cap: HumanCapabilityV1| {
                *subject == principal
                    && (*session == launched_as
                        || (*session == sent_as
                            && cap == HumanCapabilityV1::SendSessionMessage
                            && sending_session_active.load(Ordering::Acquire)))
            };
        let call = |request: &OwnedConversationRequestV2| {
            f.as_worker_with_login(BEARER, &f.worker.worker_id, request, Some(&admits))
        };
        let opened = call(&OwnedConversationRequestV2::Open(f.open.clone())).unwrap();
        let link = opened.receipt.link;
        let message = SessionMessageRequestV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            session_id: link.session_id,
            expected_input_epoch: link.input_epoch,
            content: "From another authorized login".into(),
        };
        let scope = f
            .scope(ContextModeV1::Personal)
            .restrict_capabilities(
                [HumanCapabilityV1::SendSessionMessage]
                    .into_iter()
                    .collect(),
            )
            .unwrap();
        let source = f.native.source("A");
        let store = f.native.store("A");
        {
            let epoch = f.native.bundle().owner.try_write_epoch().unwrap();
            let access = HumanSourceAccess::write(&epoch, &source).unwrap();
            let generation = store.modern_discovery_generation(&access).unwrap();
            store
                .modern_session_message_send_guarded(
                    &epoch,
                    &source,
                    &scope,
                    &message,
                    Some(sent_as),
                    generation,
                    |_| Ok(()),
                )
                .unwrap();
        }
        let reserve = reserve_request(&link);
        if withdraw_after_intent {
            let first = call(&reserve).unwrap();
            assert!(first.content.as_deref() == Some(message.content.as_str()));
            assert_eq!(
                first.receipt.message_operation_id,
                Some(message.operation_id)
            );
        }
        sending_session_active.store(false, Ordering::Release);
        let state = call(&state_request(&link, None)).unwrap();
        assert_eq!(
            state.receipt.closed,
            Some(ConversationCloseReasonV2::RightsWithdrawn)
        );
        assert!(state.content.is_none());
        assert_eq!(call(&reserve_request(&link)).err(), Some(E::LaunchClosed));
        if withdraw_after_intent {
            let replay = call(&reserve).unwrap();
            assert!(replay.content.is_none());
        }
        assert_eq!(
            f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
            i64::from(withdraw_after_intent)
        );
        assert_eq!(f.count(crate::audit::session_message::TRANSMITTED_KIND), 0);
    }
}
