//! Run each cut through the authenticated Store entry and its nominative
//! enqueue/read/STOP counterparts on a native owned tenant.
use super::*;
use crate::{
    broker_registry::owned_execution::OwnedExecutionErrorCodeV1 as E,
    control::{
        owned_conversation::*,
        session_control::{
            OidcInitiatorSessionV1, SessionMessageFactV2 as Fact, SessionMessageRequestV1,
        },
        session_stop::SessionStopRequestV1,
    },
    identity::ContextModeV1,
};

struct Fixture {
    native: NativeOwnedForTest,
    broker: Broker,
    worker: WorkerV1,
    open: ConversationOpenV2,
}

impl Fixture {
    fn new() -> Self {
        Self::with_capacity(MAX_EVENTS)
    }

    fn with_capacity(capacity: u64) -> Self {
        Self::with_login(capacity, None)
    }

    fn with_login(capacity: u64, login: Option<(PrincipalRefV1, OidcInitiatorSessionV1)>) -> Self {
        Self::with_profile(
            capacity,
            login,
            crate::audit::fresh_tenant::FreshTenantProfile::Store15,
            None,
        )
    }

    fn with_profile(
        capacity: u64,
        login: Option<(PrincipalRefV1, OidcInitiatorSessionV1)>,
        profile: crate::audit::fresh_tenant::FreshTenantProfile,
        grant_ttl: Option<chrono::Duration>,
    ) -> Self {
        let launch_login = login.as_ref().map(|(_, session)| *session);
        let native = NativeOwnedForTest::with_profile(
            capacity,
            login.map(|(principal, _)| principal),
            profile,
        );
        let initiator = crate::audit::session_prepare::LaunchInitiator {
            oidc_session: launch_login,
            not_after: launch_login.map(|_| chrono::Utc::now() + chrono::Duration::minutes(10)),
        };
        let admits =
            |principal: &PrincipalRefV1, session: &OidcInitiatorSessionV1, _: HumanCapabilityV1| {
                *principal == native.initiator && Some(*session) == launch_login
            };
        let oidc: Option<OidcInitiatorAdmits<'_>> = launch_login.map(|_| &admits as _);
        native.activate();
        native.set_capabilities(
            2,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::SendSessionMessage,
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadTenantMetadata,
            ],
        );
        let authority = Uuid::new_v4();
        let mut selected_grant = grant(&authority.to_string(), BrokerRuntimeKindV1::Docker);
        if let Some(ttl) = grant_ttl {
            selected_grant.not_after =
                crate::broker_registry::format_time(chrono::Utc::now() + ttl);
        }
        let broker = enroll(&native, "A", selected_grant, BEARER);
        conversation_capability_tests::poll(&native, &broker, true);
        let (worker, open) = Self::worker(&native, &broker, authority, &initiator, oidc);
        Self {
            native,
            broker,
            worker,
            open,
        }
    }

    fn worker(
        native: &NativeOwnedForTest,
        broker: &Broker,
        authority: Uuid,
        initiator: &crate::audit::session_prepare::LaunchInitiator,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> (WorkerV1, ConversationOpenV2) {
        let selection = ConversationSelectionV2 {
            profile: PROFILE.into(),
            protocol: ConversationProtocolV2::DeterministicPeerV1,
            client_revision: "1".into(),
        };
        let (launch, template) = commit_launch_with_channel(
            native,
            &native.initiator,
            &native.membership_id,
            2,
            Uuid::parse_str(&broker.grant.broker_id).unwrap(),
            (None, Some(selection.clone())),
            initiator,
        );
        let source = native.source("A");
        let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
        let (generation, identity) = authenticated(native, "A", BEARER).unwrap();
        let material = {
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            native
                .store("A")
                .owned_launch_material(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &facts,
                    &identity,
                    launch.operation_id,
                    oidc,
                )
                .unwrap()
                .unwrap()
        };
        let material_hash = material.material_hash().unwrap();
        let mut policy = policy::Policy::default();
        policy.allowed_argv.push(vec![PEER_PROGRAM.into()]);
        let decision = produce_owned_decision_with_policy(
            native,
            BEARER,
            launch.operation_id,
            &material_hash,
            oidc,
            &policy,
        );
        assert!(decision.decision.outcome == crate::model::Outcome::Allow);
        let admission = AdmissionV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            decision_request: material.decision_request().unwrap(),
            receipt: decision.receipt,
            launch: template
                .launch_spec(material.session_id, authority, &"b".repeat(64))
                .unwrap(),
        };
        let mut req = request(engaged_subject(native, "A", BEARER), admission);
        req.launch_operation_id = Some(launch.operation_id);
        req.launch_material_hash = Some(material_hash);
        let reserved = {
            let epoch = native.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &source).unwrap();
            recorded(native.store("A").owned_supervised_reservation(
                &access,
                &OwnedBrokerWindow::new(generation, BEARER),
                &facts,
                &identity,
                &req,
                &Redactor::new(vec![BEARER.to_owned()]),
                &policy,
                &QuotaPolicyV1 {
                    max_active_workers: 5,
                    max_cpu_millis: 10_000,
                    max_memory_bytes: 5 * 1024 * 1024 * 1024,
                    ..QuotaPolicyV1::default()
                },
                oidc,
            ))
        };
        let (worker, inspection) = drive_owned_worker_to_running_with_login(
            native,
            BEARER,
            &reserved,
            &req.admission.intent_hash,
            oidc,
        );
        let open = ConversationOpenV2 {
            operation_id: Uuid::new_v4(),
            session_id: material.session_id,
            launch_operation_id: launch.operation_id,
            attempt_id: Uuid::parse_str(&worker.attempt.attempt_id).unwrap(),
            incarnation_id: Uuid::parse_str(&broker.grant.incarnation_id).unwrap(),
            runtime_instance: inspection.container_id,
            expected_input_epoch: 0,
            selection,
            handshake_hash: "b8".repeat(32),
        };
        (worker, open)
    }

    fn next_session(&mut self) {
        conversation_capability_tests::poll(&self.native, &self.broker, true);
        let authority = Uuid::parse_str(&self.worker.launch.authority_id).unwrap();
        (self.worker, self.open) = Self::worker(
            &self.native,
            &self.broker,
            authority,
            &crate::audit::session_prepare::LaunchInitiator::LOCAL,
            None,
        );
    }

    fn call(&self, req: &OwnedConversationRequestV2) -> Result<OwnedConversationReplyV2, E> {
        self.as_worker(BEARER, &self.worker.worker_id, req)
    }

    fn as_worker(
        &self,
        token: &str,
        worker: &str,
        req: &OwnedConversationRequestV2,
    ) -> Result<OwnedConversationReplyV2, E> {
        self.as_worker_with_login(token, worker, req, None)
    }

    fn as_worker_with_login(
        &self,
        token: &str,
        worker: &str,
        req: &OwnedConversationRequestV2,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> Result<OwnedConversationReplyV2, E> {
        let n = &self.native;
        let s = n.source("A");
        let facts = OwnedRetainedSourceFacts::from_token(&s).unwrap();
        let (g, id) = authenticated(n, "A", token).map_err(E::from_supervision)?;
        let w = OwnedBrokerWindow::new(g, token);
        let e = n.bundle().owner.try_read_epoch().unwrap();
        let a = HumanSourceAccess::read(&e, &s).unwrap();
        n.store("A")
            .owned_conversation(&a, &w, &facts, &id, worker, req, oidc)
            .map_err(E::from_supervision)?
    }

    fn bind(&self) -> ConversationLinkV2 {
        self.call(&OwnedConversationRequestV2::Open(self.open.clone()))
            .unwrap()
            .receipt
            .link
    }

    fn scope(&self, mode: ContextModeV1) -> crate::identity::AuthorizedScopeV1 {
        let n = &self.native;
        let s = n.source("A");
        let e = n.bundle().owner.try_read_epoch().unwrap();
        let a = HumanSourceAccess::read(&e, &s).unwrap();
        n.store("A")
            .authorize_human_context_scoped(&a, &n.initiator, &n.membership_id, 2, mode)
            .unwrap()
    }

    fn send(&self, epoch: u64, text: &str) -> anyhow::Result<Uuid> {
        let n = &self.native;
        let scope = self.scope(ContextModeV1::Personal);
        let s = n.source("A");
        let e = n.bundle().owner.try_write_epoch()?;
        let a = HumanSourceAccess::write(&e, &s)?;
        let g = n.store("A").modern_discovery_generation(&a)?;
        let req = SessionMessageRequestV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            session_id: self.open.session_id,
            expected_input_epoch: epoch,
            content: text.into(),
        };
        n.store("A")
            .modern_session_message_send(&e, &s, &scope, &req, g)?;
        Ok(req.operation_id)
    }

    fn stop(&self) {
        let n = &self.native;
        let scope = self.scope(ContextModeV1::Personal);
        let s = n.source("A");
        let e = n.bundle().owner.try_write_epoch().unwrap();
        let a = HumanSourceAccess::write(&e, &s).unwrap();
        let g = n.store("A").modern_discovery_generation(&a).unwrap();
        n.store("A")
            .owned_session_stop(
                &e,
                &s,
                &scope,
                self.open.session_id,
                &SessionStopRequestV1 {
                    version: 1,
                    operation_id: Uuid::new_v4(),
                },
                g,
                |_| Ok(()),
            )
            .unwrap();
    }

    fn read(&self) -> crate::control::session_control::SessionConversationViewV1 {
        self.read_checked().unwrap()
    }

    fn read_checked(
        &self,
    ) -> anyhow::Result<crate::control::session_control::SessionConversationViewV1> {
        let n = &self.native;
        let scope = self.scope(ContextModeV1::Personal);
        let source = n.source("A");
        let store = n.store("A");
        let sid = self.open.session_id.to_string();
        let found = {
            let epoch = n.bundle().owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &source)?;
            store.inspect_session_conversation(&access, &scope, &sid)?
        };
        found.resolve(
            |observed| {
                let epoch = n.bundle().owner.try_write_epoch()?;
                let access = HumanSourceAccess::write(&epoch, &source)?;
                let expected = store.modern_discovery_generation(&access)?;
                store.record_observed_conversation_expiry(&epoch, &source, expected, observed)
            },
            || {
                let epoch = n.bundle().owner.try_read_epoch()?;
                let access = HumanSourceAccess::read(&epoch, &source)?;
                store.modern_session_conversation(&access, &scope, &sid)
            },
        )
    }

    fn count(&self, kind: &str) -> i64 {
        self.native
            .store("A")
            .db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |r| {
                r.get(0)
            })
            .unwrap()
    }
}

fn reserve_request(link: &ConversationLinkV2) -> OwnedConversationRequestV2 {
    OwnedConversationRequestV2::Reserve(ConversationReserveV2 {
        operation_id: Uuid::new_v4(),
        link: link.clone(),
    })
}

fn state_request(
    link: &ConversationLinkV2,
    close: Option<ConversationCloseReasonV2>,
) -> OwnedConversationRequestV2 {
    OwnedConversationRequestV2::State(ConversationStateV2 {
        operation_id: Uuid::new_v4(),
        link: link.clone(),
        close,
    })
}

fn observed(
    link: &ConversationLinkV2,
    message: Uuid,
    intent: Uuid,
    observation: ConversationObservationV2,
) -> OwnedConversationRequestV2 {
    OwnedConversationRequestV2::Observe(ConversationObserveV2 {
        operation_id: Uuid::new_v4(),
        link: link.clone(),
        message_operation_id: message,
        intent_id: intent,
        observation,
    })
}

fn frame_written(
    message: Uuid,
    intent: Uuid,
    rpc_id: u64,
    body: &str,
) -> ConversationObservationV2 {
    use sha2::{Digest, Sha256};
    let wire = crate::control::session_message::peer::turn(message, intent, rpc_id, body).unwrap();
    ConversationObservationV2::FrameWritten {
        rpc_id,
        frame_hash: hex::encode(Sha256::digest(wire.as_bytes())),
    }
}

#[test]
fn owned_conversation_links_intent_frame_ack_and_result_and_reopens_audit() {
    use ConversationObservationV2::*;
    let mut f = Fixture::new();
    assert!(f.send(0, "before the handshake").is_err());
    let link = f.bind();
    let empty = reserve_request(&link);
    assert!(f.call(&empty).unwrap().content.is_none());
    let text = "private application instruction";
    let message = f.send(1, text).unwrap();
    let read = f.call(&state_request(&link, None)).unwrap();
    assert_eq!(read.receipt.message_operation_id, Some(message));
    assert!(read.receipt.intent_id.is_none());
    assert!(
        f.call(&empty)
            .unwrap()
            .receipt
            .message_operation_id
            .is_none()
    );
    let reserve = reserve_request(&link);
    let issued = f.call(&reserve).unwrap();
    assert_eq!(issued.content.as_deref(), Some(text));
    let intent = issued.receipt.intent_id.unwrap();
    let repeat = f.call(&reserve).unwrap();
    assert!(repeat.content.is_none());
    assert_eq!(repeat.receipt, issued.receipt);
    assert_eq!(
        f.call(&reserve_request(&link)).err(),
        Some(E::StateConflict)
    );
    let ack = observed(
        &link,
        message,
        intent,
        Acknowledged {
            rpc_id: 7,
            turn_id: "3b75532c-356d-4858-b8c0-2835db5d944b".into(),
        },
    );
    assert_eq!(f.call(&ack).err(), Some(E::StateConflict));
    let write = observed(
        &link,
        message,
        intent,
        frame_written(message, intent, 7, text),
    );
    let mismatched = observed(
        &link,
        message,
        intent,
        frame_written(message, intent, 7, "different content"),
    );
    assert_eq!(f.call(&mismatched).err(), Some(E::StateConflict));
    let original = f.call(&write).unwrap().receipt;
    assert_eq!(f.call(&write).unwrap().receipt, original);
    let mut divergent = write.clone();
    if let OwnedConversationRequestV2::Observe(o) = &mut divergent {
        o.observation = FrameWritten {
            rpc_id: 8,
            frame_hash: "37".repeat(32),
        };
    }
    assert_eq!(f.call(&divergent).err(), Some(E::OperationConflict));
    assert_eq!(
        f.call(&observed(
            &link,
            message,
            intent,
            Acknowledged {
                rpc_id: 8,
                turn_id: "3b75532c-356d-4858-b8c0-2835db5d944b".into()
            }
        ))
        .err(),
        Some(E::StateConflict)
    );
    f.call(&ack).unwrap();
    assert_eq!(
        f.call(&observed(
            &link,
            message,
            intent,
            TurnResult {
                turn_id: "1aae7ff0-0874-4c70-8b2a-f0d3ce6b459d".into(),
                result: ConversationTurnResultV2::Completed
            }
        ))
        .err(),
        Some(E::StateConflict)
    );
    let done = observed(
        &link,
        message,
        intent,
        TurnResult {
            turn_id: "3b75532c-356d-4858-b8c0-2835db5d944b".into(),
            result: ConversationTurnResultV2::Completed,
        },
    );
    let last = f.call(&done).unwrap().receipt;
    assert_eq!(f.call(&done).unwrap().receipt, last);
    let last_seen = f.call(&state_request(&link, None)).unwrap();
    let observation = last_seen.receipt.last_observation.unwrap();
    assert_eq!(observation.operation_id, done.operation_id());
    assert_eq!(observation.message_operation_id, message);
    assert_eq!(observation.intent_id, intent);
    assert_eq!(observation.audit_seq, last.audit_seq);
    assert!(matches!(observation.observation, TurnResult { .. }));
    // Both contexts are enrolled for this tenant. Only the personal
    // session owner reads this view; neither receipt contains the body.
    {
        let n = &f.native;
        let admin = f.scope(ContextModeV1::Administration);
        let source = n.source("A");
        let epoch = n.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        let denied = n
            .store("A")
            .modern_session_conversation(&access, &admin, &link.session_id.to_string())
            .unwrap_err();
        assert_eq!(
            denied.downcast_ref::<crate::identity::IdentityFailureV1>(),
            Some(&crate::identity::IdentityFailureV1::PermissionDenied)
        );
        assert!(
            n.store("A")
                .modern_session_message_receipt(&access, &admin, &message.to_string())
                .is_err()
        );
    }
    let checkpoint = f.read();
    let steps = &checkpoint.messages[0].steps;
    assert_eq!(
        steps.iter().map(|s| s.state).collect::<Vec<_>>(),
        [
            Fact::Queued,
            Fact::EmissionAuthorized,
            Fact::Transmitted,
            Fact::Acknowledged,
            Fact::TurnResult
        ]
    );
    assert!(
        steps
            .windows(2)
            .all(|pair| pair[0].audit_seq < pair[1].audit_seq)
    );
    assert!(!serde_json::to_string(&checkpoint).unwrap().contains(text));
    assert!(!serde_json::to_string(&last).unwrap().contains(text));
    assert_eq!(
        f.native
            .store("A")
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM events WHERE instr(payload,?1)>0",
                [text],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    f.native.reopen();
    let after = f.read();
    assert_eq!(after.messages[0].steps, checkpoint.messages[0].steps);
    assert_eq!(
        after.closed_reason,
        Some(crate::control::session_control::SessionConversationClosureV2::ChannelLost)
    );
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        1
    );
}

#[test]
fn owned_conversation_stop_at_each_delivery_boundary_never_reissues_and_preserves_late_ack() {
    use ConversationObservationV2::*;
    for cut in 0..4 {
        let mut f = Fixture::new();
        let link = f.bind();
        let m = f.send(1, "stop boundary").unwrap();
        let claim = reserve_request(&link);
        let id = claim.operation_id();
        if cut >= 1 {
            assert!(f.call(&claim).unwrap().content.is_some());
        }
        let sent = observed(&link, m, id, frame_written(m, id, 3, "stop boundary"));
        let ack = observed(
            &link,
            m,
            id,
            Acknowledged {
                rpc_id: 3,
                turn_id: "4aab17a8-a9f0-4244-ae62-b4c607da779d".into(),
            },
        );
        if cut == 2 {
            f.call(&observed(&link, m, id, DeliveryUncertain)).unwrap();
        }
        if cut == 3 {
            f.call(&sent).unwrap();
            f.call(&ack).unwrap();
        }
        f.stop();
        assert_eq!(f.call(&reserve_request(&link)).err(), Some(E::LaunchClosed));
        assert!(f.send(1, "after stop").is_err());
        let closed = f
            .call(&state_request(&link, Some(ConversationCloseReasonV2::Stop)))
            .unwrap()
            .receipt;
        assert_eq!(closed.closed, Some(ConversationCloseReasonV2::Stop));
        let before = f.read();
        let facts: Vec<_> = before.messages[0].steps.iter().map(|s| s.state).collect();
        match cut {
            0 => assert!(facts.contains(&Fact::InterruptedByStop)),
            1 | 2 => assert!(facts.contains(&Fact::DeliveryUncertain)),
            _ => assert!(facts.contains(&Fact::Acknowledged)),
        }
        f.native.reopen();
        assert_eq!(f.read(), before);
        if cut != 0 {
            assert!(f.call(&claim).unwrap().content.is_none());
        }
        assert_eq!(
            f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
            i64::from(cut != 0)
        );
        if cut == 2 {
            f.call(&sent).unwrap();
            let late = f.call(&ack).unwrap().receipt;
            assert_eq!(late.closed, Some(ConversationCloseReasonV2::Stop));
            assert_eq!(late.link, link);
            assert!(
                f.read().messages[0]
                    .steps
                    .iter()
                    .any(|s| s.state == Fact::LateAcknowledgement)
            );
        }
    }
}

#[test]
fn owned_conversation_withdrawal_at_each_boundary_fences_content_and_foreign_epoch() {
    use ConversationObservationV2::*;
    for cut in 0..4 {
        let f = Fixture::new();
        let link = f.bind();
        let message = f.send(1, "revocation boundary").unwrap();
        let reserve = reserve_request(&link);
        if cut > 0 {
            assert!(f.call(&reserve).unwrap().content.is_some());
        }
        if cut >= 2 {
            f.call(&observed(
                &link,
                message,
                reserve.operation_id(),
                frame_written(message, reserve.operation_id(), 4, "revocation boundary"),
            ))
            .unwrap();
        }
        if cut == 3 {
            f.call(&observed(
                &link,
                message,
                reserve.operation_id(),
                Acknowledged {
                    rpc_id: 4,
                    turn_id: "43f4eb5f-fce3-487a-9aa4-e41167a1865f".into(),
                },
            ))
            .unwrap();
        }
        f.native
            .set_capabilities(3, &[HumanCapabilityV1::LaunchSession]);
        let state = f.call(&state_request(&link, None)).unwrap();
        assert_eq!(
            state.receipt.closed,
            Some(ConversationCloseReasonV2::RightsWithdrawn)
        );
        assert!(state.content.is_none());
        assert_eq!(f.call(&reserve_request(&link)).err(), Some(E::LaunchClosed));
        if cut > 0 {
            assert!(f.call(&reserve).unwrap().content.is_none());
        }
        f.native.set_capabilities(
            4,
            &[
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::SendSessionMessage,
                HumanCapabilityV1::ReadMetadata,
            ],
        );
        assert_eq!(
            f.call(&state_request(&link, None)).unwrap().receipt.closed,
            Some(ConversationCloseReasonV2::RightsWithdrawn)
        );
        let stale = ConversationLinkV2 {
            input_epoch: link.input_epoch + 1,
            ..link.clone()
        };
        assert_eq!(
            f.call(&state_request(&stale, None)).err(),
            Some(E::StateConflict)
        );
        let mut different = f.open.clone();
        different.operation_id = Uuid::new_v4();
        different.attempt_id = Uuid::new_v4();
        assert!(
            f.call(&OwnedConversationRequestV2::Open(different))
                .is_err()
        );
        let foreign = enroll(
            &f.native,
            "A",
            grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
            OTHER_BEARER,
        );
        assert!(
            f.as_worker(
                foreign.token,
                &f.worker.worker_id,
                &state_request(&link, None)
            )
            .is_err()
        );
        assert_eq!(
            f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
            i64::from(cut != 0)
        );
    }
}

#[test]
fn owned_conversation_uses_ordinary_budget_and_stop_survives_saturation() {
    let f = Fixture::with_capacity(180);
    let link = f.bind();
    let message = f.send(1, "reserved for later").unwrap();
    // Saturate the same ordinary audit class as the emission action using
    // real idempotent no-body observations: repeated requests reuse the
    // prior receipt and cannot themselves fill the store.
    let reserve = reserve_request(&link);
    f.call(&reserve).unwrap();
    let observation = observed(
        &link,
        message,
        reserve.operation_id(),
        ConversationObservationV2::DeliveryUncertain,
    );
    f.call(&observation).unwrap();
    let mut count = 0;
    for _ in 0..=180 {
        if f.call(&reserve_request(&link)).is_err() {
            break;
        }
        count += 1;
    }
    assert!(count > 0 && count < 180);
    f.stop();
    assert_eq!(
        f.read().closed_reason,
        Some(crate::control::session_control::SessionConversationClosureV2::Stop)
    );
}

#[test]
fn owned_conversation_unavailable_audit_suspends_fresh_intent_and_preserves_the_queue() {
    let f = Fixture::new();
    let link = f.bind();
    let message = f.send(1, "hold until the audit is available").unwrap();
    let claim = reserve_request(&link);
    {
        let n = &f.native;
        let s = n.source("A");
        let facts = OwnedRetainedSourceFacts::from_token(&s).unwrap();
        let (generation, identity) = authenticated(n, "A", BEARER).unwrap();
        let epoch = n.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &s).unwrap();
        let store = n.store("A");
        let prior = f.count("control.session_message.owned_operation");
        // Refuse the mandatory emission insert after the private intent has
        // been written in the transaction. Neither fact can then commit.
        store
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_owned_emission BEFORE INSERT ON main.events
             WHEN NEW.kind='control.session_message.emission_issued'
             BEGIN SELECT RAISE(ABORT,'fixture audit unavailable'); END;",
            )
            .unwrap();
        let refused = store.owned_conversation(
            &access,
            &OwnedBrokerWindow::new(generation, BEARER),
            &facts,
            &identity,
            &f.worker.worker_id,
            &claim,
            None,
        );
        assert!(matches!(refused, Err(
            crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2::AuditUnavailable
            | crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2::SupervisionUnavailable
        )));
        assert_eq!(f.count("control.session_message.owned_operation"), prior);
        assert_eq!(
            f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
            0
        );
        store
            .db
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER temp.refuse_owned_emission;")
            .unwrap();
    }
    assert_eq!(
        f.read().messages[0]
            .steps
            .iter()
            .map(|s| s.state)
            .collect::<Vec<_>>(),
        [Fact::Queued]
    );
    let next = f.call(&claim).unwrap();
    assert_eq!(next.receipt.message_operation_id, Some(message));
    assert!(next.content.is_some());
    assert!(f.call(&claim).unwrap().content.is_none());
}
#[test]
fn owned_conversation_expired_in_flight_is_uncertain_at_the_last_observed_coordinate() {
    let f = Fixture::new();
    let link = f.bind();
    f.send(1, "deadline during emission").unwrap();
    f.call(&reserve_request(&link)).unwrap();
    f.native.store("A").advance_test_clock(3600);
    let view = f.read();
    assert_eq!(
        view.closed_reason,
        Some(crate::control::session_control::SessionConversationClosureV2::Expired)
    );
    let facts = &view.messages[0].steps;
    assert_eq!(facts.last().unwrap().state, Fact::DeliveryUncertain);
    assert!(facts.last().unwrap().audit_seq > facts[facts.len() - 2].audit_seq);
    assert_eq!(
        f.count(crate::audit::session_message::CONVERSATION_CLOSED_KIND),
        1
    );
    assert_eq!(f.count(crate::audit::session_message::ACKNOWLEDGED_KIND), 0);
    // A clock earlier than the durable control floor cannot reopen this view.
    f.native.store("A").advance_test_clock(-7200);
    assert_eq!(
        f.read_checked()
            .unwrap_err()
            .downcast_ref::<crate::workload::WorkloadFailureV1>(),
        Some(&crate::workload::WorkloadFailureV1::ClockRegression)
    );
}

#[test]
fn owned_conversation_uses_the_shorter_broker_grant_for_read_enqueue_and_pending_delivery() {
    use crate::audit::session_message::SessionMessageFailureV1;
    use crate::control::session_control::SessionConversationClosureV2;
    let f = Fixture::with_profile(
        MAX_EVENTS,
        None,
        crate::audit::fresh_tenant::FreshTenantProfile::Store15,
        Some(chrono::Duration::minutes(5)),
    );
    let prepared = f.read();
    let grant = &f.broker.grant.not_after;
    assert!(
        crate::broker_registry::parse_time(&prepared.expires_at).unwrap()
            > crate::broker_registry::parse_time(grant).unwrap()
    );
    let link = f.bind();
    let opened = f
        .call(&OwnedConversationRequestV2::Open(f.open.clone()))
        .unwrap()
        .receipt;
    assert_eq!(&opened.expires_at, grant);
    assert_eq!(&f.read().expires_at, grant);
    f.send(link.input_epoch, "in flight before grant expiry")
        .unwrap();
    let reservation = f.call(&reserve_request(&link)).unwrap().receipt;
    assert_eq!(&reservation.expires_at, grant);
    assert_eq!(
        &f.call(&state_request(&link, None))
            .unwrap()
            .receipt
            .expires_at,
        grant
    );
    f.native.store("A").advance_test_clock(305);
    let expired = f.read();
    assert_eq!(
        expired.closed_reason,
        Some(SessionConversationClosureV2::Expired)
    );
    assert_eq!(
        expired.messages[0].steps.last().unwrap().state,
        Fact::DeliveryUncertain
    );
    let refused = f
        .send(link.input_epoch, "after the broker grant")
        .unwrap_err();
    assert_eq!(
        refused.downcast_ref::<SessionMessageFailureV1>(),
        Some(&SessionMessageFailureV1::BindingExpired)
    );
    assert_eq!(f.count(crate::audit::session_message::ENQUEUED_KIND), 1);
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        1
    );
    assert_eq!(f.count(crate::audit::session_message::ACKNOWLEDGED_KIND), 0);
    // The audited grant also fences the projection of an older binding that
    // retained the longer session deadline, without rewriting that binding.
    let store = f.native.store("A");
    let (closing, deadline) = crate::audit::session_message::legacy_deadline_witness(
        &store.db.lock().unwrap(),
        link.session_id,
        &prepared.expires_at,
        store.control_now(),
    )
    .unwrap();
    assert_eq!(closing, Some(SessionConversationClosureV2::Expired));
    assert_eq!(&deadline, grant);
}

#[test]
fn owned_conversation_old_form_cannot_queue_after_broker_revocation_or_worker_exit() {
    use crate::audit::session_message::SessionMessageFailureV1;
    use crate::control::session_control::SessionConversationClosureV2 as Closure;
    use crate::control::{RuntimeStatusV1, WorkerTransitionV1};
    for reason in [
        Closure::AttemptEnded,
        Closure::ChannelLost,
        Closure::BrokerRotated,
    ] {
        let f = Fixture::new();
        let link = f.bind();
        f.send(1, "before the fence").unwrap();
        f.call(&reserve_request(&link)).unwrap();
        let n = &f.native;
        let s = n.source("A");
        if reason == Closure::BrokerRotated {
            let epoch = n.bundle().owner.try_write_epoch().unwrap();
            n.store("A")
                .owned_broker_revoke(
                    &epoch,
                    &s,
                    &BrokerRevocationV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        broker_id: f.broker.grant.broker_id.clone(),
                        expected_revision: 1,
                    },
                )
                .unwrap();
        } else {
            let (generation, identity) = authenticated(n, "A", BEARER).unwrap();
            let epoch = n.bundle().owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &s).unwrap();
            let transition = if reason == Closure::ChannelLost {
                WorkerTransitionV1::Unknown {
                    reason: "runtime observation unavailable".into(),
                }
            } else {
                let mut observed = f.worker.last_observation.clone().unwrap();
                observed.status = RuntimeStatusV1::Exited;
                observed.running = Some(false);
                observed.finished_at = Some("2026-10-30T12:00:06Z".into());
                observed.observed_at = "2026-10-30T12:00:07Z".into();
                observed.exit_code = Some(0);
                WorkerTransitionV1::Observe {
                    observation: observed,
                }
            };
            n.store("A")
                .owned_mutate_worker(
                    &access,
                    &OwnedBrokerWindow::new(generation, BEARER),
                    &OwnedRetainedSourceFacts::from_token(&s).unwrap(),
                    &identity,
                    &WorkerMutationV1 {
                        version: 1,
                        operation_id: Uuid::new_v4().to_string(),
                        worker_id: f.worker.worker_id.clone(),
                        attempt_id: f.worker.attempt.attempt_id.clone(),
                        expected_revision: f.worker.revision,
                        transition,
                    },
                    None,
                )
                .unwrap()
                .unwrap();
        }
        let view = f.read();
        assert_eq!(view.closed_reason, Some(reason));
        assert!(
            view.messages[0]
                .steps
                .iter()
                .any(|s| s.state == Fact::DeliveryUncertain)
        );
        let denied = f
            .send(link.input_epoch, "from an earlier form")
            .unwrap_err();
        assert_eq!(
            denied.downcast_ref::<SessionMessageFailureV1>(),
            Some(&SessionMessageFailureV1::SessionClosed)
        );
        assert_eq!(f.count(crate::audit::session_message::ENQUEUED_KIND), 1);
    }
}

#[test]
fn owned_conversation_cold_validation_rejects_an_unaudited_capacity_release() {
    let mut f = Fixture::new();
    let link = f.bind();
    let message = f.send(link.input_epoch, "unresolved queue entry").unwrap();
    // Alter only a projection. The original hash-chained events stay intact.
    f.native.store("A").db.lock().unwrap().execute(
        "UPDATE session_messages SET receipt_json=json_set(receipt_json,'$.owned_pending',0) WHERE operation_id=?1",
        [message.to_string()],
    ).unwrap();
    assert!(f.native.try_reopen().is_err());
}

#[test]
fn owned_conversation_gateway_reopen_with_active_worker_only_settles_prior_evidence() {
    let mut f = Fixture::new();
    let link = f.bind();
    let message = f.send(1, "recover evidence only").unwrap();
    let claim = reserve_request(&link);
    let intent = f.call(&claim).unwrap().receipt.intent_id.unwrap();
    f.native.reopen();
    let diag = f.native.bundle().activate_native_execution().unwrap();
    assert!(!diag.is_empty());
    assert!(f.call(&reserve_request(&link)).is_err());
    let state = f.call(&state_request(&link, None)).unwrap();
    assert_eq!(
        state.receipt.closed,
        Some(ConversationCloseReasonV2::ChannelLost)
    );
    assert_eq!(state.receipt.intent_id, Some(intent));
    assert!(state.content.is_none());
    f.call(&observed(
        &link,
        message,
        intent,
        ConversationObservationV2::DeliveryUncertain,
    ))
    .unwrap();
    f.call(&state_request(
        &link,
        Some(ConversationCloseReasonV2::ChannelLost),
    ))
    .unwrap();
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        1
    );
    assert_eq!(f.count(crate::audit::session_message::ACKNOWLEDGED_KIND), 0);
    assert!(
        f.read().messages[0]
            .steps
            .iter()
            .any(|s| s.state == Fact::DeliveryUncertain)
    );
}

#[test]
fn owned_conversation_second_worker_cannot_adopt_an_older_worker_attempt() {
    let mut f = Fixture::new();
    let first = f.bind();
    let old = f.send(first.input_epoch, "first worker only").unwrap();
    let mut different_attempt = f.open.clone();
    different_attempt.attempt_id = Uuid::new_v4();
    assert_eq!(
        f.call(&OwnedConversationRequestV2::Open(different_attempt.clone()))
            .err(),
        Some(E::OperationConflict)
    );
    different_attempt.operation_id = Uuid::new_v4();
    assert!(
        f.call(&OwnedConversationRequestV2::Open(different_attempt))
            .is_err()
    );
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        0
    );
    let first_worker = f.worker.worker_id.clone();
    f.call(&state_request(
        &first,
        Some(ConversationCloseReasonV2::ChannelLost),
    ))
    .unwrap();
    f.stop();
    let closed = f.read();
    assert_eq!(
        closed.closed_reason,
        Some(crate::control::session_control::SessionConversationClosureV2::ChannelLost)
    );
    assert!(
        closed.messages[0]
            .steps
            .iter()
            .all(|step| step.state != Fact::InterruptedByStop)
    );
    let old_open = f.open.clone();
    f.next_session();
    let second = f.bind();
    assert_ne!(first.session_id, second.session_id);
    assert_ne!(old_open.attempt_id, f.open.attempt_id);
    assert!(f.call(&reserve_request(&first)).is_err());
    let mut wrong_open = old_open;
    wrong_open.operation_id = Uuid::new_v4();
    wrong_open.attempt_id = f.open.attempt_id;
    assert!(
        f.call(&OwnedConversationRequestV2::Open(wrong_open))
            .is_err()
    );
    assert!(
        f.as_worker(BEARER, &first_worker, &reserve_request(&second))
            .is_err()
    );
    assert!(f.call(&reserve_request(&second)).unwrap().content.is_none());
    let new = f.send(second.input_epoch, "second worker only").unwrap();
    let reply = f.call(&reserve_request(&second)).unwrap();
    assert_eq!(reply.content.as_deref(), Some("second worker only"));
    assert_eq!(reply.receipt.message_operation_id, Some(new));
    assert_ne!(reply.receipt.message_operation_id, Some(old));
    assert_eq!(
        f.count(crate::audit::session_message::EMISSION_ISSUED_KIND),
        1
    );
}

#[test]
fn owned_conversation_both_queue_bounds_release_on_stop_and_closure() {
    use crate::audit::session_message::SessionMessageFailureV1;
    let mut f = Fixture::new();
    let mut first_session = None;
    for session in 0..4 {
        if session > 0 {
            f.next_session();
        }
        let link = f.bind();
        if first_session.is_none() {
            first_session = Some((f.worker.clone(), f.open.clone(), link.clone()));
        }
        for _ in 0..32 {
            f.send(link.input_epoch, "one pending instruction").unwrap();
        }
        let denied = f
            .send(link.input_epoch, "this session is full")
            .unwrap_err();
        assert_eq!(
            denied.downcast_ref::<SessionMessageFailureV1>(),
            Some(&SessionMessageFailureV1::CapacityExhausted)
        );
    }
    let fourth = (f.worker.clone(), f.open.clone());
    f.next_session();
    let fifth = f.bind();
    let denied = f
        .send(fifth.input_epoch, "this principal is full")
        .unwrap_err();
    assert_eq!(
        denied.downcast_ref::<SessionMessageFailureV1>(),
        Some(&SessionMessageFailureV1::CapacityExhausted)
    );
    let fifth_worker = (f.worker.clone(), f.open.clone());
    let (first_worker, first_open, first) = first_session.unwrap();
    (f.worker, f.open) = (first_worker, first_open);
    f.stop();
    let history = f.read();
    assert_eq!(history.messages.len(), 32);
    assert!(!history.messages_truncated);
    assert!(history.messages.iter().all(|message| {
        message
            .steps
            .iter()
            .any(|step| step.state == Fact::InterruptedByStop)
    }));
    assert_eq!(
        f.call(&reserve_request(&first)).err(),
        Some(E::LaunchClosed)
    );
    (f.worker, f.open) = fifth_worker;
    for _ in 0..32 {
        f.send(fifth.input_epoch, "capacity released by stop")
            .unwrap();
    }
    (f.worker, f.open) = fourth;
    let last = f.bind();
    f.call(&state_request(
        &last,
        Some(ConversationCloseReasonV2::ChannelLost),
    ))
    .unwrap();
    assert!(f.read().messages.iter().all(|m| m.closed_reason
        == Some(crate::control::session_control::SessionConversationClosureV2::ChannelLost)));
    f.native.reopen();
    assert_eq!(
        f.read().status,
        crate::control::session_control::SessionConversationStatusV1::Closed
    );
}

#[test]
fn owned_conversation_store16_reopens_with_its_native_limits_and_verified_delivery() {
    let profile = crate::audit::fresh_tenant::FreshTenantProfile::Store16(
        crate::control::egress_flow::Source16EgressLimitsV1 {
            max_open_flows: 8,
            max_retained_flows: 32,
        },
    );
    let mut f = Fixture::with_profile(MAX_EVENTS, None, profile, None);
    let link = f.bind();
    let message = f.send(1, "native sixteen").unwrap();
    let claim = reserve_request(&link);
    assert_eq!(
        f.call(&claim).unwrap().content.as_deref(),
        Some("native sixteen")
    );
    f.call(&observed(
        &link,
        message,
        claim.operation_id(),
        frame_written(message, claim.operation_id(), 9, "native sixteen"),
    ))
    .unwrap();
    let before = f.read();
    f.native.reopen();
    let reopened = f.read();
    assert_eq!(
        reopened.messages[0].steps[..before.messages[0].steps.len()],
        before.messages[0].steps
    );
    assert_eq!(
        reopened.messages[0].steps.last().unwrap().state,
        Fact::DeliveryUncertain
    );
    assert!(f.call(&claim).unwrap().content.is_none());
    let db = f.native.store("A").db.lock().unwrap();
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        16
    );
    assert_eq!(
        db.pragma_query_value(None, "synchronous", |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
    let indexes: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='index' AND name GLOB 'owned_conversation_*'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(indexes, 9);
    drop(db);
    let source = f.native.source("A");
    let epochs = crate::audit::retention::OwnedEpochs {
        owner: &f.native.bundle().owner,
        source: &source,
    };
    let backup = f
        .native
        ._directory
        .path()
        .join("owned-conversation-v2-backup");
    let manifest = f
        .native
        .store("A")
        .create_audit_backup_scoped(&epochs, &backup)
        .unwrap();
    assert_eq!(manifest.store_format, 16);
    let verified = crate::audit::retention::backup::verify_audit_backup(&backup, "A").unwrap();
    assert_eq!(verified.verdict, "verified");
    assert_eq!(verified.manifest.unwrap().head_hash, manifest.head_hash);
}

#[path = "owned_conversation_deadline_tests.rs"]
mod historical_deadline;

#[path = "owned_conversation_expiry_fence_tests.rs"]
mod expiry_fence;

#[path = "owned_conversation_oidc_tests.rs"]
mod oidc;
