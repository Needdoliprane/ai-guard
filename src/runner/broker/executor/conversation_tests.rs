//! Private persistence, control exchange and observed bytes are independent
//! witnesses. Recovery receives no pipes; replay counts must stay unchanged.
use super::*;
use crate::{
    broker::intent::OwnedLaunchCommitmentV1,
    redaction::Redactor,
    runner::broker::{ExecutionControlV1, OwnedExecutionTransport},
};
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cut {
    BeforeReserve,
    AfterReserve,
    DuringWrite,
    AfterAck,
    WrittenReplyLost,
    AckReplyLost,
    Complete,
    StopAfterLiveResult,
    Fence(Boundary, ConversationCloseReasonV2),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Boundary {
    BeforeReserve,
    BeforeWrite,
    Partial,
    AfterAck,
}
impl Cut {
    fn has_ack(self) -> bool {
        matches!(
            self,
            Self::AfterAck
                | Self::WrittenReplyLost
                | Self::AckReplyLost
                | Self::Complete
                | Self::Fence(Boundary::AfterAck, _)
        )
    }
    fn has_result(self) -> bool {
        matches!(
            self,
            Self::WrittenReplyLost
                | Self::AckReplyLost
                | Self::Complete
                | Self::Fence(Boundary::AfterAck, _)
        )
    }
}

struct Central {
    link: ConversationLinkV2,
    opened: Option<ConversationOpenV2>,
    message: Uuid,
    intent: Option<Uuid>,
    cut: Cut,
    closed: Option<ConversationCloseReasonV2>,
    after_reserve_reads: usize,
    reserves: usize,
    observations: Vec<ConversationObserveV2>,
}
impl Central {
    fn receipt(&self, id: Uuid) -> ConversationReceiptV2 {
        ConversationReceiptV2 {
            operation_id: id,
            link: self.link.clone(),
            expires_at: (chrono::Utc::now() + chrono::Duration::minutes(2)).to_rfc3339(),
            closed: self.closed,
            message_operation_id: Some(self.message),
            intent_id: self.intent,
            last_observation: None,
            audit_seq: 10,
            audit_hash: "f".repeat(64),
        }
    }
}

struct Transport(Mutex<Central>);
const SAMPLE: &str = "private instruction used only in the worker stream";
impl OwnedExecutionTransport for Transport {
    fn send<'a>(
        &'a self,
        _: reqwest::Method,
        path: &'a str,
        body: Option<Vec<u8>>,
        _: (u64, u64, u64),
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>)>> {
        Box::pin(async move {
            let bytes = body.unwrap();
            let mut c = self.0.lock().unwrap();
            let mut content = None;
            let mut receipt;
            if path.ends_with("conversation-open") {
                assert_eq!(c.cut, Cut::StopAfterLiveResult, "recovery must never open");
                let r: ConversationOpenV2 = serde_json::from_slice(&bytes)?;
                assert!(c.opened.is_none());
                c.link.binding_id = r.operation_id;
                receipt = c.receipt(r.operation_id);
                receipt.message_operation_id = None;
                c.opened = Some(r);
            } else if path.ends_with("conversation-reserve") {
                let r: ConversationReserveV2 = serde_json::from_slice(&bytes)?;
                c.reserves += 1;
                if let Cut::Fence(Boundary::BeforeReserve, reason) = c.cut {
                    c.closed = Some(reason);
                    anyhow::bail!("authority closed before reservation");
                }
                if c.cut == Cut::BeforeReserve {
                    anyhow::bail!("authority unavailable before engagement")
                }
                c.intent = Some(r.operation_id);
                if c.cut == Cut::AfterReserve {
                    anyhow::bail!("lost reserve response")
                }
                content = Some(SAMPLE.to_owned());
                receipt = c.receipt(r.operation_id);
            } else if path.ends_with("conversation-observe") {
                let r: ConversationObserveV2 = serde_json::from_slice(&bytes)?;
                assert_eq!(r.link, c.link);
                assert_eq!(Some(r.intent_id), c.intent);
                if let Some(old) = c
                    .observations
                    .iter()
                    .find(|old| old.operation_id == r.operation_id)
                {
                    assert_eq!(old, &r);
                } else {
                    c.observations.push(r.clone());
                    if c.cut == Cut::StopAfterLiveResult
                        && matches!(r.observation, ConversationObservationV2::TurnResult { .. })
                    {
                        c.closed = Some(ConversationCloseReasonV2::Stop);
                    }
                    if let Cut::Fence(Boundary::AfterAck, reason) = c.cut
                        && matches!(
                            r.observation,
                            ConversationObservationV2::Acknowledged { .. }
                        )
                    {
                        c.closed = Some(reason);
                    }
                    if matches!(
                        (c.cut, &r.observation),
                        (
                            Cut::WrittenReplyLost,
                            ConversationObservationV2::FrameWritten { .. }
                        ) | (
                            Cut::AckReplyLost,
                            ConversationObservationV2::Acknowledged { .. }
                        )
                    ) {
                        anyhow::bail!("committed observation response lost");
                    }
                }
                receipt = c.receipt(r.operation_id);
            } else {
                assert!(
                    path.ends_with("conversation-state"),
                    "recovery must never open or arm"
                );
                let r: ConversationStateV2 = serde_json::from_slice(&bytes)?;
                assert_eq!(r.link.binding_id, c.link.binding_id);
                if c.intent.is_some() {
                    c.after_reserve_reads += 1;
                    if let Cut::Fence(boundary, reason) = c.cut
                        && (boundary == Boundary::BeforeWrite
                            || boundary == Boundary::Partial && c.after_reserve_reads >= 2)
                    {
                        c.closed = Some(reason);
                    }
                    if c.cut == Cut::DuringWrite && c.after_reserve_reads >= 2 {
                        c.closed = Some(ConversationCloseReasonV2::RightsWithdrawn);
                    }
                }
                if let Some(reason) = r.close {
                    c.closed = Some(reason)
                }
                receipt = c.receipt(r.operation_id);
                if r.close.is_none()
                    && let Some(last) = c.observations.last()
                {
                    receipt.last_observation = Some(ConversationObservedV2 {
                        operation_id: last.operation_id,
                        message_operation_id: last.message_operation_id,
                        intent_id: last.intent_id,
                        observation: last.observation.clone(),
                        audit_seq: 8,
                        audit_hash: "b".repeat(64),
                    });
                }
                // Closed and empty states do not advertise a new queue head.
                if c.intent.is_none() && c.closed.is_some() {
                    receipt.message_operation_id = None
                }
            }
            Ok((
                200,
                serde_json::to_vec(&OwnedConversationReplyV2 { receipt, content })?,
            ))
        })
    }
}

fn owner_with_transport(
    destination: Destination,
    root: Directory,
    transport: Arc<dyn OwnedExecutionTransport>,
) -> Owner {
    let client = ExecutionControlV1::Owned(Arc::new(OwnedExecutionClient::new(
        transport,
        Redactor::new(vec![]),
        Uuid::new_v4(),
    )))
    .with_native_launch(Some(OwnedLaunchCommitmentV1 {
        conversation: Some(destination.selection.clone()),
        launch_operation_id: destination.launch,
        material_hash: "c".repeat(64),
    }))
    .owned_client()
    .unwrap();
    Owner {
        destination,
        root,
        client,
        cancel: CancelGeneration::new(),
        generation: 0,
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    owner: Owner,
    record: Record,
    central: Arc<Transport>,
}
impl Fixture {
    fn new(cut: Cut) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = Directory::open_or_create(&temp.path().canonicalize().unwrap().join("control"))
            .unwrap();
        let selection = ConversationSelectionV2 {
            profile: PROFILE.into(),
            protocol: ConversationProtocolV2::DeterministicPeerV1,
            client_revision: "1".into(),
        };
        let destination = Destination {
            namespace: Uuid::new_v4(),
            operation: Uuid::new_v4(),
            launch: Uuid::new_v4(),
            incarnation: Uuid::new_v4(),
            session: Uuid::new_v4(),
            worker: Uuid::new_v4(),
            attempt: Uuid::new_v4(),
            selection,
        };
        let link = ConversationLinkV2 {
            session_id: destination.session,
            binding_id: Uuid::new_v4(),
            input_epoch: 1,
        };
        let central = Arc::new(Transport(Mutex::new(Central {
            link: link.clone(),
            opened: None,
            message: Uuid::new_v4(),
            intent: None,
            cut,
            closed: None,
            after_reserve_reads: 0,
            reserves: 0,
            observations: Vec::new(),
        })));
        let owner = owner_with_transport(destination, root, central.clone());
        let mut record = owner.record("a".repeat(64), "b".repeat(64));
        record.open.operation_id = link.binding_id;
        record.link = Some(link);
        Self {
            _dir: temp,
            owner,
            record,
            central,
        }
    }
    async fn journal(&self, fresh: bool) -> Option<Journal> {
        Journal::acquire(self.owner.root.clone(), self.record.clone(), fresh)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn four_cut_boundaries_reopen_only_the_original_facts_never_a_second_emission() {
    let mut cases = vec![
        Cut::BeforeReserve,
        Cut::AfterReserve,
        Cut::DuringWrite,
        Cut::AfterAck,
        Cut::WrittenReplyLost,
        Cut::AckReplyLost,
        Cut::Complete,
        // A recovery-only gateway can prove the intent without restoring
        // write authority for its previously active worker.
        Cut::Fence(
            Boundary::BeforeWrite,
            ConversationCloseReasonV2::ChannelLost,
        ),
        Cut::Fence(Boundary::Partial, ConversationCloseReasonV2::ChannelLost),
    ];
    for reason in [
        ConversationCloseReasonV2::Stop,
        ConversationCloseReasonV2::RightsWithdrawn,
    ] {
        for boundary in [
            Boundary::BeforeReserve,
            Boundary::BeforeWrite,
            Boundary::Partial,
            Boundary::AfterAck,
        ] {
            cases.push(Cut::Fence(boundary, reason));
        }
    }
    for cut in cases {
        let partial = matches!(cut, Cut::DuringWrite | Cut::Fence(Boundary::Partial, _));
        let f = Fixture::new(cut);
        let mut journal = f.journal(true).await.unwrap();
        let (sender, stop) = watch::channel(false);
        let fence = WriteFence {
            cancel: f.owner.cancel.clone(),
            generation: 0,
            stop,
        };
        let capacity = if partial { 8 } else { 4096 };
        let (writer, observer) = tokio::io::duplex(capacity);
        let (peer_writer, reader) = tokio::io::duplex(4096);
        let mut pipes = ConversationPipes::new(writer, reader);
        let witness = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut output = peer_writer;
            let mut input = BufReader::new(observer);
            if cut.has_ack() {
                input.read_until(b'\n', &mut received).await.unwrap();
                let fields: Vec<_> = std::str::from_utf8(&received)
                    .unwrap()
                    .trim_end()
                    .split(' ')
                    .collect();
                assert_eq!(fields[0], "TURN");
                assert_eq!(hex::decode(fields[4]).unwrap(), SAMPLE.as_bytes());
                let turn = Uuid::new_v4();
                output
                    .write_all(
                        format!("ACK {} {} {} {turn}\n", fields[1], fields[2], fields[3])
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                if cut.has_result() {
                    output
                        .write_all(
                            format!("RESULT {} {} {turn} OK\n", fields[1], fields[2]).as_bytes(),
                        )
                        .await
                        .unwrap();
                }
            } else if partial {
                // Keep the 8-byte kernel analogue full through reauthorization.
                sleep(Duration::from_millis(450)).await;
            }
            drop(output);
            input.read_to_end(&mut received).await.unwrap();
            received
        });
        let queued = f.central.0.lock().unwrap().receipt(Uuid::new_v4());
        let driven = f
            .owner
            .drive_turn(
                &mut journal,
                &mut pipes,
                &fence,
                queued,
                11,
                Instant::now() + Duration::from_secs(30),
            )
            .await;
        assert_eq!(
            driven.is_ok(),
            matches!(cut, Cut::Complete | Cut::Fence(Boundary::AfterAck, _)),
            "{cut:?}"
        );
        drop(pipes);
        let bytes = witness.await.unwrap();
        let input_frames = bytes.iter().filter(|b| **b == b'\n').count();
        assert_eq!(input_frames, usize::from(cut.has_ack()));
        assert_eq!(
            bytes.is_empty(),
            matches!(
                cut,
                Cut::BeforeReserve
                    | Cut::AfterReserve
                    | Cut::Fence(Boundary::BeforeReserve | Boundary::BeforeWrite, _)
            )
        );
        if partial {
            assert_eq!(bytes.len(), 8)
        }
        drop(journal);
        drop(sender);
        let mut reopened = f.journal(false).await.unwrap();
        let durable = reopened
            .directory
            .persistent_read("current.json", JOURNAL_BOUND, &[])
            .unwrap()
            .unwrap();
        assert!(
            !std::str::from_utf8(durable.bytes())
                .unwrap()
                .contains(SAMPLE)
        );
        f.owner.finish_lost_channel(&mut reopened).await.unwrap();
        drop(reopened);
        assert!(f.journal(false).await.is_none());
        let central = f.central.0.lock().unwrap();
        assert_eq!(central.reserves, 1, "{cut:?}");
        if let Cut::Fence(_, reason) = cut {
            assert_eq!(central.closed, Some(reason));
        }
        let observations = central
            .observations
            .iter()
            .map(|r| &r.observation)
            .collect::<Vec<_>>();
        let has_uncertain = observations
            .iter()
            .any(|o| matches!(o, ConversationObservationV2::DeliveryUncertain));
        let has_ack = observations
            .iter()
            .any(|o| matches!(o, ConversationObservationV2::Acknowledged { .. }));
        let has_result = observations
            .iter()
            .any(|o| matches!(o, ConversationObservationV2::TurnResult { .. }));
        assert_eq!(
            has_uncertain,
            matches!(
                cut,
                Cut::AfterReserve
                    | Cut::DuringWrite
                    | Cut::Fence(Boundary::BeforeWrite | Boundary::Partial, _)
            )
        );
        assert_eq!(has_ack, cut.has_ack());
        assert_eq!(has_result, cut.has_result());
    }
}

#[tokio::test]
async fn lost_open_reply_is_looked_up_without_creating_a_new_link() {
    let mut f = Fixture::new(Cut::BeforeReserve);
    f.record.link = None;
    drop(f.journal(true).await.unwrap());
    let mut reopened = f.journal(false).await.unwrap();
    f.owner.finish_lost_channel(&mut reopened).await.unwrap();
    let central = f.central.0.lock().unwrap();
    assert_eq!(central.closed, Some(ConversationCloseReasonV2::ChannelLost));
    assert_eq!(central.reserves, 0);
}

#[tokio::test]
async fn staged_successor_must_match_predecessor_and_original_attempt() {
    let mut f = Fixture::new(Cut::BeforeReserve);
    f.record.link = None;
    let journal = f.journal(true).await.unwrap();
    let current = journal
        .directory
        .persistent_read("current.json", JOURNAL_BOUND, &[])
        .unwrap()
        .unwrap();
    let mut next = f.record.clone();
    next.link = Some(f.central.0.lock().unwrap().link.clone());
    let page = JournalPage {
        previous_sha256: Some(current.digest().into()),
        record: next,
    };
    journal
        .directory
        .persistent_create("current-next.json", &serde_json::to_vec(&page).unwrap())
        .unwrap()
        .persistent_sync()
        .unwrap();
    drop(journal);
    let promoted = f.journal(false).await.unwrap();
    assert_eq!(
        promoted.record.link,
        f.central.0.lock().unwrap().link.clone().into()
    );
    let wrong = JournalPage {
        previous_sha256: Some("0".repeat(64)),
        record: promoted.record.clone(),
    };
    promoted
        .directory
        .persistent_create("current-next.json", &serde_json::to_vec(&wrong).unwrap())
        .unwrap()
        .persistent_sync()
        .unwrap();
    drop(promoted);
    assert!(
        Journal::acquire(f.owner.root.clone(), f.record.clone(), false)
            .await
            .is_err()
    );
    let mut second = f.record.clone();
    second.destination.attempt = Uuid::new_v4();
    second.open.attempt_id = second.destination.attempt;
    assert!(
        Journal::acquire(f.owner.root.clone(), second, false)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn readback_requires_the_ack_of_this_message_and_intent_on_the_original_link() {
    for same in [false, true] {
        let f = Fixture::new(Cut::BeforeReserve);
        let mut journal = f.journal(true).await.unwrap();
        let intent = Uuid::new_v4();
        {
            let mut central = f.central.0.lock().unwrap();
            let message = central.message;
            central.intent = Some(intent);
            let ack = ConversationObserveV2 {
                operation_id: Uuid::new_v4(),
                link: central.link.clone(),
                message_operation_id: message,
                intent_id: if same { intent } else { Uuid::new_v4() },
                observation: ConversationObservationV2::Acknowledged {
                    rpc_id: 7,
                    turn_id: Uuid::new_v4().to_string(),
                },
            };
            central.observations.push(ack);
            journal.record.reservation = Some(Reservation {
                message,
                intent,
                writing: true,
                observations: Vec::new(),
            });
        }
        journal.persist().await.unwrap();
        drop(journal);
        let mut recovered = f.journal(false).await.unwrap();
        f.owner.settle(&mut recovered).await.unwrap();
        let central = f.central.0.lock().unwrap();
        assert_eq!(central.reserves, 0);
        let uncertain = central
            .observations
            .iter()
            .any(|o| matches!(o.observation, ConversationObservationV2::DeliveryUncertain));
        assert_eq!(uncertain, !same);
    }
}

#[tokio::test]
async fn complete_handshake_on_the_owned_pipes_precedes_every_operation() {
    for correct_challenge in [false, true] {
        let f = Fixture::new(Cut::StopAfterLiveResult);
        let (_sender, stop) = watch::channel(false);
        let (writer, observer) = tokio::io::duplex(8192);
        let (mut output, reader) = tokio::io::duplex(8192);
        let mut pipes = ConversationPipes::new(writer, reader);
        let peer = tokio::spawn(async move {
            let mut input = BufReader::new(observer);
            let mut hello = String::new();
            assert!(input.read_line(&mut hello).await.unwrap() > 0);
            let field = hello
                .strip_prefix("HELLO 1 ")
                .unwrap()
                .strip_suffix('\n')
                .unwrap();
            let challenge = Uuid::parse_str(field).unwrap();
            let sent = if correct_challenge {
                challenge
            } else {
                Uuid::new_v4()
            };
            let ready = format!("READY 1 {sent}\n");
            output.write_all(ready.as_bytes()).await.unwrap();
            if !correct_challenge {
                return None;
            }
            let mut line = String::new();
            assert!(input.read_line(&mut line).await.unwrap() > 0);
            let fields: Vec<_> = line.trim_end().split(' ').collect();
            assert_eq!(fields[0], "TURN");
            assert_eq!(fields[3], "1");
            assert_eq!(hex::decode(fields[4]).unwrap(), SAMPLE.as_bytes());
            let turn = Uuid::new_v4();
            let response = format!(
                "ACK {} {} 1 {turn}\nRESULT {} {} {turn} OK\n",
                fields[1], fields[2], fields[1], fields[2]
            );
            output.write_all(response.as_bytes()).await.unwrap();
            Some(peer::handshake_digest(challenge, &ready).unwrap())
        });
        let result = f.owner.supervise(&mut pipes, "a".repeat(64), stop).await;
        assert_eq!(result.is_ok(), correct_challenge);
        let proof = peer.await.unwrap();
        {
            let central = f.central.0.lock().unwrap();
            assert_eq!(
                central.opened.as_ref().map(|open| &open.handshake_hash),
                proof.as_ref()
            );
            assert_eq!(central.reserves, usize::from(correct_challenge));
            assert_eq!(
                central.observations.len(),
                if correct_challenge { 3 } else { 0 }
            );
            assert_eq!(
                central.closed,
                correct_challenge.then_some(ConversationCloseReasonV2::Stop)
            );
        }
        assert!(f.journal(false).await.is_none());
    }
}

#[cfg(unix)]
#[path = "conversation_process_crash_tests.rs"]
mod process_crash;
