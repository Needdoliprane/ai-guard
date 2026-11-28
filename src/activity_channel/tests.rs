//! Seams: the wire codec (encode/decode, bounds, poisoning), the hook client
//! as a real process and in-process against a real helper, and the helper's
//! broker channel. Sockets, pipes and processes are real; no provider runs.
use super::{
    LOSS_DIRECTORY, SOCKET_NAME,
    helper::{HelperError, MAX_PENDING_HOOKS, serve_with_permission_denied},
    hook::{self, BLOCKED_LINE, EXIT_BLOCK, EXIT_CONTINUE, EXIT_USAGE, HookSettings},
    wire::*,
};
use crate::control_fs::Directory;
use crate::{
    provider_activity::{
        ActivityChannel, ActivityClient, ActivityCollector, ActivityContext, ActivityLimits,
        ActivitySpool, Admission, HookAck, HookFrame, HookPumpOutcome, HookTransport, pump_hooks,
    },
    redaction::Redactor,
};
use anyhow::Context;
use serde_json::json;
use std::{
    ffi::OsString,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{
        UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, timeout},
};

const QA_ROOT: &str = "AI_GUARD_ACTIVITY_QA_ROOT";
const QA_ARGS: &str = "AI_GUARD_ACTIVITY_QA_ARGS";
const QA_MARKER: &[u8] = b"QA_ACTIVITY_HOOK_START\n";
/// Harness waits only; product deadlines are never relaxed in these tests.
const WAIT: Duration = Duration::from_secs(20);

fn submit(client: ClientV1, event: EventV1, payload: &str) -> SubmitV1 {
    SubmitV1 {
        version: 1,
        client,
        event,
        gate: event.is_gate(),
        stdin_total_bytes: payload.len() as u64,
        stdin_truncated: false,
        payload_invalid_utf8: false,
        payload: payload.into(),
    }
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut bytes = (body.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(body);
    bytes
}

fn arguments(text: &str) -> Vec<OsString> {
    text.split(' ').map(OsString::from).collect()
}

// ---------------------------------------------------------------- wire codec

#[test]
fn frames_have_the_exact_v1_json_shapes_behind_a_big_endian_length() {
    let frame = ClientFrameV1::Submit(submit(
        ClientV1::ClaudeCode,
        EventV1::PreToolUse,
        "{\"tool_name\":\"Bash\"}\n",
    ));
    let bytes = encode_framed(&frame).unwrap();
    let length = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    assert_eq!(length, bytes.len() - 4);
    let value: serde_json::Value = serde_json::from_slice(&bytes[4..]).unwrap();
    assert_eq!(
        value,
        json!({"type":"submit","version":1,"client":"claude-code","event":"PreToolUse",
               "gate":true,"stdin_total_bytes":21,"stdin_truncated":false,
               "payload_invalid_utf8":false,"payload":"{\"tool_name\":\"Bash\"}\n"})
    );
    assert_eq!(decode_body::<ClientFrameV1>(&bytes[4..]).unwrap(), frame);

    let hook = HelperFrameV1::Hook(HookV1 {
        seq: 7,
        submit: submit(ClientV1::Codex, EventV1::Stop, ""),
    });
    let shapes = [
        (
            serde_json::to_value(&hook).unwrap(),
            json!({"type":"hook","seq":7,"submit":{"version":1,"client":"codex","event":"Stop",
                   "gate":false,"stdin_total_bytes":0,"stdin_truncated":false,
                   "payload_invalid_utf8":false,"payload":""}}),
        ),
        (
            serde_json::to_value(HelperFrameV1::Hello(HelloV1 { version: 1 })).unwrap(),
            json!({"type":"hello","version":1}),
        ),
        (
            serde_json::to_value(HelperFrameV1::Loss(LossV1 {
                seq: 8,
                count: 3,
                reason: LossReasonV1::OversizedFrame,
            }))
            .unwrap(),
            json!({"type":"loss","seq":8,"count":3,"reason":"oversized_frame"}),
        ),
        (
            serde_json::to_value(BrokerFrameV1::Ready(ReadyV1 { version: 1 })).unwrap(),
            json!({"type":"ready","version":1}),
        ),
        (
            serde_json::to_value(BrokerFrameV1::Ack(AckV1 {
                seq: 7,
                status: StatusV1::Recorded,
            }))
            .unwrap(),
            json!({"type":"ack","seq":7,"status":"recorded"}),
        ),
        (
            serde_json::to_value(ReplyFrameV1::Reply(ReplyV1 {
                version: 1,
                status: StatusV1::Refused,
            }))
            .unwrap(),
            json!({"type":"reply","version":1,"status":"refused"}),
        ),
    ];
    for (actual, expected) in shapes {
        assert_eq!(actual, expected);
    }
    for reason in LossReasonV1::ALL {
        let text = serde_json::to_value(reason).unwrap();
        assert!(
            [
                "client_unrecorded",
                "helper_capacity",
                "oversized_frame",
                "invalid_frame",
                "peer_refused"
            ]
            .contains(&text.as_str().unwrap())
        );
    }
}

#[test]
fn unknown_fields_versions_and_inconsistent_submissions_are_refused() {
    let valid = serde_json::to_value(ClientFrameV1::Submit(submit(
        ClientV1::ClaudeCode,
        EventV1::Stop,
        "ab",
    )))
    .unwrap();
    assert!(decode_body::<ClientFrameV1>(valid.to_string().as_bytes()).is_ok());
    let mutations: [(&str, serde_json::Value); 9] = [
        ("extra", json!(true)),
        ("type", json!("hook")),
        ("version", json!(2)),
        ("gate", json!(true)),
        ("event", json!("Unknown")),
        ("client", json!("other")),
        ("stdin_total_bytes", json!(1)),
        ("stdin_total_bytes", json!(3)),
        ("payload_invalid_utf8", json!(true)),
    ];
    for (field, value) in mutations {
        let mut changed = valid.clone();
        changed[field] = value;
        assert_eq!(
            decode_body::<ClientFrameV1>(changed.to_string().as_bytes()),
            Err(WireError::Protocol),
            "{field} must be refused"
        );
    }
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("payload");
    assert!(decode_body::<ClientFrameV1>(missing.to_string().as_bytes()).is_err());
    let duplicate = br#"{"type":"submit","version":1,"version":1,"client":"codex","event":"Stop","gate":false,"stdin_total_bytes":0,"stdin_truncated":false,"payload_invalid_utf8":false,"payload":""}"#;
    assert!(decode_body::<ClientFrameV1>(duplicate).is_err());
    // Codex has no PostToolUseFailure hook.
    let codex = submit(ClientV1::Codex, EventV1::PostToolUseFailure, "");
    assert_eq!(codex.validate(), Err(WireError::Protocol));
    // Nested submissions refuse unknown fields as well.
    let nested = br#"{"type":"hook","seq":1,"submit":{"version":1,"client":"codex","event":"Stop","gate":false,"stdin_total_bytes":0,"stdin_truncated":false,"payload_invalid_utf8":false,"payload":"","tenant":"a"}}"#;
    assert_eq!(
        decode_body::<HelperFrameV1>(nested),
        Err(WireError::Protocol)
    );
    for body in [
        br#"{"type":"hook","seq":0,"submit":{"version":1,"client":"codex","event":"Stop","gate":false,"stdin_total_bytes":0,"stdin_truncated":false,"payload_invalid_utf8":false,"payload":""}}"#.as_slice(),
        br#"{"type":"loss","seq":1,"count":0,"reason":"invalid_frame"}"#,
        br#"{"type":"loss","seq":1,"count":1,"reason":"other"}"#,
        br#"{"type":"hello","version":2}"#,
    ] {
        assert_eq!(decode_body::<HelperFrameV1>(body), Err(WireError::Protocol));
    }
    for body in [
        br#"{"type":"ack","seq":0,"status":"recorded"}"#.as_slice(),
        br#"{"type":"ack","seq":1,"status":"allow"}"#,
        br#"{"type":"ack","seq":1,"status":"recorded","decision":"allow"}"#,
        br#"{"type":"ready","version":2}"#,
        br#"{"type":"hello","version":1}"#,
    ] {
        assert_eq!(decode_body::<BrokerFrameV1>(body), Err(WireError::Protocol));
    }
    assert_eq!(
        decode_body::<ReplyFrameV1>(br#"{"type":"reply","version":1,"status":"allow"}"#),
        Err(WireError::Protocol)
    );
}

#[tokio::test]
async fn advertised_lengths_are_checked_before_any_body_is_read() {
    for (prefix, control) in [
        ((MAX_SUBMIT_FRAME_BYTES + 1) as u32, false),
        (0, false),
        ((MAX_CONTROL_FRAME_BYTES + 1) as u32, true),
    ] {
        // Only the prefix is ever written; a body read would wait forever.
        let (mut peer, mut local) = UnixStream::pair().unwrap();
        peer.write_all(&prefix.to_be_bytes()).await.unwrap();
        let result = if control {
            timeout(WAIT, FrameReader::<BrokerFrameV1>::new().read(&mut local))
                .await
                .unwrap()
                .map(|_| ())
        } else {
            timeout(WAIT, FrameReader::<ClientFrameV1>::new().read(&mut local))
                .await
                .unwrap()
                .map(|_| ())
        };
        assert_eq!(result, Err(WireError::FrameSize));
        drop(peer);
    }
    // A complete frame of exactly the control bound is still accepted shape-wise.
    let ack = encode_framed(&BrokerFrameV1::Ack(AckV1 {
        seq: u64::MAX,
        status: StatusV1::Recorded,
    }))
    .unwrap();
    assert!(ack.len() - 4 <= MAX_CONTROL_FRAME_BYTES);
}

#[tokio::test]
async fn any_error_or_eof_poisons_the_reader_without_resynchronizing() {
    let ready = encode_framed(&BrokerFrameV1::Ready(ReadyV1 { version: 1 })).unwrap();
    let mut bytes = framed(b"{\"type\":\"ready\",\"version\":1,\"x\":1}");
    bytes.extend_from_slice(&ready);
    let (mut peer, mut local) = UnixStream::pair().unwrap();
    peer.write_all(&bytes).await.unwrap();
    let mut reader = FrameReader::<BrokerFrameV1>::new();
    assert_eq!(reader.read(&mut local).await, Err(WireError::Protocol));
    assert_eq!(reader.read(&mut local).await, Err(WireError::Closed));

    let (mut peer, mut local) = UnixStream::pair().unwrap();
    peer.write_all(&ready).await.unwrap();
    drop(peer);
    let mut reader = FrameReader::<BrokerFrameV1>::new();
    assert!(matches!(
        reader.read(&mut local).await,
        Ok(Some(BrokerFrameV1::Ready(_)))
    ));
    assert_eq!(reader.read(&mut local).await, Ok(None));
    assert_eq!(reader.read(&mut local).await, Err(WireError::Closed));

    // EOF inside a frame is a partial frame, not a clean end.
    let (mut peer, mut local) = UnixStream::pair().unwrap();
    peer.write_all(&ready[..ready.len() - 1]).await.unwrap();
    drop(peer);
    assert_eq!(
        FrameReader::<BrokerFrameV1>::new().read(&mut local).await,
        Err(WireError::PartialFrame)
    );
}

#[tokio::test]
async fn a_cancelled_read_keeps_its_partial_frame_for_the_next_poll() {
    let ack = encode_framed(&BrokerFrameV1::Ack(AckV1 {
        seq: 3,
        status: StatusV1::Refused,
    }))
    .unwrap();
    let (mut peer, mut local) = UnixStream::pair().unwrap();
    let mut reader = FrameReader::<BrokerFrameV1>::new();
    peer.write_all(&ack[..6]).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), reader.read(&mut local))
            .await
            .is_err()
    );
    peer.write_all(&ack[6..]).await.unwrap();
    assert_eq!(
        timeout(WAIT, reader.read(&mut local)).await.unwrap(),
        Ok(Some(BrokerFrameV1::Ack(AckV1 {
            seq: 3,
            status: StatusV1::Refused
        })))
    );
}

#[test]
fn the_payload_bound_counts_its_json_escaping() {
    let plain = "a".repeat(MAX_PAYLOAD_BYTES);
    assert_eq!(bounded_payload(&plain), (plain.as_str(), false));
    let largest = ClientFrameV1::Submit(SubmitV1 {
        stdin_total_bytes: u64::MAX,
        stdin_truncated: true,
        ..submit(ClientV1::ClaudeCode, EventV1::PostToolUseFailure, &plain)
    });
    assert!(encode_framed(&largest).unwrap().len() - 4 <= MAX_SUBMIT_FRAME_BYTES);
    let quotes = "\"".repeat(MAX_PAYLOAD_BYTES);
    let (cut, truncated) = bounded_payload(&quotes);
    assert!(truncated);
    assert_eq!(cut.len(), MAX_PAYLOAD_BYTES / 2);
    let controls = "\u{1}".repeat(MAX_PAYLOAD_BYTES);
    let (cut, truncated) = bounded_payload(&controls);
    assert!(truncated);
    assert_eq!(cut.len(), MAX_PAYLOAD_BYTES / 6);
    let escaped = ClientFrameV1::Submit(SubmitV1 {
        stdin_total_bytes: quotes.len() as u64,
        stdin_truncated: true,
        ..submit(
            ClientV1::Codex,
            EventV1::PreToolUse,
            bounded_payload(&quotes).0,
        )
    });
    assert!(encode_framed(&escaped).unwrap().len() - 4 <= MAX_SUBMIT_FRAME_BYTES);
    // A character is never split by the cut.
    let wide = "é".repeat(MAX_PAYLOAD_BYTES / 2 + 1);
    let (cut, truncated) = bounded_payload(&wide);
    assert!(truncated && cut.len() == MAX_PAYLOAD_BYTES && cut.chars().all(|c| c == 'é'));
}

#[test]
fn the_helper_stream_needs_one_hello_then_contiguous_sequence_numbers() {
    let hook = |seq| {
        HelperFrameV1::Hook(HookV1 {
            seq,
            submit: submit(ClientV1::Codex, EventV1::Stop, ""),
        })
    };
    let loss = |seq| {
        HelperFrameV1::Loss(LossV1 {
            seq,
            count: 1,
            reason: LossReasonV1::InvalidFrame,
        })
    };
    let hello = HelperFrameV1::Hello(HelloV1 { version: 1 });
    let mut sequence = HelperSequence::new();
    assert_eq!(sequence.accept(&hook(1)), Err(WireError::Protocol));
    let mut sequence = HelperSequence::new();
    sequence.accept(&hello).unwrap();
    sequence.accept(&hook(1)).unwrap();
    sequence.accept(&loss(2)).unwrap();
    assert_eq!(sequence.last(), 2);
    for wrong in [hook(2), loss(4), hello.clone()] {
        let mut copy = HelperSequence::new();
        copy.accept(&hello).unwrap();
        copy.accept(&hook(1)).unwrap();
        copy.accept(&loss(2)).unwrap();
        assert_eq!(copy.accept(&wrong), Err(WireError::Protocol));
    }
}

#[test]
fn only_the_confirming_hello_extends_the_legacy_event_vocabulary() {
    let legacy = br#"{"type":"hello","version":1}"#;
    let extended = br#"{"type":"hello_with_permission_denied","version":1}"#;
    let denial = HelperFrameV1::Hook(HookV1 {
        seq: 1,
        submit: submit(ClientV1::ClaudeCode, EventV1::PermissionDenied, "{}"),
    });
    for (hello, expected) in [
        (legacy.as_slice(), Err(WireError::Protocol)),
        (extended.as_slice(), Ok(())),
    ] {
        let frame = decode_body::<HelperFrameV1>(hello).unwrap();
        assert_eq!(encode_body(&frame).unwrap(), hello);
        let mut sequence = HelperSequence::new();
        sequence.accept(&frame).unwrap();
        assert_eq!(sequence.accept(&denial), expected);
        assert!(
            sequence.accept(&frame).is_err(),
            "a second hello is refused"
        );
    }
}

// ---------------------------------------------------------- hook submission

#[test]
fn invocations_are_closed_and_only_gate_names_block_when_unusable() {
    assert_eq!(
        hook::parse(&arguments("claude-code SubagentStop")),
        hook::Invocation::Valid {
            client: ClientV1::ClaudeCode,
            event: EventV1::SubagentStop
        }
    );
    for (text, gate) in [
        ("codex PostToolUseFailure", false),
        ("codex Notification", false),
        ("bogus PreToolUse", true),
        ("claude-code UserPromptSubmit extra", true),
        ("claude-code", false),
        ("claude-code Allow", false),
    ] {
        assert_eq!(
            hook::parse(&arguments(text)),
            hook::Invocation::Invalid { gate },
            "{text}"
        );
    }
    let settings = HookSettings {
        root: PathBuf::from("/nonexistent/ai-guard-activity-qa"),
        ..HookSettings::production()
    };
    let mut stderr = Vec::new();
    assert_eq!(
        hook::run(
            &settings,
            &arguments("codex PostToolUseFailure"),
            std::io::empty(),
            &mut stderr
        ),
        EXIT_USAGE
    );
    assert!(stderr.is_empty());
    assert_eq!(
        hook::run(
            &settings,
            &arguments("bogus PreToolUse"),
            std::io::empty(),
            &mut stderr
        ),
        EXIT_BLOCK
    );
    assert_eq!(stderr, BLOCKED_LINE);
}

#[test]
fn stdin_bytes_become_a_flagged_utf8_prefix() {
    let captured = |kept: &[u8], total: u64, complete: bool| hook::Captured {
        kept: kept.to_vec(),
        total,
        complete,
    };
    let whole = hook::submission(
        ClientV1::ClaudeCode,
        EventV1::Stop,
        &captured(b"{\"a\":1}", 7, true),
    );
    assert_eq!(
        (
            whole.payload.as_str(),
            whole.stdin_truncated,
            whole.payload_invalid_utf8
        ),
        ("{\"a\":1}", false, false)
    );
    whole.validate().unwrap();
    // A character split by the byte bound is dropped from the end.
    let cut = hook::submission(
        ClientV1::ClaudeCode,
        EventV1::Stop,
        &captured("aé".as_bytes()[..2].as_ref(), 9, true),
    );
    assert_eq!(
        (
            cut.payload.as_str(),
            cut.stdin_truncated,
            cut.stdin_total_bytes
        ),
        ("a", true, 9)
    );
    cut.validate().unwrap();
    // Invalid UTF-8 is never repaired: an empty payload and the flag.
    let invalid = hook::submission(
        ClientV1::Codex,
        EventV1::PreToolUse,
        &captured(b"ok\xff{}", 5, true),
    );
    assert_eq!(
        (
            invalid.payload.as_str(),
            invalid.payload_invalid_utf8,
            invalid.stdin_truncated
        ),
        ("", true, false)
    );
    invalid.validate().unwrap();
    // A drain that hit its deadline is flagged even when the bytes are short.
    let late = hook::submission(ClientV1::Codex, EventV1::Stop, &captured(b"{}", 2, false));
    assert!(late.stdin_truncated);
    late.validate().unwrap();
}

// ------------------------------------------------------------- helper seams

fn fixture_root() -> (tempfile::TempDir, Directory) {
    let temporary = tempfile::Builder::new().prefix("aga-").tempdir().unwrap();
    std::fs::set_permissions(temporary.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let directory = Directory::open_existing(&temporary.path().canonicalize().unwrap()).unwrap();
    (temporary, directory)
}

struct Broker {
    permission_denied: bool,
    reader: FrameReader<HelperFrameV1>,
    writer: FrameWriter,
    input: OwnedReadHalf,
    output: Option<OwnedWriteHalf>,
}
impl Broker {
    fn start(root: Directory) -> (Self, JoinHandle<Result<(), HelperError>>) {
        Self::start_with_permission_denied(root, false)
    }

    fn start_with_permission_denied(
        root: Directory,
        permission_denied: bool,
    ) -> (Self, JoinHandle<Result<(), HelperError>>) {
        let (broker, helper) = UnixStream::pair().unwrap();
        let (input, output) = helper.into_split();
        let task = tokio::spawn(serve_with_permission_denied(
            root,
            input,
            output,
            permission_denied,
        ));
        let (input, output) = broker.into_split();
        (
            Self {
                permission_denied,
                reader: FrameReader::new(),
                writer: FrameWriter::new(),
                input,
                output: Some(output),
            },
            task,
        )
    }

    async fn read_frame(&mut self) -> Result<Option<HelperFrameV1>, WireError> {
        timeout(WAIT, self.reader.read(&mut self.input))
            .await
            .map_err(|_| WireError::Timeout)?
    }

    async fn next(&mut self) -> Option<HelperFrameV1> {
        self.read_frame().await.expect("valid helper frame")
    }

    async fn write_frame(&mut self, frame: BrokerFrameV1) -> Result<(), WireError> {
        let output = self.output.as_mut().ok_or(WireError::Closed)?;
        self.writer.write(output, &frame).await
    }

    async fn send(&mut self, frame: BrokerFrameV1) {
        self.write_frame(frame).await.unwrap();
    }

    async fn send_ready(&mut self) -> anyhow::Result<()> {
        let hello = HelloV1 { version: 1 };
        let expected = if self.permission_denied {
            HelperFrameV1::HelloWithPermissionDenied(hello)
        } else {
            HelperFrameV1::Hello(hello)
        };
        anyhow::ensure!(
            self.read_frame().await? == Some(expected),
            "expected the helper hello"
        );
        self.write_frame(BrokerFrameV1::Ready(ReadyV1 { version: 1 }))
            .await?;
        Ok(())
    }

    async fn ready(&mut self) {
        self.send_ready().await.expect("ready helper fixture");
    }

    async fn hook(&mut self) -> HookV1 {
        match self.next().await {
            Some(HelperFrameV1::Hook(hook)) => hook,
            other => panic!("expected a hook frame, got {other:?}"),
        }
    }

    async fn ack(&mut self, seq: u64, status: StatusV1) {
        self.send(BrokerFrameV1::Ack(AckV1 { seq, status })).await;
    }
}

async fn join(task: JoinHandle<Result<(), HelperError>>) -> Result<(), HelperError> {
    timeout(WAIT, task)
        .await
        .expect("helper owner closes within the harness wait")
        .unwrap()
}

async fn client(root: &Directory) -> UnixStream {
    let path = root.path().join(SOCKET_NAME);
    let started = Instant::now();
    loop {
        if let Ok(stream) = UnixStream::connect(&path).await {
            return stream;
        }
        assert!(started.elapsed() < WAIT, "helper socket never appeared");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn send_submit(stream: &mut UnixStream, submission: SubmitV1) {
    write_frame(stream, &ClientFrameV1::Submit(submission))
        .await
        .unwrap();
}

async fn reply(stream: &mut UnixStream) -> Option<StatusV1> {
    match timeout(WAIT, FrameReader::<ReplyFrameV1>::new().read(stream))
        .await
        .unwrap()
    {
        Ok(Some(ReplyFrameV1::Reply(reply))) => Some(reply.status),
        _ => None,
    }
}

#[tokio::test]
async fn hello_precedes_any_socket_and_eof_before_ready_ends_cleanly() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    assert_eq!(
        broker.next().await,
        Some(HelperFrameV1::Hello(HelloV1 { version: 1 }))
    );
    assert!(!root.path().join(SOCKET_NAME).exists());
    assert!(!root.path().join(LOSS_DIRECTORY).exists());
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
    assert!(!root.path().join(SOCKET_NAME).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_broker_reports_the_unrecorded_denial_and_still_acknowledges_the_next_gate() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let denied = hook_process(root.path(), "claude-code PermissionDenied", b"{}").await;
    assert_eq!(denied.code, Some(EXIT_CONTINUE));
    assert!(denied.stderr.is_empty() && denied.stdout_after_start.is_empty());
    // The legacy broker sees the real unrecorded marker as its first frame.
    assert_eq!(
        broker.next().await,
        Some(HelperFrameV1::Loss(LossV1 {
            seq: 1,
            count: 1,
            reason: LossReasonV1::ClientUnrecorded,
        }))
    );
    let mut neighbor = client(&root).await;
    let gate = submit(ClientV1::ClaudeCode, EventV1::PreToolUse, "{}");
    send_submit(&mut neighbor, gate.clone()).await;
    assert_eq!(
        broker.hook().await,
        HookV1 {
            seq: 2,
            submit: gate
        }
    );
    broker.ack(2, StatusV1::Recorded).await;
    assert_eq!(reply(&mut neighbor).await, Some(StatusV1::Recorded));
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
}

#[tokio::test]
async fn submissions_get_contiguous_seqs_and_each_ack_reaches_its_own_client() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let mut first = client(&root).await;
    send_submit(
        &mut first,
        submit(ClientV1::ClaudeCode, EventV1::PreToolUse, "{\"n\":1}"),
    )
    .await;
    let one = broker.hook().await;
    assert_eq!(one.seq, 1);
    assert_eq!(one.submit.payload, "{\"n\":1}");
    let mut second = client(&root).await;
    send_submit(
        &mut second,
        submit(ClientV1::Codex, EventV1::UserPromptSubmit, "{\"n\":2}"),
    )
    .await;
    let two = broker.hook().await;
    assert_eq!((two.seq, two.submit.client), (2, ClientV1::Codex));
    // Acks out of order still reach the client that submitted each seq.
    broker.ack(2, StatusV1::Refused).await;
    broker.ack(1, StatusV1::Recorded).await;
    assert_eq!(reply(&mut second).await, Some(StatusV1::Refused));
    assert_eq!(reply(&mut first).await, Some(StatusV1::Recorded));
    // A second ack for the same seq is a broker protocol error.
    broker.ack(1, StatusV1::Recorded).await;
    assert_eq!(join(task).await, Err(HelperError::Protocol));
    assert!(!root.path().join(SOCKET_NAME).exists());
}

#[tokio::test]
async fn the_pending_capacity_refuses_one_more_hook_and_reports_it() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let mut waiting = Vec::new();
    for index in 0..MAX_PENDING_HOOKS {
        let mut stream = client(&root).await;
        send_submit(
            &mut stream,
            submit(
                ClientV1::ClaudeCode,
                EventV1::PreToolUse,
                &index.to_string(),
            ),
        )
        .await;
        let hook = broker.hook().await;
        assert_eq!(hook.seq, index as u64 + 1);
        waiting.push((hook.seq, stream));
    }
    let mut extra = client(&root).await;
    assert_eq!(reply(&mut extra).await, Some(StatusV1::Refused));
    assert_eq!(
        broker.next().await,
        Some(HelperFrameV1::Loss(LossV1 {
            seq: MAX_PENDING_HOOKS as u64 + 1,
            count: 1,
            reason: LossReasonV1::HelperCapacity
        }))
    );
    for (seq, _) in &waiting {
        broker.ack(*seq, StatusV1::Recorded).await;
    }
    for (_, stream) in &mut waiting {
        assert_eq!(reply(stream).await, Some(StatusV1::Recorded));
    }
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
}

#[tokio::test]
async fn oversized_and_invalid_client_frames_are_refused_and_counted() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let mut oversized = client(&root).await;
    oversized
        .write_all(&((MAX_SUBMIT_FRAME_BYTES + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    assert_eq!(reply(&mut oversized).await, Some(StatusV1::Refused));
    let mut invalid = client(&root).await;
    invalid
        .write_all(&framed(b"{\"type\":\"submit\",\"version\":1}"))
        .await
        .unwrap();
    assert_eq!(reply(&mut invalid).await, Some(StatusV1::Refused));
    let mut reported = Vec::new();
    while reported.len() < 2 {
        match broker.next().await {
            Some(HelperFrameV1::Loss(loss)) => reported.push((loss.reason, loss.count)),
            other => panic!("unexpected frame {other:?}"),
        }
    }
    reported.sort_by_key(|(reason, _)| format!("{reason:?}"));
    assert_eq!(
        reported,
        [
            (LossReasonV1::InvalidFrame, 1),
            (LossReasonV1::OversizedFrame, 1)
        ]
    );
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
}

#[tokio::test]
async fn closing_broker_stdin_refuses_waiting_hooks_and_ends_the_helper() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let mut waiting = client(&root).await;
    send_submit(
        &mut waiting,
        submit(ClientV1::ClaudeCode, EventV1::UserPromptSubmit, "{}"),
    )
    .await;
    assert_eq!(broker.hook().await.seq, 1);
    drop(broker.output.take());
    assert_eq!(reply(&mut waiting).await, Some(StatusV1::Refused));
    assert_eq!(join(task).await, Ok(()));
    assert!(!root.path().join(SOCKET_NAME).exists());
    assert_eq!(broker.next().await, None);
}

#[tokio::test]
async fn loss_markers_are_counted_removed_and_reported_while_other_entries_stay() {
    let (_temporary, root) = fixture_root();
    for _ in 0..3 {
        hook::leave_loss_marker(root.path());
    }
    let loss = root.path().join(LOSS_DIRECTORY);
    std::fs::write(loss.join("notes"), b"kept").unwrap();
    assert_eq!(std::fs::read_dir(&loss).unwrap().count(), 4);
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    assert_eq!(
        broker.next().await,
        Some(HelperFrameV1::Loss(LossV1 {
            seq: 1,
            count: 3,
            reason: LossReasonV1::ClientUnrecorded
        }))
    );
    let names: Vec<_> = std::fs::read_dir(&loss)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, [OsString::from("notes")]);
    hook::leave_loss_marker(root.path());
    assert_eq!(
        broker.next().await,
        Some(HelperFrameV1::Loss(LossV1 {
            seq: 2,
            count: 1,
            reason: LossReasonV1::ClientUnrecorded
        }))
    );
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
}

#[tokio::test]
async fn a_replaced_socket_ends_the_helper_instead_of_serving_elsewhere() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    drop(client(&root).await);
    let socket = root.path().join(SOCKET_NAME);
    std::fs::remove_file(&socket).unwrap();
    let _impostor = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert_eq!(join(task).await, Err(HelperError::UnsafeFilesystem));
}

// --------------------------------------------- hook client against a helper

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hook_client_submits_bounded_stdin_and_follows_the_broker_status() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let settings = HookSettings {
        root: root.path().to_owned(),
        ..HookSettings::production()
    };
    // 1 MiB + 100 bytes without JSON escapes: exactly 1 MiB is kept, the rest
    // is counted and the payload flagged truncated.
    let mut input = b"{".to_vec();
    input.resize(MAX_PAYLOAD_BYTES + 100, b'x');
    let submitted = {
        let settings = settings.clone();
        let input = input.clone();
        tokio::spawn(async move {
            let mut stderr = Vec::new();
            let code = hook::run_async(
                &settings,
                &arguments("claude-code PreToolUse"),
                std::io::Cursor::new(input),
                &mut stderr,
            )
            .await;
            (code, stderr)
        })
    };
    let hook = broker.hook().await;
    assert_eq!(hook.submit.client, ClientV1::ClaudeCode);
    assert_eq!(hook.submit.event, EventV1::PreToolUse);
    assert!(hook.submit.gate && hook.submit.stdin_truncated);
    assert_eq!(hook.submit.stdin_total_bytes, input.len() as u64);
    assert_eq!(hook.submit.payload.as_bytes(), &input[..MAX_PAYLOAD_BYTES]);
    broker.ack(hook.seq, StatusV1::Recorded).await;
    let (code, stderr) = timeout(WAIT, submitted).await.unwrap().unwrap();
    assert_eq!((code, stderr.as_slice()), (EXIT_CONTINUE, b"".as_slice()));

    let refused = {
        let settings = settings.clone();
        tokio::spawn(async move {
            let mut stderr = Vec::new();
            let code = hook::run_async(
                &settings,
                &arguments("codex UserPromptSubmit"),
                std::io::Cursor::new(b"{\"prompt\":\"hi\"}".to_vec()),
                &mut stderr,
            )
            .await;
            (code, stderr)
        })
    };
    let hook = broker.hook().await;
    assert_eq!(hook.submit.payload, "{\"prompt\":\"hi\"}");
    broker.ack(hook.seq, StatusV1::Refused).await;
    let (code, stderr) = timeout(WAIT, refused).await.unwrap().unwrap();
    assert_eq!((code, stderr.as_slice()), (EXIT_BLOCK, BLOCKED_LINE));
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unacked_gate_blocks_at_its_deadline() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let settings = HookSettings {
        root: root.path().to_owned(),
        ..HookSettings::production()
    };
    let started = Instant::now();
    let gate = tokio::spawn(async move {
        let mut stderr = Vec::new();
        let code = hook::run_async(
            &settings,
            &arguments("claude-code PreToolUse"),
            std::io::Cursor::new(b"{}".to_vec()),
            &mut stderr,
        )
        .await;
        (code, stderr)
    });
    let hook = broker.hook().await;
    let (code, stderr) = timeout(Duration::from_secs(40), gate)
        .await
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!((code, stderr.as_slice()), (EXIT_BLOCK, BLOCKED_LINE));
    assert!(elapsed >= hook::GATE_DEADLINE, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(30), "{elapsed:?}");
    // The late ack is still routed without failing the helper.
    broker.ack(hook.seq, StatusV1::Recorded).await;
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
}

// ------------------------------------------------ hook client as a process

struct ProcessResult {
    code: Option<i32>,
    stdout_after_start: Vec<u8>,
    stderr: Vec<u8>,
    elapsed: Duration,
}

/// Run the real hook entry in a child process (this test binary, ignored
/// child below) with real stdin/stdout/stderr pipes and exit code.
async fn hook_process(root: &Path, args: &str, stdin: &[u8]) -> ProcessResult {
    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "activity_channel::tests::hook_process_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env(QA_ROOT, root)
        .env(QA_ARGS, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let started = Instant::now();
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(stdin).await.unwrap();
    drop(input);
    let output = timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    let start = output
        .stdout
        .windows(QA_MARKER.len())
        .position(|window| window == QA_MARKER)
        .expect("child reached the hook entry");
    ProcessResult {
        code: output.status.code(),
        stdout_after_start: output.stdout[start + QA_MARKER.len()..].to_vec(),
        stderr: output.stderr,
        elapsed,
    }
}

#[tokio::test]
async fn a_gate_process_without_helper_blocks_with_one_line_and_no_stdout() {
    let (_temporary, root) = fixture_root();
    let result = hook_process(
        root.path(),
        "claude-code PreToolUse",
        b"{\"tool_name\":\"Bash\"}",
    )
    .await;
    assert_eq!(result.code, Some(EXIT_BLOCK));
    assert_eq!(result.stderr, BLOCKED_LINE);
    assert!(result.stdout_after_start.is_empty());
    assert!(
        result.elapsed >= hook::GATE_DEADLINE,
        "{:?}",
        result.elapsed
    );
    assert!(
        result.elapsed < Duration::from_secs(30),
        "{:?}",
        result.elapsed
    );
    assert!(!root.path().join(LOSS_DIRECTORY).exists());
}

#[tokio::test]
async fn a_non_gate_process_without_helper_continues_and_leaves_one_marker() {
    let (_temporary, root) = fixture_root();
    let result = hook_process(root.path(), "codex Stop", b"{\"stop\":true}").await;
    assert_eq!(result.code, Some(EXIT_CONTINUE));
    assert!(result.stderr.is_empty());
    assert!(result.stdout_after_start.is_empty());
    assert!(result.elapsed < hook::GATE_DEADLINE, "{:?}", result.elapsed);
    let markers: Vec<_> = std::fs::read_dir(root.path().join(LOSS_DIRECTORY))
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(markers.len(), 1);
    let name = markers[0].file_name().into_string().unwrap();
    assert!(name.starts_with("u-") && name.len() == 34);
    let facts = markers[0].metadata().unwrap();
    assert_eq!(
        (facts.len(), facts.permissions().mode() & 0o7777),
        (0, 0o600)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recorded_gate_process_exits_zero_without_any_output() {
    let (_temporary, root) = fixture_root();
    let (mut broker, task) = Broker::start(root.clone());
    broker.ready().await;
    let path = root.path().to_owned();
    let process =
        tokio::spawn(async move { hook_process(&path, "codex PreToolUse", b"{\"cmd\":1}").await });
    let hook = broker.hook().await;
    assert_eq!(hook.submit.payload, "{\"cmd\":1}");
    assert_eq!(hook.submit.stdin_total_bytes, 9);
    broker.ack(hook.seq, StatusV1::Recorded).await;
    let result = process.await.unwrap();
    assert_eq!(result.code, Some(EXIT_CONTINUE));
    assert!(result.stderr.is_empty());
    assert!(result.stdout_after_start.is_empty());
    drop(broker);
    assert_eq!(join(task).await, Ok(()));
}

/// Connect the real activity pump to the fixture helper and await the hook
/// process before closing the helper's input.
struct PumpBroker<'a> {
    broker: Broker,
    root: PathBuf,
    child: &'a mut Option<JoinHandle<ProcessResult>>,
    child_result: Option<oneshot::Sender<ChildObservation>>,
    expected_event: EventV1,
    before_ack: &'a mut (dyn FnMut(u64, HookAck) + Send),
    sent_ack: Option<HookAck>,
}

struct ChildObservation {
    result: ProcessResult,
    ack: HookAck,
    loss_entries: usize,
}

impl HookTransport for PumpBroker<'_> {
    async fn next(&mut self) -> anyhow::Result<Option<HookFrame>> {
        if let Some(ack) = self.sent_ack.take() {
            let result = self
                .child
                .as_mut()
                .context("fixture child is missing")?
                .await
                .map_err(|_| anyhow::anyhow!("fixture child task failed"));
            *self.child = None;
            let result = result?;
            let loss_entries = std::fs::read_dir(self.root.join(LOSS_DIRECTORY))?
                .collect::<std::io::Result<Vec<_>>>()?
                .len();
            self.child_result
                .take()
                .ok_or_else(|| anyhow::anyhow!("fixture child observer is missing"))?
                .send(ChildObservation {
                    result,
                    ack,
                    loss_entries,
                })
                .map_err(|_| anyhow::anyhow!("fixture child observer was dropped"))?;
            // Only close the helper after its ACK has reached the wrapper and
            // the wrapper has exited. That preserves the loss marker as an
            // independent witness if the child did not receive Recorded.
            self.broker.output.take();
        }

        match self.broker.read_frame().await? {
            Some(HelperFrameV1::Hook(hook)) => {
                anyhow::ensure!(hook.seq == 1, "expected the first helper sequence");
                anyhow::ensure!(
                    hook.submit.client == ClientV1::ClaudeCode
                        && hook.submit.event == self.expected_event
                        && hook.submit.gate == self.expected_event.is_gate()
                        && !hook.submit.stdin_truncated
                        && !hook.submit.payload_invalid_utf8,
                    "expected one complete Claude hook of the requested kind"
                );
                Ok(Some(HookFrame::Hook {
                    seq: hook.seq,
                    event: hook.submit.event,
                    payload: hook.submit.payload,
                    truncated: hook.submit.stdin_truncated || hook.submit.payload_invalid_utf8,
                }))
            }
            Some(HelperFrameV1::Loss(loss)) => Ok(Some(HookFrame::Loss {
                seq: loss.seq,
                count: loss.count,
                reason: format!("{:?}", loss.reason),
            })),
            None => Ok(None),
            Some(HelperFrameV1::Hello(_) | HelperFrameV1::HelloWithPermissionDenied(_)) => {
                anyhow::bail!("duplicate helper hello")
            }
        }
    }

    async fn ack(&mut self, seq: u64, ack: HookAck) -> anyhow::Result<()> {
        (self.before_ack)(seq, ack);
        let status = match ack {
            HookAck::Recorded => StatusV1::Recorded,
            HookAck::Refused => StatusV1::Refused,
        };
        self.broker
            .write_frame(BrokerFrameV1::Ack(AckV1 { seq, status }))
            .await?;
        self.sent_ack = Some(ack);
        Ok(())
    }
}

async fn collect_claude_hook(
    root: &Directory,
    collector: &ActivityCollector,
    event: EventV1,
    payload: &'static [u8],
    after_ready: impl FnOnce() -> anyhow::Result<()>,
    mut before_ack: impl FnMut(u64, HookAck) + Send,
) -> anyhow::Result<(HookPumpOutcome, ChildObservation)> {
    let (mut broker, mut helper) =
        Broker::start_with_permission_denied(root.clone(), event == EventV1::PermissionDenied);
    // Keep the task handles outside the exchange timeout for bounded cleanup.
    let mut child = None;
    let result = timeout(WAIT, async {
        broker.send_ready().await?;
        let socket = root.path().join(SOCKET_NAME);
        while !socket.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        after_ready()?;
        let hook_root = root.path().to_owned();
        let arguments = format!("claude-code {}", event.as_str());
        child = Some(tokio::spawn(async move {
            hook_process(&hook_root, &arguments, payload).await
        }));
        let (child_result_tx, child_result_rx) = oneshot::channel();
        let transport = PumpBroker {
            broker,
            root: root.path().to_owned(),
            child: &mut child,
            child_result: Some(child_result_tx),
            expected_event: event,
            before_ack: &mut before_ack,
            sent_ack: None,
        };
        let outcome = pump_hooks(collector.clone(), transport).await;
        let observation = child_result_rx
            .await
            .context("fixture hook did not complete")?;
        Ok::<_, anyhow::Error>((outcome, observation))
    })
    .await;

    if let Some(mut child) = child {
        child.abort();
        let _ = timeout(WAIT, &mut child).await;
    }
    let helper_result = timeout(WAIT, &mut helper).await;
    if helper_result.is_err() {
        helper.abort();
        let _ = timeout(WAIT, &mut helper).await;
    }

    let (outcome, observation) = result.context("fixture hook exchange timed out")??;
    helper_result
        .context("fixture helper did not close")?
        .context("fixture helper task failed")??;
    Ok((outcome, observation))
}

fn claude_hook_collector(
    spool_root: &Directory,
    session: uuid::Uuid,
    limits: ActivityLimits,
) -> ActivityCollector {
    ActivityCollector::new(
        ActivitySpool::create(spool_root, session).unwrap(),
        ActivityContext {
            session,
            session_id: Some("fixture-session".into()),
            project_id: Some("fixture-project".into()),
            sandbox_id: Some("fixture-sandbox".into()),
            agent_id: Some("fixture-agent".into()),
            correlation_id: None,
            trace_id: None,
            worker_id: Some("fixture-worker".into()),
            attempt_id: Some("fixture-attempt".into()),
            client: ActivityClient::ClaudeCode,
            interactive: true,
            client_version_label: Some("fixture".into()),
        },
        Redactor::new(Vec::new()),
        limits,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_session_start_is_spooled_and_acked_by_the_parent_pump() {
    let (_temporary, root) = fixture_root();
    let (_spool_temporary, spool_root) = fixture_root();
    let collector =
        claude_hook_collector(&spool_root, uuid::Uuid::new_v4(), ActivityLimits::default());
    let (outcome, child) = collect_claude_hook(
        &root,
        &collector,
        EventV1::SessionStart,
        br#"{"hook_event_name":"SessionStart","session_id":"fixture-session","source":"startup","model":"fixture-model"}"#,
        || Ok(()),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(outcome.hooks, 1);
    assert_eq!(outcome.recorded, 1);
    assert_eq!(outcome.refused, 0);
    assert!(!outcome.transport_error);
    assert_eq!(child.ack, HookAck::Recorded);
    let result = child.result;
    assert_eq!(result.code, Some(EXIT_CONTINUE));
    assert!(result.stderr.is_empty());
    assert!(result.stdout_after_start.is_empty());
    assert_eq!(
        child.loss_entries, 0,
        "the wrapper must receive Recorded, not lose the hook"
    );
    assert_eq!(outcome.declared_losses, 0);
    let summary = collector.summary().unwrap();
    assert_eq!(summary.hook.records, 1);
    assert_eq!(summary.hook.mapped, 1);
    assert!(
        summary.spooled_events > 0,
        "SessionStart must be durably spooled before ACK"
    );
}

/// Reopen an independent copy so the real spool stays locked by its writer.
fn verify_recorded_start_prefix(
    live: &Directory,
    snapshot: &Directory,
    session: uuid::Uuid,
    provider_session: &str,
    transcript: &str,
) -> anyhow::Result<()> {
    let name = crate::provider_activity::spool::spool_name(session);
    let copy = snapshot.path().join(&name);
    std::fs::copy(live.path().join(&name), &copy).context("copy the spool before ACK")?;
    let encoded = std::fs::read_to_string(&copy)?;
    anyhow::ensure!(
        !encoded.contains("transcript_path") && !encoded.contains(transcript),
        "the spool retained the worker transcript path"
    );
    let (prefix, recovery) =
        ActivitySpool::reopen(snapshot, session).context("verify the pre-ACK spool chain")?;
    anyhow::ensure!(
        recovery.torn_tail_bytes == 0 && recovery.delivered_through == 0,
        "the pre-ACK spool has a torn tail or a delivery cursor"
    );
    let pending = prefix.pending(usize::MAX, usize::MAX);
    let [attached, started, agent] = pending.as_slice() else {
        anyhow::bail!(
            "expected attachment, session and root agent before ACK, got {} events",
            pending.len()
        );
    };
    anyhow::ensure!(
        attached.event.kind == "activity.channel"
            && attached.event.provenance == "observed"
            && attached.event.data["channel"] == "hook"
            && attached.event.data["state"] == "attached",
        "the first record is not the observed hook attachment"
    );
    let started = &started.event;
    let agent = &agent.event;
    anyhow::ensure!(
        started.kind == "session.declared"
            && started.data["provider_hook_event"] == "SessionStart"
            && started.data["session_source"] == "startup"
            && started.data["provider_session_id"] == provider_session
            && started.data.get("model").is_none(),
        "the recorded session declaration or its model provenance changed"
    );
    anyhow::ensure!(
        agent.kind == "agent.declared"
            && agent.data["agent_role"] == "root"
            && agent.data["provider_agent_id"] == provider_session
            && agent.data["provider_parent_agent_id"].is_null()
            && agent.data["model"].is_null(),
        "the recorded root agent, parent or model provenance changed"
    );
    for event in [started, agent] {
        anyhow::ensure!(
            event.source == "claude-adapter"
                && event.provenance == "declared"
                && event.coverage == "native",
            "{} lost its provider provenance",
            event.kind
        );
        anyhow::ensure!(
            event.session_id.as_deref() == Some("fixture-session")
                && event.agent_id.as_deref() == Some("fixture-agent")
                && event.project_id.as_deref() == Some("fixture-project")
                && event.sandbox_id.as_deref() == Some("fixture-sandbox")
                && event.parent_agent_id.is_none(),
            "{} lost its control context",
            event.kind
        );
        let activity = &event.data["activity"];
        anyhow::ensure!(
            activity["channel"] == "hook"
                && activity["record_seq"] == 1
                && activity["worker_id"] == "fixture-worker"
                && activity["attempt_id"] == "fixture-attempt",
            "{} is not bound to the hook record and worker attempt",
            event.kind
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recorded_claude_session_start_is_durable_with_control_context_before_ack()
-> anyhow::Result<()> {
    let payload = include_str!(
        "../../tests/adapters_fixtures/recorded/claude-code-2.1.329.offline.hooks.jsonl"
    )
    .lines()
    .next()
    .context("missing recorded Claude hook")?;
    let recorded: serde_json::Value = serde_json::from_str(payload)?;
    let provider_session = recorded["session_id"]
        .as_str()
        .context("recorded session ID")?;
    let transcript = recorded["transcript_path"]
        .as_str()
        .context("recorded transcript path")?;
    assert_eq!(recorded["hook_event_name"], "SessionStart");
    assert!(recorded.get("model").is_none());
    assert_ne!(provider_session, "fixture-session");
    let (_helper_dir, helper) = fixture_root();
    let (_spool_dir, spool) = fixture_root();
    let (_snapshot_dir, snapshot) = fixture_root();
    let session = uuid::Uuid::new_v4();
    let collector = claude_hook_collector(&spool, session, ActivityLimits::default());
    let mut receipts = Vec::new();
    let (outcome, child) = collect_claude_hook(
        &helper,
        &collector,
        EventV1::SessionStart,
        payload.as_bytes(),
        || Ok(()),
        |seq, ack| {
            let prefix = verify_recorded_start_prefix(
                &spool,
                &snapshot,
                session,
                provider_session,
                transcript,
            );
            receipts.push((seq, ack, prefix));
        },
    )
    .await?;
    assert_eq!(receipts.len(), 1, "expected exactly one ACK for the hook");
    let (seq, ack, prefix) = receipts.pop().unwrap();
    assert_eq!((seq, ack), (1, HookAck::Recorded));
    prefix?;
    assert_eq!(
        outcome,
        HookPumpOutcome {
            hooks: 1,
            recorded: 1,
            ..Default::default()
        }
    );
    assert_eq!(child.ack, HookAck::Recorded);
    assert_eq!(child.result.code, Some(EXIT_CONTINUE));
    assert!(child.result.stderr.is_empty() && child.result.stdout_after_start.is_empty());
    assert_eq!(child.loss_entries, 0, "the wrapper must receive the ACK");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_permission_denial_is_spooled_as_declared_before_ack() -> anyhow::Result<()> {
    let event = EventV1::PermissionDenied;
    assert!(!event.is_gate());
    assert!(!ClientV1::Codex.supports(event));
    let (_helper_dir, helper) = fixture_root();
    let (_spool_dir, spool) = fixture_root();
    let (_snapshot_dir, snapshot) = fixture_root();
    let session = uuid::Uuid::new_v4();
    let collector = claude_hook_collector(&spool, session, ActivityLimits::default());
    let name = crate::provider_activity::spool::spool_name(session);
    let copy = snapshot.path().join(&name);
    let mut receipts = Vec::new();
    let (outcome, child) = collect_claude_hook(
        &helper,
        &collector,
        event,
        br#"{
          "hook_event_name": "PermissionDenied",
          "session_id": "fixture-provider-session",
          "permission_mode": "auto",
          "transcript_path": "/fixture/provider-transcript",
          "tool_name": "Read",
          "tool_use_id": "fixture-tool",
          "tool_input": {"file_path": "/fixture/unrequested-read"},
          "reason": "fixture read denied"
        }"#,
        || Ok(()),
        |seq, ack| receipts.push((seq, ack, std::fs::copy(spool.path().join(&name), &copy))),
    )
    .await?;
    let [(seq, ack, copied)] = receipts.as_slice() else {
        anyhow::bail!("expected one acknowledgement, got {}", receipts.len());
    };
    assert_eq!((*seq, *ack), (1, HookAck::Recorded));
    assert!(copied.as_ref().is_ok_and(|bytes| *bytes > 0));
    assert_eq!(
        outcome,
        HookPumpOutcome {
            hooks: 1,
            recorded: 1,
            ..Default::default()
        }
    );
    assert_eq!(child.ack, HookAck::Recorded);
    assert_eq!(child.result.code, Some(EXIT_CONTINUE));
    assert!(child.result.stderr.is_empty() && child.result.stdout_after_start.is_empty());
    assert_eq!(child.loss_entries, 0);

    let encoded = std::fs::read_to_string(copy)?;
    assert!(!encoded.contains("/fixture/provider-transcript"));
    assert!(!encoded.contains("/fixture/unrequested-read"));
    let (prefix, recovery) = ActivitySpool::reopen(&snapshot, session)?;
    assert_eq!(
        (recovery.torn_tail_bytes, recovery.delivered_through),
        (0, 0)
    );
    let pending = prefix.pending(usize::MAX, usize::MAX);
    let [attached, denied] = pending.as_slice() else {
        anyhow::bail!("expected attachment and declared denial before ACK");
    };
    assert_eq!(attached.event.kind, "activity.channel");
    assert_eq!(attached.event.data["state"], "attached");
    let denied = &denied.event;
    assert_eq!(denied.kind, "tool.result");
    assert_eq!(denied.provenance, "declared");
    assert_eq!(denied.coverage, "native");
    assert_eq!(denied.session_id.as_deref(), Some("fixture-session"));
    assert_eq!(denied.data["provider_hook_event"], "PermissionDenied");
    assert_eq!(denied.data["provider_tool_use_id"], "fixture-tool");
    assert_eq!(denied.data["activity"]["record_seq"], 1);
    let result = denied
        .result
        .as_ref()
        .context("denial must have a result")?;
    assert_eq!(result["reported_status"], "permission_denied");
    assert_eq!(result["is_error"], true);
    assert_eq!(result["error"], "fixture read denied");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_pre_tool_use_is_refused_when_spool_backlog_is_full() -> anyhow::Result<()> {
    let (_temporary, root) = fixture_root();
    let (_spool_temporary, spool_root) = fixture_root();
    let collector = claude_hook_collector(
        &spool_root,
        uuid::Uuid::new_v4(),
        ActivityLimits {
            max_events: 1,
            max_backlog_events: 1,
            ..ActivityLimits::default()
        },
    );
    let mut entries = std::fs::read_dir(spool_root.path())?;
    let spool_path = entries.next().context("fixture spool is missing")??.path();
    anyhow::ensure!(entries.next().is_none(), "expected only the fixture spool");

    let mut before = None;
    let (outcome, child) = collect_claude_hook(
        &root,
        &collector,
        EventV1::PreToolUse,
        br#"{"hook_event_name":"PreToolUse","session_id":"fixture-session","tool_name":"Read","tool_use_id":"toolu_fixture","tool_input":{"file_path":"fixture.txt"}}"#,
        || {
            anyhow::ensure!(!collector.audit_unavailable(), "fixture spool starts available");
            anyhow::ensure!(
                collector.channel_state(ActivityChannel::Stdout, "opened", None)
                    == Admission::Recorded,
                "seed the fixture backlog with one durable record"
            );
            anyhow::ensure!(collector.audit_unavailable(), "fixture backlog must be full");
            // Retain the reserved exhaustion record before measuring the head.
            // Later hook lifecycle records cannot advance this exhausted spool.
            anyhow::ensure!(
                collector.channel_state(ActivityChannel::Stdout, "closed", None)
                    == Admission::Dropped,
                "fixture session budget must be exhausted"
            );
            before = Some(std::fs::read(&spool_path)?);
            Ok(())
        },
        |_, _| {},
    )
    .await?;

    assert_eq!(outcome.hooks, 1);
    assert_eq!(outcome.recorded, 0);
    assert_eq!(outcome.refused, 1);
    assert_eq!(outcome.unrecorded_gates, 0);
    assert_eq!(outcome.sequence_gaps, 0);
    assert_eq!(outcome.declared_losses, 0);
    assert!(!outcome.transport_error);
    assert_eq!(child.ack, HookAck::Refused);
    assert_eq!(child.result.code, Some(EXIT_BLOCK));
    assert!(child.result.stderr.as_slice() == BLOCKED_LINE);
    assert!(child.result.stdout_after_start.is_empty());
    assert!(child.result.elapsed < hook::GATE_DEADLINE);
    assert_eq!(child.loss_entries, 0);

    let summary = collector.summary()?;
    assert!(summary.audit_unavailable && summary.budget_exhausted);
    assert_eq!(summary.hook.refused, 1);
    assert_eq!(summary.hook.dropped, 0);
    assert!(std::fs::read(&spool_path)? == before.context("fixture spool head was not captured")?);
    Ok(())
}

/// Internal child of the process tests above; not a provider qualification.
#[test]
#[ignore = "internal child process of the activity hook process tests"]
fn hook_process_child() {
    let root = std::env::var_os(QA_ROOT).expect("QA root");
    let args = std::env::var(QA_ARGS).expect("QA arguments");
    let settings = HookSettings {
        root: PathBuf::from(root),
        ..HookSettings::production()
    };
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(QA_MARKER).unwrap();
    stdout.flush().unwrap();
    drop(stdout);
    let code = hook::run(
        &settings,
        &arguments(&args),
        std::io::stdin(),
        &mut std::io::stderr(),
    );
    std::process::exit(code);
}
