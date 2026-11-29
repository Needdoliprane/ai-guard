use super::*;
use serde_json::json;

const WORKER: &str = "00000000-0000-4000-8000-000000000008";
const ATTEMPT: &str = "00000000-0000-4000-8000-000000000009";
const SESSION: &str = "00000000-0000-4000-8000-00000000000a";

fn stamp() -> Value {
    json!({
        "version":1,"channel":"stdout","record_seq":1,"client":"claude-code",
        "interactive":false,"client_version_label":null,
        "worker_id":WORKER,"attempt_id":ATTEMPT,"received_at":"2026-11-29T12:00:00.000Z"
    })
}

fn provider(kind: &str) -> Event {
    let mut event = Event::new(kind);
    event.source = "claude-adapter".into();
    event.provenance = "declared".into();
    event.coverage = "native".into();
    event.session_id = Some(SESSION.into());
    event.data = json!({"text":"declared","activity":stamp()});
    event
}

fn collector(kind: &str, data: Value) -> Event {
    let mut event = Event::new(kind);
    event.source = "runner".into();
    event.provenance = "observed".into();
    event.coverage = "observed".into();
    event.session_id = Some(SESSION.into());
    event.data = data;
    event.data["activity"] = stamp();
    event
}

fn batch(events: Vec<Event>) -> OwnedProviderActivityRequestV1 {
    OwnedProviderActivityRequestV1 {
        version: 1,
        attempt_id: ATTEMPT.into(),
        events: events
            .into_iter()
            .enumerate()
            .map(|(index, event)| OwnedProviderActivityEventV1 {
                seq: index as u64 + 1,
                event,
            })
            .collect(),
    }
}

fn valid(event: Event) -> bool {
    batch(vec![event]).validate(WORKER).is_ok()
}

fn refused(event: Event) -> Option<ActivityRefusalV1> {
    batch(vec![event]).validate(WORKER).err()
}

#[test]
fn declared_adapter_records_and_closed_collector_facts_are_the_only_admitted_shapes() {
    assert!(valid(provider("message.declared")));
    let mut result = provider("tool.result");
    result.result = Some(json!({"exit_code":0}));
    assert!(valid(result));
    let mut codex = provider("tool.requested");
    codex.source = "codex-adapter".into();
    assert!(valid(codex));
    assert!(valid(collector(
        "activity.channel",
        json!({"channel":"stdout","state":"opened","reason":null})
    )));
    let mut declared_loss = collector(
        "activity.loss",
        json!({"channel":"hook","count":1,"reason":"x","reporter":"worker_activity_helper"}),
    );
    declared_loss.provenance = "declared".into();
    assert!(valid(declared_loss));
    let mut partial = collector(
        "activity.coverage",
        json!({"version":1,"complete":false,"reason":"activity_finalization_unconfirmed"}),
    );
    partial.coverage = "partial".into();
    assert!(valid(partial));

    // A provider record never becomes an observation or an inference, keeps
    // its native coverage and its adapter source.
    let edits: [fn(&mut Event); 6] = [
        |event: &mut Event| event.provenance = "observed".into(),
        |event: &mut Event| event.provenance = "inferred".into(),
        |event: &mut Event| event.coverage = "observed".into(),
        |event: &mut Event| event.source = "runner".into(),
        |event: &mut Event| event.source = "generic-adapter".into(),
        |event: &mut Event| event.source = "claude-code-adapter".into(),
    ];
    for edit in edits {
        let mut event = provider("message.declared");
        edit(&mut event);
        assert_eq!(refused(event), Some(ActivityRefusalV1::Shape));
    }
    // Closed collector shapes: no other key, no provider source, no command,
    // result or decision, no other kind or namespace.
    assert_eq!(
        refused(collector(
            "activity.channel",
            json!({"channel":"stdout","state":"opened","engine":"docker"})
        )),
        Some(ActivityRefusalV1::Shape)
    );
    let mut sourced = collector("activity.channel", json!({"channel":"stdout"}));
    sourced.source = "claude-adapter".into();
    assert_eq!(refused(sourced), Some(ActivityRefusalV1::Shape));
    let mut declared_channel = collector("activity.channel", json!({"channel":"stdout"}));
    declared_channel.provenance = "declared".into();
    assert_eq!(refused(declared_channel), Some(ActivityRefusalV1::Shape));
    for kind in [
        "security.decision",
        "control.worker.transition",
        "command.started",
        "runtime.submitted",
        "activity.unknown",
    ] {
        assert_eq!(
            refused(collector(kind, json!({}))),
            Some(ActivityRefusalV1::Shape)
        );
    }
    let mut with_result = provider("message.declared");
    with_result.result = Some(json!({"exit_code":0}));
    assert_eq!(refused(with_result), Some(ActivityRefusalV1::Shape));
    let mut with_command = provider("tool.requested");
    with_command.command = Some(crate::model::CommandSpec {
        argv: vec!["/bin/true".into()],
        cwd: "/workspace".into(),
    });
    assert_eq!(refused(with_command), Some(ActivityRefusalV1::Reserved));
    let mut with_decision = provider("tool.requested");
    with_decision.decision = Some(crate::model::Decision::new(
        crate::model::Outcome::Allow,
        "fixture",
        "fixture",
    ));
    assert_eq!(refused(with_decision), Some(ActivityRefusalV1::Reserved));
    let mut parent = provider("agent.declared");
    parent.parent_agent_id = Some("parent".into());
    assert_eq!(refused(parent), Some(ActivityRefusalV1::Reserved));
    let mut delivery = provider("message.declared");
    delivery.data[DELIVERY_KEY] = json!({"broker_id":WORKER});
    assert_eq!(refused(delivery), Some(ActivityRefusalV1::Reserved));
}

#[test]
fn the_stamp_positions_and_identities_bind_the_named_attempt() {
    let mut other_attempt = provider("message.declared");
    other_attempt.data["activity"]["attempt_id"] = json!("00000000-0000-4000-8000-00000000000b");
    assert_eq!(refused(other_attempt), Some(ActivityRefusalV1::Stamp));
    let mut extra = provider("message.declared");
    extra.data["activity"]["broker_id"] = json!(WORKER);
    assert_eq!(refused(extra), Some(ActivityRefusalV1::Stamp));
    let mut unstamped = provider("message.declared");
    unstamped.data = json!({"text":"declared"});
    assert_eq!(refused(unstamped), Some(ActivityRefusalV1::Stamp));
    let mut sessionless = provider("message.declared");
    sessionless.session_id = None;
    assert_eq!(refused(sessionless), Some(ActivityRefusalV1::Reserved));
    assert_eq!(
        batch(vec![provider("message.declared")]).validate("not-a-worker"),
        Err(ActivityRefusalV1::Batch)
    );

    let mut repeated = batch(vec![
        provider("message.declared"),
        provider("tool.requested"),
    ]);
    repeated.events[1].seq = 1;
    assert_eq!(repeated.validate(WORKER), Err(ActivityRefusalV1::Positions));
    let mut duplicate = batch(vec![provider("message.declared")]);
    duplicate.events.push(OwnedProviderActivityEventV1 {
        seq: 2,
        event: duplicate.events[0].event.clone(),
    });
    assert_eq!(
        duplicate.validate(WORKER),
        Err(ActivityRefusalV1::Positions)
    );
    assert_eq!(
        batch(vec![]).validate(WORKER),
        Err(ActivityRefusalV1::Batch)
    );
    let full = batch((0..65).map(|_| provider("message.declared")).collect());
    assert_eq!(full.validate(WORKER), Err(ActivityRefusalV1::Batch));
}

#[test]
fn only_a_complete_ordered_result_for_the_same_attempt_acknowledges_a_batch() {
    let request = batch(vec![
        provider("message.declared"),
        provider("tool.requested"),
    ]);
    let rows: Vec<_> = request
        .events
        .iter()
        .enumerate()
        .map(|(index, entry)| OwnedProviderActivityStoredV1 {
            seq: entry.seq,
            id: entry.event.id.clone(),
            audit_seq: index as i64 + 10,
        })
        .collect();
    let result = OwnedProviderActivityResultV1 {
        version: 1,
        worker_id: WORKER.into(),
        attempt_id: ATTEMPT.into(),
        session_id: SESSION.into(),
        broker_id: "00000000-0000-4000-8000-00000000000c".into(),
        stored: rows,
    };
    assert!(result.acknowledges(WORKER, &request));

    let mut reordered = result.clone();
    reordered.stored.reverse();
    let mut missing = result.clone();
    missing.stored.pop();
    let mut renamed = result.clone();
    renamed.stored[0].id = uuid::Uuid::new_v4().to_string();
    let mut moved = result.clone();
    moved.stored[1].seq = 7;
    let mut attempt = result.clone();
    attempt.attempt_id = "00000000-0000-4000-8000-00000000000d".into();
    let mut session = result.clone();
    session.session_id = "00000000-0000-4000-8000-00000000000e".into();
    let mut unstored = result.clone();
    unstored.stored[0].audit_seq = 0;
    for refused in [
        reordered, missing, renamed, moved, attempt, session, unstored,
    ] {
        assert!(!refused.acknowledges(WORKER, &request));
    }
    assert!(!result.acknowledges("00000000-0000-4000-8000-00000000000f", &request));
}
