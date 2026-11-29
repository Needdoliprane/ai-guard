use super::*;

fn id(n: u128) -> IdV1 {
    IdV1::new(uuid::Uuid::from_u128(n)).unwrap()
}
fn digest(n: u8) -> DigestV1 {
    DigestV1::of(&[n])
}
fn flow() -> FlowRefV1 {
    FlowRefV1 {
        flow_operation_id: id(1),
        flow_id: 1,
    }
}
fn event(n: u64) -> EventRefV1 {
    EventRefV1 {
        event_id: id(u128::from(n)),
        seq: n,
        hash: digest(n as u8),
    }
}
fn request() -> PhaseRequestV1 {
    PhaseRequestV1 {
        version: 1,
        flow: flow(),
        phase_operation_id: id(2),
        expected_phase_revision: 0,
        context_digest: digest(1),
        exchange_id: id(3),
        input: PhaseInputV1::Admit {
            authority: AuthorityV1::new("example.org", 443).unwrap(),
            requested_duration_ms: 2_000,
        },
    }
}

#[test]
fn request_shape_is_closed_including_nested_variants() {
    let mut value = serde_json::to_value(request()).unwrap();
    value["input"]["quiescent"] = true.into();
    assert!(PhaseRequestV1::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
    let bytes = request().canonical_bytes().unwrap();
    assert_eq!(
        PhaseRequestV1::from_canonical_bytes(&bytes).unwrap(),
        request()
    );
    let duplicate = String::from_utf8(bytes).unwrap().replacen(
        "\"version\":1",
        "\"version\":1,\"version\":1",
        1,
    );
    assert!(PhaseRequestV1::from_json(duplicate.as_bytes()).is_err());
}

#[test]
fn exchange_is_correlation_not_business_identity() {
    let one = request();
    let mut two = one.clone();
    two.exchange_id = id(4);
    assert_ne!(
        one.canonical_bytes().unwrap(),
        two.canonical_bytes().unwrap()
    );
    let input_hash = one.input_hash().unwrap();
    assert_eq!(
        input_hash.as_str(),
        "62926f823abacc6543c2545679226a1769207a1bdaa333a4ffa8b34c2966dd18"
    );
    assert_eq!(input_hash, two.input_hash().unwrap());
    two.expected_phase_revision = 1;
    assert_ne!(one.input_hash().unwrap(), two.input_hash().unwrap());
}

#[test]
fn unavailable_native_clock_reason_roundtrips_without_transport_reclassification() {
    let bytes = br#"{"outcome":"unknown","reason":"clock_unavailable"}"#;
    let outcome: ResolutionOutcomeV1 = serde_json::from_slice(bytes).unwrap();
    outcome.validate().unwrap();
    assert_eq!(
        outcome,
        ResolutionOutcomeV1::Unknown {
            reason: ResolutionFailureV1::ClockUnavailable
        }
    );
    assert_eq!(serde_json::to_vec(&outcome).unwrap(), bytes);
    let mut observed = request();
    observed.expected_phase_revision = 1;
    observed.input = PhaseInputV1::ResolutionResult {
        admission: event(9),
        result: outcome,
    };
    assert_eq!(
        PhaseRequestV1::from_canonical_bytes(&observed.canonical_bytes().unwrap()).unwrap(),
        observed
    );
    let original_hash = observed.input_hash().unwrap();
    for reason in [
        ResolutionFailureV1::Timeout,
        ResolutionFailureV1::TransportUnresolved,
    ] {
        observed.input = PhaseInputV1::ResolutionResult {
            admission: event(9),
            result: ResolutionOutcomeV1::Unknown { reason },
        };
        assert_ne!(observed.input_hash().unwrap(), original_hash);
    }
}

#[test]
fn ids_times_and_numeric_endpoints_are_canonical() {
    assert!(IdV1::parse("00000000-0000-0000-0000-000000000000").is_err());
    assert!(IdV1::parse("00000000-0000-0000-0000-00000000000A").is_err());
    assert!(UtcTimeV1::parse("2026-11-14T00:00:00+00:00").is_err());
    assert!(UtcTimeV1::parse("2026-11-14T00:00:00.000Z").is_ok());
    assert!(UtcTimeV1::new(chrono::DateTime::from_timestamp(-1, 0).unwrap()).is_err());
    let at = UtcTimeV1::new(chrono::DateTime::from_timestamp(0, 0).unwrap()).unwrap();
    assert_eq!(UtcTimeV1::parse(at.as_str()).unwrap(), at);
    assert!(NumericEndpointV1::parse("[fe80::1%3]:53").is_err());
    assert!(NumericEndpointV1::parse("127.0.0.1:0").is_err());
    assert!(DecimalNsV1::parse("01").is_err());
    assert!(DecimalNsV1::parse("340282366920938463463374607431768211456").is_err());
}

#[test]
fn five_reserved_slots_always_keep_close_separate() {
    assert_eq!(FUTURE_EVENT_SLOTS, 5);
    assert_eq!(FUTURE_RESERVED_BYTES, 81_920);
    assert_eq!(FlowSlotV1::Close.number(), 5);
    let unknown = PhaseInputV1::ConnectionObservation {
        claim: event(8),
        result: ConnectionOutcomeV1::Unknown,
    };
    assert_eq!(unknown.slot(), Some(FlowSlotV1::ConnectionObservation));
    assert_ne!(unknown.slot(), Some(FlowSlotV1::Close));
}

#[test]
fn complete_candidate_commitment_rejects_partial_or_reordered_sets() {
    let ips = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
    assert!(candidate_set_digest(&ips).is_ok());
    assert!(candidate_set_digest(&[ips[1].clone(), ips[0].clone()]).is_err());
    assert!(candidate_set_digest(&[ips[0].clone(), ips[0].clone()]).is_err());
    assert!(candidate_set_digest(&["127.0.0.1".into(), ips[1].clone()]).is_err());
    assert_ne!(
        candidate_set_digest(&ips).unwrap(),
        candidate_set_digest(&ips[..1]).unwrap()
    );
}
