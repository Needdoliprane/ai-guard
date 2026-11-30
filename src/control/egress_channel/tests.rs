use super::*;
use crate::control::egress_flow::{
    FEATURE_CONTRACT, NumericEndpointV1, PolicyHeadV1, ResolverTransportV1,
};
fn id(n: u128) -> IdV1 {
    IdV1::new(uuid::Uuid::from_u128(n)).unwrap()
}
fn digest() -> DigestV1 {
    DigestV1::of(b"channel fixture")
}
fn context() -> EgressBootstrapContextV1 {
    EgressBootstrapContextV1 {
        version: 1,
        source: SourceFactsV1 {
            source_id: id(1),
            selected_storage_profile_id: "owned_control16_v1".into(),
            feature_contract_version: FEATURE_CONTRACT.into(),
            tenant_id: "tenant-a".into(),
            control_namespace_uuid: id(2),
            configuration_digest: digest(),
        },
        broker: BrokerFactsV1 {
            broker_id: id(3),
            incarnation_id: id(4),
            credential_id: id(5),
            credential_binding_revision: 1,
            grant_revision: 1,
            authority_id: "test-authority".into(),
            authority_binding_digest: digest(),
        },
        session_id: id(6),
        worker_id: id(7),
        attempt_id: id(8),
        execution_generation: 1,
        arm_id: id(9),
        intent_hash: digest(),
        runtime_handle_digest: digest(),
        policy: PolicyPairV1 {
            tenant: PolicyHeadV1 {
                revision: 1,
                epoch: 1,
                digest: digest(),
            },
            session: PolicyHeadV1 {
                revision: 1,
                epoch: 1,
                digest: digest(),
            },
        },
        resolver: ResolverProfileV1 {
            resolver_id: id(10),
            revision: 1,
            configuration_digest: digest(),
            numeric_endpoint: NumericEndpointV1::parse("192.0.2.1:53").unwrap(),
            transport: ResolverTransportV1::DnsTcp,
        },
    }
}
fn claim() -> ChannelClaimRequestV1 {
    ChannelClaimRequestV1 {
        version: 1,
        operation_id: id(11),
        exchange_id: id(12),
        expected_transport_epoch: 0,
        context: context(),
    }
}

#[test]
fn channel_claim_is_closed_and_exchange_is_not_business_identity() {
    let one = claim();
    let mut two = one.clone();
    two.exchange_id = id(13);
    assert_eq!(one.input_hash().unwrap(), two.input_hash().unwrap());
    assert_ne!(
        one.canonical_bytes().unwrap(),
        two.canonical_bytes().unwrap()
    );
    assert_eq!(
        ChannelClaimRequestV1::from_canonical_bytes(&one.canonical_bytes().unwrap()).unwrap(),
        one
    );
    let mut value = serde_json::to_value(one).unwrap();
    value["context"]["ready"] = true.into();
    assert!(ChannelClaimRequestV1::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn stage1_binding_is_fully_committed_to_exact_stage0_and_epoch() {
    let request = claim();
    let binding = request.binding().unwrap();
    assert_eq!(binding.binding_id, request.operation_id);
    assert_eq!(binding.channel_claim_digest, request.input_hash().unwrap());
    assert_eq!(binding.transport_epoch, 1);
    assert_eq!(binding.worker_id, request.context.worker_id);
    assert_eq!(
        binding.runtime_handle_digest,
        request.context.runtime_handle_digest
    );
    let mut other = request.clone();
    other.expected_transport_epoch = 1;
    assert_ne!(
        other.binding().unwrap().channel_claim_digest,
        binding.channel_claim_digest
    );
    assert_eq!(other.binding().unwrap().transport_epoch, 2);

    let mut wrong_attempt = binding;
    wrong_attempt.attempt_id = id(50);
    assert!(request.context.attached_context(&wrong_attempt).is_err());
}

#[test]
fn attached_requires_exact_helper_and_negotiated_capability() {
    let valid = ChannelObservationV1::Attached {
        helper_version: 1,
        capability: EgressCapabilityV1::default(),
        negotiation_digest: digest(),
    };
    valid.validate().unwrap();
    let mut value = serde_json::to_value(valid).unwrap();
    value["helper_version"] = 2.into();
    assert!(
        serde_json::from_value::<ChannelObservationV1>(value)
            .unwrap()
            .validate()
            .is_err()
    );
    let mut unknown = serde_json::to_value(ChannelObservationV1::Unknown {}).unwrap();
    unknown["quiescent"] = true.into();
    assert!(serde_json::from_value::<ChannelObservationV1>(unknown).is_err());
}

#[test]
fn two_tickets_keep_close_separate_from_unknown() {
    assert_eq!(CHANNEL_FUTURE_SLOTS, 2);
    assert_eq!(CHANNEL_RESERVED_BYTES, 32_768);
    assert_eq!(ChannelSlotV1::Observation.number(), 1);
    assert_eq!(ChannelSlotV1::Close.number(), 2);
    assert_ne!(ChannelStateV1::Unknown, ChannelStateV1::ClosedUnknown);
}
