//! Control-lane records for the explicitly selected owned conversation profile.
//! Operation selection comes from the authenticated route. Only a reservation
//! for the active link may carry application content in its private handoff.
use super::{bounded, hash, invalid};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Launch inbox negotiation. The ordinary JSON representation remains a valid
/// response for gateways that only implement batch execution.
pub const INBOX_ACCEPT: &str = "application/json; profile=broker_execution_owned_v2; adapter=deterministic_peer_v1; revision=1, application/json";
pub const PROFILE: &str = "broker_execution_owned_v2";
pub const PEER_PROGRAM: &str = "/usr/local/bin/ai-guard-conversation-peer";

/// Keep named records on optional v2 fields without changing v1 omission.
pub(crate) fn optional_object<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(transparent, bound(deserialize = "T: Deserialize<'de>"))]
    struct Named<T>(#[serde(deserialize_with = "super::egress_decision::deserialize_object")] T);

    Ok(Option::<Named<T>>::deserialize(deserializer)?.map(|named| named.0))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationProtocolV2 {
    DeterministicPeerV1,
    CodexAppServerV2,
    ClaudeStreamJson,
    /// Permit a fixed pre-launch incompatibility response for another
    /// revision's protocol identifier. Selection validation always refuses it.
    #[serde(other)]
    Unrecognized,
}

impl ConversationProtocolV2 {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicPeerV1 => "deterministic_peer_v1",
            Self::CodexAppServerV2 => "codex_app_server_v2",
            Self::ClaudeStreamJson => "claude_stream_json",
            Self::Unrecognized => "unrecognized",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationSelectionV2 {
    pub profile: String,
    pub protocol: ConversationProtocolV2,
    pub client_revision: String,
}

impl ConversationSelectionV2 {
    /// Codecs can be tested independently. A real launch additionally needs
    /// both an implemented adapter and its exact supported client revision.
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(
            self.profile == PROFILE
                && self.protocol == ConversationProtocolV2::DeterministicPeerV1
                && self.client_revision == "1",
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationOpenV2 {
    pub operation_id: Uuid,
    pub session_id: Uuid,
    pub launch_operation_id: Uuid,
    pub attempt_id: Uuid,
    pub incarnation_id: Uuid,
    pub runtime_instance: String,
    pub expected_input_epoch: u64,
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub selection: ConversationSelectionV2,
    pub handshake_hash: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationLinkV2 {
    pub session_id: Uuid,
    pub binding_id: Uuid,
    pub input_epoch: u64,
}

impl ConversationLinkV2 {
    fn validate(&self) -> anyhow::Result<()> {
        invalid(
            !self.binding_id.is_nil()
                && !self.session_id.is_nil()
                && (1..=i64::MAX as u64).contains(&self.input_epoch),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationReserveV2 {
    pub operation_id: Uuid,
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub link: ConversationLinkV2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationObserveV2 {
    pub operation_id: Uuid,
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub link: ConversationLinkV2,
    pub message_operation_id: Uuid,
    pub intent_id: Uuid,
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub observation: ConversationObservationV2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConversationObservationV2 {
    FrameWritten {
        rpc_id: u64,
        frame_hash: String,
    },
    Acknowledged {
        rpc_id: u64,
        turn_id: String,
    },
    TurnResult {
        turn_id: String,
        result: ConversationTurnResultV2,
    },
    #[serde(deserialize_with = "empty_observation")]
    DeliveryUncertain,
}

// Serde's internally tagged unit variants normally ignore remaining fields.
// The uncertain observation admits only its tag, just like the closed records
// for frame completion, acknowledgement and result.
fn empty_observation<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}

    Empty::deserialize(deserializer).map(|_| ())
}

impl ConversationObservationV2 {
    fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::FrameWritten { rpc_id, frame_hash } => {
                invalid(*rpc_id > 0)?;
                hash(frame_hash)
            }
            Self::Acknowledged { rpc_id, turn_id } => {
                invalid(*rpc_id > 0)?;
                validate_turn(turn_id)
            }
            Self::TurnResult { turn_id, .. } => validate_turn(turn_id),
            Self::DeliveryUncertain => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationTurnResultV2 {
    Completed,
    Interrupted,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationCloseReasonV2 {
    Stop,
    Expired,
    RightsWithdrawn,
    BrokerRotated,
    AttemptEnded,
    ChannelLost,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationStateV2 {
    pub operation_id: Uuid,
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub link: ConversationLinkV2,
    pub close: Option<ConversationCloseReasonV2>,
}

/// Each member parses only its own body; the aggregate is internal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OwnedConversationRequestV2 {
    Open(ConversationOpenV2),
    Reserve(ConversationReserveV2),
    Observe(ConversationObserveV2),
    State(ConversationStateV2),
}

impl OwnedConversationRequestV2 {
    pub fn operation_id(&self) -> Uuid {
        match self {
            Self::Open(x) => x.operation_id,
            Self::Reserve(x) => x.operation_id,
            Self::Observe(x) => x.operation_id,
            Self::State(x) => x.operation_id,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(!self.operation_id().is_nil())?;
        match self {
            Self::Open(x) => {
                invalid(
                    [
                        x.session_id,
                        x.launch_operation_id,
                        x.attempt_id,
                        x.incarnation_id,
                    ]
                    .into_iter()
                    .all(|id| !id.is_nil())
                        && x.expected_input_epoch < i64::MAX as u64,
                )?;
                hash(&x.runtime_instance)?;
                hash(&x.handshake_hash)?;
                x.selection.validate()
            }
            Self::State(x) if x.close.is_none() && x.link.input_epoch == 0 => {
                // A broker recovering a lost OPEN reply knows that operation
                // ID (the binding ID), but has no locally recorded epoch.
                invalid(!x.link.session_id.is_nil() && !x.link.binding_id.is_nil())
            }
            Self::State(x) => x.link.validate(),
            Self::Reserve(x) => x.link.validate(),
            Self::Observe(x) => {
                x.link.validate()?;
                invalid(!x.message_operation_id.is_nil() && !x.intent_id.is_nil())?;
                x.observation.validate()
            }
        }
    }
}

fn validate_turn(id: &str) -> anyhow::Result<()> {
    // The enabled peer emits a canonical UUID. Free protocol output and
    // prose must never enter a durable correlation identifier.
    invalid(Uuid::parse_str(id).is_ok_and(|value| !value.is_nil() && value.to_string() == id))
}

/// Last durable observation on this epoch. Its subject is independent of
/// the next message waiting for a reservation on this same link.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationObservedV2 {
    pub operation_id: Uuid,
    pub message_operation_id: Uuid,
    pub intent_id: Uuid,
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub observation: ConversationObservationV2,
    pub audit_seq: i64,
    pub audit_hash: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationReceiptV2 {
    pub operation_id: Uuid,
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub link: ConversationLinkV2,
    pub expires_at: String,
    pub closed: Option<ConversationCloseReasonV2>,
    pub message_operation_id: Option<Uuid>,
    pub intent_id: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_object"
    )]
    pub last_observation: Option<ConversationObservedV2>,
    pub audit_seq: i64,
    pub audit_hash: String,
}

/// Intentionally no Debug implementation: this response may carry the
/// instruction only on its authenticated private reservation transport.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedConversationReplyV2 {
    #[serde(deserialize_with = "super::egress_decision::deserialize_object")]
    pub receipt: ConversationReceiptV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

impl OwnedConversationReplyV2 {
    /// A lost or mismatched response gives the broker no emission authority.
    /// A read may return the receipt of the link's last durable operation.
    pub fn validate_for(&self, request: &OwnedConversationRequestV2) -> anyhow::Result<()> {
        let receipt = &self.receipt;
        receipt.link.validate()?;
        hash(&receipt.audit_hash)?;
        bounded(&receipt.expires_at, 40)?;
        chrono::DateTime::parse_from_rfc3339(&receipt.expires_at)?;
        let reading =
            matches!(request, OwnedConversationRequestV2::State(state) if state.close.is_none());
        invalid(
            !receipt.operation_id.is_nil()
                && receipt.audit_seq > 0
                && (receipt.message_operation_id.is_some() == receipt.intent_id.is_some()
                    || (reading
                        && receipt.message_operation_id.is_some()
                        && receipt.intent_id.is_none()))
                && receipt.message_operation_id.is_none_or(|id| !id.is_nil())
                && receipt.intent_id.is_none_or(|id| !id.is_nil()),
        )?;
        if !reading {
            invalid(receipt.operation_id == request.operation_id())?;
        }
        if let Some(last) = &receipt.last_observation {
            invalid(
                reading
                    && !last.operation_id.is_nil()
                    && !last.message_operation_id.is_nil()
                    && !last.intent_id.is_nil()
                    && (1..=receipt.audit_seq).contains(&last.audit_seq),
            )?;
            hash(&last.audit_hash)?;
            last.observation.validate()?;
        }
        if let Some(content) = &self.content {
            invalid(
                matches!(request, OwnedConversationRequestV2::Reserve(_))
                    && receipt.closed.is_none()
                    && receipt.intent_id.is_some(),
            )?;
            super::session_control::validate_message_content(content)?;
        }
        match request {
            OwnedConversationRequestV2::Open(x) => invalid(
                x.session_id == receipt.link.session_id
                    && receipt.link.binding_id == x.operation_id
                    // Zero also identifies an authenticated new attempt with
                    // no local epoch. Only the Store can advance its closed predecessor.
                    && (x.expected_input_epoch == 0
                        || x.expected_input_epoch.checked_add(1) == Some(receipt.link.input_epoch))
                    && receipt.closed.is_none()
                    && receipt.intent_id.is_none(),
            ),
            OwnedConversationRequestV2::Reserve(x) => invalid(x.link == receipt.link),
            OwnedConversationRequestV2::Observe(x) => invalid(
                x.link == receipt.link
                    && receipt.message_operation_id == Some(x.message_operation_id)
                    && receipt.intent_id == Some(x.intent_id),
            ),
            OwnedConversationRequestV2::State(x) => invalid(
                x.link.session_id == receipt.link.session_id
                    && x.link.binding_id == receipt.link.binding_id
                    && (x.link.input_epoch == receipt.link.input_epoch
                        || (x.close.is_none() && x.link.input_epoch == 0))
                    && x.close.is_none_or(|reason| receipt.closed == Some(reason)),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn link() -> ConversationLinkV2 {
        ConversationLinkV2 {
            session_id: Uuid::new_v4(),
            binding_id: Uuid::new_v4(),
            input_epoch: 2,
        }
    }

    fn reply(operation_id: Uuid, link: ConversationLinkV2) -> OwnedConversationReplyV2 {
        OwnedConversationReplyV2 {
            receipt: ConversationReceiptV2 {
                operation_id,
                link,
                expires_at: "2030-01-01T00:00:00Z".into(),
                closed: None,
                last_observation: None,
                message_operation_id: None,
                intent_id: None,
                audit_seq: 42,
                audit_hash: "b".repeat(64),
            },
            content: None,
        }
    }

    #[test]
    fn only_a_correlated_private_reservation_can_return_message_content() {
        let link = link();
        let id = Uuid::new_v4();
        let reserve = OwnedConversationRequestV2::Reserve(ConversationReserveV2 {
            operation_id: id,
            link: link.clone(),
        });
        let state = OwnedConversationRequestV2::State(ConversationStateV2 {
            operation_id: Uuid::new_v4(),
            link: link.clone(),
            close: None,
        });
        let mut response = reply(id, link);
        response.receipt.message_operation_id = Some(Uuid::new_v4());
        assert!(
            response.validate_for(&state).is_ok(),
            "an advisory head has no intent or content"
        );
        assert!(response.validate_for(&reserve).is_err());
        response.receipt.intent_id = Some(Uuid::new_v4());
        response.content = Some("instruction privée en UTF-8".into());
        response.validate_for(&reserve).unwrap();
        assert!(
            !serde_json::to_string(&response.receipt)
                .unwrap()
                .contains("instruction")
        );
        assert!(response.validate_for(&state).is_err());
        response.receipt.closed = Some(ConversationCloseReasonV2::Stop);
        assert!(response.validate_for(&reserve).is_err());
        response.receipt.closed = None;
        response.receipt.link.input_epoch += 1;
        assert!(response.validate_for(&reserve).is_err());
        response.receipt.link.input_epoch -= 1;
        response.receipt.operation_id = Uuid::new_v4();
        assert!(response.validate_for(&reserve).is_err());
    }

    #[test]
    fn a_new_incarnation_cannot_substitute_a_binding_in_an_opening_reply() {
        let link = link();
        let id = link.binding_id;
        let mut input = ConversationOpenV2 {
            operation_id: id,
            session_id: link.session_id,
            launch_operation_id: Uuid::new_v4(),
            attempt_id: Uuid::new_v4(),
            incarnation_id: Uuid::new_v4(),
            runtime_instance: "a".repeat(64),
            expected_input_epoch: 0,
            selection: ConversationSelectionV2 {
                profile: PROFILE.to_owned(),
                protocol: ConversationProtocolV2::DeterministicPeerV1,
                client_revision: "1".into(),
            },
            handshake_hash: "a".repeat(64),
        };
        let response = reply(id, link);
        response
            .validate_for(&OwnedConversationRequestV2::Open(input.clone()))
            .unwrap();
        input.expected_input_epoch = 2;
        assert!(
            response
                .validate_for(&OwnedConversationRequestV2::Open(input.clone()))
                .is_err()
        );
        input.expected_input_epoch = 1;
        response
            .validate_for(&OwnedConversationRequestV2::Open(input.clone()))
            .unwrap();
        input.session_id = Uuid::new_v4();
        assert!(
            response
                .validate_for(&OwnedConversationRequestV2::Open(input))
                .is_err()
        );
    }

    #[test]
    fn observations_have_named_bounded_fields_and_no_result_body() {
        let link = link();
        let base = json!({
            "link":link, "operation_id":Uuid::new_v4(), "message_operation_id":Uuid::new_v4(),
            "intent_id":Uuid::new_v4(), "observation":{"kind":"turn_result","turn_id":Uuid::new_v4(),"result":"completed"}
        });
        let parse = |value| serde_json::from_value::<ConversationObserveV2>(value);
        let valid = parse(base.clone()).unwrap();
        OwnedConversationRequestV2::Observe(valid)
            .validate()
            .unwrap();
        let mut extra = base.clone();
        extra["observation"]["text"] = json!("body");
        assert!(parse(extra).is_err());
        let mut positional = base.clone();
        positional["link"] = json!([link.session_id, link.binding_id, link.input_epoch]);
        assert!(parse(positional).is_err());
        let mut uncertain = base.clone();
        uncertain["observation"] = json!({"kind":"delivery_uncertain"});
        assert!(parse(uncertain.clone()).is_ok());
        uncertain["observation"]["text"] = json!("body");
        assert!(parse(uncertain).is_err());
        let mut positional = base.clone();
        positional["observation"] = json!(["delivery_uncertain"]);
        assert!(parse(positional).is_err());
        let mut divergent = base;
        divergent["observation"]["turn_id"] = json!("x".repeat(129));
        assert!(
            OwnedConversationRequestV2::Observe(parse(divergent).unwrap())
                .validate()
                .is_err()
        );
    }

    #[test]
    fn preparation_requires_a_named_conversation_selection() {
        use crate::control::session_control::SessionLaunchPrepareRequestV1;
        let mut input = json!({
            "version":1,"operation_id":Uuid::new_v4(),"launch_target_id":Uuid::new_v4(),
            "expected_target_revision":1,"expires_at":"2030-01-01T00:00:00Z",
            "conversation":{"profile":PROFILE,"protocol":"deterministic_peer_v1","client_revision":"1"}
        });
        serde_json::from_value::<SessionLaunchPrepareRequestV1>(input.clone())
            .unwrap()
            .validate()
            .unwrap();
        input["conversation"] = json!([PROFILE, "deterministic_peer_v1", "1"]);
        assert!(serde_json::from_value::<SessionLaunchPrepareRequestV1>(input).is_err());
    }
}
