//! Exact worker-scoped targets of the v2 conversation extension. The v1
//! operation dictionary and classifier stay closed to their original members.
use super::{
    GATEWAY_PREFIX, OWNED_EXECUTION_PROFILE_V1, OwnedExecutionTargetV1, ROUTER_PREFIX, canonical,
};
use crate::control::owned_conversation::{self, OwnedConversationRequestV2};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConversationMember {
    Open,
    Reserve,
    Observe,
    State,
}

impl ConversationMember {
    pub(crate) const ALL: [Self; 4] = [Self::Open, Self::Reserve, Self::Observe, Self::State];

    pub(crate) const fn for_request(request: &OwnedConversationRequestV2) -> Self {
        match request {
            OwnedConversationRequestV2::Open(_) => Self::Open,
            OwnedConversationRequestV2::Reserve(_) => Self::Reserve,
            OwnedConversationRequestV2::Observe(_) => Self::Observe,
            OwnedConversationRequestV2::State(_) => Self::State,
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Open => "conversation-open",
            Self::Reserve => "conversation-reserve",
            Self::Observe => "conversation-observe",
            Self::State => "conversation-state",
        }
    }

    pub(crate) fn router_path(self) -> String {
        format!("{ROUTER_PREFIX}workers/{{id}}/{}", self.suffix())
    }

    pub(crate) const fn request_limit(self) -> usize {
        match self {
            Self::Open | Self::Observe => 4 * 1024,
            Self::State | Self::Reserve => 1024,
        }
    }
}

/// Authenticated route work retains the same target from classification
/// through publication. No caller-supplied tenant enters this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecutionTarget {
    V1(OwnedExecutionTargetV1),
    Conversation {
        member: ConversationMember,
        worker: Uuid,
    },
}

impl ExecutionTarget {
    pub(crate) fn classify(method: &str, path: &str) -> Option<Self> {
        if let Some(target) = OwnedExecutionTargetV1::classify(method, path) {
            return Some(Self::V1(target));
        }
        let (worker, suffix) = path
            .strip_prefix(GATEWAY_PREFIX)?
            .strip_prefix("workers/")?
            .split_once('/')?;
        let worker = canonical(worker)?;
        let member = ConversationMember::ALL
            .into_iter()
            .find(|member| member.suffix() == suffix)?;
        (method == "POST").then_some(Self::Conversation { member, worker })
    }

    pub(crate) fn method(self) -> &'static str {
        match self {
            Self::V1(target) => target.operation().method(),
            Self::Conversation { .. } => "POST",
        }
    }
    pub(crate) fn path(self) -> String {
        match self {
            Self::V1(target) => target.path(),
            Self::Conversation { member, worker } => {
                format!("{GATEWAY_PREFIX}workers/{worker}/{}", member.suffix())
            }
        }
    }
    pub(crate) fn gateway_template(self) -> String {
        match self {
            Self::V1(target) => target.operation().gateway_template(),
            Self::Conversation { member, .. } => {
                format!("{GATEWAY_PREFIX}workers/{{id}}/{}", member.suffix())
            }
        }
    }
    pub(crate) fn request_limit(self) -> usize {
        match self {
            Self::V1(target) => target.operation().request_limit(),
            Self::Conversation { member, .. } => member.request_limit(),
        }
    }
    pub(crate) fn response_limit(self) -> usize {
        match self {
            Self::V1(target) => target.operation().response_limit(),
            Self::Conversation { .. } => 64 * 1024,
        }
    }
    pub(crate) fn mutating(self) -> bool {
        match self {
            Self::V1(target) => target.operation().mutating(),
            Self::Conversation { .. } => true,
        }
    }
    pub(crate) fn profile(self) -> &'static str {
        match self {
            Self::V1(_) => OWNED_EXECUTION_PROFILE_V1,
            Self::Conversation { .. } => owned_conversation::PROFILE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_transport::{ControlRouteIdentity, control_route};
    use axum::http::Method;

    #[test]
    fn v2_refusals_are_not_accepted_under_a_different_profile_or_status() {
        use super::super::{
            OwnedExecutionErrorCodeV1 as Code, OwnedExecutionRemoteFailureV1 as Failure,
            classify_execution_failure, classify_execution_failure_for,
        };
        let body = Code::OperationConflict.body_for(owned_conversation::PROFILE);
        assert_eq!(
            classify_execution_failure_for(409, &body, owned_conversation::PROFILE),
            Failure::Execution(Code::OperationConflict)
        );
        assert_eq!(
            classify_execution_failure(409, &body),
            Failure::Unrecognized
        );
        assert_eq!(
            classify_execution_failure_for(403, &body, owned_conversation::PROFILE),
            Failure::Unrecognized
        );
        assert_eq!(
            classify_execution_failure_for(
                409,
                &Code::OperationConflict.body(),
                owned_conversation::PROFILE
            ),
            Failure::Unrecognized
        );
    }

    #[test]
    fn v2_members_require_control_and_a_canonical_worker_and_are_absent_from_v1() {
        let worker = Uuid::new_v4();
        for member in ConversationMember::ALL {
            let target = ExecutionTarget::Conversation { member, worker };
            let path = target.path();
            assert_eq!(ExecutionTarget::classify("POST", &path), Some(target));
            assert_eq!(
                control_route(&Method::POST, &path),
                Some(ControlRouteIdentity::BrokerExecution)
            );
            assert_eq!(ExecutionTarget::classify("GET", &path), None);
            assert_eq!(OwnedExecutionTargetV1::classify("POST", &path), None);
            for rejected in [
                format!("{path}/"),
                format!("{path}?tenant=x"),
                path.replace(&worker.to_string(), &Uuid::nil().to_string()),
            ] {
                assert_eq!(ExecutionTarget::classify("POST", &rejected), None);
            }
        }
    }
}
