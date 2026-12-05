//! Admission for the four worker-scoped conversation operations. All subject,
//! launch, worker and journal checks run inside the same broker transaction.
use super::owned_execution::OwnedExecutionOutcome;
use super::owned_supervision::OwnedProof;
use crate::{
    audit::{
        HumanSourceAccess, OwnedBrokerWindow, OwnedRetainedSourceFacts, Store,
        control::{
            load_worker,
            supervision::owned_admission::{self, OidcInitiatorAdmits},
        },
        session_message::owned::ConversationActor,
    },
    broker_registry::{
        BrokerIdentityV1, BrokerRegistryFailureV1,
        owned_execution::OwnedExecutionErrorCodeV1 as Execution,
        owned_supervision::OwnedSupervisionErrorCodeV2 as Proof,
    },
    control::{
        ControlFailure,
        owned_conversation::{OwnedConversationReplyV2, OwnedConversationRequestV2},
    },
    identity::IdentityFailureV1,
};

enum Abort {
    Proof(Proof),
    Operation(Execution),
}

impl From<Proof> for Abort {
    fn from(value: Proof) -> Self {
        Self::Proof(value)
    }
}

impl Store {
    fn conversation_failure(&self, error: anyhow::Error) -> Abort {
        if !self.healthy() {
            return Abort::Proof(self.owned_failure_code(&error));
        }
        let code = if let Some(code) = error.downcast_ref::<Execution>() {
            *code
        } else if error.downcast_ref::<BrokerRegistryFailureV1>()
            == Some(&BrokerRegistryFailureV1::PermissionDenied)
            || error
                .downcast_ref::<IdentityFailureV1>()
                .is_some_and(|code| {
                    matches!(
                        code,
                        IdentityFailureV1::PermissionDenied
                            | IdentityFailureV1::ContextRevoked
                            | IdentityFailureV1::IdentityRevoked
                    )
                })
        {
            Execution::Forbidden
        } else if error.downcast_ref::<ControlFailure>() == Some(&ControlFailure::NotFound) {
            Execution::NotFound
        } else if error.downcast_ref::<ControlFailure>() == Some(&ControlFailure::Conflict)
            || error.downcast_ref::<IdentityFailureV1>() == Some(&IdentityFailureV1::Conflict)
        {
            Execution::StateConflict
        } else {
            return Abort::Proof(self.owned_failure_code(&error));
        };
        Abort::Operation(code)
    }

    /// The route chooses the operation and worker. The proof chooses the
    /// tenant and broker. Refusals always abort, including after a subwrite.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_conversation(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        worker_id: &str,
        request: &OwnedConversationRequestV2,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedExecutionOutcome<OwnedConversationReplyV2> {
        if request.validate().is_err() {
            return Ok(Err(Execution::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        // State can be the first authorized observer of an elapsed input
        // epoch. Its reply is withheld on an indeterminate COMMIT, just as
        // for the other three operations, and a fresh State can reconcile it.
        let result = self.owned_business_with::<_, Abort>(access, &proof, true, |tx, clock| {
            let current = self.owned_current(tx, clock, facts, identity)?;
            let subject = &current.identity.subject;
            if !matches!(subject.source_format, 15 | 16) {
                return Err(Abort::Operation(Execution::FormatNotAdmitted));
            }
            let broker = (subject.broker_id.as_str(), subject.incarnation_id.as_str());
            let attribution = owned_admission::presented_attribution(tx, worker_id, broker)
                .map_err(|error| self.conversation_failure(error))?;
            let worker = load_worker(tx, worker_id)
                .map_err(|error| self.conversation_failure(error))?
                .ok_or(Abort::Operation(Execution::NotFound))?;
            let actor = ConversationActor {
                worker: &worker,
                attribution: &attribution,
                oidc,
                grant_not_after: &current.broker.not_after,
            };
            let Some(result) = self
                .apply_conversation_in(tx, clock, &actor, request)
                .map_err(|error| self.conversation_failure(error))?
            else {
                // Commit only the retained input expiry. An expired Reserve
                // has no operation, intent, application body or delivery receipt.
                return Ok(Err(Execution::LaunchClosed));
            };
            self.owned_public(&result.receipt)?;
            if let Some(content) = &result.content
                && !self.redactor.preserves_session_message(content)
            {
                return Err(Abort::Proof(Proof::ResponseUnpublishable));
            }
            Ok(Ok(result))
        });
        match result {
            Ok(reply) => Ok(reply),
            Err(Abort::Operation(code)) => Ok(Err(code)),
            Err(Abort::Proof(code)) => Err(code),
        }
    }
}
