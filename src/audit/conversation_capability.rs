//! Volatile transport negotiation for the explicitly selected conversation
//! adapter. Reopening the gateway requires a new authenticated inbox poll.
//! No request header selects a broker, tenant, worker or launch.
use super::{CheckedTransaction, Store, workload};
use crate::{
    broker_registry::{
        BrokerIdentityV1, BrokerRegistryFailureV1, BrokerRuntimeKindV1, BrokerStateV1, BrokerV1,
        format_time,
    },
    workload::WorkloadFailureV1,
};
use anyhow::Context;
use chrono::{DateTime, Utc};
use std::{
    collections::HashMap,
    fmt,
    sync::Mutex,
    time::{Duration, Instant},
};

/// A live poll is required even if a separate presence process renews the lease.
const MAX_OFFER_AGE: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(crate) enum ConversationNegotiationError {
    BrokerUnavailable,
    SelectionMismatch,
}

impl fmt::Display for ConversationNegotiationError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::BrokerUnavailable => {
                "the designated broker has no current compatible conversation adapter"
            }
            Self::SelectionMismatch => {
                "the requested conversation selection differs from the authorized target"
            }
        })
    }
}
impl std::error::Error for ConversationNegotiationError {}

#[derive(Clone)]
struct Offer {
    identity: BrokerIdentityV1,
    incarnation: String,
    received: Instant,
}

#[derive(Default)]
pub(super) struct ConversationOffers(Mutex<HashMap<String, Offer>>);

impl Store {
    /// Called within the authenticated inbox transaction, after checking the
    /// source and the broker proof. A v1 poll withdraws any previous offer.
    pub(in crate::audit) fn note_conversation_offer(
        &self,
        broker: &BrokerV1,
        identity: &BrokerIdentityV1,
        supported: bool,
    ) -> anyhow::Result<()> {
        let mut offers = self
            .supervision_lease
            .conversation_offers
            .0
            .lock()
            .ok()
            .context("conversation negotiation unavailable")?;
        offers.retain(|_, offer| offer.received.elapsed() < MAX_OFFER_AGE);
        if supported {
            offers.insert(
                broker.broker_id.clone(),
                Offer {
                    identity: identity.clone(),
                    incarnation: broker.incarnation_id.clone(),
                    received: Instant::now(),
                },
            );
        } else {
            offers.remove(&broker.broker_id);
        }
        Ok(())
    }

    pub(in crate::audit) fn conversation_capable(
        &self,
        tx: &CheckedTransaction<'_>,
        broker_id: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let offer = self
            .supervision_lease
            .conversation_offers
            .0
            .lock()
            .ok()
            .context("conversation negotiation unavailable")?
            .get(broker_id)
            .filter(|offer| offer.received.elapsed() < MAX_OFFER_AGE)
            .cloned();
        let Some(offer) = offer else { return Ok(false) };
        let broker = match workload::revalidate_broker_identity_state(tx, &offer.identity, now) {
            Ok((_, broker)) => broker,
            Err(error)
                if matches!(
                    error.downcast_ref::<WorkloadFailureV1>(),
                    Some(WorkloadFailureV1::Unauthorized)
                ) || matches!(
                    error.downcast_ref::<BrokerRegistryFailureV1>(),
                    Some(BrokerRegistryFailureV1::PermissionDenied)
                ) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        Ok(broker.incarnation_id == offer.incarnation
            && broker.authorities.iter().any(|authority| {
                matches!(
                    authority.runtime_kind,
                    BrokerRuntimeKindV1::Docker | BrokerRuntimeKindV1::Podman
                )
            })
            && broker.view_at(&format_time(now))?.state == BrokerStateV1::Current)
    }
}
