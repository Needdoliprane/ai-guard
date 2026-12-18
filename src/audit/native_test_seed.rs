//! Fixture seeder for tests on native owned Stores, compiled only with
//! `cfg(test)`. It appends ordinary events through the same checked, scoped
//! transaction as the product's scoped writers: the actual owner's write epoch,
//! the retained source token, the ordinary-kind check, redaction before
//! persistence and the ordinary write capacity class.
//!
//! It is not a product capability. There is no route, API or production entry
//! behind it, and it is never evidence for native event ingestion (R7), which
//! remains an open capacity of the native gateway.
use super::*;

impl Store {
    /// Append fixture events in one scoped Business transaction and return
    /// their receipts in request order after the checked commit.
    pub(crate) fn seed_fixture_events_scoped(
        &self,
        epoch: &crate::human_authority::HumanSourcesWriteEpoch,
        source: &crate::human_authority::OwnedSourceToken,
        events: Vec<Event>,
    ) -> anyhow::Result<Vec<StoredEvent>> {
        anyhow::ensure!(
            !events.is_empty() && events.len() <= MAX_EVENT_BATCH,
            "fixture event batch size is outside its bound"
        );
        let mut prepared = Vec::with_capacity(events.len());
        for event in events {
            event_codec::require_ordinary_kind(&event.kind)?;
            prepared.push(self.prepare_event(event)?);
        }
        let access = HumanSourceAccess::write(epoch, source)?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
        let mut stored = Vec::with_capacity(prepared.len());
        for (event, payload) in prepared {
            stored.push(self.append_with_capacity_class(
                &tx,
                event,
                payload,
                capacity::Class::OrdinaryWrite,
            )?);
        }
        self.commit_checked(tx)?;
        Ok(stored)
    }

    /// Append fixture `egress.decision` / `egress.grant.*` events through the
    /// same checked, scoped transaction for `#[cfg(test)]` telemetry tests.
    pub(crate) fn seed_fixture_egress_events_scoped(
        &self,
        epoch: &crate::human_authority::HumanSourcesWriteEpoch,
        source: &crate::human_authority::OwnedSourceToken,
        events: Vec<Event>,
    ) -> anyhow::Result<Vec<StoredEvent>> {
        anyhow::ensure!(
            !events.is_empty() && events.len() <= MAX_EVENT_BATCH,
            "fixture event batch size is outside its bound"
        );
        let mut prepared = Vec::with_capacity(events.len());
        for event in events {
            anyhow::ensure!(
                matches!(
                    event.kind.as_str(),
                    crate::audit::egress_decisions::DECISION_KIND
                        | crate::audit::egress_decisions::GRANT_ISSUED_KIND
                        | crate::audit::egress_decisions::GRANT_REVOKED_KIND
                ),
                "unexpected fixture egress event kind: {}",
                event.kind
            );
            prepared.push(self.prepare_event(event)?);
        }
        let access = HumanSourceAccess::write(epoch, source)?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
        let mut stored = Vec::with_capacity(prepared.len());
        for (event, payload) in prepared {
            stored.push(self.append_with_capacity_class(
                &tx,
                event,
                payload,
                capacity::Class::OrdinaryWrite,
            )?);
        }
        self.commit_checked(tx)?;
        Ok(stored)
    }
}

impl Store {
    /// Fixture enrolment of one owned broker through the real owned writers:
    /// the grant, then the Issue binding step, under the actual owner's write
    /// epoch. It adds no writer and is not evidence of a native enrolment path
    /// beyond these existing owned entries.
    pub(crate) fn seed_fixture_owned_broker_scoped(
        &self,
        epoch: &crate::human_authority::HumanSourcesWriteEpoch,
        source: &crate::human_authority::OwnedSourceToken,
        grant: &crate::broker_registry::BrokerGrantMutationV1,
        binding: &crate::workload::WorkloadBindingIssueV1,
    ) -> anyhow::Result<(
        crate::broker_registry::BrokerMutationResultV1,
        crate::workload::WorkloadBindingReceiptV1,
    )> {
        let granted = self.owned_broker_grant(epoch, source, grant)?;
        let bound = self.owned_broker_binding_issue(
            epoch,
            source,
            workload::owned_broker_identity::OwnedBrokerBindingStepV1::Issue,
            binding,
        )?;
        Ok((granted, bound))
    }
}
