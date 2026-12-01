//! Owned scope of the Kubernetes V2 session entries (G11 Source17 port,
//! first tranche).
//!
//! Every entry runs in exactly one owned `Business` transaction of the
//! retained tenant source: the discovery generation is compared, the same
//! bearer is authenticated again and must still be the gate's broker proof,
//! the engaged identity is rebuilt (retained source, exact format, tenant
//! binding, namespace, binding, grant and control time), then the entry body
//! revalidates the grant authority, the tenant policy and the reservation and
//! writes its audit event with its projection before the commit. The bodies,
//! records, receipts and replay rules are those of the unscoped entries.
//!
//! Since the G11 C1 decision these entries admit a native Store15 or Store16
//! (and only through this owned scope); the unscoped entries keep their
//! Legacy schemas.
use super::*;
use crate::audit::{
    HumanSourceAccess, OwnedBrokerWindow, OwnedRetainedSourceFacts,
    broker_registry::owned_supervision::OwnedProof,
};
use crate::broker_registry::BrokerIdentityViewV1;
use crate::control::kubernetes_session::effects::{
    KubernetesSessionEffectClaimAckV2, KubernetesSessionEffectPolicyV2,
    KubernetesSessionEffectRequestV2, KubernetesSessionEffectResultV2,
    KubernetesSessionEffectStateV2, KubernetesSessionSettlementV2, KubernetesSessionTerminalV2,
    KubernetesSessionUncertainResolutionV2,
};
use authorization::Basis;
use model::Change;

/// The owned broker proof of one gateway job: the real source access, its
/// discovery window, the retained source facts and the gate's identity.
/// Neither serializable nor clonable; it grants nothing beyond its parts.
pub(crate) struct OwnedSessionScope<'a> {
    access: &'a HumanSourceAccess<'a>,
    window: &'a OwnedBrokerWindow<'a>,
    facts: &'a OwnedRetainedSourceFacts,
    identity: &'a BrokerIdentityV1,
}

impl<'a> OwnedSessionScope<'a> {
    pub(crate) fn new(
        access: &'a HumanSourceAccess<'a>,
        window: &'a OwnedBrokerWindow<'a>,
        facts: &'a OwnedRetainedSourceFacts,
        identity: &'a BrokerIdentityV1,
    ) -> Self {
        Self {
            access,
            window,
            facts,
            identity,
        }
    }
}

/// G11 C1 (29 November 2026): the owned entries admit the native V1 format,
/// Store15 and its Store16 extension, of a native origin only. The unscoped
/// entries keep their schemas 11 to 13; a migrated source is refused.
pub(super) fn require_owned_schema(db: &Connection) -> anyhow::Result<()> {
    if crate::audit::fresh_tenant::inherited_format(db)? == 15
        && crate::audit::fresh_tenant::native_origin(db)?
    {
        Ok(())
    } else {
        Err(Failure::MigrationRequired.into())
    }
}

impl Store {
    /// One owned transaction around a session entry body. The owned proof
    /// and engaged identity come first, then the session schema gate.
    pub(super) fn owned_session<T>(
        &self,
        scope: &OwnedSessionScope<'_>,
        mutating: bool,
        work: impl FnOnce(
            &CheckedTransaction<'_>,
            &workload::AuthorizedControlTimeV1,
        ) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let proof = OwnedProof::Windowed(scope.window, scope.identity);
        self.owned_business_with::<T, anyhow::Error>(scope.access, &proof, mutating, |tx, clock| {
            self.owned_current(tx, clock, scope.facts, scope.identity)?;
            require_owned_schema(tx)?;
            work(tx, clock)
        })
    }

    /// Protocol facts of the owned broker: its identity view and whether the
    /// effect ledger is installed in this tenant Store.
    pub(crate) fn owned_kubernetes_session_protocol(
        &self,
        scope: &OwnedSessionScope<'_>,
    ) -> anyhow::Result<(BrokerIdentityViewV1, bool)> {
        self.owned_session(scope, false, |tx, clock| {
            let view = self.broker_identity_view_in(tx, clock, scope.identity)?;
            Ok((view, effects::enabled(tx)?))
        })
    }

    /// Reservation decided and written in the same transaction: grant
    /// authority, tenant policy and quota, then the audit event and its
    /// projection. An exact replay returns the original receipt.
    pub(crate) fn owned_reserve_kubernetes_session(
        &self,
        scope: &OwnedSessionScope<'_>,
        intent: &KubernetesSessionReservationIntentV2,
        policy: &KubernetesSessionReservationPolicyV2,
        quota: &crate::control::QuotaPolicyV1,
    ) -> anyhow::Result<KubernetesSessionReservationMutationResponseV2> {
        intent.validate()?;
        quota.validate()?;
        // The intent names the installation of the retained source that
        // authenticated this broker, never another one.
        permission(intent.ids()?.installation_id == scope.facts.installation_id())?;
        let policy = policy.canonicalized()?;
        permission(policy.approves(intent)?)?;
        let policy_hash = policy.policy_hash()?;
        self.owned_session(scope, true, |tx, clock| {
            let authorization =
                self.authorize_reservation_in(tx, clock, scope.identity, intent, policy, quota)?;
            let Basis::Reserve {
                policy_hash: decided,
                ..
            } = &authorization.evidence.basis
            else {
                return Err(Failure::PermissionDenied.into());
            };
            permission(*decided == policy_hash && &authorization.evidence.quota == quota)?;
            self.persist_in(
                tx,
                clock,
                scope.identity,
                &authorization.evidence,
                intent,
                Change::Reserve,
            )
        })
    }

    /// Current reservation of the authenticated broker, in one transaction.
    pub(crate) fn owned_observe_kubernetes_session(
        &self,
        scope: &OwnedSessionScope<'_>,
        reservation_id: &str,
    ) -> anyhow::Result<KubernetesSessionReservationCurrentV2> {
        uuid(reservation_id)?;
        self.owned_session(scope, false, |tx, clock| {
            let authorization =
                self.authorize_reconciliation_in(tx, clock, scope.identity, reservation_id, None)?;
            self.observe_in(
                tx,
                clock,
                scope.identity,
                &authorization.evidence,
                reservation_id,
                false,
                false,
            )
        })
    }

    /// Before-effect confirmation: the reservation is still reserved, holds
    /// its quota and was never given an effect (verified against both the
    /// reservation row and `kubernetes_session_effects`), and its input hash
    /// is the one the broker presents. No event, no quota change.
    pub(crate) fn owned_confirm_kubernetes_session(
        &self,
        scope: &OwnedSessionScope<'_>,
        reservation_id: &str,
        reservation_input_hash: &str,
    ) -> anyhow::Result<(KubernetesSessionReservationCurrentV2, BrokerIdentityViewV1)> {
        uuid(reservation_id)?;
        hash(reservation_input_hash)?;
        self.owned_session(scope, false, |tx, clock| {
            let authorization =
                self.authorize_reconciliation_in(tx, clock, scope.identity, reservation_id, None)?;
            let current = self.observe_in(
                tx,
                clock,
                scope.identity,
                &authorization.evidence,
                reservation_id,
                false,
                true,
            )?;
            let checked = confirmation::confirmed(&self.tenant_id, current.clone())?;
            permission(checked.snapshot().input_hash == reservation_input_hash)?;
            let view = self.broker_identity_view_in(tx, clock, scope.identity)?;
            Ok((current, view))
        })
    }

    /// Close a 0-step owned Kubernetes session reservation before any effect
    /// has been claimed or recorded, releasing its tenant quota slot and
    /// restoring quiescence across restarts (C12). Refuses with `Conflict`
    /// whenever any effect row exists in `kubernetes_session_effects` (C11).
    #[allow(dead_code)]
    pub(crate) fn owned_close_kubernetes_session_before_effect(
        &self,
        scope: &OwnedSessionScope<'_>,
        close: &KubernetesSessionReservationCloseV2,
    ) -> anyhow::Result<KubernetesSessionReservationMutationResponseV2> {
        close.validate()?;
        self.owned_session(scope, true, |tx, clock| {
            let authorization = self.authorize_reconciliation_in(
                tx,
                clock,
                scope.identity,
                &close.reservation_id,
                Some(close),
            )?;
            let (_, original) = replay::reservation(tx, &close.reservation_id, &self.tenant_id)?;
            self.persist_in(
                tx,
                clock,
                scope.identity,
                &authorization.evidence,
                &original.intent,
                Change::CloseBeforeEffect {
                    close: close.clone(),
                },
            )
        })
    }

    /// Audited resolution of a previously recorded `Uncertain` `Create` step on
    /// an owned Kubernetes session (C12), allowing subsequent settlement and
    /// quota release once object absence or presence is observed.
    #[allow(dead_code)]
    pub(crate) fn owned_resolve_kubernetes_session_uncertain_create(
        &self,
        scope: &OwnedSessionScope<'_>,
        resolution: &KubernetesSessionUncertainResolutionV2,
    ) -> anyhow::Result<KubernetesSessionEffectStateV2> {
        self.resolve_uncertain_in_scope(SessionScope::Owned(scope), scope.identity, resolution)
    }

    pub(crate) fn owned_claim_kubernetes_session_effect(
        &self,
        scope: &OwnedSessionScope<'_>,
        request: &KubernetesSessionEffectRequestV2,
        policy: Option<&KubernetesSessionEffectPolicyV2>,
    ) -> anyhow::Result<KubernetesSessionEffectClaimAckV2> {
        self.claim_effect_in_scope(SessionScope::Owned(scope), scope.identity, request, policy)
    }

    pub(crate) fn owned_record_kubernetes_session_effect_result(
        &self,
        scope: &OwnedSessionScope<'_>,
        result: &KubernetesSessionEffectResultV2,
    ) -> anyhow::Result<KubernetesSessionEffectStateV2> {
        self.effect_result_in_scope(SessionScope::Owned(scope), scope.identity, result)
    }

    pub(crate) fn owned_record_kubernetes_session_terminal(
        &self,
        scope: &OwnedSessionScope<'_>,
        terminal: &KubernetesSessionTerminalV2,
    ) -> anyhow::Result<KubernetesSessionEffectStateV2> {
        self.terminal_in_scope(SessionScope::Owned(scope), scope.identity, terminal)
    }

    pub(crate) fn owned_settle_kubernetes_session(
        &self,
        scope: &OwnedSessionScope<'_>,
        settlement: &KubernetesSessionSettlementV2,
    ) -> anyhow::Result<KubernetesSessionEffectStateV2> {
        self.settle_in_scope(SessionScope::Owned(scope), scope.identity, settlement)
    }

    pub(crate) fn owned_kubernetes_session_effect_state(
        &self,
        scope: &OwnedSessionScope<'_>,
        reservation_id: &str,
    ) -> anyhow::Result<KubernetesSessionEffectStateV2> {
        self.effect_state_in_scope(SessionScope::Owned(scope), scope.identity, reservation_id)
    }

    /// 0-step owned Kubernetes session reservations whose creating broker is
    /// durably revoked, in deterministic `reservation_id` order (C12).
    pub(in crate::audit) fn revoked_kubernetes_session_candidates(
        &self,
        tx: &CheckedTransaction<'_>,
    ) -> anyhow::Result<Vec<String>> {
        if require_owned_schema(tx).is_err() {
            return Ok(Vec::new());
        }
        let mut statement = tx.prepare(
            "SELECT reservation_id FROM kubernetes_session_reservations
             WHERE state='reserved' AND quota_held=1 ORDER BY reservation_id",
        )?;
        let ids = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        let mut candidates = Vec::new();
        for id in ids {
            if self.revoked_kubernetes_session_plan(tx, &id)?.is_some() {
                candidates.push(id);
            }
        }
        Ok(candidates)
    }

    /// Settle one 0-step owned Kubernetes session reservation whose creating
    /// broker is durably revoked, inside the caller's checked transaction.
    /// Returns `false` if the reservation no longer qualifies (nothing written).
    pub(in crate::audit) fn settle_revoked_kubernetes_session_in(
        &self,
        tx: &CheckedTransaction<'_>,
        clock: &workload::AuthorizedControlTimeV1,
        reservation_id: &str,
    ) -> anyhow::Result<bool> {
        let Some((res_stored, res_record, rev_op_id, rev_seq)) =
            self.revoked_kubernetes_session_plan(tx, reservation_id)?
        else {
            return Ok(false);
        };
        let creator_actor = res_record.actor.identity()?;
        let digest = crate::control::content_hash(
            "ai-guard:kubernetes-session-owned:v1:revocation-close",
            &(&rev_op_id, reservation_id),
        )?;
        let op_bytes: [u8; 16] = hex::decode(&digest[..32])?
            .try_into()
            .map_err(|_| Failure::InvalidRequest)?;
        let operation_id = uuid::Builder::from_random_bytes(op_bytes)
            .into_uuid()
            .to_string();
        let close = KubernetesSessionReservationCloseV2 {
            version: 2,
            operation_id,
            reservation_id: reservation_id.to_owned(),
            reservation_input_hash: res_record.intent.input_hash(&self.tenant_id)?,
            expected_revision: 1,
            reason: KubernetesSessionReservationCloseReasonV2::OperatorCancelled,
        };
        if replay::operation(tx, &close.operation_id)?.is_some() {
            return Ok(false);
        }
        let target_hash = close.input_hash()?;
        let change = Change::CloseBeforeEffect { close };
        let previous =
            replay::load_snapshot(tx, reservation_id, &self.tenant_id)?.ok_or(Failure::NotFound)?;
        let post_state = model::transition(
            &res_record.intent,
            Some(&previous.0.state),
            &change,
            &self.tenant_id,
        )?;
        let evidence = control_recovery::RevocationEvidence {
            version: 1,
            tenant_id: self.tenant_id.clone(),
            broker_id: creator_actor.broker_id.clone(),
            revocation_operation_id: rev_op_id.clone(),
            revocation_event_seq: rev_seq,
            reservation_seq: res_stored.seq,
            reservation_hash: res_stored.hash.clone(),
            target_hash,
        };
        let record = model::Record {
            version: 2,
            input_hash: change.input_hash(&res_record.intent, &self.tenant_id)?,
            received_at: format_time(clock.at()),
            actor: model::Actor::BrokerRevocation {
                tenant_id: self.tenant_id.clone(),
                broker_id: creator_actor.broker_id.clone(),
                revocation_operation_id: rev_op_id,
                revocation_event_seq: rev_seq,
            },
            creator: model::Creator::Reservation {
                reservation_seq: res_stored.seq,
                reservation_hash: res_stored.hash,
                actor: creator_actor,
            },
            authorization: control_recovery::JournalAuthorization::Revocation(evidence),
            intent: res_record.intent.clone(),
            previous_revision: previous.0.state.revision,
            change,
            post_state,
        };
        let event = model::event(&record)?;
        let original = serde_json::to_value(&event)?;
        require(serde_json::to_vec(&event)?.len() <= 128 * 1024)?;
        let (event, payload) = self.prepare_event(event)?;
        permission(serde_json::to_value(&event)? == original)?;
        require(payload.len() <= 128 * 1024)?;
        let stored = self.append_authorized_in_transaction(tx, event, payload, clock)?;
        let snapshot = model::snapshot(&record.intent, record.post_state, &self.tenant_id)?;
        replay::write_snapshot(tx, &snapshot, stored.seq, Some(1), &self.tenant_id)?;
        Ok(true)
    }

    fn revoked_kubernetes_session_plan(
        &self,
        tx: &CheckedTransaction<'_>,
        reservation_id: &str,
    ) -> anyhow::Result<Option<(StoredEvent, model::Record, String, i64)>> {
        if require_owned_schema(tx).is_err() {
            return Ok(None);
        }
        let Some((snapshot, _)) = replay::load_snapshot(tx, reservation_id, &self.tenant_id)?
        else {
            return Ok(None);
        };
        if snapshot.state.state != KubernetesSessionReservationStateV2::Reserved
            || !snapshot.state.quota_held
            || effects::has_any_effects(tx, reservation_id)?
        {
            return Ok(None);
        }
        let (res_stored, res_record) = replay::reservation(tx, reservation_id, &self.tenant_id)?;
        let broker_id = res_record.actor.identity()?.broker_id;
        let row: Option<(String, i64, String)> = tx
            .query_row(
                "SELECT operation_id,event_seq,result_json FROM broker_registry_operations
                 WHERE broker_id=?1 ORDER BY event_seq DESC LIMIT 1",
                [&broker_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((rev_op_id, rev_seq, result)) = row else {
            return Ok(None);
        };
        let broker: BrokerV1 = serde_json::from_str(&result)?;
        if !broker.revoked || rev_seq <= res_stored.seq {
            return Ok(None);
        }
        Ok(Some((res_stored, res_record, rev_op_id, rev_seq)))
    }
}
