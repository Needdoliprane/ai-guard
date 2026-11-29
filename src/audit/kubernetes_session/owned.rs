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
            )
        })
    }

    /// Before-effect confirmation: the reservation is still reserved, holds
    /// its quota and was never given an effect, and its input hash is the
    /// one the broker presents. No event, no quota change.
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
            )?;
            let checked = confirmation::confirmed(&self.tenant_id, current.clone())?;
            permission(checked.snapshot().input_hash == reservation_input_hash)?;
            let view = self.broker_identity_view_in(tx, clock, scope.identity)?;
            Ok((current, view))
        })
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
}
