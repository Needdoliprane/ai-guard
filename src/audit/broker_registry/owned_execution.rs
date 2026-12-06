//! Store entries of the owned broker-execution profile for the native launch
//! chain (`broker_execution_owned_v1`). Each entry runs in one checked owned
//! transaction of the authenticated broker's retained source: the same bearer
//! is re-authenticated inside the discovery window, the broker grant and
//! binding are revalidated and the engaged subject is rebuilt before any
//! launch data is read. The presence proof's refusals stay in the outer
//! result; refusals proper to execution are the inner, closed result.
//!
//! Reading a launch grants nothing. The material is a hint for the broker's
//! durable journal; the decision, the reservation and every start claim
//! revalidate their own authority at their effect point. A launch is served
//! only while its target revision is current, active and designates the
//! authenticated broker, that broker's current grant covers the template's
//! runtime, and the launch's nominative initiator still holds its right.
use super::owned_supervision::{OwnedProof, classify};
use crate::{
    audit::{
        CheckedTransaction, HumanSourceAccess, OwnedBrokerWindow, OwnedRetainedSourceFacts, Store,
        control::supervision::owned_admission::{self, OidcInitiatorAdmits},
        decision_codec,
    },
    broker_registry::{
        BrokerIdentityV1, BrokerRuntimeKindV1, BrokerV1,
        owned_execution::OwnedExecutionErrorCodeV1 as ExecutionCode,
        owned_supervision::OwnedChecked,
    },
    control::{
        DecisionPhaseV1, DecisionReceiptV1, RuntimeKindV1,
        session_control::{
            OidcInitiatorSessionV1, ProvisionSessionLaunchTargetV1, SessionLaunchReceiptV1,
            SessionLaunchTargetRecordV1, SessionPrepareReceiptV1,
        },
        session_execution::{
            OwnedInitialDecisionRequestV1, OwnedInitialDecisionResultV1, OwnedLaunchInboxEntryV1,
            OwnedLaunchInboxPageV1, OwnedLaunchInboxRequestV1, OwnedLaunchMaterialV1,
            SessionExecutionTargetV1,
        },
        session_stop::{OwnedStopInboxEntryV1, OwnedStopInboxPageV1, OwnedStopInboxRequestV1},
    },
    identity::{ContextModeV1, HumanAccountV1, HumanCapabilityV1, MembershipV1, PrincipalRefV1},
    model::{Decision, DecisionRequest},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use uuid::Uuid;

/// Origin metadata field recorded on every `security.decision` event produced
/// by the owned `InitialDecision` member (D5/H5).
pub(in crate::audit) const OWNED_INITIAL_DECISION_ORIGIN: &str = "owned_initial_decision";
const OWNED_INITIAL_DECISION_EVENT_DOMAIN: &[u8] = b"ai-guard:owned-initial-decision:v1";

/// Outcome of an execution entry: the outer result is the shared owned proof
/// and transaction, the inner one the closed execution refusal.
pub(crate) type OwnedExecutionOutcome<T> = OwnedChecked<Result<T, ExecutionCode>>;

/// A committed launch as retained by the launch transaction.
struct RetainedLaunch {
    event_seq: i64,
    event_hash: String,
    receipt: SessionLaunchReceiptV1,
}

fn retained_launch(db: &Connection, operation_id: &str) -> anyhow::Result<Option<RetainedLaunch>> {
    let row: Option<(i64, String, String)> = db
        .query_row(
            "SELECT event_seq,event_hash,receipt_json FROM session_launches WHERE operation_id=?1",
            [operation_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    row.map(|(event_seq, event_hash, receipt)| {
        Ok(RetainedLaunch {
            event_seq,
            event_hash,
            receipt: serde_json::from_str(&receipt)?,
        })
    })
    .transpose()
}

impl RetainedLaunch {
    /// The receipt names its own audit event, and that event is the exact
    /// durable one of the chain. A divergence is an integrity failure.
    fn verify(&self, db: &Connection, operation_id: &str) -> anyhow::Result<()> {
        let chained: Option<String> = db
            .query_row(
                "SELECT hash FROM events WHERE seq=?1",
                [self.event_seq],
                |row| row.get(0),
            )
            .optional()?;
        anyhow::ensure!(
            chained.as_deref() == Some(self.event_hash.as_str())
                && self.receipt.audit_seq == self.event_seq
                && self.receipt.audit_hash == self.event_hash
                && self.receipt.operation_id.to_string() == operation_id
                && self.receipt.version == 1,
            "retained session launch differs from its audit event"
        );
        Ok(())
    }

    fn expired(&self, now: chrono::DateTime<chrono::Utc>) -> anyhow::Result<bool> {
        let deadline = chrono::DateTime::parse_from_rfc3339(&self.receipt.conversation.expires_at)?
            .with_timezone(&chrono::Utc);
        Ok(deadline <= now)
    }
}

/// The nominative initiator recorded by the committed launch event.
#[derive(serde::Deserialize)]
struct LaunchInitiator {
    principal_key: String,
    membership_id: String,
    organization_scope: String,
    session_id: String,
    #[serde(default)]
    initiator_session: Option<OidcInitiatorSessionV1>,
}

/// Read back the launch's own audit event and the initiator it names.
fn launch_initiator(db: &Connection, launch: &RetainedLaunch) -> anyhow::Result<LaunchInitiator> {
    let stored = db.query_row(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE seq=?1",
        [launch.event_seq],
        crate::audit::row_event,
    )?;
    anyhow::ensure!(
        stored.hash == launch.event_hash
            && stored.event.kind == crate::audit::session_prepare::LAUNCHED_KIND
            && stored.event.session_id.as_deref() == Some(launch.receipt.session_id.as_str()),
        "retained session launch differs from its audit event"
    );
    let initiator: LaunchInitiator = serde_json::from_value(stored.event.data)?;
    anyhow::ensure!(
        initiator.session_id == launch.receipt.session_id,
        "retained session launch differs from its audit event"
    );
    Ok(initiator)
}

/// Whether the initiator still holds the right it launched with: an active
/// account, the same active membership in the same organization of this
/// tenant, `launch_session` in that personal context, and a place among the
/// current target's launchers. For an OIDC initiator (`HumanOidc`), the live
/// gateway admission predicate (`oidc`) must also confirm that the launch's
/// OIDC session is still admitted in memory with `LaunchSession` inside its
/// capability ceiling; without it, OIDC launches fail closed.
fn initiator_current(
    tx: &CheckedTransaction<'_>,
    tenant: &str,
    initiator: &LaunchInitiator,
    record: &SessionLaunchTargetRecordV1,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> anyhow::Result<bool> {
    use crate::audit::identity::json_row;
    crate::audit::identity::require_identity_read(tx)?;
    let account: Option<HumanAccountV1> = json_row(
        tx,
        "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
        &initiator.principal_key,
    )?;
    let member: Option<MembershipV1> = json_row(
        tx,
        "SELECT payload_json FROM identity_memberships WHERE membership_id=?1",
        &initiator.membership_id,
    )?;
    let (Some(account), Some(member)) = (account, member) else {
        return Ok(false);
    };
    if !account.active
        || account.principal.key()? != initiator.principal_key
        || member.tenant_id != tenant
        || member.organization_scope != initiator.organization_scope
    {
        return Ok(false);
    }
    match &account.principal {
        PrincipalRefV1::HumanLocal { .. } => {
            if initiator.initiator_session.is_some() {
                return Ok(false);
            }
        }
        PrincipalRefV1::HumanOidc { .. } => {
            let Some(session) = initiator.initiator_session.as_ref() else {
                return Ok(false);
            };
            if session.validate().is_err()
                || !oidc.is_some_and(|admits| {
                    admits(
                        &account.principal,
                        session,
                        HumanCapabilityV1::LaunchSession,
                    )
                })
            {
                return Ok(false);
            }
        }
        _ => return Ok(false),
    }
    let Ok(context) = crate::identity::authorize_context(
        &account.principal,
        &member,
        ContextModeV1::Personal,
        member.revision,
    ) else {
        return Ok(false);
    };
    Ok(context.has_capability(HumanCapabilityV1::LaunchSession)
        && record.tenant_id == tenant
        && record.organization_scope == initiator.organization_scope
        && record.launchers.binary_search(&account.principal).is_ok())
}

/// The broker's current grant declares an authority of the template runtime.
fn grant_covers(broker: &BrokerV1, runtime: RuntimeKindV1) -> bool {
    let runtime = match runtime {
        RuntimeKindV1::Docker => BrokerRuntimeKindV1::Docker,
        RuntimeKindV1::Podman => BrokerRuntimeKindV1::Podman,
    };
    broker
        .authorities
        .iter()
        .any(|authority| authority.runtime_kind == runtime)
}

/// The execution content of the exact target revision a launch engaged. The
/// designation is checked first: a target without execution content, or one
/// designating another broker, is absent for this broker whatever its state.
/// Then a changed revision, a deactivated target, a grant no longer covering
/// the template runtime, or an initiator who lost the right closes it.
fn designated(
    tx: &CheckedTransaction<'_>,
    tenant: &str,
    launch: &RetainedLaunch,
    broker: &BrokerV1,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> anyhow::Result<Result<SessionExecutionTargetV1, ExecutionCode>> {
    let receipt = &launch.receipt;
    let row: Option<(i64, bool, String)> = tx
        .query_row(
            "SELECT revision,active,payload_json FROM session_launch_targets WHERE launch_target_id=?1",
            [receipt.launch_target_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((revision, active, payload)) = row else {
        return Ok(Err(ExecutionCode::NotFound));
    };
    let record: SessionLaunchTargetRecordV1 = serde_json::from_str(&payload)?;
    record.validate()?;
    anyhow::ensure!(
        u64::try_from(revision)? == record.revision
            && active == record.active
            && record.launch_target_id == receipt.launch_target_id,
        "session launch target projection differs from its record"
    );
    // The revision the launch engaged, not the target's current one, names
    // the broker that may learn anything about it: a broker designated by a
    // later revision gets the same answer as for an unknown launch. While the
    // engaged revision is the current one, the current record answers it.
    let engaged = if record.revision == receipt.target_revision {
        record
            .execution
            .as_ref()
            .is_some_and(|execution| execution.broker_id.to_string() == broker.broker_id)
    } else {
        engaged_designates(tx, tenant, launch, broker)?
    };
    if record.tenant_id != tenant || !engaged {
        return Ok(Err(ExecutionCode::NotFound));
    }
    if record.revision != receipt.target_revision || !record.active {
        return Ok(Err(ExecutionCode::LaunchClosed));
    }
    // The engaged revision is the current one here, so it designates this
    // broker; a record that says otherwise is refused as unknown.
    let Some(execution) = record.execution.clone() else {
        return Ok(Err(ExecutionCode::NotFound));
    };
    if execution.broker_id.to_string() != broker.broker_id {
        return Ok(Err(ExecutionCode::NotFound));
    }
    // A session's committed STOP closes its launch before any reservation.
    if crate::audit::owned_session_stop::session_stopped(tx, Uuid::parse_str(&receipt.session_id)?)?
    {
        return Ok(Err(ExecutionCode::LaunchClosed));
    }
    if !grant_covers(broker, execution.template.runtime_kind) {
        return Ok(Err(ExecutionCode::Forbidden));
    }
    let initiator = launch_initiator(tx, launch)?;
    if !initiator_current(tx, tenant, &initiator, &record, oidc)? {
        return Ok(Err(ExecutionCode::LaunchClosed));
    }
    Ok(Ok(execution))
}

/// Kind of the target provisioning events, whose payload is the command.
const TARGET_PROVISION_KIND: &str = "control.session_prepare.target_provisioned";

/// Whether the target revision a launch engaged designated this broker. A
/// STOP reaches the broker the launch was designated to, even after the
/// target was re-provisioned or deactivated.
///
/// Cost (review m7', recorded debt): the provisioning event of that exact
/// target and revision is selected in SQLite through the `events_kind`
/// index, so one lookup examines the tenant's provisioning events, P, and
/// decodes at most one of them. P grows with every target revision ever
/// provisioned; a bounded key needs the engaged broker on the launch row,
/// which is a schema change of its own lot. The open-launch path does not
/// call it: while the engaged revision is the current one, `designated`
/// reads the current record.
fn engaged_designates(
    db: &Connection,
    tenant: &str,
    launch: &RetainedLaunch,
    broker: &BrokerV1,
) -> anyhow::Result<bool> {
    let receipt = &launch.receipt;
    let stored = db
        .query_row(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events
             WHERE kind=?1
               AND json_extract(payload,'$.data.target.launch_target_id')=?2
               AND json_extract(payload,'$.data.target.revision')=?3
             ORDER BY seq DESC LIMIT 1",
            params![
                TARGET_PROVISION_KIND,
                receipt.launch_target_id.to_string(),
                i64::try_from(receipt.target_revision)?,
            ],
            crate::audit::row_event,
        )
        .optional()?;
    let Some(stored) = stored else {
        return Ok(false);
    };
    let command: ProvisionSessionLaunchTargetV1 = serde_json::from_value(stored.event.data)?;
    let record = command.target;
    Ok(record.launch_target_id == receipt.launch_target_id
        && record.revision == receipt.target_revision
        && record.tenant_id == tenant
        && record
            .execution
            .is_some_and(|execution| execution.broker_id.to_string() == broker.broker_id))
}

fn namespace(db: &Connection) -> anyhow::Result<Uuid> {
    let namespace: String = db.query_row(
        "SELECT namespace_uuid FROM control_meta WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    Ok(Uuid::parse_str(&namespace)?)
}

impl Store {
    /// Offline provisioning of one native session target. On top of the shared
    /// catalogue entry, a native target is version 2 with its execution
    /// content, belongs to this Store's tenant, and designates a broker whose
    /// current grant in this tenant (unrevoked, unexpired) declares an
    /// authority of the template runtime. An exact replay of a committed
    /// operation skips the grant check and returns its receipt.
    pub(crate) fn provision_native_session_target_scoped(
        &self,
        epoch: &crate::human_authority::HumanSourcesWriteEpoch,
        source: &crate::human_authority::OwnedSourceToken,
        command: &ProvisionSessionLaunchTargetV1,
    ) -> anyhow::Result<SessionPrepareReceiptV1> {
        use crate::identity::IdentityFailureV1 as Failure;
        command
            .validate()
            .map_err(|_| anyhow::Error::from(Failure::InvalidRequest))?;
        let target = &command.target;
        let Some(execution) = target.execution.as_ref().filter(|_| target.version == 2) else {
            return Err(Failure::InvalidRequest.into());
        };
        anyhow::ensure!(target.tenant_id == self.tenant_id, Failure::InvalidRequest);
        {
            let access = HumanSourceAccess::write(epoch, source)?;
            let mut db = self
                .db
                .try_lock()
                .map_err(|_| crate::human_authority::HumanAuthorityFailure::StorageUnavailable)?;
            let tx = self.begin_checked_scoped(
                &mut db,
                &access,
                crate::audit::StoreOperationClass::Business,
            )?;
            tx.require_business_access()?;
            // Without the catalogue schema the shared entry refuses with its
            // own code; nothing is read here.
            if crate::audit::session_prepare::installed(&tx)? {
                let replay: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_launch_target_operations WHERE operation_id=?1)",
                    [command.operation_id.to_string()],
                    |row| row.get(0),
                )?;
                if !replay {
                    let clock = crate::audit::workload::capture_control_time(&tx)?;
                    let broker = super::load_broker(&tx, &execution.broker_id.to_string())?;
                    let granted = match broker {
                        Some(broker) => {
                            !broker.revoked
                                && chrono::DateTime::parse_from_rfc3339(&broker.not_after)?
                                    .with_timezone(&chrono::Utc)
                                    > clock.at()
                                && grant_covers(&broker, execution.template.runtime_kind)
                        }
                        None => false,
                    };
                    anyhow::ensure!(granted, Failure::PermissionDenied);
                }
            }
            self.commit_checked(tx)?;
        }
        self.provision_session_launch_target_scoped(epoch, source, command)
    }

    /// Exact material of one launch for its designated, authenticated broker.
    /// An expired, revoked or re-provisioned launch is closed; a launch of
    /// another broker, another tenant or none at all is absent.
    pub(crate) fn owned_launch_material(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        launch_operation_id: Uuid,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedExecutionOutcome<OwnedLaunchMaterialV1> {
        if launch_operation_id.is_nil() {
            return Ok(Err(ExecutionCode::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        self.owned_business(access, &proof, false, |tx, clock| {
            let material = match self.owned_launch_material_in(
                tx,
                clock,
                facts,
                identity,
                launch_operation_id,
                oidc,
            )? {
                Ok(material) => material,
                Err(code) => return Ok(Err(code)),
            };
            self.owned_public(&material)?;
            Ok(Ok(material))
        })
    }

    /// The same material inside an owned transaction already open by its
    /// caller, with the same refusals: the core of `owned_launch_material`,
    /// for a member that verifies the launch in its own transaction (the
    /// initial decision and supervised reservation of G05). It publishes
    /// nothing.
    pub(in crate::audit) fn owned_launch_material_in(
        &self,
        tx: &CheckedTransaction<'_>,
        clock: &crate::audit::workload::AuthorizedControlTimeV1,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        launch_operation_id: Uuid,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedExecutionOutcome<OwnedLaunchMaterialV1> {
        if launch_operation_id.is_nil() {
            return Ok(Err(ExecutionCode::InvalidRequest));
        }
        let fail = |error: anyhow::Error| classify(self, &error);
        let current = self.owned_current(tx, clock, facts, identity)?;
        if !crate::audit::session_prepare::installed(tx).map_err(fail)? {
            return Ok(Err(ExecutionCode::FormatNotAdmitted));
        }
        let operation = launch_operation_id.to_string();
        let Some(launch) = retained_launch(tx, &operation).map_err(fail)? else {
            return Ok(Err(ExecutionCode::NotFound));
        };
        launch.verify(tx, &operation).map_err(fail)?;
        let execution =
            match designated(tx, &self.tenant_id, &launch, &current.broker, oidc).map_err(fail)? {
                Ok(execution) => execution,
                Err(code) => return Ok(Err(code)),
            };
        let session_id =
            Uuid::parse_str(&launch.receipt.session_id).map_err(|error| fail(error.into()))?;
        if launch.expired(clock.at()).map_err(fail)?
            || crate::audit::session_message::expiry::has_committed_expiry(tx, session_id)
                .map_err(fail)?
        {
            return Ok(Err(ExecutionCode::LaunchClosed));
        }
        if execution.template.conversation.is_some()
            && !self
                .conversation_capable(tx, identity.broker_id(), clock.at())
                .map_err(fail)?
        {
            return Ok(Err(ExecutionCode::OperationNotAvailable));
        }
        let receipt = launch.receipt;
        let material = OwnedLaunchMaterialV1 {
            version: 1,
            launch_operation_id,
            launch_id: receipt.launch_id,
            session_id,
            launch_target_id: receipt.launch_target_id,
            target_revision: receipt.target_revision,
            control_namespace_uuid: namespace(tx).map_err(fail)?,
            launch_audit_seq: receipt.audit_seq,
            launch_audit_hash: receipt.audit_hash,
            expires_at: receipt.conversation.expires_at,
            execution,
        };
        material.validate().map_err(fail)?;
        Ok(Ok(material))
    }

    /// Bounded page of the unexpired launches designated to the authenticated
    /// broker, after a launch audit sequence. Rows designating another broker
    /// are scanned and skipped, so a short page may still have a successor.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_launch_inbox(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &OwnedLaunchInboxRequestV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
        conversation_offered: bool,
    ) -> OwnedExecutionOutcome<OwnedLaunchInboxPageV1> {
        if request.validate().is_err() {
            return Ok(Err(ExecutionCode::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        self.owned_business(access, &proof, false, |tx, clock| {
            let fail = |error: anyhow::Error| classify(self, &error);
            let current = self.owned_current(tx, clock, facts, identity)?;
            if !crate::audit::session_prepare::installed(tx).map_err(fail)? {
                return Ok(Err(ExecutionCode::FormatNotAdmitted));
            }
            let scanned =
                scan_launches(tx, request.after_seq.unwrap_or(0), request.limit).map_err(fail)?;
            let full = scanned.len() == request.limit as usize;
            let mut entries = Vec::new();
            let mut last = None;
            for (operation, launch) in scanned {
                last = Some(launch.event_seq);
                launch.verify(tx, &operation).map_err(fail)?;
                let designated = designated(tx, &self.tenant_id, &launch, &current.broker, oidc)
                    .map_err(fail)?
                    .is_ok_and(|execution| {
                        execution.template.conversation.is_none() || conversation_offered
                    });
                let session_id = Uuid::parse_str(&launch.receipt.session_id)
                    .map_err(|error| fail(error.into()))?;
                if !designated
                    || launch.expired(clock.at()).map_err(fail)?
                    || crate::audit::session_message::expiry::has_committed_expiry(tx, session_id)
                        .map_err(fail)?
                {
                    continue;
                }
                let receipt = launch.receipt;
                entries.push(OwnedLaunchInboxEntryV1 {
                    launch_operation_id: receipt.operation_id,
                    session_id,
                    launch_target_id: receipt.launch_target_id,
                    target_revision: receipt.target_revision,
                    launch_audit_seq: receipt.audit_seq,
                });
            }
            let page = OwnedLaunchInboxPageV1 {
                version: 1,
                entries,
                next_after_seq: if full { last } else { None },
            };
            self.owned_public(&page)?;
            self.note_conversation_offer(&current.broker, identity, conversation_offered)
                .map_err(fail)?;
            Ok(Ok(page))
        })
    }
}

/// Phase-1 result of the owned `InitialDecision` member (D5/H5).
#[derive(serde::Serialize)]
pub(crate) enum OwnedInitialDecisionPlan {
    /// Exact replay of an already committed owned initial decision for this
    /// launch and material hash.
    Replayed(OwnedInitialDecisionResultV1),
    /// No decision has been recorded yet; the caller must run the gateway's
    /// policy/Jev evaluator asynchronously outside SQLite and commit via
    /// [`Store::owned_commit_initial_decision`].
    Evaluate {
        request: DecisionRequest,
        request_hash: String,
    },
}

/// Verified durable inputs shared between Phase 1 (`owned_prepare_initial_decision`)
/// and Phase 3 (`owned_commit_initial_decision`).
struct PreparedInitialDecision {
    material: OwnedLaunchMaterialV1,
    material_hash: String,
    broker_id: String,
    incarnation_id: String,
    request: DecisionRequest,
    request_hash: String,
    existing: Option<crate::model::StoredEvent>,
}

/// Look up a committed native launch operation for `session_id`, if the
/// preparation tables are installed and a launch exists for that session.
pub(in crate::audit) fn launch_operation_for_session(
    db: &Connection,
    session_id: &str,
) -> anyhow::Result<Option<Uuid>> {
    if !crate::audit::session_prepare::installed(db)? {
        return Ok(None);
    }
    let op: Option<String> = db
        .query_row(
            "SELECT operation_id FROM session_launches WHERE session_id=?1",
            [session_id],
            |row| row.get(0),
        )
        .optional()?;
    op.map(|value| Ok(Uuid::parse_str(&value)?)).transpose()
}

fn owned_initial_decision_origin(
    material: &OwnedLaunchMaterialV1,
    material_hash: &str,
    broker_id: &str,
    incarnation_id: &str,
) -> Value {
    json!({
        "version": 1,
        "launch_operation_id": material.launch_operation_id.to_string(),
        "launch_audit_seq": material.launch_audit_seq,
        "launch_audit_hash": material.launch_audit_hash,
        "material_hash": material_hash,
        "broker_id": broker_id,
        "incarnation_id": incarnation_id,
    })
}

fn verify_owned_initial_decision_replay(
    stored: &crate::model::StoredEvent,
    material: &OwnedLaunchMaterialV1,
    material_hash: &str,
    broker_id: &str,
    incarnation_id: &str,
    request: &DecisionRequest,
    request_hash: &str,
) -> Result<OwnedInitialDecisionResultV1, ExecutionCode> {
    let expected_origin =
        owned_initial_decision_origin(material, material_hash, broker_id, incarnation_id);
    let Some(actual_origin) = stored.event.data.get(OWNED_INITIAL_DECISION_ORIGIN) else {
        return Err(ExecutionCode::OperationConflict);
    };
    if actual_origin != &expected_origin {
        return Err(ExecutionCode::OperationConflict);
    }
    let Some(decision) = stored.event.decision.clone() else {
        return Err(ExecutionCode::OperationConflict);
    };
    Ok(OwnedInitialDecisionResultV1 {
        version: 1,
        launch_operation_id: material.launch_operation_id,
        material_hash: material_hash.to_owned(),
        request: request.clone(),
        decision,
        receipt: DecisionReceiptV1 {
            version: 1,
            request_id: request.request_id.clone(),
            request_hash: request_hash.to_owned(),
            phase: DecisionPhaseV1::Initial,
            audit_seq: stored.seq,
            audit_hash: stored.hash.clone(),
        },
        replayed: true,
    })
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    fn resolve_initial_decision_in(
        &self,
        tx: &CheckedTransaction<'_>,
        clock: &super::workload::AuthorizedControlTimeV1,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        launch_operation_id: Uuid,
        input: &OwnedInitialDecisionRequestV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedExecutionOutcome<PreparedInitialDecision> {
        let fail = |error: anyhow::Error| classify(self, &error);
        let current = self.owned_current(tx, clock, facts, identity)?;
        let version: i64 = tx
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|error| fail(error.into()))?;
        if !owned_admission::admits_owned_rail(version) {
            return Ok(Err(ExecutionCode::FormatNotAdmitted));
        }
        let material = match self.owned_launch_material_in(
            tx,
            clock,
            facts,
            identity,
            launch_operation_id,
            oidc,
        )? {
            Ok(material) => material,
            Err(code) => return Ok(Err(code)),
        };
        let material_hash = material.material_hash().map_err(fail)?;
        if material_hash != input.material_hash {
            return Ok(Err(ExecutionCode::InvalidRequest));
        }
        let request = material.decision_request().map_err(fail)?;
        let request_hash = match decision_codec::validate_request(&request, &self.redactor) {
            Ok(hash) => hash,
            Err(_) => return Ok(Err(ExecutionCode::InvalidRequest)),
        };
        let existing = match Store::lookup_decision(tx, &request, &request_hash) {
            Ok(existing) => existing,
            Err(error)
                if matches!(
                    error.downcast_ref::<decision_codec::DecisionFailure>(),
                    Some(
                        decision_codec::DecisionFailure::Conflict
                            | decision_codec::DecisionFailure::AmbiguousHistory
                    )
                ) =>
            {
                return Ok(Err(ExecutionCode::OperationConflict));
            }
            Err(error) => return Err(fail(error)),
        };
        Ok(Ok(PreparedInitialDecision {
            material,
            material_hash,
            broker_id: current.identity.subject.broker_id,
            incarnation_id: current.identity.subject.incarnation_id,
            request,
            request_hash,
            existing,
        }))
    }

    /// Phase 1 of the owned `InitialDecision` member (D5/H5): validates broker
    /// proof, `Format15 | Format16`, live `owned_launch_material_in` (including
    /// `session_stopped` and OIDC initiator admission), and exact `material_hash`.
    /// Derives `DecisionRequest` strictly from durable launch material. Returns
    /// either an exact verified replay or the derived request to evaluate
    /// asynchronously outside SQLite.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_prepare_initial_decision(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        launch_operation_id: Uuid,
        input: &OwnedInitialDecisionRequestV1,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedExecutionOutcome<OwnedInitialDecisionPlan> {
        if launch_operation_id.is_nil() || input.validate().is_err() {
            return Ok(Err(ExecutionCode::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        self.owned_business(access, &proof, false, |tx, clock| {
            let prepared = match self.resolve_initial_decision_in(
                tx,
                clock,
                facts,
                identity,
                launch_operation_id,
                input,
                oidc,
            )? {
                Ok(prepared) => prepared,
                Err(code) => return Ok(Err(code)),
            };
            if let Some(stored) = prepared.existing {
                let replayed = match verify_owned_initial_decision_replay(
                    &stored,
                    &prepared.material,
                    &prepared.material_hash,
                    &prepared.broker_id,
                    &prepared.incarnation_id,
                    &prepared.request,
                    &prepared.request_hash,
                ) {
                    Ok(replayed) => replayed,
                    Err(code) => return Ok(Err(code)),
                };
                self.owned_public(&replayed)?;
                return Ok(Ok(OwnedInitialDecisionPlan::Replayed(replayed)));
            }
            if !tx.lease.active {
                return Ok(Err(ExecutionCode::SupervisionInactive));
            }
            Ok(Ok(OwnedInitialDecisionPlan::Evaluate {
                request: prepared.request,
                request_hash: prepared.request_hash,
            }))
        })
    }

    /// Phase 3 of the owned `InitialDecision` member (D5/H5): re-verifies the
    /// live broker proof, launch material, `material_hash`, `request_hash`,
    /// `session_stopped` and OIDC initiator admission inside one checked
    /// `Business` write transaction, then durably appends the owned
    /// `security.decision` event bound to `(launch_operation_id, material_hash,
    /// broker_id, incarnation_id)`. Handles concurrent duplicate replay cleanly.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_commit_initial_decision(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        launch_operation_id: Uuid,
        input: &OwnedInitialDecisionRequestV1,
        expected_request_hash: &str,
        decision: Decision,
        jev: Value,
        oidc: Option<OidcInitiatorAdmits<'_>>,
    ) -> OwnedExecutionOutcome<OwnedInitialDecisionResultV1> {
        if launch_operation_id.is_nil() || input.validate().is_err() {
            return Ok(Err(ExecutionCode::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        self.owned_business(access, &proof, true, |tx, clock| {
            let fail = |error: anyhow::Error| classify(self, &error);
            let prepared = match self.resolve_initial_decision_in(
                tx,
                clock,
                facts,
                identity,
                launch_operation_id,
                input,
                oidc,
            )? {
                Ok(prepared) => prepared,
                Err(code) => return Ok(Err(code)),
            };
            if prepared.request_hash != expected_request_hash {
                return Ok(Err(ExecutionCode::OperationConflict));
            }
            if let Some(stored) = prepared.existing {
                let replayed = match verify_owned_initial_decision_replay(
                    &stored,
                    &prepared.material,
                    &prepared.material_hash,
                    &prepared.broker_id,
                    &prepared.incarnation_id,
                    &prepared.request,
                    &prepared.request_hash,
                ) {
                    Ok(replayed) => replayed,
                    Err(code) => return Ok(Err(code)),
                };
                self.owned_public(&replayed)?;
                return Ok(Ok(replayed));
            }
            if !tx.lease.active {
                return Ok(Err(ExecutionCode::SupervisionInactive));
            }
            let mut event = decision_codec::build_event(
                &prepared.request,
                &prepared.request_hash,
                decision.clone(),
                jev,
            )
            .map_err(fail)?;
            event.id = crate::model::bound_event_id(
                OWNED_INITIAL_DECISION_EVENT_DOMAIN,
                launch_operation_id,
            );
            event.data[OWNED_INITIAL_DECISION_ORIGIN] = owned_initial_decision_origin(
                &prepared.material,
                &prepared.material_hash,
                &prepared.broker_id,
                &prepared.incarnation_id,
            );
            let (event, payload) = self.prepare_event(event).map_err(fail)?;
            let stored = self
                .append_in_transaction(tx, event, payload)
                .map_err(fail)?;
            let result = OwnedInitialDecisionResultV1 {
                version: 1,
                launch_operation_id,
                material_hash: prepared.material_hash,
                request: prepared.request.clone(),
                decision,
                receipt: DecisionReceiptV1 {
                    version: 1,
                    request_id: prepared.request.request_id,
                    request_hash: prepared.request_hash,
                    phase: DecisionPhaseV1::Initial,
                    audit_seq: stored.seq,
                    audit_hash: stored.hash,
                },
                replayed: false,
            };
            self.owned_public(&result)?;
            Ok(Ok(result))
        })
    }
}

impl Store {
    /// Bounded page of the committed STOPs whose launch was designated to the
    /// authenticated broker, after a STOP audit sequence. STOPs of launches
    /// designated to another broker are scanned and skipped.
    pub(crate) fn owned_stop_inbox(
        &self,
        access: &HumanSourceAccess<'_>,
        window: &OwnedBrokerWindow<'_>,
        facts: &OwnedRetainedSourceFacts,
        identity: &BrokerIdentityV1,
        request: &OwnedStopInboxRequestV1,
    ) -> OwnedExecutionOutcome<OwnedStopInboxPageV1> {
        if request.validate().is_err() {
            return Ok(Err(ExecutionCode::InvalidRequest));
        }
        let proof = OwnedProof::Windowed(window, identity);
        self.owned_business(access, &proof, false, |tx, clock| {
            let fail = |error: anyhow::Error| classify(self, &error);
            let current = self.owned_current(tx, clock, facts, identity)?;
            if !crate::audit::session_prepare::installed(tx).map_err(fail)? {
                return Ok(Err(ExecutionCode::FormatNotAdmitted));
            }
            let stops = crate::audit::owned_session_stop::stops_after(
                tx,
                request.after_seq.unwrap_or(0),
                request.limit,
            )
            .map_err(fail)?;
            let full = stops.len() == request.limit as usize;
            let mut entries = Vec::new();
            let mut last = None;
            for stop in stops {
                let stop = stop.receipt;
                last = Some(stop.audit_seq);
                let operation = stop.launch_operation_id.to_string();
                let launch = retained_launch(tx, &operation)
                    .map_err(fail)?
                    .ok_or_else(|| fail(anyhow::anyhow!("session stop names no launch")))?;
                launch.verify(tx, &operation).map_err(fail)?;
                if !engaged_designates(tx, &self.tenant_id, &launch, &current.broker)
                    .map_err(fail)?
                {
                    continue;
                }
                entries.push(OwnedStopInboxEntryV1 {
                    stop_operation_id: stop.operation_id,
                    stop_id: stop.stop_id,
                    launch_operation_id: stop.launch_operation_id,
                    session_id: stop.session_id,
                    stop_audit_seq: stop.audit_seq,
                });
            }
            let page = OwnedStopInboxPageV1 {
                version: 1,
                entries,
                next_after_seq: if full { last } else { None },
            };
            self.owned_public(&page)?;
            Ok(Ok(page))
        })
    }
}

fn scan_launches(
    db: &Connection,
    after_seq: i64,
    limit: u32,
) -> anyhow::Result<Vec<(String, RetainedLaunch)>> {
    let mut statement = db.prepare(
        "SELECT operation_id,event_seq,event_hash,receipt_json FROM session_launches
         WHERE event_seq>?1 ORDER BY event_seq LIMIT ?2",
    )?;
    let rows = statement
        .query_map(params![after_seq, i64::from(limit)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(operation, event_seq, event_hash, receipt)| {
            Ok((
                operation,
                RetainedLaunch {
                    event_seq,
                    event_hash,
                    receipt: serde_json::from_str(&receipt)?,
                },
            ))
        })
        .collect()
}
