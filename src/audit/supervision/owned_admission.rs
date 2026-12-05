//! Attribution of an owned supervised reservation (`broker_reservation_owned_v1`)
//! in the supervision record (version 3).
//!
//! The reservation event links tenant, namespace, source, broker and
//! incarnation to the operation, worker, attempt and runtime authority. This
//! module checks that link three times: against the registry and binding
//! history before the event when the source is replayed at open, against the
//! current registry, binding and session grant when the worker's first start
//! is claimed, and from a consumed claim back to the exact reservation receipt
//! when an execution is reopened by its `start_operation_id`.
//!
//! The open-time replay does not re-derive the historical session grant: that
//! would scan the identity journal for each reservation. The grant revision
//! retained in the attribution was checked at commit; the current grant is
//! checked again at the first claim.
use super::*;
use crate::{
    broker_registry::{
        BrokerIdentityV1, BrokerRegistryFailureV1, BrokerRuntimeKindV1, BrokerV1,
        owned_reservation::{
            OwnedReservationAttributionV1, OwnedSettlementEvidenceV1, OwnedSettlementPresenterV1,
            OwnedSettlementProvenanceV1, OwnedSettlementV1, admits_sqlite_reservation,
        },
        owned_supervision::OwnedSourceFormatV2,
    },
    control::session_control::{OidcInitiatorSessionV1, SessionLaunchTargetRecordV1},
    identity::{
        HumanAccountV1, HumanCapabilityV1, MembershipV1, PrincipalRefV1, ResourceGrantV1,
        ResourceKindV1, ResourceRefV1,
    },
    workload::WorkloadFailureV1,
};

/// Live process-local admission check for a persisted OIDC initiator session.
/// Returns `true` only when the gateway currently holds that exact admitted
/// OIDC session (not logged out, revoked, expired, rotating, or lost across
/// restart) with `required` inside its mapped capability ceiling. `None` fails
/// closed for every OIDC initiator.
pub(crate) type OidcInitiatorAdmits<'a> =
    &'a (dyn Fn(&PrincipalRefV1, &OidcInitiatorSessionV1, HumanCapabilityV1) -> bool + Sync);

fn permission(ok: bool) -> anyhow::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(BrokerRegistryFailureV1::PermissionDenied.into())
    }
}

/// The broker grant still covers the reserved runtime authority: the same
/// authority with the same runtime kind, never Kubernetes on this rail.
fn covers_authority(broker: &BrokerV1, attribution: &OwnedReservationAttributionV1) -> bool {
    attribution.runtime_kind != BrokerRuntimeKindV1::Kubernetes
        && broker.authorities.iter().any(|authority| {
            authority.authority_id == attribution.authority_id
                && authority.runtime_kind == attribution.runtime_kind
        })
}

/// The registry revalidation of a broker identity rebuilt from durable
/// facts. The identity is only an argument of the shared check
/// (`workload::validate_broker_identity_at`: control time floor, tenant,
/// binding, incarnation and `BrokerV1::require_current_grant`); it is never
/// returned, stored or presented as an authentication.
fn broker_identity(
    tenant: &str,
    broker_id: &str,
    credential_id: &str,
    binding_revision: u64,
    grant_revision: u64,
) -> anyhow::Result<BrokerIdentityV1> {
    BrokerIdentityV1::authenticated(
        tenant.to_owned(),
        broker_id.to_owned(),
        credential_id.to_owned(),
        binding_revision,
        grant_revision,
    )
}

/// A refusal of the shared revalidation closes the attribution like a
/// revocation. Any other error (a stored timestamp that does not parse, a
/// clock regression, a storage failure) keeps its class and is never read as
/// a closure.
fn closed(result: anyhow::Result<()>) -> anyhow::Result<()> {
    result.map_err(|error| {
        if error.downcast_ref::<WorkloadFailureV1>() == Some(&WorkloadFailureV1::Unauthorized) {
            BrokerRegistryFailureV1::PermissionDenied.into()
        } else {
            error
        }
    })
}

/// The physical format of an owned source (14 or 15). On such a source no
/// worker of another rail gains a scoped claim.
pub(in crate::audit) fn owned_format(db: &Connection) -> anyhow::Result<bool> {
    let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    Ok(u32::try_from(version)
        .ok()
        .and_then(OwnedSourceFormatV2::from_verified)
        .is_some())
}

/// The physical format admits the owned rail (`admits_sqlite_reservation`:
/// SQLite 15 and native SQLite 16; SQLite 14 refused).
pub(in crate::audit) fn admits_owned_rail(format: i64) -> bool {
    u32::try_from(format)
        .ok()
        .and_then(OwnedSourceFormatV2::from_verified)
        .is_some_and(admits_sqlite_reservation)
}

/// Fail closed when the session has a durable human STOP.
pub(in crate::audit) fn require_unstopped(db: &Connection, session_id: &str) -> anyhow::Result<()> {
    let id = uuid::Uuid::parse_str(session_id)
        .ok()
        .filter(|id| !id.is_nil() && id.hyphenated().to_string() == session_id)
        .ok_or(BrokerRegistryFailureV1::PermissionDenied)?;
    if crate::audit::owned_session_stop::session_stopped(db, id)? {
        return Err(BrokerRegistryFailureV1::PermissionDenied.into());
    }
    Ok(())
}

/// The committed OIDC initiator session recorded on the native launch event
/// for `session_id`, if any. Returns `Ok(None)` when the preparation tables
/// are absent or no launch event exists for `session_id`.
fn launch_initiator_session(
    db: &Connection,
    session_id: &str,
    expected_principal_key: &str,
) -> anyhow::Result<Option<OidcInitiatorSessionV1>> {
    if !crate::audit::session_prepare::installed(db)? {
        return Ok(None);
    }
    let row: Option<(i64, String)> = db
        .query_row(
            "SELECT event_seq,event_hash FROM session_launches WHERE session_id=?1",
            [session_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((event_seq, event_hash)) = row else {
        return Ok(None);
    };
    let stored = db.query_row(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE seq=?1",
        [event_seq],
        crate::audit::row_event,
    )?;
    anyhow::ensure!(
        stored.hash == event_hash
            && stored.event.kind == crate::audit::session_prepare::LAUNCHED_KIND
            && stored.event.session_id.as_deref() == Some(session_id)
            && stored.event.data["session_id"].as_str() == Some(session_id),
        "retained session launch differs from its audit event"
    );
    if stored.event.data["principal_key"].as_str() != Some(expected_principal_key) {
        return Ok(None);
    }
    match stored.event.data.get("initiator_session") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let session: OidcInitiatorSessionV1 = serde_json::from_value(value.clone())?;
            session.validate()?;
            Ok(Some(session))
        }
    }
}

/// When an owned reservation is bound to a committed native launch, verify
/// that the engaged launch target revision is still current and active.
fn require_launch_target_current(
    db: &Connection,
    tenant: &str,
    launch_operation_id: &str,
) -> anyhow::Result<()> {
    if !crate::audit::session_prepare::installed(db)? {
        return Err(BrokerRegistryFailureV1::PermissionDenied.into());
    }
    let receipt_json: Option<String> = db
        .query_row(
            "SELECT receipt_json FROM session_launches WHERE operation_id=?1",
            [launch_operation_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(receipt_json) = receipt_json else {
        return Err(BrokerRegistryFailureV1::PermissionDenied.into());
    };
    let receipt: crate::control::session_control::SessionLaunchReceiptV1 =
        serde_json::from_str(&receipt_json)?;
    let row: Option<(i64, bool, String)> = db
        .query_row(
            "SELECT revision,active,payload_json FROM session_launch_targets WHERE launch_target_id=?1",
            [receipt.launch_target_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((revision, active, payload)) = row else {
        return Err(BrokerRegistryFailureV1::PermissionDenied.into());
    };
    let record: SessionLaunchTargetRecordV1 = serde_json::from_str(&payload)?;
    record.validate()?;
    permission(
        active
            && record.active
            && record.tenant_id == tenant
            && u64::try_from(revision)? == receipt.target_revision
            && record.revision == receipt.target_revision,
    )
}

/// Open-time replay of one attribution: the tenant binding, the event's
/// session, and the broker grant and credential binding retained before the
/// event, at the verified control time.
pub(in crate::audit) fn replay_attribution(
    db: &Connection,
    stored: &StoredEvent,
    attribution: &OwnedReservationAttributionV1,
) -> anyhow::Result<()> {
    let tenant: String = db.query_row(
        "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    // A reservation names its worker's session; a durable refusal has no
    // worker, so its event carries no session.
    let session = stored.event.session_id.as_deref();
    invalid(
        attribution.tenant_id == tenant
            && match attribution.worker_id {
                Some(_) => session == Some(attribution.session_id.as_str()),
                None => session.is_none(),
            }
            && stored.event.source == "gateway"
            && stored.event.provenance == "observed",
    )?;
    let at = crate::broker_registry::parse_time(&attribution.verified_at)?;
    // The grant and binding retained before the event covered it at the
    // verified control time; a refusal of that history is an integrity
    // failure of the source, never a closure.
    let identity = broker_identity(
        &attribution.tenant_id,
        &attribution.broker_id,
        &attribution.credential_id,
        attribution.binding_revision,
        attribution.grant_revision,
    )
    .map_err(|_| ControlFailure::InvalidRequest)?;
    crate::audit::workload::validate_broker_identity_at(db, &identity, at, stored.seq).map_err(
        |error| {
            if error.downcast_ref::<WorkloadFailureV1>().is_some()
                || error.downcast_ref::<BrokerRegistryFailureV1>().is_some()
            {
                ControlFailure::InvalidRequest.into()
            } else {
                error
            }
        },
    )?;
    let broker = crate::audit::broker_registry::broker_at(db, &attribution.broker_id, stored.seq)?
        .ok_or(ControlFailure::InvalidRequest)?;
    invalid(
        broker.incarnation_id == attribution.incarnation_id
            && covers_authority(&broker, attribution),
    )
}

/// Current nominative Session grant of the tenant, from the identity
/// projection of the caller's transaction. Absence is `None`.
pub(in crate::audit) fn current_session_grant(
    db: &Connection,
    tenant: &str,
    session_id: &str,
) -> anyhow::Result<Option<ResourceGrantV1>> {
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: session_id.to_owned(),
    };
    let grant: Option<ResourceGrantV1> = crate::audit::identity::json_row(
        db,
        "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
        &resource.key()?,
    )?;
    let Some(grant) = grant else {
        return Ok(None);
    };
    grant.validate()?;
    Ok((grant.active && grant.tenant_id == tenant && grant.resource == resource).then_some(grant))
}

/// Effect-point revalidation of the session's initiator (decision of 29
/// November 2026 on broker-driven effects): the owner of the nominative
/// Session grant is an active account with an active membership of the
/// tenant, in the grant's organization, that still holds every capability in
/// `required`. For an OIDC initiator (`HumanOidc`), the live gateway admission
/// predicate (`oidc`) MUST also verify that the committed launch's OIDC session
/// is still admitted in memory with every required capability inside its
/// capability ceiling; without a live predicate (or after logout, expiry,
/// revocation or gateway restart), OIDC initiators fail closed with
/// `PermissionDenied`.
fn require_initiator_with_capabilities(
    db: &Connection,
    tenant: &str,
    grant: &ResourceGrantV1,
    oidc: Option<OidcInitiatorAdmits<'_>>,
    required: &[HumanCapabilityV1],
) -> anyhow::Result<()> {
    let principal = grant.owner.key()?;
    match &grant.owner {
        PrincipalRefV1::HumanLocal { .. } => {}
        PrincipalRefV1::HumanOidc { .. } => {
            let admits = oidc.ok_or(BrokerRegistryFailureV1::PermissionDenied)?;
            let session = launch_initiator_session(db, &grant.resource.resource_id, &principal)?
                .ok_or(BrokerRegistryFailureV1::PermissionDenied)?;
            for &capability in required {
                permission(admits(&grant.owner, &session, capability))?;
            }
        }
        _ => return Err(BrokerRegistryFailureV1::PermissionDenied.into()),
    }
    let account: Option<HumanAccountV1> = crate::audit::identity::json_row(
        db,
        "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
        &principal,
    )?;
    permission(account.is_some_and(|account| account.active))?;
    let membership: Option<MembershipV1> = db
        .query_row(
            "SELECT payload_json FROM identity_memberships
             WHERE principal_key=?1 AND organization_scope=?2",
            params![principal, grant.organization_scope],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|json| serde_json::from_str(&json))
        .transpose()?;
    let Some(membership) = membership else {
        return Err(BrokerRegistryFailureV1::PermissionDenied.into());
    };
    membership.validate()?;
    permission(
        membership.active
            && membership.tenant_id == tenant
            && membership.principal.key()? == principal
            && membership.organization_scope == grant.organization_scope
            && required
                .iter()
                .all(|capability| membership.capabilities.contains(capability)),
    )
}

/// Effect-point revalidation of the session's initiator for launch/execution
/// steps: requires `LaunchSession`.
pub(in crate::audit) fn require_initiator(
    db: &Connection,
    tenant: &str,
    grant: &ResourceGrantV1,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> anyhow::Result<()> {
    require_initiator_with_capabilities(
        db,
        tenant,
        grant,
        oidc,
        &[HumanCapabilityV1::LaunchSession],
    )
}

/// The attribution of a worker reserved through the owned profile, or `None`
/// for a worker of another rail. A malformed or divergent admission record is
/// an error, never an absence.
pub(in crate::audit) fn worker_attribution(
    db: &Connection,
    worker: &WorkerV1,
) -> anyhow::Result<Option<(StoredEvent, Record)>> {
    // Only a supervision transition can be an owned reservation; another
    // rail's admission keeps its own decoder and is never attributed here.
    let kind: Option<String> = db
        .query_row(
            "SELECT e.kind FROM worker_mutations m JOIN events e ON e.seq=m.event_seq
             WHERE m.operation_id=?1",
            [&worker.admission_operation_id],
            |row| row.get(0),
        )
        .optional()?;
    if kind.as_deref() != Some(admission_codec::KIND) {
        return Ok(None);
    }
    let Some((stored, record)) = load_record(db, &worker.admission_operation_id)? else {
        return Ok(None);
    };
    if !matches!(record.input, Input::OwnedAdmission(_)) {
        return Ok(None);
    }
    let (_, legacy, attribution) = record.owned_admission()?;
    let reserved = legacy.worker.as_ref().ok_or(ControlFailure::Conflict)?;
    conflict(
        reserved.worker_id == worker.worker_id
            && reserved.attempt.attempt_id == worker.attempt.attempt_id
            && attribution.worker_id.as_deref() == Some(worker.worker_id.as_str()),
    )?;
    Ok(Some((stored, record)))
}

/// The attribution is still current for a new execution step: the broker's
/// current grant, for the same incarnation and still covering the reserved
/// authority and runtime kind, revalidated with its current credential binding
/// by the shared registry check (a rotated binding stays admitted; a grant
/// names one incarnation, so a later grant is a new incarnation, which never
/// takes the worker over), and the current nominative Session grant with its
/// initiator holding every capability in `required`. Any revocation closes the
/// operation as `PermissionDenied`; every other error keeps its class.
pub(in crate::audit) fn require_current_with_capabilities(
    db: &Connection,
    tenant: &str,
    attribution: &OwnedReservationAttributionV1,
    now: chrono::DateTime<chrono::Utc>,
    oidc: Option<OidcInitiatorAdmits<'_>>,
    required: &[HumanCapabilityV1],
) -> anyhow::Result<()> {
    // Every retained event precedes this check.
    let retained = i64::MAX;
    let broker = crate::audit::broker_registry::broker_at(db, &attribution.broker_id, retained)?
        .ok_or(BrokerRegistryFailureV1::PermissionDenied)?;
    permission(
        broker.incarnation_id == attribution.incarnation_id
            && covers_authority(&broker, attribution),
    )?;
    let binding = crate::audit::workload::prefix_binding(db, &broker.credential_id, retained)?
        .ok_or(BrokerRegistryFailureV1::PermissionDenied)?;
    let identity = broker_identity(
        tenant,
        &broker.broker_id,
        &broker.credential_id,
        binding.revision,
        broker.grant_revision,
    )?;
    closed(crate::audit::workload::validate_broker_identity_at(
        db, &identity, now, retained,
    ))?;
    // A durable human STOP closes every subsequent reservation step, claim, or
    // E3 opening immediately.
    require_unstopped(db, &attribution.session_id)?;
    let grant = current_session_grant(db, tenant, &attribution.session_id)?
        .ok_or(BrokerRegistryFailureV1::PermissionDenied)?;
    require_initiator_with_capabilities(db, tenant, &grant, oidc, required)?;
    if let Some(launch_op) = &attribution.launch_operation_id {
        require_launch_target_current(db, tenant, launch_op)?;
    }
    if let (Some(expected_tenant), Some(expected_session)) = (
        &attribution.egress_tenant_policy_digest,
        &attribution.egress_session_policy_digest,
    ) {
        let admitted =
            crate::audit::egress::current_egress_policy_admits(db, &attribution.session_id, now)?;
        permission(matches!(
            admitted,
            Some((ref current_tenant, ref current_session))
                if current_tenant == expected_tenant && current_session == expected_session
        ))?;
    }
    Ok(())
}

/// The attribution is still current for a non-export execution step (requires
/// `LaunchSession` on the session initiator).
pub(in crate::audit) fn require_current(
    db: &Connection,
    tenant: &str,
    attribution: &OwnedReservationAttributionV1,
    now: chrono::DateTime<chrono::Utc>,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> anyhow::Result<()> {
    require_current_with_capabilities(
        db,
        tenant,
        attribution,
        now,
        oidc,
        &[HumanCapabilityV1::LaunchSession],
    )
}

/// The attribution is still current for a workspace export step (`ExportRequest`,
/// `Export` helper arm, or `Export` helper start claim): requires BOTH
/// `LaunchSession` and `Export` on the session initiator's current active
/// membership (and live OIDC capability ceiling for OIDC initiators).
pub(in crate::audit) fn require_current_for_export(
    db: &Connection,
    tenant: &str,
    attribution: &OwnedReservationAttributionV1,
    now: chrono::DateTime<chrono::Utc>,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> anyhow::Result<()> {
    require_current_with_capabilities(
        db,
        tenant,
        attribution,
        now,
        oidc,
        &[HumanCapabilityV1::LaunchSession, HumanCapabilityV1::Export],
    )
}

/// What a settlement presenter may settle. The attributed broker incarnation
/// settles any never-claimed worker its evidence admits; a revocation only a
/// reserved worker (no CreateIssued, hence no runtime object), with `absent`
/// evidence it declares; a local operator any never-claimed worker its
/// evidence admits, under `SettleExecution` and with `declared` evidence.
pub(in crate::audit) fn require_presenter(
    settlement: &OwnedSettlementV1,
    worker: &WorkerV1,
) -> anyhow::Result<()> {
    match &settlement.presenter {
        OwnedSettlementPresenterV1::Broker { .. } => Ok(()),
        OwnedSettlementPresenterV1::Operator {
            principal,
            capability,
        } => invalid(
            matches!(
                principal,
                crate::identity::PrincipalRefV1::HumanLocal { .. }
            ) && principal.validate().is_ok()
                && *capability == HumanCapabilityV1::SettleExecution
                && settlement.request.provenance == OwnedSettlementProvenanceV1::Declared,
        ),
        OwnedSettlementPresenterV1::Revocation { .. } => {
            invalid(
                settlement.request.evidence == OwnedSettlementEvidenceV1::Absent
                    && settlement.request.provenance == OwnedSettlementProvenanceV1::Declared,
            )?;
            conflict(
                worker.state == WorkerStateV1::Reserved
                    && worker.attempt.create_operation_id.is_none(),
            )
        }
    }
}

/// The settlement presenter is the reservation's broker: its authenticated
/// incarnation; or the revocation of that broker that began its current
/// revoked span at `before_seq`, strictly after `reservation_seq` (its
/// latest registry operation before `before_seq`, whose result is revoked);
/// or a local operator once that incarnation could no longer present before
/// `before_seq` (or when a post-`StartClaim` worker entered `InDoubt` with a
/// permanently latched `allocation_inconsistent` history so the broker can
/// never produce a clean terminal observation). The operator's membership is
/// revalidated in the settling transaction only, like the session grant of a
/// reservation.
pub(in crate::audit) fn require_settlement_presenter(
    db: &Connection,
    settlement: &OwnedSettlementV1,
    worker: &WorkerV1,
    attribution: &OwnedReservationAttributionV1,
    reservation_seq: i64,
    before_seq: i64,
) -> anyhow::Result<()> {
    match &settlement.presenter {
        OwnedSettlementPresenterV1::Broker {
            broker_id,
            incarnation_id,
        } => invalid(
            broker_id == &attribution.broker_id && incarnation_id == &attribution.incarnation_id,
        ),
        OwnedSettlementPresenterV1::Revocation {
            operation_id,
            event_seq,
        } => {
            invalid(reservation_seq < *event_seq && *event_seq < before_seq)?;
            let row: Option<(String, i64, String)> = db
                .query_row(
                    "SELECT operation_id,event_seq,result_json FROM broker_registry_operations
                     WHERE broker_id=?1 AND event_seq<?2 ORDER BY event_seq DESC LIMIT 1",
                    params![&attribution.broker_id, before_seq],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            let (latest_op, latest_seq, result) = row.ok_or(ControlFailure::InvalidRequest)?;
            let broker: BrokerV1 = serde_json::from_str(&result)?;
            invalid(latest_op == *operation_id && latest_seq == *event_seq && broker.revoked)
        }
        OwnedSettlementPresenterV1::Operator { principal, .. } => invalid(
            matches!(
                principal,
                crate::identity::PrincipalRefV1::HumanLocal { .. }
            ) && principal.validate().is_ok()
                && (incarnation_retired(db, attribution, before_seq)?
                    || (worker.state == WorkerStateV1::InDoubt
                        && worker.attempt.start_operation_id.is_some()
                        && worker.allocation_inconsistent)),
        ),
    }
}

/// The attributed incarnation can no longer present at `before_seq`: its
/// broker is revoked, or a later grant names another incarnation.
pub(in crate::audit) fn incarnation_retired(
    db: &Connection,
    attribution: &OwnedReservationAttributionV1,
    before_seq: i64,
) -> anyhow::Result<bool> {
    let broker = crate::audit::broker_registry::broker_at(db, &attribution.broker_id, before_seq)?
        .ok_or(ControlFailure::InvalidRequest)?;
    Ok(broker.revoked || broker.incarnation_id != attribution.incarnation_id)
}

/// Revalidate the operator's selected `AuthorizedScopeV1` in the settling
/// transaction: an active local account (`HumanLocal`), Administration mode,
/// active membership holding `SettleExecution`, and matching
/// `authorization_revision`. Maps `IdentityFailureV1` refusals to
/// `BrokerRegistryFailureV1::PermissionDenied`.
pub(in crate::audit) fn require_operator_scope(
    tx: &CheckedTransaction<'_>,
    tenant: &str,
    scope: &crate::identity::AuthorizedScopeV1,
) -> anyhow::Result<crate::identity::AuthorizedScopeV1> {
    permission(matches!(
        scope.principal(),
        crate::identity::PrincipalRefV1::HumanLocal { .. }
    ))?;
    let current =
        crate::audit::identity::revalidate_scope_checked(tx, scope, tenant).map_err(|error| {
            if error.is::<crate::identity::IdentityFailureV1>() {
                anyhow::Error::from(BrokerRegistryFailureV1::PermissionDenied)
            } else {
                error
            }
        })?;
    permission(
        current.mode() == crate::identity::ContextModeV1::Administration
            && current.has_capability(HumanCapabilityV1::SettleExecution),
    )?;
    Ok(current)
}

/// Enforce that `session_id`'s resource grant belongs to `tenant` and matches
/// the operator's selected `organization_scope`. Preserves same-organization
/// settlement even if the session grant was later deactivated, while refusing
/// missing grants or cross-organization settlements with `PermissionDenied`.
pub(in crate::audit) fn require_worker_organization_scope(
    db: &Connection,
    tenant: &str,
    session_id: &str,
    organization_scope: &str,
) -> anyhow::Result<()> {
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: session_id.to_owned(),
    };
    let grant: Option<ResourceGrantV1> = crate::audit::identity::json_row(
        db,
        "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
        &resource.key()?,
    )?;
    let Some(grant) = grant else {
        return Err(BrokerRegistryFailureV1::PermissionDenied.into());
    };
    grant.validate()?;
    permission(
        grant.tenant_id == tenant
            && grant.resource == resource
            && grant.organization_scope == organization_scope,
    )
}

/// The nominative operator of a settlement, revalidated in the caller's
/// transaction: an active local account with an active membership of the
/// tenant that holds `SettleExecution`. An OIDC operator is refused until the
/// identity lot can re-check its admitted session (fail-closed). Any refusal
/// is `PermissionDenied`.
#[cfg(test)]
pub(in crate::audit) fn require_operator(
    db: &Connection,
    tenant: &str,
    operator: &crate::identity::PrincipalRefV1,
) -> anyhow::Result<()> {
    permission(matches!(
        operator,
        crate::identity::PrincipalRefV1::HumanLocal { .. }
    ))?;
    let principal = operator.key()?;
    let account: Option<HumanAccountV1> = crate::audit::identity::json_row(
        db,
        "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
        &principal,
    )?;
    permission(account.is_some_and(|account| account.active))?;
    let mut statement =
        db.prepare("SELECT payload_json FROM identity_memberships WHERE principal_key=?1")?;
    let memberships = statement
        .query_map([&principal], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut held = false;
    for json in memberships {
        let membership: MembershipV1 = serde_json::from_str(&json)?;
        membership.validate()?;
        held |= membership.active
            && membership.tenant_id == tenant
            && membership.principal.key()? == principal
            && membership
                .capabilities
                .contains(&HumanCapabilityV1::SettleExecution);
    }
    permission(held)
}

/// The owned attribution of `worker_id`, presented by the engaged broker and
/// incarnation of the caller's transaction: an absent worker is `NotFound`, a
/// worker of another rail a conflict, and another broker or incarnation of the
/// tenant `PermissionDenied`.
pub(in crate::audit) fn presented_attribution(
    db: &Connection,
    worker_id: &str,
    broker: (&str, &str),
) -> anyhow::Result<OwnedReservationAttributionV1> {
    let worker = load_worker(db, worker_id)?.ok_or(ControlFailure::NotFound)?;
    let (_, record) = worker_attribution(db, &worker)?.ok_or(ControlFailure::Conflict)?;
    let (_, _, attribution) = record.owned_admission()?;
    permission(attribution.broker_id == broker.0 && attribution.incarnation_id == broker.1)?;
    Ok(attribution.clone())
}

/// A revoked attribution closes the operation: a deterministic conflict,
/// never a retryable unavailability. Other errors keep their class.
pub(in crate::audit) fn closed_as_conflict(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<BrokerRegistryFailureV1>()
        == Some(&BrokerRegistryFailureV1::PermissionDenied)
    {
        ControlFailure::Conflict.into()
    } else {
        error
    }
}

/// The owned attribution of a worker, for the execution-set entries that
/// compare the presented broker with the engaged one in their transaction.
/// `None` for a worker of another rail.
// The execution-set entries (native-session lot) are the consumers.
#[allow(dead_code)]
pub(in crate::audit) fn owned_worker_attribution(
    db: &Connection,
    worker_id: &str,
) -> anyhow::Result<Option<OwnedReservationAttributionV1>> {
    let Some(worker) = load_worker(db, worker_id)? else {
        return Ok(None);
    };
    let Some((_, record)) = worker_attribution(db, &worker)? else {
        return Ok(None);
    };
    let (_, _, attribution) = record.owned_admission()?;
    Ok(Some(attribution.clone()))
}

/// The execution reopened by the `start_operation_id` of its consumed claim:
/// the worker, the claim record and the exact reservation record and
/// receipt. Only an owned reservation answers; any other rail or a claim that
/// does not name its worker is a conflict.
// The owned E3 opening is the production consumer; its route is pending.
#[allow(dead_code)]
pub(in crate::audit) struct OwnedExecution {
    pub(in crate::audit) worker: WorkerV1,
    pub(in crate::audit) claim: (StoredEvent, Record),
    pub(in crate::audit) reservation: (StoredEvent, Record),
}

#[allow(dead_code)]
pub(in crate::audit) fn execution_by_start_operation(
    db: &Connection,
    start_operation_id: &str,
) -> anyhow::Result<Option<OwnedExecution>> {
    uuid(start_operation_id)?;
    let worker_id: Option<String> = db
        .query_row(
            "SELECT worker_id FROM worker_attempts WHERE start_operation_id=?1",
            [start_operation_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(worker_id) = worker_id else {
        return Ok(None);
    };
    let worker = load_worker(db, &worker_id)?.ok_or(ControlFailure::Conflict)?;
    conflict(worker.attempt.start_operation_id.as_deref() == Some(start_operation_id))?;
    let claim = load_record(db, start_operation_id)?.ok_or(ControlFailure::Conflict)?;
    let Input::WorkerClaim(request) = &claim.1.input else {
        return Err(ControlFailure::Conflict.into());
    };
    conflict(
        request.worker_id == worker.worker_id && request.attempt_id == worker.attempt.attempt_id,
    )?;
    let reservation = worker_attribution(db, &worker)?.ok_or(ControlFailure::Conflict)?;
    conflict(reservation.0.seq < claim.0.seq)?;
    Ok(Some(OwnedExecution {
        worker,
        claim,
        reservation,
    }))
}

/// Owned authority of an E3 opening for `worker_id`/`attempt_id`: the claim
/// consumed by the worker's attempt, found by its `start_operation_id`, leads
/// to the exact reservation, whose attribution must name the authenticated
/// broker and incarnation and still be current. A historical or foreign
/// reservation never authorizes a fresh opening.
pub(in crate::audit) fn require_opening_authority(
    db: &Connection,
    tenant: &str,
    worker_id: &str,
    attempt_id: &str,
    broker: (&str, &str),
    now: chrono::DateTime<chrono::Utc>,
    oidc: Option<OidcInitiatorAdmits<'_>>,
) -> anyhow::Result<OwnedExecution> {
    let worker = load_worker(db, worker_id)?.ok_or(ControlFailure::NotFound)?;
    conflict(worker.attempt.attempt_id == attempt_id)?;
    let start = worker
        .attempt
        .start_operation_id
        .as_deref()
        .ok_or(ControlFailure::Conflict)?;
    let execution = execution_by_start_operation(db, start)?.ok_or(ControlFailure::Conflict)?;
    let (_, _, attribution) = execution.reservation.1.owned_admission()?;
    permission(
        attribution.broker_id == broker.0
            && attribution.incarnation_id == broker.1
            && attribution.attempt_id.as_deref() == Some(attempt_id),
    )?;
    require_current(db, tenant, attribution, now, oidc)?;
    Ok(execution)
}
