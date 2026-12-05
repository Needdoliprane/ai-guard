//! A revoked right is a fence even if restored between broker polls. Only
//! mutations of the opening's owner, membership or session can close its epoch.
use super::*;
use crate::identity::IdentityChangeV1;

pub(super) fn withdrawal(
    db: &Connection,
    session: Uuid,
    opened_at: i64,
) -> anyhow::Result<Option<i64>> {
    let (principal,member,org):(String,String,String)=db.query_row(
        "SELECT json_extract(e.payload,'$.data.principal_key'),json_extract(e.payload,'$.data.membership_id'),json_extract(e.payload,'$.data.organization_scope')
        FROM session_launches l JOIN events e ON e.seq=l.event_seq AND e.hash=l.event_hash WHERE l.session_id=?1",
        [session.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let account: crate::identity::HumanAccountV1 = identity::json_row(
        db,
        "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
        &principal,
    )?
    .ok_or(IdentityFailureV1::PermissionDenied)?;
    let owner_key = match &account.principal {
        PrincipalRefV1::HumanLocal { account_id, .. } => account_id,
        PrincipalRefV1::HumanOidc { subject, .. } => subject,
        _ => return Err(IdentityFailureV1::PermissionDenied.into()),
    };
    let mut statement=db.prepare(
        "SELECT seq,json_extract(payload,'$.data.mutation.change') FROM events INDEXED BY owned_conversation_rights
        WHERE kind='control.identity.mutation' AND coalesce(json_extract(payload,'$.data.mutation.change.membership.membership_id'),json_extract(payload,'$.data.mutation.change.grant.resource.resource_id'),json_extract(payload,'$.data.mutation.change.account.principal.account_id'),json_extract(payload,'$.data.mutation.change.account.principal.subject')) IN (?1,?2,?3)
        AND seq>?4 ORDER BY seq")?;
    let session_id = session.to_string();
    let mut rows = statement.query(params![member, session_id, owner_key, opened_at])?;
    while let Some(row) = rows.next()? {
        let change: IdentityChangeV1 = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let revoked = match change {
            IdentityChangeV1::Account {
                account: changed, ..
            } => changed.principal == account.principal && !changed.active,
            IdentityChangeV1::Membership { membership, .. } => {
                membership.membership_id == member
                    && (!membership.active
                        || membership.principal != account.principal
                        || membership.organization_scope != org
                        || !membership
                            .capabilities
                            .contains(&HumanCapabilityV1::LaunchSession)
                        || !membership
                            .capabilities
                            .contains(&HumanCapabilityV1::SendSessionMessage))
            }
            IdentityChangeV1::ResourceGrant { grant, .. } => {
                grant.resource.kind == ResourceKindV1::Session
                    && grant.resource.resource_id == session_id
                    && (!grant.active
                        || grant.owner != account.principal
                        || grant.organization_scope != org)
            }
            IdentityChangeV1::Credential { .. } => false,
        };
        if revoked {
            return Ok(Some(row.get(0)?));
        }
    }
    Ok(None)
}
