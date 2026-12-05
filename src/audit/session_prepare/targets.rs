//! Public launch choices for one revalidated personal context.
use super::*;
use crate::identity::{HUMAN_MAX_PAGE_ITEMS, HumanReadReceiptV1};

// Cap work even in an organization with very few nominative matches. The
// extra key reads no payload and only the continuation token carries progress.
pub(crate) const MAX_CATALOG_ROWS_PER_READ: i64 = 256;

#[derive(Serialize)]
pub(crate) struct LaunchChoice {
    launch_target_id: Uuid,
    revision: String,
    display_name: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    conversation_unavailable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    conversation: Option<crate::control::owned_conversation::ConversationSelectionV2>,
}

pub(crate) struct LaunchChoicePage {
    pub(crate) items: Vec<LaunchChoice>,
    pub(crate) after: i64,
    pub(crate) has_more: bool,
    pub(crate) evaluated_at: String,
    pub(crate) receipt: HumanReadReceiptV1,
}

impl Store {
    pub(crate) fn session_launch_targets(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        after: i64,
        limit: usize,
        transient: &Redactor,
    ) -> anyhow::Result<LaunchChoicePage> {
        anyhow::ensure!(
            (1..=HUMAN_MAX_PAGE_ITEMS).contains(&limit) && after >= 0,
            IdentityFailureV1::InvalidRequest
        );
        self.with_modern_read(access, |tx| {
            let current = authorize_prepare(tx, scope, &self.tenant_id)?;
            let now = self.control_now();
            let evaluated_at = crate::broker_registry::format_time(now);
            // Compare the exact components of the human identity. JSON object
            // key order is immaterial. Apply the nominative policy before LIMIT
            // and before reading any execution material into this projection.
            let (kind, first_key, first, second_key, second) = match current.principal() {
                PrincipalRefV1::HumanLocal { installation_id, account_id } =>
                    ("human_local", "$.installation_id", installation_id, "$.account_id", account_id),
                PrincipalRefV1::HumanOidc { issuer, subject } =>
                    ("human_oidc", "$.issuer", issuer, "$.subject", subject),
                _ => return Err(IdentityFailureV1::PermissionDenied.into()),
            };
            let next_window: Option<i64> = tx.query_row(
                "SELECT rowid FROM session_launch_targets WHERE rowid>?1 ORDER BY rowid LIMIT 1 OFFSET ?2",
                params![after, MAX_CATALOG_ROWS_PER_READ],
                |row| row.get(0),
            ).optional()?;
            let end = next_window.map_or(i64::MAX, |id| id - 1);
            let mut query = tx.prepare(
                "SELECT t.rowid,t.launch_target_id,t.revision,json_extract(t.payload_json,'$.display_name'),json_extract(t.payload_json,'$.execution.template.conversation'),json_extract(t.payload_json,'$.execution.broker_id')
                 FROM session_launch_targets t
                 WHERE t.rowid>?1 AND t.rowid<=?10 AND t.tenant_id=?2 AND t.organization_scope=?3 AND t.active=1
                   AND json_extract(t.payload_json,'$.version')=2
                   AND json_extract(t.payload_json,'$.active')=1
                   AND json_extract(t.payload_json,'$.tenant_id')=t.tenant_id
                   AND json_extract(t.payload_json,'$.organization_scope')=t.organization_scope
                   AND json_extract(t.payload_json,'$.launch_target_id')=t.launch_target_id
                   AND json_extract(t.payload_json,'$.revision')=t.revision
                   AND EXISTS (SELECT 1 FROM json_each(t.payload_json,'$.launchers') p
                               WHERE json_extract(p.value,'$.kind')=?4
                               AND json_extract(p.value,?5)=?6 AND json_extract(p.value,?7)=?8)
                 ORDER BY t.rowid LIMIT ?9"
            )?;
            let mut rows = query.query(params![after, current.tenant_id(), current.organization_scope(),
                kind, first_key, first, second_key, second, i64::try_from(limit + 1)?, end])?;
            let mut items = Vec::new();
            let mut position = after;
            let mut has_more = false;
            let redactor = self.redactor_union(transient);
            while let Some(row) = rows.next()? {
                if items.len() == limit {
                    has_more = true;
                    break;
                }
                let id: String = row.get(1)?;
                let revision: i64 = row.get(2)?;
                let selected = SessionLaunchTargetSelectionV1::parse(&id, &revision.to_string())?;
                let name: Option<String> = row.get(3)?;
                if let Some(name) = &name {
                    crate::control::session_control::validate_target_display_name(name)?;
                }
                let conversation = row.get::<_,Option<String>>(4)?
                    .map(|json| serde_json::from_str::<crate::control::owned_conversation::ConversationSelectionV2>(&json))
                    .transpose()?;
                let conversation_unavailable = if let Some(selection) = &conversation {
                    selection.validate()?;
                    !self.conversation_capable(tx, &row.get::<_, String>(5)?, now)?
                } else {
                    false
                };
                items.push(LaunchChoice {
                    conversation_unavailable,
                    conversation: conversation.filter(|_| !conversation_unavailable),
                    launch_target_id: selected.launch_target_id(),
                    revision: revision.to_string(),
                    display_name: name.filter(|name| redactor.text(name) == *name),
                });
                position = row.get(0)?;
            }
            if !has_more && next_window.is_some() {
                // All readable items in this window were returned. The next
                // request starts after its last inspected position, even when
                // this page contains no visible choices.
                position = end;
                has_more = true;
            }
            drop(rows);
            drop(query);
            let public = serde_json::to_value(&items)?;
            anyhow::ensure!(redactor.value(&public) == public, "launch choices require redaction");
            let receipt = self.record_human_read_checked(tx, current.principal(), Some(&current),
                "session_launch_options", items.len(), transient)?;
            Ok(LaunchChoicePage { items, after: position, has_more, evaluated_at, receipt })
        })
    }
}
