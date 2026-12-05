//! Own-source Business reads, with the complete checked transaction protocol.
//! No neighboring connection, metadata snapshot or recovery participates here.
use super::*;
use crate::identity::*;
mod recent;

mod egress_policy;

/// Existing durable projection markers; coverage metadata, never identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct HumanDiscoveryGeneration {
    authorization_revision: u64,
    workload_history_event: Option<i64>,
}

#[derive(Debug)]
pub(crate) struct HumanDiscoveryStale;

impl std::fmt::Display for HumanDiscoveryStale {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("human source discovery generation differs")
    }
}

impl std::error::Error for HumanDiscoveryStale {}

impl HumanDiscoveryGeneration {
    /// Test-only: the next authorization revision, as a delegated change
    /// would publish it.
    #[cfg(test)]
    pub(crate) fn advanced_for_test(self) -> Self {
        Self {
            authorization_revision: self.authorization_revision + 1,
            ..self
        }
    }
    pub(super) fn after_delegated_change(
        self,
        observed: Self,
        receipt_revision: u64,
    ) -> Result<Option<Self>, HumanDiscoveryStale> {
        if observed == self {
            return Ok(None);
        }
        if self.workload_history_event == observed.workload_history_event
            && self.authorization_revision.checked_add(1) == Some(observed.authorization_revision)
            && observed.authorization_revision == receipt_revision
        {
            return Ok(Some(observed));
        }
        Err(HumanDiscoveryStale)
    }
}

pub(super) fn discovery_generation(
    tx: &CheckedTransaction<'_>,
) -> anyhow::Result<HumanDiscoveryGeneration> {
    Ok(HumanDiscoveryGeneration {
        authorization_revision: identity::authorization_revision(tx)?,
        workload_history_event: tx.query_row(
            "SELECT MAX(event_seq) FROM workload_binding_history",
            [],
            |row| row.get(0),
        )?,
    })
}

impl Store {
    pub(crate) fn owned_redaction_covers(&self, redactor: &Redactor) -> bool {
        self.redactor.covers(redactor)
    }
    #[cfg(test)]
    pub(crate) fn modern_test_hold_mutex(
        &self,
        ready: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        let _held = self.db.lock().unwrap();
        ready.send(()).unwrap();
        release.recv().unwrap();
    }
    #[cfg(test)]
    pub(crate) fn modern_test_limit_audit_pages(
        &self,
    ) -> anyhow::Result<HumanAuditPageLimitGuard<'_>> {
        let db = self
            .db
            .try_lock()
            .map_err(|_| anyhow::anyhow!("fixture store busy"))?;
        let previous: i64 = db.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
        let pages: i64 = db.pragma_query_value(None, "page_count", |row| row.get(0))?;
        let limit = pages
            .checked_add(1)
            .context("fixture page limit overflow")?;
        anyhow::ensure!(previous > limit, "fixture page limit must reduce capacity");
        let applied = (|| -> anyhow::Result<()> {
            db.pragma_update(None, "max_page_count", limit)?;
            let actual: i64 = db.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
            anyhow::ensure!(actual == limit, "fixture page limit was not applied");
            Ok(())
        })();
        if let Err(error) = applied {
            db.pragma_update(None, "max_page_count", previous)?;
            let restored: i64 = db.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
            anyhow::ensure!(
                restored == previous,
                "fixture page limit restoration failed"
            );
            return Err(error);
        }
        Ok(HumanAuditPageLimitGuard {
            store: self,
            previous,
            active: true,
        })
    }
    #[cfg(test)]
    pub(crate) fn modern_test_human_usage(&self) -> Value {
        let capacity = self.supervision_lease.capacity.lock().unwrap();
        json!({"tenant":capacity.tenant,"principals":capacity.principals})
    }
    /// Also the transaction of the owned human broker projection
    /// (`human_brokers::owned`), so that read keeps this exact protocol.
    pub(super) fn with_modern_read<T>(
        &self,
        access: &HumanSourceAccess<'_>,
        read: impl FnOnce(&CheckedTransaction<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.with_scoped_nowait(access, StoreOperationClass::Business, |db| {
            let tx =
                self.begin_checked_with_access(db, Some(access), StoreOperationClass::Business)?;
            let result = read(&tx)?;
            self.commit_checked(tx)?;
            Ok(result)
        })
    }

    /// OIDC discovery and its later audited revalidation each observe one
    /// retained generation in the same immediate Business transaction as their
    /// read. A stale observation rolls back before publishing a read receipt.
    pub(super) fn with_modern_discovery_read<T>(
        &self,
        access: &HumanSourceAccess<'_>,
        expected: HumanDiscoveryGeneration,
        read: impl FnOnce(&CheckedTransaction<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.with_modern_read(access, |tx| {
            anyhow::ensure!(discovery_generation(tx)? == expected, HumanDiscoveryStale);
            let value = read(tx)?;
            anyhow::ensure!(discovery_generation(tx)? == expected, HumanDiscoveryStale);
            Ok(value)
        })
    }
    pub(crate) fn modern_authenticate_local_digest(
        &self,
        access: &HumanSourceAccess<'_>,
        digest: &[u8; 32],
    ) -> anyhow::Result<Option<VerifiedLocalCredentialV1>> {
        self.with_modern_read(access, |tx| {
            // Historical workload ownership is a class collision even after
            // revocation or rotation; the actual own source decides presence.
            let workload: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM workload_digests WHERE sha256_digest=?1)",
                [hex::encode(digest)],
                |row| row.get(0),
            )?;
            anyhow::ensure!(!workload, "human credential class is ambiguous");
            self.authenticate_local_digest_checked(tx, digest)
        })
    }

    pub(crate) fn modern_human_profile(
        &self,
        access: &HumanSourceAccess<'_>,
        principal: &PrincipalRefV1,
        transient: &Redactor,
    ) -> anyhow::Result<human::HumanProfileSnapshotV1> {
        self.with_modern_read(access, |tx| {
            self.human_profile_checked(tx, principal, transient)
        })
    }

    pub(crate) fn modern_human_profile_at_generation(
        &self,
        access: &HumanSourceAccess<'_>,
        expected: HumanDiscoveryGeneration,
        principal: &PrincipalRefV1,
        transient: &Redactor,
    ) -> anyhow::Result<human::HumanProfileSnapshotV1> {
        self.with_modern_discovery_read(access, expected, |tx| {
            self.human_profile_checked(tx, principal, transient)
        })
    }

    pub(crate) fn modern_authorize_human_context(
        &self,
        access: &HumanSourceAccess<'_>,
        principal: &PrincipalRefV1,
        membership_id: &str,
        revision: u64,
        mode: ContextModeV1,
    ) -> anyhow::Result<AuthorizedScopeV1> {
        let key = principal.key()?;
        self.with_modern_read(access, |tx| {
            self.authorize_human_context_checked(tx, principal, &key, membership_id, revision, mode)
        })
    }

    pub(crate) fn modern_human_resources(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        after: &str,
        window: crate::identity::RegistryWindow<'_>,
        transient: &Redactor,
    ) -> anyhow::Result<HumanStorePageV1<HumanResourceItemV1>> {
        human::validate_resource_page(after, window.limit)?;
        self.with_modern_read(access, |tx| {
            self.human_resources_checked(tx, scope, after, window, transient)
        })
    }

    /// Read one authorized selection. Native SQLite supports resource content
    /// and export. Live polls remain metadata-only.
    // Each argument is a distinct authorized selection input; keep the explicit signature.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn modern_human_events(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        filter: &HumanEventFilterV1,
        after: i64,
        upper: Option<i64>,
        limit: usize,
        transient: &Redactor,
    ) -> anyhow::Result<HumanEventPollV1> {
        anyhow::ensure!(
            filter.event_id.as_deref().is_none_or(|event_id| {
                    limit == 1
                        && filter.resource.is_none()
                        && after == 0
                        && upper.is_none()
                        && uuid::Uuid::parse_str(event_id)
                            .is_ok_and(|uuid| uuid.to_string() == event_id)
                })
                && (!filter.export || (filter.resource.is_some() && filter.event_id.is_none() && !filter.stream))
                && (filter.view == HumanReadViewV1::Metadata || filter.resource.is_some() || filter.event_id.is_some())
                // A metadata stream poll: never a single-event lookup. The
                // checked read records a `stream` receipt only for a batch.
                && (!filter.stream || (filter.event_id.is_none() && filter.view == HumanReadViewV1::Metadata))
                && (1..=HUMAN_MAX_PAGE_ITEMS).contains(&limit)
                && after >= 0,
            IdentityFailureV1::InvalidRequest
        );
        self.with_modern_read(access, |tx| {
            if (filter.export || filter.view == HumanReadViewV1::Content)
                && !human::native_event_content(tx)?
            {
                return Err(IdentityFailureV1::MigrationRequired.into());
            }
            self.human_events_checked(tx, scope, filter, after, upper, limit, transient)
        })
    }

    /// Streaming startup-only producer. The consumer charges each fixed-size
    /// candidate before accumulation. Historical positive ownership is kept.
    pub(crate) fn modern_visit_candidates(
        &self,
        access: &HumanSourceAccess<'_>,
        mut visit: impl FnMut([u8; 32], bool) -> anyhow::Result<()>,
    ) -> anyhow::Result<HumanDiscoveryGeneration> {
        self.with_modern_read(access, |tx| {
            let mut statement = tx.prepare("SELECT digest,0 FROM identity_credentials UNION ALL SELECT sha256_digest,1 FROM workload_digests ORDER BY 1,2 LIMIT 65537")?;
            let mut rows = statement.query([])?;
            let mut count = 0usize;
            while let Some(row) = rows.next()? {
                count = count.checked_add(1).ok_or_else(|| anyhow::anyhow!("human discovery capacity exceeded"))?;
                anyhow::ensure!(count <= 65536, "human discovery capacity exceeded");
                // Bound the SQL value before allocating a String/Vec.
                let value = row.get_ref(0)?.as_str()?;
                anyhow::ensure!(
                    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "invalid discovery digest"
                );
                let mut digest = [0u8; 32];
                hex::decode_to_slice(value, &mut digest)?;
                visit(digest, row.get::<_, bool>(1)?)?;
            }
            discovery_generation(tx)
        })
    }

    /// Streaming startup-only producer for C07 broker candidate isolation:
    /// visits ONLY active, non-revoked, unexpired `broker` credential digests
    /// whose broker grant is also active, unexpired, and bound to the same
    /// credential and incarnation. Historical revoked/expired brokers and
    /// worker credentials are excluded so they can be fast-rejected in memory.
    pub(crate) fn modern_visit_active_broker_candidates(
        &self,
        access: &HumanSourceAccess<'_>,
        mut visit: impl FnMut([u8; 32]) -> anyhow::Result<()>,
    ) -> anyhow::Result<HumanDiscoveryGeneration> {
        self.with_modern_read(access, |tx| {
            let now = chrono::Utc::now();
            let mut statement = tx.prepare(
                "SELECT sha256_digest, payload_json FROM workload_bindings ORDER BY sha256_digest LIMIT 65537",
            )?;
            let mut broker_stmt =
                tx.prepare("SELECT payload_json FROM broker_registry_brokers WHERE broker_id=?1")?;
            let mut rows = statement.query([])?;
            let mut count = 0usize;
            while let Some(row) = rows.next()? {
                count = count
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("human discovery capacity exceeded"))?;
                anyhow::ensure!(count <= 65536, "human discovery capacity exceeded");
                let value = row.get_ref(0)?.as_str()?;
                anyhow::ensure!(
                    value.len() == 64
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "invalid discovery digest"
                );
                let payload_json = row.get_ref(1)?.as_str()?;
                let binding: crate::workload::WorkloadBinding =
                    serde_json::from_str(payload_json)?;
                anyhow::ensure!(
                    crate::audit::constant_time_eq(
                        binding.sha256_digest.as_bytes(),
                        value.as_bytes(),
                    ),
                    "workload binding digest mismatch"
                );
                let crate::workload::WorkloadSubjectV1::Broker {
                    broker_id,
                    incarnation_id,
                } = &binding.subject
                else {
                    continue;
                };
                if binding.revoked || now >= crate::broker_registry::parse_time(&binding.expires_at)?
                {
                    continue;
                }
                let Some(broker_json) = broker_stmt
                    .query_row([broker_id.as_str()], |r| r.get::<_, String>(0))
                    .optional()?
                else {
                    continue;
                };
                let broker: crate::broker_registry::BrokerV1 = serde_json::from_str(&broker_json)?;
                anyhow::ensure!(
                    broker.broker_id == *broker_id,
                    "broker registry identity mismatch"
                );
                if broker.revoked
                    || broker.credential_id != binding.credential_id
                    || broker.incarnation_id != *incarnation_id
                    || now >= crate::broker_registry::parse_time(&broker.not_after)?
                {
                    continue;
                }
                let mut digest = [0u8; 32];
                hex::decode_to_slice(value, &mut digest)?;
                visit(digest)?;
            }
            discovery_generation(tx)
        })
    }
    /// Coverage-generation observation only, never a principal or permission.
    pub(crate) fn modern_discovery_generation(
        &self,
        access: &HumanSourceAccess<'_>,
    ) -> anyhow::Result<HumanDiscoveryGeneration> {
        self.with_modern_read(access, discovery_generation)
    }
}

/// Logical SQLite page cap for private fixtures, absent from production builds.
#[cfg(test)]
pub(crate) struct HumanAuditPageLimitGuard<'a> {
    store: &'a Store,
    previous: i64,
    active: bool,
}
#[cfg(test)]
impl HumanAuditPageLimitGuard<'_> {
    fn restore_limit(&self) -> anyhow::Result<()> {
        let db = self
            .store
            .db
            .try_lock()
            .map_err(|_| anyhow::anyhow!("fixture store busy"))?;
        db.pragma_update(None, "max_page_count", self.previous)?;
        let actual: i64 = db.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
        anyhow::ensure!(
            actual == self.previous,
            "fixture page limit restoration failed"
        );
        Ok(())
    }
    pub(crate) fn restore(mut self) -> anyhow::Result<()> {
        self.restore_limit()?;
        self.active = false;
        Ok(())
    }
}
#[cfg(test)]
impl Drop for HumanAuditPageLimitGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            // Best-effort unwind cleanup never waits behind a failed request.
            // The normal path calls restore() and verifies the prior limit.
            let _ = self.restore_limit();
        }
    }
}

#[cfg(test)]
mod journal_tests;
#[cfg(test)]
mod tests;
