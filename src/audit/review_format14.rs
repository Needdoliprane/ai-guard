//! Closed extension of tenant13. This replay proves descriptive consistency;
//! it never constructs ownership, an epoch, an incarnation or launch consent.
use super::review_authority::ReviewAuthorityFailure;
use super::*;

/// The parent composes these with every exact object from format13.
pub(super) fn schema_objects()
-> impl Iterator<Item = &'static (&'static str, &'static str, &'static str)> {
    review_authority::SCHEMA.iter()
}

/// SQLite's automatic indexes are part of the exact new14 profile as well.
pub(super) fn auto_index_counts() -> impl Iterator<Item = &'static (&'static str, u32)> {
    review_authority::AUTO_INDEX_COUNTS.iter()
}

fn exact(value: bool) -> anyhow::Result<()> {
    if value {
        Ok(())
    } else {
        Err(ReviewAuthorityFailure::Mismatch.into())
    }
}

/// Validate the review authority history and its shared source, namespace and
/// tenant. Shared runner review bindings are forbidden in V1.
/// Exact SQLite DDL and every inherited replay remain the parent's job.
pub(super) fn validate(db: &Connection) -> anyhow::Result<()> {
    let format = crate::audit::fresh_tenant::inherited_format(db)?;
    exact(matches!(format, 14 | 15))?;
    let tenant: String = db.query_row(
        "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    crate::tenancy::validate_tenant_id(&tenant)?;
    let authority = review_authority::replay(db)?;
    exact(authority.anchor.tenant_id == tenant)?;
    let forbidden_bindings: i64 = db.query_row(
        "SELECT count(*) FROM events WHERE lower(kind) GLOB 'control.review_binding.*' OR lower(kind) = 'control.review_binding'",
        [],
        |row| row.get(0),
    )?;
    exact(forbidden_bindings == 0)
}

#[cfg(test)]
mod tests;
