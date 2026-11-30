//! The Auth5 connection check inside the live epoch's frame: two owner
//! revalidations framed against four through `physical`, and a manifest
//! substituted inside the physical comparison refused by the trailing owner
//! check on both paths. Real private fixtures; no owner or SQLite is mocked.
use super::*;
use crate::audit::authentication::{durable, source_authority};
use crate::audit::read_test_observer::{error_class, manifest_revalidations, substitute_inode};
use crate::control_fs::cost_probe::EXCLUSIVE;
use anyhow::Context as _;

const MANIFEST: &str = "authority.json";

/// The removed shape: `physical` keeps its own owner revalidations inside the
/// epoch's two checks.
fn unframed(
    access: &AuthenticationSourceAccess<'_>,
    f: &OwnedFixture,
    db: &rusqlite::Connection,
) -> Result<()> {
    access.check(false)?;
    source_authority::physical(&f.audit.inner.backing, db, &f.source)?;
    access.check(false)
}

fn framed(
    access: &AuthenticationSourceAccess<'_>,
    f: &OwnedFixture,
    db: &rusqlite::Connection,
) -> Result<()> {
    access.validate_connection(
        f.audit.inner.review_source.as_ref(),
        &f.audit.inner.backing,
        db,
        false,
    )
}

#[test]
fn auth5_framed_check_runs_two_owner_revalidations_against_four_through_physical() -> Result<()> {
    let f = OwnedFixture::native(8);
    let epoch = f.owner.try_read_epoch()?;
    let access = AuthenticationSourceAccess::read(&epoch, &f.source)?;
    let db = durable::connection(&f.audit.inner.backing, true)?;
    let manifest = f._temporary.path().join(MANIFEST);
    let _exclusive = EXCLUSIVE.blocking_lock();
    assert_eq!(
        manifest_revalidations(&manifest, || framed(&access, &f, &db))?,
        2
    );
    assert_eq!(
        manifest_revalidations(&manifest, || unframed(&access, &f, &db))?,
        4
    );
    Ok(())
}

#[test]
fn auth5_manifest_substituted_inside_the_comparison_is_refused_on_both_paths() -> Result<()> {
    for is_framed in [true, false] {
        let f = OwnedFixture::native(8);
        let epoch = f.owner.try_read_epoch()?;
        let access = AuthenticationSourceAccess::read(&epoch, &f.source)?;
        let db = durable::connection(&f.audit.inner.backing, true)?;
        let directory = f._temporary.path().to_owned();
        let hooked = directory.clone();
        let mut done = false;
        // `physical_between_epoch_checks` reaches the backing's name check
        // through `verify_connection_main`: the manifest changes in between.
        f.audit.inner.backing.test_hook.set(move || {
            if !done {
                done = true;
                substitute_inode(&hooked, MANIFEST)?;
            }
            Ok(())
        });
        let result = if is_framed {
            framed(&access, &f, &db)
        } else {
            unframed(&access, &f, &db)
        };
        let path = if is_framed { "framed" } else { "former" };
        let error = result
            .err()
            .with_context(|| format!("{path}: a substituted manifest must be refused"))?;
        assert_eq!(
            error_class(&error),
            "owner/human_authority_owner_invalid",
            "{path}"
        );
        assert!(!f.owner.admission_available(), "{path}");
        assert!(
            directory.join(format!("{MANIFEST}.preserved")).exists(),
            "{path}: the substitution ran inside the comparison"
        );
    }
    Ok(())
}

/// The count alone cannot pin the order: the leading owner check must refuse a
/// manifest substituted after the access was granted, before the physical
/// comparison reaches the backing at all.
#[test]
fn auth5_manifest_substituted_before_the_call_is_refused_before_the_comparison() -> Result<()> {
    let f = OwnedFixture::native(8);
    let epoch = f.owner.try_read_epoch()?;
    let access = AuthenticationSourceAccess::read(&epoch, &f.source)?;
    let db = durable::connection(&f.audit.inner.backing, true)?;
    let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = reached.clone();
    f.audit.inner.backing.test_hook.set(move || {
        observed.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    });
    substitute_inode(f._temporary.path(), MANIFEST)?;
    let error = framed(&access, &f, &db)
        .err()
        .context("a substituted manifest must be refused")?;
    assert_eq!(error_class(&error), "owner/human_authority_owner_invalid");
    assert!(
        !reached.load(std::sync::atomic::Ordering::SeqCst),
        "the comparison reached the backing before the leading owner check"
    );
    assert!(!f.owner.admission_available());
    Ok(())
}
