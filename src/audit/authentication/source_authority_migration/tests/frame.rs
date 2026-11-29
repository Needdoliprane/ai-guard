//! The Auth5 connection check inside the live epoch's frame: two owner
//! revalidations framed against four through `physical`, and a manifest
//! substituted inside the physical comparison refused by the trailing owner
//! check on both paths. Real private fixtures; no owner or SQLite is mocked.
use super::*;
use crate::audit::authentication::{durable, source_authority};
use crate::audit::read_test_observer::error_class;
use crate::control_fs::cost_probe::{EXCLUSIVE, Measurement, Operation};

const MANIFEST: &str = "authority.json";

/// Give the file at `name` a new inode under the same pathname.
fn substitute(directory: &Path, name: &str) -> Result<()> {
    let original = directory.join(name);
    std::fs::rename(&original, directory.join(format!("{name}.preserved")))?;
    std::fs::copy(directory.join(format!("{name}.preserved")), &original)?;
    std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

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
    let f = Fixture::new(8).activate();
    let epoch = f.owner.try_read_epoch()?;
    let access = AuthenticationSourceAccess::read(&epoch, &f.source)?;
    let db = durable::connection(&f.audit.inner.backing, true)?;
    let manifest = f._temporary.path().join(MANIFEST);
    let _exclusive = EXCLUSIVE.blocking_lock();
    let count = |run: &dyn Fn() -> Result<()>| -> Result<u64> {
        let probe = Measurement::start(&manifest).map_err(|error| anyhow::anyhow!("{error:?}"))?;
        run()?;
        Ok(probe
            .finish()
            .map_err(|error| anyhow::anyhow!("{error:?}"))?
            .metric(Operation::Revalidate)
            .calls)
    };
    assert_eq!(count(&|| framed(&access, &f, &db))?, 2);
    assert_eq!(count(&|| unframed(&access, &f, &db))?, 4);
    Ok(())
}

#[test]
fn auth5_manifest_substituted_inside_the_comparison_is_refused_on_both_paths() -> Result<()> {
    for is_framed in [true, false] {
        let f = Fixture::new(8).activate();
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
                substitute(&hooked, MANIFEST)?;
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
    let f = Fixture::new(8).activate();
    let epoch = f.owner.try_read_epoch()?;
    let access = AuthenticationSourceAccess::read(&epoch, &f.source)?;
    let db = durable::connection(&f.audit.inner.backing, true)?;
    let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = reached.clone();
    f.audit.inner.backing.test_hook.set(move || {
        observed.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    });
    substitute(f._temporary.path(), MANIFEST)?;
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
