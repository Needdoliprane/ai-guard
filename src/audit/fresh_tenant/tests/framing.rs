//! The scoped source comparison inside the live epoch's frame, on a native
//! Store15: the exact owner revalidation count, substitutions refused with the
//! code of the former unframed path, and a descriptor shortage that suspends
//! the Store without a Mismatch or an owner latch.
use super::*;
use crate::audit::read_test_observer::error_class;
use crate::audit::review_authority::comparison_probe;
use crate::control_fs::cost_probe::{EXCLUSIVE, Measurement, Operation};

struct Native {
    _temporary: tempfile::TempDir,
    directory: std::path::PathBuf,
    descriptor: HumanSourceDescriptorV1,
    config: Configuration,
    opened: HumanOwnedStartupBundle,
}

impl Native {
    fn new() -> anyhow::Result<Self> {
        let temporary = private_directory()?;
        let directory = Directory::open_existing(temporary.path())?;
        let descriptor = create(&directory.path().join("tenant.sqlite"), Uuid::new_v4())?;
        let config = Configuration::for_source(&directory, &descriptor)?;
        let opened = config.open()?;
        Ok(Self {
            _temporary: temporary,
            directory: directory.path().to_owned(),
            descriptor,
            config,
            opened,
        })
    }

    fn store(&self) -> &Store {
        &self.opened.stores[&self.descriptor.source_id]
    }

    /// Give the file at `name` a new inode under the same pathname.
    fn substitute(directory: &std::path::Path, name: &str) -> anyhow::Result<()> {
        let original = directory.join(name);
        let preserved = directory.join(format!("{name}.preserved"));
        std::fs::rename(&original, &preserved)?;
        std::fs::copy(&preserved, &original)?;
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    /// Substitute `name` once, at the start of the next physical comparison.
    fn substitute_during_comparison(&self, name: &'static str) {
        let directory = self.directory.clone();
        let mut done = false;
        self.store().backing.test_hook.set(move || {
            if !done && comparison_probe::active().is_some() {
                done = true;
                Self::substitute(&directory, name)?;
            }
            Ok(())
        });
    }
}

/// The removed shape: the comparison's own owner revalidations kept inside it.
fn unframed(
    store: &Store,
    db: &Connection,
    access: &HumanSourceAccess<'_>,
    token: &crate::human_authority::OwnedSourceToken,
) -> anyhow::Result<()> {
    access.check(StoreOperationClass::Business)?;
    store.revalidate_review_source_on_connection(db, token)?;
    access.check(StoreOperationClass::Business)
}

#[test]
fn framed_validation_runs_exactly_two_owner_revalidations() -> anyhow::Result<()> {
    let native = Native::new()?;
    let token = native
        .opened
        .owner
        .source_token(native.descriptor.source_id)?;
    let epoch = native.opened.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    let store = native.store();
    let db = store.db.lock().unwrap();
    let _exclusive = EXCLUSIVE.blocking_lock();
    // The owner revalidates its manifest exactly once per complete revalidation.
    let probe = Measurement::start(native.config.manifest.path())
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    access.validate_connection(store, &db, StoreOperationClass::Business)?;
    let framed = probe
        .finish()
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    assert_eq!(framed.metric(Operation::Revalidate).calls, 2);
    let probe = Measurement::start(native.config.manifest.path())
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    unframed(store, &db, &access, &token)?;
    let removed = probe
        .finish()
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    assert_eq!(removed.metric(Operation::Revalidate).calls, 4);
    Ok(())
}

#[test]
fn substitutions_during_the_comparison_keep_the_unframed_refusal() -> anyhow::Result<()> {
    for name in ["tenant.sqlite", "manifest.json"] {
        let mut observed = Vec::new();
        for framed in [true, false] {
            let native = Native::new()?;
            let token = native
                .opened
                .owner
                .source_token(native.descriptor.source_id)?;
            let epoch = native.opened.owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &token)?;
            let store = native.store();
            let db = store.db.lock().unwrap();
            comparison_probe::reset();
            native.substitute_during_comparison(name);
            let result = if framed {
                access.validate_connection(store, &db, StoreOperationClass::Business)
            } else {
                unframed(store, &db, &access, &token)
            };
            let error = result.expect_err("a substituted source must be refused");
            let class = error_class(&error);
            assert_ne!(class, "store_source/Mismatch", "{name}");
            observed.push((class, native.opened.owner.admission_available()));
        }
        assert_eq!(observed[0], observed[1], "{name}: framed vs former path");
    }
    Ok(())
}

#[test]
fn descriptor_shortage_in_a_comparison_suspends_without_mismatch_or_owner_latch()
-> anyhow::Result<()> {
    let native = Native::new()?;
    let token = native
        .opened
        .owner
        .source_token(native.descriptor.source_id)?;
    let store = native.store();
    let mut fired = false;
    store.backing.test_hook.set(move || {
        // The fourth comparison of a scoped begin is the first one inside its
        // verification step, after the capacity lock.
        if !fired && comparison_probe::active() == Some(4) {
            fired = true;
            return Err(std::io::Error::from_raw_os_error(libc::EMFILE).into());
        }
        Ok(())
    });
    let epoch = native.opened.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    comparison_probe::reset();
    let error = store
        .modern_discovery_generation(&access)
        .err()
        .expect("the injected shortage refuses this transaction");
    assert!(
        storage::descriptor_shortage(&error),
        "{}",
        error_class(&error)
    );
    assert_ne!(error_class(&error), "store_source/Mismatch");
    assert!(store.supervision_lease.suspended.load(Ordering::Acquire));
    assert!(store.permanently_healthy());
    assert!(native.opened.owner.admission_available());
    // The next transaction recovers the suspended Store under the same epoch.
    comparison_probe::reset();
    store.modern_discovery_generation(&access)?;
    assert!(store.healthy());
    Ok(())
}
