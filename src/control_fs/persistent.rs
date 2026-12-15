//! Durable records in an exclusive private business namespace.
//!
//! This module never uses SQLite/VFS creation or locking helpers. Existing
//! regular entries are inspected without opening them before obtaining an FD.
//! The embedding control must exclude databases from this namespace; known
//! protected identities provide an additional, non-exhaustive check. Failed
//! operations retain partial evidence and never repair or remove it.

use super::*;

#[derive(Debug)]
pub(crate) struct PersistentLimit;
impl fmt::Display for PersistentLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("persistent entry count exceeds its bound")
    }
}
impl std::error::Error for PersistentLimit {}
use std::os::unix::fs::FileExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Only `mkdirat` success can produce this capability. Existing directories,
/// including empty directories, cannot be adopted as fresh authority.
pub(crate) struct ExclusiveEnforcerRoot(Directory);

impl ExclusiveEnforcerRoot {
    pub(crate) fn into_directory(self) -> Directory {
        self.0
    }
}

const MAX_ENFORCER_LOCK_BYTES: usize = 8 * 1024 * 1024;

enum EnforcerLeaseCache {
    Unread,
    Parsed {
        bytes: Vec<u8>,
        facts: Box<Metadata>,
        digest: String,
    },
    Tainted {
        _previous: Option<Box<EnforcerLeaseCache>>,
    },
}

fn taint_enforcer_cache(cache: &mut EnforcerLeaseCache) {
    if !matches!(cache, EnforcerLeaseCache::Tainted { .. }) {
        let previous = std::mem::replace(cache, EnforcerLeaseCache::Unread);
        *cache = EnforcerLeaseCache::Tainted {
            _previous: Some(Box::new(previous)),
        };
    }
}

/// Logical file bytes; directories consume an entry but no logical file bytes.
pub(crate) struct Entry {
    pub name: String,
    pub directory: bool,
    pub bytes: u64,
}

/// A bounded metadata inventory, not an admission of an entire namespace.
/// Rejected names are counted but never returned or opened as regular files.
pub(crate) struct Inventory {
    pub entries: Vec<Entry>,
    pub visited: u32,
    pub rejected: u32,
    pub incomplete: bool,
}

/// Lifetime of the existing enforcer lock for the explicit recovery transport.
/// This owns one O_RDWR file description and an append-only cache used by the
/// specialized ledger. Structural STOP checks never interpret ledger bytes or
/// acquire its cache mutex. Clones retain the same flock, including in actors.
#[derive(Clone)]
pub(crate) struct EnforcerLeaseFile(Arc<EnforcerLeaseInner>);

struct EnforcerLeaseInner {
    root: Directory,
    file: File,
    identity: PrivateEntryIdentity,
    cache: Mutex<EnforcerLeaseCache>,
    ledger_owned: AtomicBool,
    flock_held: AtomicBool,
}

impl Drop for EnforcerLeaseInner {
    fn drop(&mut self) {
        if self.flock_held.load(Ordering::Acquire) {
            // Explicitly release LOCK_EX on the final Arc drop so a concurrent
            // fork() child briefly inheriting this CLOEXEC open file description
            // until execve() cannot retain the advisory lock across immediate reopen.
            // SAFETY: valid retained descriptor still owned by `self.file`.
            unsafe {
                let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// One publication owner per retained description; STOP clones do not grant
/// a second, independently locked ledger writer.
pub(crate) struct EnforcerLedgerOwner(EnforcerLeaseFile);
impl Drop for EnforcerLedgerOwner {
    fn drop(&mut self) {
        self.0.0.ledger_owned.store(false, Ordering::Release);
    }
}

impl fmt::Debug for EnforcerLeaseFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnforcerLeaseFile(<private recovery lease>)")
    }
}

impl EnforcerLeaseFile {
    pub(crate) fn claim_ledger_owner(&self) -> Result<EnforcerLedgerOwner> {
        ensure!(
            self.0
                .ledger_owned
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "enforcer lease already has a ledger owner"
        );
        Ok(EnforcerLedgerOwner(self.clone()))
    }
    pub(crate) fn create_new(fresh: ExclusiveEnforcerRoot) -> Result<(Directory, Self)> {
        let root = fresh.into_directory();
        let file = root.create_private_entry(OsStr::new(".owner.lock"))?;
        let identity = entry_identity(&check_private_file(&file)?);
        // SAFETY: exclusive newly created O_RDWR/CLOEXEC descriptor.
        ensure!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "exclusive enforcer lock acquisition failed"
        );
        let lease = Self(Arc::new(EnforcerLeaseInner {
            root: root.clone(),
            file,
            identity,
            cache: Mutex::new(EnforcerLeaseCache::Unread),
            ledger_owned: AtomicBool::new(false),
            flock_held: AtomicBool::new(true),
        }));
        lease.revalidate()?;
        lease.0.file.sync_all()?;
        root.sync()?;
        Ok((root, lease))
    }

    /// Mutable cache belongs only to the retirement ledger. STOP transport uses
    /// structural revalidation and never takes this mutex.
    pub(crate) fn ledger_bytes(&self) -> Result<Vec<u8>> {
        let mut cache = self
            .0
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("enforcer cache poisoned"))?;
        let result = (|| {
            ensure!(
                !matches!(*cache, EnforcerLeaseCache::Tainted { .. }),
                "enforcer ledger tainted"
            );
            let (bytes, facts) = self.read_same_descriptor()?;
            if let EnforcerLeaseCache::Parsed {
                bytes: old,
                facts: old_facts,
                digest,
            } = &*cache
            {
                ensure!(
                    old == &bytes
                        && same_file_state(old_facts, &facts)
                        && *digest == hex::encode(Sha256::digest(&bytes)),
                    "enforcer cached prefix changed"
                );
            }
            *cache = EnforcerLeaseCache::Parsed {
                bytes: bytes.clone(),
                facts: Box::new(facts),
                digest: hex::encode(Sha256::digest(&bytes)),
            };
            Ok(bytes)
        })();
        if result.is_err() {
            taint_enforcer_cache(&mut cache);
        }
        result
    }

    pub(crate) fn taint_ledger(&self) {
        if let Ok(mut cache) = self.0.cache.lock() {
            taint_enforcer_cache(&mut cache);
        }
    }

    /// A complete exact suffix discovered by a new owner must itself pass a
    /// durability barrier before its floor can authorize pointer recovery.
    pub(crate) fn synchronize_ledger(&self, expected: &[u8]) -> Result<()> {
        self.append_ledger(expected, &[])
    }

    /// No seek, truncate, replacement, unlock, duplicate or pathname reopen.
    /// Any uncertainty retains the descriptor and suffix and closes appends.
    pub(crate) fn append_ledger(&self, expected: &[u8], suffix: &[u8]) -> Result<()> {
        let mut cache = self
            .0
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("enforcer cache poisoned"))?;
        let result = (|| {
            ensure!(
                !matches!(*cache, EnforcerLeaseCache::Tainted { .. }),
                "enforcer ledger tainted"
            );
            ensure!(
                expected
                    .len()
                    .checked_add(suffix.len())
                    .is_some_and(|size| size <= MAX_ENFORCER_LOCK_BYTES),
                "enforcer lock byte limit"
            );
            let (before, facts) = self.read_same_descriptor()?;
            ensure!(before == expected, "enforcer append prefix conflict");
            if let EnforcerLeaseCache::Parsed {
                bytes,
                facts: cached,
                digest,
            } = &*cache
            {
                ensure!(
                    bytes == &before
                        && same_file_state(cached, &facts)
                        && *digest == hex::encode(Sha256::digest(&before)),
                    "enforcer cached append prefix changed"
                );
            }
            #[cfg(test)]
            if let Some(count) = enforcer_partial_append::take() {
                self.0
                    .file
                    .write_all_at(&suffix[..count.min(suffix.len())], expected.len() as u64)?;
                anyhow::bail!("injected failure after real partial floor write");
            }
            self.0
                .file
                .write_all_at(suffix, expected.len() as u64)
                .context("enforcer floor append failed; retained suffix is unknown")?;
            self.0
                .file
                .sync_all()
                .context("enforcer floor synchronization unknown")?;
            let (bytes, facts) = self.read_same_descriptor()?;
            ensure!(
                bytes.len() == expected.len() + suffix.len()
                    && bytes.starts_with(expected)
                    && &bytes[expected.len()..] == suffix,
                "enforcer floor adoption mismatch"
            );
            let digest = hex::encode(Sha256::digest(&bytes));
            *cache = EnforcerLeaseCache::Parsed {
                bytes,
                facts: Box::new(facts),
                digest,
            };
            Ok(())
        })();
        if result.is_err() {
            taint_enforcer_cache(&mut cache);
        }
        result
    }

    fn read_same_descriptor(&self) -> Result<(Vec<u8>, Metadata)> {
        self.revalidate()?;
        let before = check_private_file(&self.0.file)?;
        ensure!(
            before.len() <= MAX_ENFORCER_LOCK_BYTES as u64,
            "enforcer lock exceeds bound"
        );
        let mut bytes = vec![0; before.len() as usize];
        self.0
            .file
            .read_exact_at(&mut bytes, 0)
            .context("enforcer same-FD read failed")?;
        let after = check_private_file(&self.0.file)?;
        ensure!(
            same_file_state(&before, &after),
            "enforcer lock changed during read"
        );
        self.revalidate()?;
        Ok((bytes, after))
    }

    /// Existing-only: a missing lock is not a factory request. None means a
    /// different file description already owns this exact lock inode.
    pub(crate) fn acquire_existing(root: &Directory) -> Result<Option<Self>> {
        root.revalidate()?;
        let expected = root
            .private_entry(OsStr::new(".owner.lock"))?
            .context("existing enforcer recovery lock is unavailable")?;
        let encoded = persistent_name(".owner.lock")?;
        // SAFETY: retained private parent and fixed leaf; no creation, truncate,
        // replacement or pathname reopen after obtaining the flock.
        let fd = unsafe {
            libc::openat(
                root.0.file.as_raw_fd(),
                encoded.as_ptr(),
                libc::O_RDWR | FILE_FLAGS,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("existing enforcer recovery lock cannot be opened read/write");
        }
        // SAFETY: successful openat transfers one newly owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let facts = check_private_file(&file)?;
        ensure!(
            entry_identity(&facts) == expected,
            "existing enforcer recovery lock identity is invalid"
        );
        let retained = Self(Arc::new(EnforcerLeaseInner {
            root: root.clone(),
            file,
            identity: expected,
            cache: Mutex::new(EnforcerLeaseCache::Unread),
            ledger_owned: AtomicBool::new(false),
            flock_held: AtomicBool::new(false),
        }));
        retained.revalidate()?;
        // SAFETY: retained CLOEXEC descriptor, nonblocking whole-file flock.
        if unsafe { libc::flock(retained.0.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(error).context("existing enforcer recovery lock acquisition failed");
        }
        retained.0.flock_held.store(true, Ordering::Release);
        retained.revalidate()?;
        Ok(Some(retained))
    }

    /// Structural checks deliberately do not read ledger bytes or take a
    /// ledger/cache mutex. A partial ledger cannot close this STOP transport.
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.0.root.revalidate()?;
        let facts = check_private_file(&self.0.file)?;
        ensure!(
            entry_identity(&facts) == self.0.identity
                && self.0.root.private_entry(OsStr::new(".owner.lock"))? == Some(self.0.identity),
            "retained enforcer recovery lock identity changed"
        );
        // SAFETY: read-only status query on the retained live descriptor.
        let flags = unsafe { libc::fcntl(self.0.file.as_raw_fd(), libc::F_GETFL) };
        ensure!(
            flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDWR,
            "retained enforcer recovery lock is not read/write"
        );
        self.0.root.revalidate()
    }

    pub(crate) fn native_binding(&self) -> Result<[u64; 6]> {
        self.revalidate()?;
        let binding = self.0.root.enforcer_recovery_binding()?;
        ensure!(
            binding[3] == self.0.identity.device && binding[4] == self.0.identity.inode,
            "enforcer recovery binding does not name the retained lock"
        );
        self.revalidate()?;
        Ok(binding)
    }
}

#[cfg(test)]
mod enforcer_partial_append {
    use std::cell::Cell;
    thread_local! { static BYTES: Cell<Option<usize>> = const { Cell::new(None) }; }
    pub(super) fn take() -> Option<usize> {
        BYTES.with(|bytes| bytes.take())
    }
    pub(super) fn set(count: usize) {
        BYTES.with(|bytes| bytes.set(Some(count)));
    }
}

#[cfg(test)]
thread_local! {
    /// Observe the real interval between an exclusive create and the first write.
    pub(crate) static BEFORE_RECORD_WRITE: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

impl Directory {
    pub(crate) fn create_enforcer_root(&self, name: &str) -> Result<ExclusiveEnforcerRoot> {
        self.revalidate()?;
        let encoded = persistent_name(name)?;
        // SAFETY: checked leaf and retained private parent. EEXIST is always
        // refusal, never permission to adopt another initialization.
        if unsafe { libc::mkdirat(self.0.file.as_raw_fd(), encoded.as_ptr(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("exclusive enforcer root creation failed");
        }
        let child = self
            .persistent_child(name, false)?
            .context("exclusive enforcer root disappeared")?;
        child.sync()?;
        self.sync()?;
        Ok(ExclusiveEnforcerRoot(child))
    }

    /// Synchronize an existing private regular entry without reading payloads.
    /// The caller must first drop every SQLite owner of this namespace: even
    /// closing a second raw descriptor could release SQLite's POSIX locks.
    /// This is a durability barrier, not content validation or a read snapshot.
    pub(crate) fn sync_closed_private_entry(&self, name: &str) -> Result<()> {
        let _path = self.path().join(name);
        measure_control_fs!(FileSync, &_path, |_| 0, {
            self.revalidate()?;
            let encoded = persistent_name(name)?;
            let expected = self
                .private_entry(OsStr::new(name))?
                .context("closed private entry is unavailable")?;
            let file = open_file(&self.0.file, &encoded)?;
            let before = check_private_file(&file)?;
            ensure!(
                entry_identity(&before) == expected
                    && self.private_entry(OsStr::new(name))? == Some(expected),
                "closed private entry identity changed before synchronization"
            );
            measure_control_fs!(FileSyncAll, &_path, |_| 0, { file.sync_all() })
                .context("closed private entry synchronization failed")?;
            let after = check_private_file(&file)?;
            ensure!(
                same_file_state(&before, &after)
                    && self.private_entry(OsStr::new(name))? == Some(expected),
                "closed private entry changed during synchronization"
            );
            self.revalidate()
        })
    }

    /// Metadata-only peer expectation; this neither opens the lock file nor
    /// acquires, creates or upgrades an authority. Native IDs are provenance,
    /// never ledger identity or a permission to start.
    pub(crate) fn enforcer_recovery_binding(&self) -> Result<[u64; 6]> {
        self.revalidate()?;
        let root = check_directory(&self.0.file, true)?;
        let expected = self
            .private_entry(OsStr::new(".owner.lock"))?
            .context("existing enforcer recovery lock is unavailable")?;
        let named = named_metadata(self, &persistent_name(".owner.lock")?)?
            .context("existing enforcer recovery lock disappeared")?;
        ensure!(
            native_identity(&named) == expected,
            "existing enforcer recovery lock identity changed"
        );
        ensure!(
            self.private_entry(OsStr::new(".owner.lock"))? == Some(expected),
            "existing enforcer recovery lock changed during binding"
        );
        self.revalidate()?;
        Ok([
            root.dev(),
            root.ino(),
            u64::from(root.uid()),
            expected.device,
            expected.inode,
            u64::from(effective_uid()),
        ])
    }

    /// Synchronize this directory and all its retained, verified ancestors.
    /// `open_or_create` does not synchronize newly created ancestors. Keep the
    /// complete chain alive until every child and parent has been synchronized.
    pub(crate) fn durable_bootstrap(&self) -> Result<()> {
        self.revalidate()?;
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(DIRECTORY_FLAGS)
            .open("/")
            .context("persistent filesystem root is unavailable")?;
        let mut files = vec![root];
        let names: Vec<&OsStr> = self
            .0
            .path
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect();
        let root_facts = check_directory(&files[0], names.is_empty())?;
        ensure!(
            self.0.chain.first() == Some(&Identity::of(&root_facts)),
            "persistent filesystem root identity changed"
        );
        for (index, name) in names.iter().enumerate() {
            let parent = files
                .last()
                .context("persistent ancestor descriptor is unavailable")?;
            let child = open_child_directory(parent, &child_name(name)?, false)?;
            let facts = check_directory(&child, index + 1 == names.len())?;
            ensure!(
                self.0.chain.get(index + 1) == Some(&Identity::of(&facts)),
                "persistent ancestor identity changed"
            );
            files.push(child);
        }
        ensure!(
            files.len() == self.0.chain.len(),
            "persistent ancestor chain changed"
        );
        self.revalidate()?;
        for file in files.iter().rev() {
            measure_control_fs!(DirectorySyncAll, self.path(), |_| 0, { file.sync_all() })
                .context("persistent ancestor synchronization failed")?;
        }
        self.revalidate()
    }

    /// A child opened for reading is never created or synchronized implicitly.
    /// Creation synchronizes both child and parent, including an existing child.
    pub(crate) fn persistent_child(&self, name: &str, create: bool) -> Result<Option<Self>> {
        self.revalidate()?;
        let encoded = persistent_name(name)?;
        if inspect_directory(self, name, &encoded)?.is_none() {
            if !create {
                return Ok(None);
            }
            // SAFETY: retained private parent FD and a checked single component.
            // Failure leaves a newly created entry untouched for diagnosis.
            if unsafe { libc::mkdirat(self.0.file.as_raw_fd(), encoded.as_ptr(), 0o700) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EEXIST) {
                    return Err(error).context("persistent directory creation failed");
                }
            }
        }
        let expected = inspect_directory(self, name, &encoded)?
            .context("persistent directory disappeared before opening")?;
        let file = open_child_directory(&self.0.file, &encoded, false)?;
        let facts = check_directory(&file, true)?;
        ensure!(
            entry_identity(&facts) == expected,
            "persistent directory identity changed during opening"
        );
        let mut chain = self.0.chain.clone();
        chain.push(Identity::of(&facts));
        let child = Self(Arc::new(Anchor {
            file,
            path: self.0.path.join(name),
            chain,
            private: true,
        }));
        child.revalidate()?;
        if create {
            child.sync()?;
            self.sync()?;
        }
        Ok(Some(child))
    }

    /// Read an immutable bounded record after metadata-only inode admission.
    pub(crate) fn persistent_read(
        &self,
        name: &str,
        max: u64,
        exclusions: &[PrivateEntryIdentity],
    ) -> Result<Option<PrivateFile>> {
        measure_control_fs!(
            Read,
            self.path(),
            |result: &Result<Option<PrivateFile>>| {
                match result {
                    Ok(Some(file)) => file.bytes().len() as u64,
                    _ => 0,
                }
            },
            {
                ensure!(
                    max <= MAX_PRIVATE_FILE_BYTES,
                    "persistent input bound is unsupported"
                );
                let encoded = persistent_name(name)?;
                let Some(identity) = self.private_entry(OsStr::new(name))? else {
                    return Ok(None);
                };
                // Reject an aliased SQLite inode BEFORE opening/closing an FD that could
                // release the process's POSIX locks on that inode.
                ensure!(
                    !exclusions.contains(&identity),
                    "protected file identity in persistent namespace"
                );
                let mut file = open_file(&self.0.file, &encoded)?;
                let before = check_private_file(&file)?;
                ensure!(
                    identity == entry_identity(&before),
                    "persistent file changed during opening"
                );
                ensure!(before.len() <= max, "persistent file exceeds its bound");
                let mut bytes = Vec::new();
                measure_control_fs!(
                    ReadToEnd,
                    self.path(),
                    |result: &std::io::Result<usize>| {
                        result.as_ref().map_or(0, |count| *count as u64)
                    },
                    {
                        Read::by_ref(&mut file)
                            .take(max + 1)
                            .read_to_end(&mut bytes)
                    }
                )
                .context("persistent bounded read failed")?;
                ensure!(
                    bytes.len() as u64 <= max,
                    "persistent file grew beyond its bound"
                );
                let facts = check_private_file(&file)?;
                ensure!(
                    same_file_state(&before, &facts),
                    "persistent file changed during reading"
                );
                let result = PrivateFile(Arc::new(FileInner {
                    file,
                    path: self.path().join(name),
                    parent: self.0.clone(),
                    name: name.into(),
                    facts,
                    digest: hex::encode(Sha256::digest(&bytes)),
                    bytes,
                    remove_on_drop: false,
                    flock_held: AtomicBool::new(false),
                }));
                result.persistent_revalidate()?;
                Ok(Some(result))
            }
        )
    }

    /// Exclusive immutable record, with partial failures retained. Caller must
    /// synchronize this file AND its parent before acknowledging it.
    pub(crate) fn persistent_create(&self, name: &str, bytes: &[u8]) -> Result<PrivateFile> {
        measure_control_fs!(
            Create,
            self.path(),
            |result: &Result<PrivateFile>| {
                if result.is_ok() {
                    bytes.len() as u64
                } else {
                    0
                }
            },
            {
                ensure!(
                    bytes.len() as u64 <= MAX_PRIVATE_FILE_BYTES,
                    "persistent record exceeds its bound"
                );
                let encoded = persistent_name(name)?;
                self.revalidate()?;
                if self.private_entry(OsStr::new(name))?.is_some() {
                    return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
                }
                // SAFETY: checked component and retained private parent. O_EXCL never
                // opens, truncates or repairs an existing inode, including a symlink.
                let fd = unsafe {
                    libc::openat(
                        self.0.file.as_raw_fd(),
                        encoded.as_ptr(),
                        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | FILE_FLAGS,
                        0o600,
                    )
                };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("persistent exclusive creation failed");
                }
                // SAFETY: successful openat transfers exactly one owned descriptor.
                let mut file = unsafe { File::from_raw_fd(fd) };
                check_private_file(&file)?;
                #[cfg(test)]
                if let Some(observe) = BEFORE_RECORD_WRITE.take() {
                    observe();
                }
                file.write_all(bytes)
                    .context("persistent record write failed")?;
                let facts = check_private_file(&file)?;
                let result = PrivateFile(Arc::new(FileInner {
                    file,
                    path: self.path().join(name),
                    parent: self.0.clone(),
                    name: name.into(),
                    facts,
                    digest: hex::encode(Sha256::digest(bytes)),
                    bytes: bytes.to_vec(),
                    remove_on_drop: false,
                    flock_held: AtomicBool::new(false),
                }));
                result.persistent_revalidate()?;
                Ok(result)
            }
        )
    }

    /// Replace only the journal pointer after a retained-identity comparison.
    /// Mutex/flock excludes cooperating writers; private parent DAC excludes
    /// other UIDs. Hostile same-UID/root races are outside this policy.
    pub(crate) fn persistent_publish(
        &self,
        temporary: &PrivateFile,
        current: &PrivateFile,
        target: &str,
    ) -> Result<()> {
        measure_control_fs!(Publish, self.path(), |_| 0, {
            ensure!(
                target == "current.json" && temporary.0.name == OsStr::new("current-next.json"),
                "unsupported persistent publication name"
            );
            let target = persistent_name(target)?;
            let source = child_name(&temporary.0.name)?;
            self.revalidate()?;
            ensure!(
                temporary.0.parent.chain == self.0.chain
                    && current.0.parent.chain == self.0.chain
                    && temporary.0.parent.path == self.0.path
                    && current.0.parent.path == self.0.path
                    && current.0.name == OsStr::new("current.json")
                    && entry_identity(&temporary.0.facts) != entry_identity(&current.0.facts),
                "persistent publication parent or identity mismatch"
            );
            temporary.persistent_sync()?;
            // Final CAS check before replacement: held old FD and metadata-only
            // pathname inspection, without opening another FD to the old inode.
            current.persistent_revalidate()?;
            // SAFETY: checked names in the same retained private parent. No other
            // business record is eligible for this narrowly scoped replacement.
            if unsafe {
                libc::renameat(
                    self.0.file.as_raw_fd(),
                    source.as_ptr(),
                    self.0.file.as_raw_fd(),
                    target.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("persistent pointer publication failed");
            }
            let expected = entry_identity(&temporary.0.facts);
            ensure!(
                self.private_entry(OsStr::new("current.json"))? == Some(expected),
                "published persistent pointer identity changed"
            );
            self.sync()?;
            ensure!(
                self.private_entry(OsStr::new("current.json"))? == Some(expected),
                "durable persistent pointer identity changed"
            );
            Ok(())
        })
    }

    /// Bounded metadata enumeration includes every temporary/partial entry.
    /// No regular-file inode is opened here, including unexpected entries.
    /// Recovery may continue past an isolated unsafe entry. The strict business
    /// enumeration below retains its original fail-fast behavior.
    pub(crate) fn persistent_inventory(&self, limit: u32) -> Result<Inventory> {
        self.revalidate()?;
        // SAFETY: duplicate only a retained directory FD, never a database FD.
        let fd = unsafe { libc::fcntl(self.0.file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("recovery directory unavailable");
        }
        // SAFETY: fdopendir takes ownership on success; fd is a directory.
        let pointer = unsafe { libc::fdopendir(fd) };
        if pointer.is_null() {
            let error = std::io::Error::last_os_error();
            // SAFETY: failed fdopendir left this owned DIRECTORY descriptor open.
            unsafe { libc::close(fd) };
            return Err(error).context("recovery inventory unavailable");
        }
        let stream = DirectoryStream(pointer);
        // SAFETY: live stream, serialized by the caller's exclusive journal lease.
        unsafe { libc::rewinddir(stream.0) };
        let mut inventory = Inventory {
            entries: Vec::new(),
            visited: 0,
            rejected: 0,
            incomplete: false,
        };
        loop {
            clear_errno();
            // SAFETY: live stream, errno cleared to distinguish EOF from error.
            let next = unsafe { libc::readdir(stream.0) };
            if next.is_null() {
                inventory.incomplete |= std::io::Error::last_os_error().raw_os_error() != Some(0);
                break;
            }
            // SAFETY: copy this valid dirent name before the next readdir.
            let bytes = unsafe { std::ffi::CStr::from_ptr((*next).d_name.as_ptr()) }.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if inventory.visited >= limit {
                inventory.incomplete = true;
                break;
            }
            inventory.visited += 1;
            let admitted = (|| -> Result<Entry> {
                let name = std::str::from_utf8(bytes)
                    .context("recovery name is unsupported")?
                    .to_owned();
                let encoded = persistent_name(&name)?;
                let facts =
                    named_metadata(self, &encoded)?.context("recovery entry disappeared")?;
                let directory = facts.st_mode & libc::S_IFMT == libc::S_IFDIR;
                let logical_bytes = if directory {
                    let child = self
                        .persistent_child(&name, false)?
                        .context("recovery directory disappeared")?;
                    ensure!(
                        entry_identity(&child.0.file.metadata()?) == native_identity(&facts),
                        "recovery directory changed"
                    );
                    0
                } else {
                    // Metadata and ACL inspection only: no file FD is opened.
                    ensure!(
                        self.private_entry(OsStr::new(&name))? == Some(native_identity(&facts)),
                        "recovery entry changed"
                    );
                    u64::try_from(facts.st_size).context("recovery size is unsupported")?
                };
                Ok(Entry {
                    name,
                    directory,
                    bytes: logical_bytes,
                })
            })();
            match admitted {
                Ok(entry) => inventory.entries.push(entry),
                Err(_) => {
                    inventory.rejected += 1;
                    inventory.incomplete = true;
                }
            }
        }
        inventory.incomplete |= stream.close().is_err();
        // A changed shared anchor invalidates all entries, unlike a bad sibling.
        self.revalidate()?;
        Ok(inventory)
    }

    pub(crate) fn persistent_entries(&self, limit: u32) -> Result<Vec<Entry>> {
        self.revalidate()?;
        // SAFETY: retained directory FD; the new descriptor is independently
        // owned and atomically CLOEXEC, including before fdopendir takes it.
        let fd = unsafe { libc::fcntl(self.0.file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("persistent directory descriptor duplication failed");
        }
        // SAFETY: fdopendir owns this new DIRECTORY FD on success. It never
        // receives a regular-file FD and cannot disturb SQLite's POSIX locks.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = std::io::Error::last_os_error();
            // SAFETY: failed fdopendir leaves this descriptor with the caller.
            unsafe { libc::close(fd) };
            return Err(error).context("persistent directory enumeration failed");
        }
        let stream = DirectoryStream(stream);
        // SAFETY: live owned stream; journal writer mutex serializes enumeration
        // because dup shares the directory offset.
        unsafe { libc::rewinddir(stream.0) };
        let mut entries = Vec::new();
        loop {
            clear_errno();
            // SAFETY: live stream, errno cleared to distinguish EOF from error.
            // Copy the returned name before calling readdir again.
            let next = unsafe { libc::readdir(stream.0) };
            if next.is_null() {
                let error = std::io::Error::last_os_error();
                ensure!(
                    error.raw_os_error() == Some(0),
                    "persistent directory read failed"
                );
                break;
            }
            // SAFETY: readdir returned a live dirent with NUL-terminated name.
            let bytes = unsafe { std::ffi::CStr::from_ptr((*next).d_name.as_ptr()) }.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if entries.len() as u64 >= u64::from(limit) {
                return Err(PersistentLimit.into());
            }
            let name = std::str::from_utf8(bytes)
                .context("persistent entry name is unsupported")?
                .to_owned();
            let encoded = persistent_name(&name)?;
            let facts = named_metadata(self, &encoded)?
                .context("persistent entry disappeared during enumeration")?;
            let directory = facts.st_mode & libc::S_IFMT == libc::S_IFDIR;
            let logical_bytes = if directory {
                let child = self
                    .persistent_child(&name, false)?
                    .context("persistent directory disappeared during enumeration")?;
                ensure!(
                    entry_identity(&child.0.file.metadata()?) == native_identity(&facts),
                    "persistent directory changed during enumeration"
                );
                0
            } else {
                ensure!(
                    self.private_entry(OsStr::new(&name))? == Some(native_identity(&facts)),
                    "persistent file changed during enumeration"
                );
                u64::try_from(facts.st_size).context("persistent file size is unsupported")?
            };
            entries.push(Entry {
                name,
                directory,
                bytes: logical_bytes,
            });
        }
        stream.close()?;
        self.revalidate()?;
        Ok(entries)
    }
}

/// Closed ASCII names generated by the embedding journal, never caller paths.
fn persistent_name(name: &str) -> Result<CString> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            && name != "."
            && name != "..",
        "unsupported persistent entry name"
    );
    child_name(OsStr::new(name))
}

fn named_metadata(parent: &Directory, name: &CString) -> Result<Option<libc::stat>> {
    let mut facts = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: retained parent FD, one C component and writable output. NOFOLLOW
    // observes a symlink itself and never opens a regular-file inode.
    if unsafe {
        libc::fstatat(
            parent.0.file.as_raw_fd(),
            name.as_ptr(),
            facts.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(error).context("persistent entry metadata is unavailable");
    }
    // SAFETY: successful fstatat initialized the complete stat structure.
    Ok(Some(unsafe { facts.assume_init() }))
}

fn inspect_directory(
    parent: &Directory,
    name: &str,
    encoded: &CString,
) -> Result<Option<PrivateEntryIdentity>> {
    let Some(before) = named_metadata(parent, encoded)? else {
        return Ok(None);
    };
    ensure!(
        before.st_mode & libc::S_IFMT == libc::S_IFDIR
            && before.st_uid == effective_uid()
            && before.st_mode & 0o7777 == 0o700,
        "persistent directory requires effective-UID ownership and mode 0700"
    );
    check_named_private_acl(&parent.0.path.join(name))?;
    let after = named_metadata(parent, encoded)?
        .context("persistent directory disappeared during inspection")?;
    ensure!(
        native_identity(&before) == native_identity(&after)
            && after.st_mode & libc::S_IFMT == libc::S_IFDIR
            && after.st_uid == effective_uid()
            && after.st_mode & 0o7777 == 0o700,
        "persistent directory changed during inspection"
    );
    Ok(Some(native_identity(&after)))
}

fn native_identity(facts: &libc::stat) -> PrivateEntryIdentity {
    // Native stat widths differ between Darwin/Linux and 32/64-bit ABIs.
    #[allow(clippy::unnecessary_cast)]
    PrivateEntryIdentity {
        device: facts.st_dev as u64,
        inode: facts.st_ino as u64,
    }
}

fn entry_identity(facts: &Metadata) -> PrivateEntryIdentity {
    PrivateEntryIdentity {
        device: facts.dev(),
        inode: facts.ino(),
    }
}

struct DirectoryStream(*mut libc::DIR);

impl DirectoryStream {
    fn close(mut self) -> Result<()> {
        let pointer = std::mem::replace(&mut self.0, std::ptr::null_mut());
        // SAFETY: consume exactly this live fdopendir result, even on failure.
        if unsafe { libc::closedir(pointer) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("persistent directory close failed");
        }
        Ok(())
    }
}

impl Drop for DirectoryStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: error-path fallback owns one live fdopendir allocation.
            // An earlier operation already failed, so no success can hide this.
            unsafe { libc::closedir(self.0) };
        }
    }
}

#[cfg(target_os = "linux")]
fn clear_errno() {
    // SAFETY: libc returns this thread's valid errno storage.
    unsafe { *libc::__errno_location() = 0 };
}

#[cfg(target_os = "macos")]
fn clear_errno() {
    // SAFETY: Darwin libc returns this thread's valid errno storage.
    unsafe { *libc::__error() = 0 };
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn clear_errno() {
    // Directory admission refuses unsupported platforms before reaching here.
    // No unsupported errno ABI is assumed.
}

impl PrivateFile {
    /// Retained FD, exact cache and metadata-only name validation. Deliberately
    /// never opens a second descriptor to the source pathname.
    pub(crate) fn persistent_revalidate(&self) -> Result<()> {
        measure_control_fs!(
            Revalidate,
            &self.0.path,
            |result: &Result<()>| {
                if result.is_ok() {
                    self.0.bytes.len() as u64
                } else {
                    0
                }
            },
            {
                self.0.parent.revalidate()?;
                let before = check_private_file(&self.0.file)?;
                ensure!(
                    same_file_state(&before, &self.0.facts),
                    "persistent retained file changed"
                );
                ensure!(
                    self.0.bytes.len() as u64 == before.len()
                        && before.len() <= MAX_PRIVATE_FILE_BYTES
                        && self.0.digest == hex::encode(Sha256::digest(&self.0.bytes)),
                    "persistent cached bytes changed"
                );
                let mut digest = Sha256::new();
                let mut offset = 0usize;
                let mut buffer = [0u8; 65536];
                while offset < self.0.bytes.len() {
                    let wanted = buffer.len().min(self.0.bytes.len() - offset);
                    let count = match measure_control_fs!(
                        ReadAt,
                        &self.0.path,
                        |result: &std::io::Result<usize>| {
                            result.as_ref().map_or(0, |count| *count as u64)
                        },
                        { self.0.file.read_at(&mut buffer[..wanted], offset as u64) }
                    ) {
                        Ok(count) => count,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error).context("persistent retained read failed"),
                    };
                    ensure!(count != 0, "persistent retained file was truncated");
                    digest.update(&buffer[..count]);
                    offset += count;
                }
                ensure!(
                    self.0.digest == hex::encode(digest.finalize()),
                    "persistent retained contents changed"
                );
                let after = check_private_file(&self.0.file)?;
                ensure!(
                    same_file_state(&before, &after),
                    "persistent file changed during retained reading"
                );
                let parent = Directory(self.0.parent.clone());
                ensure!(
                    parent.private_entry(&self.0.name)? == Some(entry_identity(&after)),
                    "persistent pathname identity changed"
                );
                Ok(())
            }
        )
    }

    pub(crate) fn persistent_sync(&self) -> Result<()> {
        measure_control_fs!(FileSync, &self.0.path, |_| 0, {
            self.persistent_revalidate()?;
            measure_control_fs!(FileSyncAll, &self.0.path, |_| 0, { self.0.file.sync_all() })
                .context("persistent file synchronization failed")?;
            self.persistent_revalidate()
        })
    }

    /// Clones share Arc/File: dropping one clone never explicitly unlocks.
    /// Independent opens have their own file descriptions and see WouldBlock.
    pub(crate) fn persistent_try_lock(&self) -> Result<bool> {
        self.persistent_revalidate()?;
        // SAFETY: retained CLOEXEC FD, nonblocking advisory whole-file lock.
        if unsafe { libc::flock(self.0.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            self.0.flock_held.store(true, Ordering::Release);
            self.persistent_revalidate()?;
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(false);
        }
        Err(error).context("persistent writer lock failed")
    }
}

#[cfg(test)]
mod closed_entry_sync_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn enforcer_factory_refuses_existing_and_clones_retain_one_description() {
        let files = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let parent = Directory::open_existing(files.path()).unwrap();
        let fresh = parent.create_enforcer_root("fresh").unwrap();
        assert!(parent.create_enforcer_root("fresh").is_err());
        let (root, lease) = EnforcerLeaseFile::create_new(fresh).unwrap();
        let copy = lease.clone();
        let fd = lease.0.file.as_raw_fd();
        assert_eq!(copy.0.file.as_raw_fd(), fd);
        assert!(
            EnforcerLeaseFile::acquire_existing(&root)
                .unwrap()
                .is_none()
        );
        assert_eq!(lease.ledger_bytes().unwrap(), b"");
        lease.append_ledger(b"", b"seal").unwrap();
        assert_eq!(copy.ledger_bytes().unwrap(), b"seal");
        assert_eq!(lease.0.file.as_raw_fd(), fd);
        drop(lease);
        assert!(
            EnforcerLeaseFile::acquire_existing(&root)
                .unwrap()
                .is_none()
        );
        drop(copy);
        let reopened = EnforcerLeaseFile::acquire_existing(&root).unwrap().unwrap();
        assert_eq!(reopened.ledger_bytes().unwrap(), b"seal");
        assert!(root.persistent_read(".owner.lock", 0, &[]).is_err());
    }

    #[test]
    fn enforcer_prefix_mutation_taints_without_closing_structural_stop_lease() {
        let files = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let parent = Directory::open_existing(files.path()).unwrap();
        let (root, lease) =
            EnforcerLeaseFile::create_new(parent.create_enforcer_root("fresh").unwrap()).unwrap();
        lease.append_ledger(b"", b"seal").unwrap();
        lease.0.file.write_all_at(b"torn", 0).unwrap();
        assert!(lease.ledger_bytes().is_err());
        assert!(lease.append_ledger(b"torn", b"repair").is_err());
        assert!(lease.revalidate().is_ok());
        assert_eq!(
            std::fs::read(root.path().join(".owner.lock")).unwrap(),
            b"torn"
        );
    }

    #[test]
    fn enforcer_partial_write_keeps_suffix_and_last_clone_flock() {
        let files = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let parent = Directory::open_existing(files.path()).unwrap();
        let (root, lease) =
            EnforcerLeaseFile::create_new(parent.create_enforcer_root("fresh").unwrap()).unwrap();
        lease.append_ledger(b"", b"seal").unwrap();
        enforcer_partial_append::set(2);
        assert!(lease.append_ledger(b"seal", b"floor").is_err());
        assert_eq!(
            std::fs::read(root.path().join(".owner.lock")).unwrap(),
            b"sealfl"
        );
        assert!(lease.ledger_bytes().is_err());
        assert!(lease.revalidate().is_ok());
        assert!(
            EnforcerLeaseFile::acquire_existing(&root)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn closed_entry_sync_keeps_nofollow_private_modes_and_single_link_policy() {
        let files = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let directory = Directory::open_existing(files.path()).unwrap();
        let valid = directory.persistent_create("valid", b"retained").unwrap();
        valid.persistent_sync().unwrap();
        directory.sync_closed_private_entry("valid").unwrap();
        let public = directory.persistent_create("public", b"unchanged").unwrap();
        public.persistent_sync().unwrap();
        std::fs::set_permissions(public.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(directory.sync_closed_private_entry("public").is_err());
        symlink(valid.path(), directory.path().join("symlink")).unwrap();
        assert!(directory.sync_closed_private_entry("symlink").is_err());
        directory.exclusive_child("child").unwrap();
        assert!(directory.sync_closed_private_entry("child").is_err());
        std::fs::hard_link(valid.path(), directory.path().join("hardlink")).unwrap();
        assert!(directory.sync_closed_private_entry("hardlink").is_err());
        assert!(directory.sync_closed_private_entry("valid").is_err());
        assert_eq!(std::fs::read(valid.path()).unwrap(), b"retained");
        assert_eq!(std::fs::read(public.path()).unwrap(), b"unchanged");
    }

    #[test]
    fn closed_entry_sync_accepts_large_file_without_expanding_snapshot_read_limit() {
        let files = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let directory = Directory::open_existing(files.path()).unwrap();
        let file = directory.create_private_entry(OsStr::new("large")).unwrap();
        file.set_len(MAX_PRIVATE_FILE_BYTES + 1).unwrap();
        file.sync_all().unwrap();
        drop(file);
        directory.sync_closed_private_entry("large").unwrap();
        assert!(
            directory
                .persistent_read("large", MAX_PRIVATE_FILE_BYTES, &[])
                .is_err()
        );
        assert_eq!(
            std::fs::metadata(directory.path().join("large"))
                .unwrap()
                .len(),
            MAX_PRIVATE_FILE_BYTES + 1
        );
    }

    #[test]
    fn final_drop_unlocks_flock_even_when_duplicated_fd_outlives_handle() {
        let files = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let directory = Directory::open_existing(files.path()).unwrap();

        // 1. PrivateFile::persistent_try_lock — simulates a concurrent fork() child
        // briefly holding a duplicated CLOEXEC open file description until execve().
        let locked = directory.persistent_create("session.lock", b"v1").unwrap();
        assert!(locked.persistent_try_lock().unwrap());
        let child_fd_dup = locked.0.file.try_clone().unwrap();
        let second = locked.clone();
        drop(locked);
        // Dropping a non-final clone must keep LOCK_EX held.
        let probe_mid = directory
            .persistent_read("session.lock", 64, &[])
            .unwrap()
            .unwrap();
        assert!(!probe_mid.persistent_try_lock().unwrap());
        drop(probe_mid);
        // Dropping the final handle must release LOCK_EX even while `child_fd_dup` is open.
        drop(second);
        let reopened = directory
            .persistent_read("session.lock", 64, &[])
            .unwrap()
            .unwrap();
        assert!(
            reopened.persistent_try_lock().unwrap(),
            "final PrivateFile drop must explicitly LOCK_UN so duplicated fds cannot keep flock busy"
        );
        drop(reopened);
        drop(child_fd_dup);

        // 2. EnforcerLeaseFile — same fork()/execve() open-file-description hazard.
        let fresh = directory.create_enforcer_root("enforcer-unlock").unwrap();
        let (root, lease) = EnforcerLeaseFile::create_new(fresh).unwrap();
        let lease_dup = lease.0.file.try_clone().unwrap();
        let lease_clone = lease.clone();
        drop(lease);
        assert!(
            EnforcerLeaseFile::acquire_existing(&root)
                .unwrap()
                .is_none(),
            "dropping a non-final EnforcerLeaseFile clone must retain LOCK_EX"
        );
        drop(lease_clone);
        assert!(
            EnforcerLeaseFile::acquire_existing(&root)
                .unwrap()
                .is_some(),
            "final EnforcerLeaseFile drop must explicitly LOCK_UN so duplicated fds cannot keep flock busy"
        );
        drop(lease_dup);
    }
}

#[cfg(test)]
mod bootstrap_cost_tests {
    use super::*;
    use crate::control_fs::cost_probe::{Measurement, Operation};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn durable_bootstrap_attributes_every_ancestor_sync_to_the_selected_root() {
        // Break caught: real ancestor sync_all calls are absent from the
        // scoped collector, or wrongly attributed to ancestor physical paths.
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let selected = root.persistent_child("selected", true).unwrap().unwrap();
        let sibling = root.persistent_child("sibling", true).unwrap().unwrap();
        // This independent pathname count includes the selected directory and
        // filesystem root. Do not derive the oracle from the retained chain.
        let ancestor_count = selected.path().ancestors().count() as u64;
        assert!(ancestor_count > 1);

        let _exclusive = crate::control_fs::cost_probe::EXCLUSIVE.blocking_lock();
        let measurement = Measurement::start(selected.path()).unwrap();
        sibling.sync().unwrap();
        selected.sync().unwrap();
        selected.durable_bootstrap().unwrap();
        let snapshot = measurement.finish().unwrap();

        let sync = snapshot.metric(Operation::DirectorySyncAll);
        assert_eq!(
            sync.calls,
            ancestor_count + 1,
            "all ancestor syscalls must be attributed to the selected caller"
        );
        assert_eq!(sync.succeeded, ancestor_count + 1);
        assert_eq!(sync.failed, 0);
        assert_eq!(sync.abandoned, 0);
        assert_eq!(sync.bytes, 0);
        assert_eq!(snapshot.outstanding, 0);
        assert_eq!(snapshot.metric(Operation::FileSyncAll).calls, 0);
    }
}
