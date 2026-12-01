//! SQLite namespace policy. SQLite's VFS exclusively owns open main/SHM files.
//! Private directories and qualified DAC/ACL semantics protect against other
//! local UIDs, not the control UID, root or storage administrators.
use crate::{
    control_fs::{Directory, PrivateEntryIdentity, SQLITE_INITIALIZATION_LOCK_NAME, absolute_path},
    human_authority::SourceStorageBindingV1,
};
use anyhow::{Context, Result, ensure};
use rusqlite::Connection;
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug)]
struct DescriptorShortage;

impl std::fmt::Display for DescriptorShortage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("audit filesystem descriptor resources temporarily unavailable")
    }
}

/// Only filesystem validation introduces this marker. In particular, an
/// unrelated IO, SQLite, integrity or projection failure cannot become retryable.
pub(super) fn descriptor_shortage(error: &anyhow::Error) -> bool {
    error.is::<DescriptorShortage>()
}

/// Typed disk-space, file-size, filesystem-quota, or WAL-SHM expansion
/// exhaustion (`SQLITE_FULL`, `SQLITE_IOERR_WRITE`, `SQLITE_IOERR_FSYNC`,
/// `SQLITE_IOERR_SHMSIZE`, or OS `ENOSPC` / `EFBIG` / `EDQUOT`). Never matches
/// formatted error text, generic I/O faults (`EIO`), or corruption codes.
pub(super) fn disk_full(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<rusqlite::Error>()
            .is_some_and(|sqlite| {
                matches!(
                    sqlite,
                    rusqlite::Error::SqliteFailure(code, _)
                        if code.code == rusqlite::ErrorCode::DiskFull
                            || (code.code == rusqlite::ErrorCode::SystemIoFailure
                                && matches!(
                                    code.extended_code,
                                    rusqlite::ffi::SQLITE_IOERR_WRITE
                                        | rusqlite::ffi::SQLITE_IOERR_FSYNC
                                        | rusqlite::ffi::SQLITE_IOERR_SHMSIZE
                                ))
                )
            })
            || cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                matches!(
                    io.raw_os_error(),
                    Some(libc::ENOSPC | libc::EFBIG | libc::EDQUOT)
                )
            })
    })
}

pub(super) struct StoreStorage {
    parent: Directory,
    name: OsString,
    path: PathBuf,
    identity: PrivateEntryIdentity,
    created: bool,
    #[cfg(test)]
    pub(super) test_hook: super::resource_tests::StorageHook,
}

const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

enum Preparation {
    OpenOrCreate,
    CreateNew,
    OpenExisting,
    Native16Preflight,
}

fn uses_reserved_sqlite_name(name: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(b".ai-guard-sqlite-")
        || SQLITE_SIDECAR_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix.as_bytes()))
}

/// Serializes creation and initialization, including case/Unicode aliases on
/// case-insensitive filesystems, with one reserved lock per private directory.
/// This is a separate inode; closing it cannot release SQLite's POSIX locks.
pub(super) struct InitializationGuard {
    _lock: File,
    parent: Directory,
}

impl InitializationGuard {
    fn acquire(parent: &Directory, file: File) -> Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // SAFETY: file is the retained reserved initialization-lock FD.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Self {
                    _lock: file,
                    parent: parent.clone(),
                });
            }
            let error = std::io::Error::last_os_error();
            ensure!(
                matches!(
                    error.raw_os_error(),
                    Some(libc::EWOULDBLOCK) | Some(libc::EINTR)
                ),
                "SQLite initialization lock failed: {error}"
            );
            ensure!(
                Instant::now() < deadline,
                "SQLite initialization is busy; retry after the other open or backup finishes"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl StoreStorage {
    pub(super) fn open(path: &Path) -> Result<(Self, InitializationGuard)> {
        Self::prepare(path, Preparation::OpenOrCreate)
    }

    pub(super) fn create_new(path: &Path) -> Result<(Self, InitializationGuard)> {
        Self::prepare(path, Preparation::CreateNew)
    }

    pub(super) fn open_existing(path: &Path) -> Result<(Self, InitializationGuard)> {
        Self::prepare(path, Preparation::OpenExisting)
    }

    pub(super) fn open_for_native16_preflight(path: &Path) -> Result<(Self, InitializationGuard)> {
        Self::prepare(path, Preparation::Native16Preflight)
    }

    /// Prepare another VFS connection to this exact retained main.
    pub(super) fn prepare_sibling(&self) -> Result<(Self, InitializationGuard)> {
        self.verify_names()?;
        let guard =
            InitializationGuard::acquire(&self.parent, self.parent.sqlite_initialization_lock()?)?;
        // The lock may have waited for another initializer. Check the same
        // retained identity again before handing the name to SQLite.
        self.verify_names()?;
        Ok((
            Self {
                parent: self.parent.clone(),
                name: self.name.clone(),
                path: self.path.clone(),
                identity: self.identity,
                created: false,
                #[cfg(test)]
                test_hook: super::resource_tests::StorageHook::default(),
            },
            guard,
        ))
    }

    fn prepare(path: &Path, mode: Preparation) -> Result<(Self, InitializationGuard)> {
        let new_only = matches!(mode, Preparation::CreateNew);
        let existing_only = matches!(
            mode,
            Preparation::OpenExisting | Preparation::Native16Preflight
        );
        let path = absolute_path(path)?;
        let name = path
            .file_name()
            .context("audit database filename is missing")?
            .to_owned();
        // APFS/HFS+ may fold non-ASCII characters into reserved ASCII names
        // (for example long-s into s). Do not invent filesystem case folding.
        // Parent directory names may still contain Unicode.
        ensure!(
            name.as_bytes().is_ascii(),
            "audit database filename must use ASCII to avoid SQLite namespace aliases; preserve existing data and plan a controlled offline migration to an ASCII filename"
        );
        ensure!(
            !uses_reserved_sqlite_name(name.as_bytes()),
            "audit database filename uses a reserved SQLite sidecar or initialization-lock name"
        );
        let parent_path = path.parent().context("audit database parent is missing")?;
        let parent = if existing_only {
            Directory::open_existing(parent_path)?
        } else {
            Directory::open_or_create(parent_path)?
        };
        // Inspect every existing entry before creating even the lock file.
        let existing = parent.private_entry(&name)?;
        ensure!(
            !existing_only || existing.is_some(),
            "existing audit database is required"
        );
        let sidecars = Self::check_sidecars(&parent, &name)?;
        ensure!(
            !new_only || (existing.is_none() && !sidecars),
            "SQLite destination or sidecar already exists"
        );
        ensure!(
            existing.is_some() || !sidecars,
            "orphan SQLite sidecars exist; preserve them and restore the intended database before reopening"
        );
        let lock = match mode {
            Preparation::Native16Preflight => parent
                .open_private_stream(SQLITE_INITIALIZATION_LOCK_NAME)
                .context(
                    "native SQLite16 preflight requires the existing SQLite initialization lock",
                )?
                .0,
            Preparation::OpenOrCreate | Preparation::CreateNew | Preparation::OpenExisting => {
                parent.sqlite_initialization_lock()?
            }
        };
        let guard = InitializationGuard::acquire(&parent, lock)?;
        let existing = parent.private_entry(&name)?;
        ensure!(
            !existing_only || existing.is_some(),
            "existing audit database disappeared before open"
        );
        let sidecars = Self::check_sidecars(&parent, &name)?;
        ensure!(
            !new_only || (existing.is_none() && !sidecars),
            "SQLite destination or sidecar already exists"
        );
        ensure!(
            existing.is_some() || !sidecars,
            "orphan SQLite sidecars exist; preserve them and restore the intended database before reopening"
        );
        let created_file = if existing.is_none() {
            // The exclusive new inode has no VFS users: every Store/backup open
            // in this directory waits on guard. Close BEFORE any VFS open.
            let file = parent.create_private_entry(&name)?;
            file.sync_all()?;
            parent.sync()?;
            Some(file)
        } else {
            None
        };
        let identity = parent
            .private_entry(&name)?
            .context("audit database disappeared during preparation")?;
        if let Some(file) = &created_file {
            let metadata = file.metadata()?;
            ensure!(
                (metadata.dev(), metadata.ino()) == identity.physical_identity(),
                "new SQLite destination identity changed during creation"
            );
        }
        Ok((
            Self {
                parent,
                name,
                path,
                identity,
                created: created_file.is_some(),
                #[cfg(test)]
                test_hook: super::resource_tests::StorageHook::default(),
            },
            guard,
        ))
    }

    fn check_sidecars(parent: &Directory, name: &OsStr) -> Result<bool> {
        let mut present = false;
        for suffix in SQLITE_SIDECAR_SUFFIXES {
            let mut sidecar = name.to_os_string();
            sidecar.push(suffix);
            present |= parent.private_entry(&sidecar)?.is_some();
        }
        Ok(present)
    }

    /// Non-ASCII leaves can alias reserved ASCII names on some filesystems.
    /// The SQLite naming policy applies only to the retained database parent.
    pub(super) fn reserves_directory_name(&self, parent: &Directory, leaf: &str) -> Result<bool> {
        if leaf.is_ascii() && !uses_reserved_sqlite_name(leaf.as_bytes()) {
            return Ok(false);
        }
        Ok(parent.physical_identity()? == self.parent.physical_identity()?)
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn created_here(&self) -> bool {
        self.created
    }

    pub(super) fn identity_key(&self) -> (PathBuf, PrivateEntryIdentity) {
        (self.path.clone(), self.identity)
    }

    /// Describe the retained main and parent using metadata only.
    pub(super) fn retained_binding(&self) -> Result<SourceStorageBindingV1> {
        self.verify_names()?;
        let ((parent_device, parent_inode), entry) = self
            .parent
            .private_entry_same_mount_with_parent(&self.name)?;
        ensure!(
            entry == self.identity,
            "retained SQLite main identity differs"
        );
        let (source_device, source_inode) = entry.physical_identity();
        let file_name = self
            .name
            .to_str()
            .context("retained SQLite filename is not UTF-8")?;
        self.verify_names()?;
        Ok(SourceStorageBindingV1 {
            parent_path: self.parent.path().to_owned(),
            file_name: file_name.to_owned(),
            parent_device,
            parent_inode,
            source_device,
            source_inode,
        })
    }

    /// Metadata/ACL only. Never opens a database or shared-memory inode.
    pub(super) fn verify_names(&self) -> Result<()> {
        self.verify_names_inner().map_err(|error| {
            if error.chain().any(|cause| {
                cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                    matches!(io.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE))
                })
            }) {
                error.context(DescriptorShortage)
            } else {
                error
            }
        })
    }

    fn verify_names_inner(&self) -> Result<()> {
        #[cfg(test)]
        self.test_hook.run()?;
        ensure!(
            self.parent.private_entry(&self.name)? == Some(self.identity),
            "audit database identity changed or disappeared; recovery required"
        );
        Self::check_sidecars(&self.parent, &self.name)?;
        Ok(())
    }

    pub(super) fn verify(&self, connection: &Connection) -> Result<()> {
        self.verify_names()?;
        let mut moved: libc::c_int = -1;
        connection
            .file_control(Some("main"), rusqlite::FileControl::HasMoved(&mut moved))
            .context(
                "SQLite main-file identity check failed or is unsupported; recovery required",
            )?;
        ensure!(
            moved == 0,
            "SQLite main-file identity changed; recovery required"
        );
        Ok(())
    }

    /// Only after the destination connection has been closed, while the fresh
    /// backup's initialization guard still excludes other cooperating opens.
    pub(super) fn sync_closed(&self, guard: &InitializationGuard) -> Result<()> {
        ensure!(
            self.created && self.parent.path() == guard.parent.path(),
            "closed-file synchronization requires the new destination initialization guard"
        );
        self.verify_names()?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&self.path)?;
        let facts = file.metadata()?;
        ensure!(
            facts.is_file() && (facts.dev(), facts.ino()) == self.identity.physical_identity(),
            "closed SQLite file synchronization identity differs"
        );
        file.sync_all()?;
        drop(file);
        self.verify_names()?;
        self.parent.sync()
    }
}

/// Associate a connection with its retained physical main. This shared port
/// returns no owner, epoch, identity or business permission. The implementation
/// retains the reviewed exact-main/TEMP/backing checks and typed foreign error.
pub(super) fn verify_connection_main(
    backing: &StoreStorage,
    db: &rusqlite::Connection,
) -> anyhow::Result<()> {
    super::review_authority::verify_connection_main(backing, db)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sibling_preparation_requires_the_retained_main_identity() {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let (mut storage, guard) =
            StoreStorage::create_new(&directory.path().join("audit.sqlite")).unwrap();
        drop(guard);
        let (other, guard) =
            StoreStorage::create_new(&directory.path().join("other.sqlite")).unwrap();
        drop(guard);

        let (sibling, guard) = storage.prepare_sibling().unwrap();
        assert_eq!(sibling.identity_key(), storage.identity_key());
        assert!(!sibling.created_here());
        drop(guard);

        // Give the validator a discordant witness while both files stay in place.
        storage.identity = other.identity;
        let error = storage
            .prepare_sibling()
            .err()
            .expect("identity must match");
        assert_eq!(
            error.to_string(),
            "audit database identity changed or disappeared; recovery required"
        );
        assert_eq!(std::fs::metadata(storage.path()).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(other.path()).unwrap().len(), 0);
    }

    #[test]
    fn unavailable_vfs_identity_control_is_refused() {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let (storage, _guard) = StoreStorage::open(&directory.path().join("audit.sqlite")).unwrap();
        let unsupported = Connection::open_in_memory().unwrap();
        assert!(storage.verify(&unsupported).is_err());
        storage.verify_names().unwrap();
        assert_eq!(std::fs::metadata(storage.path()).unwrap().len(), 0);
    }
}
