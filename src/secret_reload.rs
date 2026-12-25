//! Atomic, fail-closed hot-reloading for mounted secret files (M189 / OpenBao + ESO).
//!
//! Supports both:
//! 1. Strict local private regular files (identical DAC/ACL rules to `control_fs::PrivateFile`
//!    or `control_fs::read_trusted_projected_file`), including atomic rename replacements.
//! 2. Strictly verified Kubernetes `AtomicWriter` `..data` volume projections:
//!    - `<mount>/<name>` MUST be a symlink whose literal target is `..data/<name>`,
//!    - `<mount>/..data` MUST be a symlink whose target is a single child directory component
//!      matching `..[0-9A-Za-z._-]+` (never `..`, never `..data`, zero `/`),
//!    - `<mount>/<target_dir>` MUST be a non-symlink directory owned by `root` or effective UID
//!      with no group/other write bits (`mode & 0o022 == 0`) on a trusted local POSIX filesystem,
//!    - `<mount>/<target_dir>/<name>` MUST be a single-link regular file (`nlink == 1`) owned by
//!      `root` or effective UID with strict non-writable secret permissions (`mode & 0o7137 == 0`,
//!      e.g. `0400`/`0440`/`0600`/`0640`, or `0444` only when explicitly enabled for container
//!      `/run/secrets` mounts).
//!
//! Every arbitrary symlink, path traversal, hardlink, FIFO, world-writable/world-readable file,
//! empty file, or corrupted payload is rejected fail-closed. During live reloads, any failure
//! preserves the last known-good snapshot atomically in `ArcSwap` without ever exposing secret
//! bytes in `Debug`, errors, or logs.

#![cfg(unix)]

use crate::control_fs::{
    self, MAX_PRIVATE_FILE_BYTES, PrivateFile, check_trusted_dir_fd, check_trusted_file_acl,
    open_verified_ancestor_dir, same_metadata_state, validate_filesystem_permissions,
};
use anyhow::{Context, Result, bail, ensure};
use arc_swap::ArcSwap;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr, OsString},
    fmt,
    fs::{File, Metadata},
    io::Read as _,
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::{
            ffi::{OsStrExt as _, OsStringExt as _},
            fs::MetadataExt as _,
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const MAX_ROTATION_RETRIES: usize = 3;
const MAX_READLINK_BYTES: usize = 512;

/// Security policy governing which regular-file modes are accepted alongside
/// strictly verified Kubernetes `AtomicWriter` `..data` projections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFilePolicy {
    /// Host/local regular files MUST satisfy `control_fs::PrivateFile::open` (owner `euid`,
    /// mode `0600`, `nlink == 1`, no extended ACL). Kubernetes `..data` projections allow
    /// `root` or `euid` ownership with `mode & 0o7137 == 0` (`0400`/`0440`/`0600`/`0640`).
    PrivateOrK8sAtomicData,
    /// Regular files MUST satisfy `control_fs::read_trusted_projected_file` (`0400`/`0440`/`0600`
    /// etc., `mode & 0o7022 == 0`), and Kubernetes `..data` projections allow `mode & 0o7022 == 0`
    /// (suitable for projected JSON configuration files such as `guard-v1-config.json`).
    ProjectedConfigOrK8sAtomicData,
    /// Container secret projection (e.g. `/run/secrets/jev.key` under `--container-listen`):
    /// regular files allow `0400 | 0440 | 0444 | 0600`, and Kubernetes `..data` projections allow
    /// `0400 | 0440 | 0444 | 0600` (still rejecting `0644`, `0445`, hardlinks, arbitrary symlinks).
    ContainerProjectedSecretOrK8sAtomicData,
}

/// Lightweight metadata fingerprint used on the hot path to detect atomic
/// renames, in-place writes, or Kubernetes `..data` symlink swaps without
/// re-reading secret bytes when unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileStamp {
    pub data_dir: Option<OsString>,
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

impl FileStamp {
    fn from_metadata(meta: &Metadata, data_dir: Option<OsString>) -> Self {
        Self {
            data_dir,
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

/// Result of a strictly verified secret file read. Bytes are automatically
/// zeroized on drop and redacted in `Debug`.
pub struct VerifiedSecretRead {
    bytes: Zeroizing<Vec<u8>>,
    stamp: FileStamp,
    sha256: [u8; 32],
}

impl fmt::Debug for VerifiedSecretRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedSecretRead")
            .field("len", &self.bytes.len())
            .field("stamp", &self.stamp)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl VerifiedSecretRead {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn stamp(&self) -> &FileStamp {
        &self.stamp
    }

    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

/// Fast non-allocating-content probe returning the current [`FileStamp`] of a
/// regular file or Kubernetes `..data` projection. Returns `None` if the entry
/// is missing, invalid, or an untrusted symlink (forcing the caller to run the
/// full fail-closed verifier).
pub fn probe_secret_file_stamp(path: &Path) -> Option<FileStamp> {
    let abs = control_fs::absolute_path(path).ok()?;
    let parent = abs.parent()?;
    let name = abs.file_name()?;
    let lmeta = std::fs::symlink_metadata(&abs).ok()?;
    if lmeta.file_type().is_file() {
        return Some(FileStamp::from_metadata(&lmeta, None));
    }
    if lmeta.file_type().is_symlink() {
        let expected_link = expected_k8s_entry_target(name)?;
        let actual_link = std::fs::read_link(&abs).ok()?;
        if actual_link.as_os_str() != expected_link.as_os_str() {
            return None;
        }
        let dot_data = parent.join("..data");
        let data_dir_target = std::fs::read_link(&dot_data).ok()?;
        let data_dir_os = data_dir_target.into_os_string();
        if !is_valid_k8s_data_dir_name(&data_dir_os) {
            return None;
        }
        let resolved = parent.join(&data_dir_os).join(name);
        let target_meta = std::fs::symlink_metadata(&resolved).ok()?;
        if !target_meta.file_type().is_file() {
            return None;
        }
        return Some(FileStamp::from_metadata(&target_meta, Some(data_dir_os)));
    }
    None
}

/// Read and strictly validate a mounted secret or config file, supporting both
/// regular files and Kubernetes `AtomicWriter` `..data` symlink projections.
pub fn read_secret_file(
    path: &Path,
    max_bytes: u64,
    policy: SecretFilePolicy,
) -> Result<VerifiedSecretRead> {
    ensure!(
        max_bytes > 0 && max_bytes <= MAX_PRIVATE_FILE_BYTES,
        "secret file size bound is invalid"
    );
    let abs = control_fs::absolute_path(path).context("secret file path is invalid")?;
    let parent_path = abs
        .parent()
        .context("secret file requires a parent directory")?;
    let name = abs.file_name().context("secret file requires a filename")?;
    let name_c = child_cstring(name)?;

    for attempt in 0..MAX_ROTATION_RETRIES {
        let parent_fd = open_verified_ancestor_dir(parent_path)
            .context("secret file parent directory failed security verification")?;
        let entry_stat =
            lstat_at(&parent_fd, &name_c).context("secret file entry metadata unavailable")?;
        let file_type = entry_stat.st_mode & libc::S_IFMT;

        if file_type == libc::S_IFREG {
            let bytes = match policy {
                SecretFilePolicy::PrivateOrK8sAtomicData => {
                    let private = PrivateFile::open(&abs, max_bytes)?;
                    private.revalidate()?;
                    Zeroizing::new(private.bytes().to_vec())
                }
                SecretFilePolicy::ProjectedConfigOrK8sAtomicData => {
                    Zeroizing::new(control_fs::read_trusted_projected_file(&abs, max_bytes)?)
                }
                SecretFilePolicy::ContainerProjectedSecretOrK8sAtomicData => {
                    read_regular_container_projected(&parent_fd, &name_c, max_bytes)?
                }
            };
            let after_meta = std::fs::symlink_metadata(&abs)
                .context("secret file post-read metadata unavailable")?;
            ensure!(
                after_meta.file_type().is_file(),
                "secret file changed type during read"
            );
            let sha256: [u8; 32] = Sha256::digest(bytes.as_slice()).into();
            return Ok(VerifiedSecretRead {
                bytes,
                stamp: FileStamp::from_metadata(&after_meta, None),
                sha256,
            });
        }

        if file_type == libc::S_IFLNK {
            match read_k8s_atomic_data_entry(&parent_fd, name, &name_c, max_bytes, policy) {
                Ok(result) => return Ok(result),
                Err(err) if is_concurrent_swap(&err) && attempt + 1 < MAX_ROTATION_RETRIES => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        bail!("secret file must be a regular file or verified Kubernetes ..data projection");
    }

    bail!("secret file rotated concurrently too many times during verification")
}

/// Strictly verify and read a Kubernetes `AtomicWriter` `..data` symlink entry:
/// `<parent>/<name> -> ..data/<name>` and `<parent>/..data -> ..<timestamp>`.
fn read_k8s_atomic_data_entry(
    parent_fd: &File,
    name: &OsStr,
    name_c: &CString,
    max_bytes: u64,
    policy: SecretFilePolicy,
) -> Result<VerifiedSecretRead> {
    // 1. Leaf symlink MUST point literally to `..data/<name>` (zero arbitrary symlinks!).
    let expected_entry_target =
        expected_k8s_entry_target(name).context("invalid secret entry filename")?;
    let entry_target =
        readlink_at(parent_fd, name_c).context("failed to inspect secret symlink target")?;
    ensure!(
        entry_target == expected_entry_target,
        "arbitrary symlink rejected: only Kubernetes `..data/<name>` projections are permitted"
    );

    // 2. `..data` MUST be a symlink targeting a single timestamped child dir `..[0-9A-Za-z._-]+`.
    let dot_data_c = CString::new("..data").expect("static literal has no NUL");
    let dot_data_stat =
        lstat_at(parent_fd, &dot_data_c).context("Kubernetes ..data symlink missing")?;
    ensure!(
        dot_data_stat.st_mode & libc::S_IFMT == libc::S_IFLNK,
        "Kubernetes ..data entry must be a symlink"
    );
    let data_dir_target = readlink_at(parent_fd, &dot_data_c)
        .context("failed to inspect Kubernetes ..data symlink target")?;
    ensure!(
        is_valid_k8s_data_dir_name(&data_dir_target),
        "Kubernetes ..data symlink target must be a single `..*` child directory component"
    );
    let data_dir_c = child_cstring(&data_dir_target)?;

    // 3. Open `<parent>/<data_dir>` with O_DIRECTORY | O_NOFOLLOW and verify trust/DAC/FS/ACL.
    let data_dir_fd = open_dir_at(parent_fd, &data_dir_c)
        .context("Kubernetes ..data target directory must exist without symlinks")?;
    check_trusted_dir_fd(&data_dir_fd)
        .context("Kubernetes ..data target directory failed ownership/mode verification")?;

    // 4. Open `<data_dir>/<name>` with O_NOFOLLOW | O_NONBLOCK and verify regular single-link file.
    let mut file = open_regular_at(&data_dir_fd, name_c)
        .context("Kubernetes ..data secret file cannot be opened without following symlinks")?;
    let before = check_k8s_projected_file(&file, policy)?;
    ensure!(
        before.len() <= max_bytes,
        "Kubernetes ..data secret file exceeds size limit"
    );

    let mut raw = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(max_bytes + 1)
        .read_to_end(&mut raw)
        .context("Kubernetes ..data secret file bounded read failed")?;
    ensure!(
        raw.len() as u64 <= max_bytes,
        "Kubernetes ..data secret file grew beyond size limit"
    );

    // 5. Post-read TOCTOU verification: FD metadata unchanged AND `..data` still targets same dir.
    let after = check_k8s_projected_file(&file, policy)?;
    ensure!(
        same_metadata_state(&before, &after),
        "CONCURRENT_SWAP: Kubernetes ..data secret file metadata changed during read"
    );
    let current_data_dir = readlink_at(parent_fd, &dot_data_c)
        .context("CONCURRENT_SWAP: Kubernetes ..data changed during read")?;
    ensure!(
        current_data_dir == data_dir_target,
        "CONCURRENT_SWAP: Kubernetes ..data rotated during read"
    );

    let sha256: [u8; 32] = Sha256::digest(raw.as_slice()).into();
    let stamp = FileStamp::from_metadata(&after, Some(data_dir_target));
    Ok(VerifiedSecretRead {
        bytes: raw,
        stamp,
        sha256,
    })
}

fn read_regular_container_projected(
    parent_fd: &File,
    name_c: &CString,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = open_regular_at(parent_fd, name_c)?;
    let before = check_container_projected_file(&file)?;
    ensure!(
        before.len() <= max_bytes,
        "projected container secret exceeds size limit"
    );
    let mut raw = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(max_bytes + 1)
        .read_to_end(&mut raw)
        .context("projected container secret bounded read failed")?;
    ensure!(
        raw.len() as u64 <= max_bytes,
        "projected container secret grew beyond size limit"
    );
    let after = check_container_projected_file(&file)?;
    let reopened = open_regular_at(parent_fd, name_c)?;
    let reopened_facts = check_container_projected_file(&reopened)?;
    ensure!(
        same_metadata_state(&before, &after) && same_metadata_state(&before, &reopened_facts),
        "projected container secret changed during read"
    );
    Ok(raw)
}

fn check_k8s_projected_file(file: &File, policy: SecretFilePolicy) -> Result<Metadata> {
    let facts = file
        .metadata()
        .context("Kubernetes ..data secret metadata unavailable")?;
    let euid = effective_uid();
    let mode = facts.mode() & 0o7777;
    let mode_ok = match policy {
        SecretFilePolicy::PrivateOrK8sAtomicData => {
            // Secret volume mounts with defaultMode 0400/0440/0600/0640 (no g+w, o+rwx, x, suid/sgid)
            mode & 0o7137 == 0 && (mode & 0o0440 != 0)
        }
        SecretFilePolicy::ProjectedConfigOrK8sAtomicData => mode & 0o7022 == 0,
        SecretFilePolicy::ContainerProjectedSecretOrK8sAtomicData => {
            matches!(mode, 0o400 | 0o440 | 0o444 | 0o600)
        }
    };
    ensure!(
        facts.is_file()
            && facts.nlink() == 1
            && (facts.uid() == 0 || facts.uid() == euid)
            && mode_ok,
        "Kubernetes ..data target must be a single-link regular file owned by root or effective UID with restricted secret mode"
    );
    validate_filesystem_permissions(file)?;
    check_trusted_file_acl(file, false)?;
    Ok(facts)
}

fn check_container_projected_file(file: &File) -> Result<Metadata> {
    let facts = file
        .metadata()
        .context("projected container secret metadata unavailable")?;
    let euid = effective_uid();
    let mode = facts.mode() & 0o7777;
    ensure!(
        facts.is_file()
            && facts.nlink() == 1
            && (facts.uid() == 0 || facts.uid() == euid)
            && matches!(mode, 0o400 | 0o440 | 0o444 | 0o600),
        "projected container secret requires regular single-link file with mode 0400, 0440, 0444 or 0600"
    );
    validate_filesystem_permissions(file)?;
    check_trusted_file_acl(file, false)?;
    Ok(facts)
}

fn is_concurrent_swap(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        let msg = cause.to_string();
        msg.contains("CONCURRENT_SWAP")
            || cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.raw_os_error() == Some(libc::ENOENT))
    })
}

fn expected_k8s_entry_target(name: &OsStr) -> Option<OsString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return None;
    }
    let mut target = Vec::with_capacity(7 + bytes.len());
    target.extend_from_slice(b"..data/");
    target.extend_from_slice(bytes);
    Some(OsString::from_vec(target))
}

fn is_valid_k8s_data_dir_name(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    let Some(suffix) = bytes.strip_prefix(b"..") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 128
        && suffix != b"data"
        && suffix
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn child_cstring(name: &OsStr) -> Result<CString> {
    let bytes = name.as_bytes();
    ensure!(
        !bytes.is_empty() && bytes != b"." && bytes != b".." && !bytes.contains(&b'/'),
        "secret filename must be a single non-traversing component"
    );
    CString::new(bytes).context("secret filename contains NUL byte")
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no pointers or preconditions.
    unsafe { libc::geteuid() }
}

fn lstat_at(parent: &File, name: &CString) -> std::io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: valid directory FD, NUL-terminated single component, writable stat buffer.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        // SAFETY: fstatat succeeded and initialized `st`.
        Ok(unsafe { st.assume_init() })
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn readlink_at(parent: &File, name: &CString) -> Result<OsString> {
    let mut buf = vec![0u8; MAX_READLINK_BYTES + 1];
    // SAFETY: valid directory FD, NUL-terminated component, writable buffer of exact length.
    let len = unsafe {
        libc::readlinkat(
            parent.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    ensure!(
        len >= 0,
        "readlinkat failed: {}",
        std::io::Error::last_os_error()
    );
    let len = len as usize;
    ensure!(
        len > 0 && len <= MAX_READLINK_BYTES,
        "symlink target exceeds allowed length"
    );
    buf.truncate(len);
    Ok(OsString::from_vec(buf))
}

fn open_dir_at(parent: &File, name: &CString) -> Result<File> {
    let flags =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: valid directory FD and single NUL-terminated component.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    ensure!(
        fd >= 0,
        "openat directory failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: newly returned owned FD.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_regular_at(parent: &File, name: &CString) -> Result<File> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: valid directory FD and single NUL-terminated component.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    ensure!(
        fd >= 0,
        "openat file failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: newly returned owned FD.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Lock-free atomic hot-reloading handle for a parsed mounted secret file.
///
/// - `get()` performs an `O(1)` metadata stamp probe; if unchanged, returns
///   the current `Arc<T>` via `ArcSwap` with zero allocations or file I/O.
/// - When the file rotates (atomic rename, in-place write, or Kubernetes `..data`
///   symlink swap), re-reads and validates the new content under `reload_lock`
///   and atomically swaps it in via `ArcSwap::store`.
/// - **Fail-closed preservation**: if a rotated file is missing, empty, invalid,
///   corrupted, or violates DAC/symlink rules, the previous valid snapshot is
///   preserved untouched and a sanitized zero-secret warning is emitted.
type SecretParser<T> = Arc<dyn Fn(&[u8]) -> Result<T> + Send + Sync>;

pub struct HotSecretFile<T> {
    label: &'static str,
    path: PathBuf,
    max_bytes: u64,
    policy: SecretFilePolicy,
    parser: SecretParser<T>,
    current: ArcSwap<LoadedSecret<T>>,
    reload_lock: Mutex<()>,
}

struct LoadedSecret<T> {
    value: Arc<T>,
    stamp: FileStamp,
    sha256: [u8; 32],
}

impl<T> fmt::Debug for HotSecretFile<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HotSecretFile")
            .field("label", &self.label)
            .field("path", &self.path)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl<T: Send + Sync + 'static> HotSecretFile<T> {
    pub fn open(
        label: &'static str,
        path: &Path,
        max_bytes: u64,
        policy: SecretFilePolicy,
        parser: impl Fn(&[u8]) -> Result<T> + Send + Sync + 'static,
    ) -> Result<Self> {
        let abs =
            control_fs::absolute_path(path).with_context(|| format!("{label} path is invalid"))?;
        let read = read_secret_file(&abs, max_bytes, policy)
            .with_context(|| format!("failed to load {label}"))?;
        let parsed =
            parser(read.bytes()).with_context(|| format!("failed to validate initial {label}"))?;
        Ok(Self {
            label,
            path: abs,
            max_bytes,
            policy,
            parser: Arc::new(parser),
            current: ArcSwap::from_pointee(LoadedSecret {
                value: Arc::new(parsed),
                stamp: read.stamp().clone(),
                sha256: *read.sha256(),
            }),
            reload_lock: Mutex::new(()),
        })
    }

    /// Return the current validated secret, transparently reloading if the
    /// mounted file rotated on disk. Never returns an empty or invalid secret;
    /// preserves the last known-good value fail-closed on reload failure.
    pub fn get(&self) -> Arc<T> {
        let current = self.current.load();
        if let Some(observed) = probe_secret_file_stamp(&self.path)
            && observed == current.stamp
        {
            return Arc::clone(&current.value);
        }
        if let Err(_err) = self.reload_now() {
            crate::observability::gateway_warn_with(
                "secret.hot_reload.rejected_preserved_last_good",
                Some(self.label),
                None,
            );
        }
        Arc::clone(&self.current.load().value)
    }

    /// Explicitly verify and reload from disk.
    ///
    /// Returns:
    /// - `Ok(true)` if the secret content or metadata rotated and was atomically installed,
    /// - `Ok(false)` if unchanged,
    /// - `Err(_)` fail-closed (preserving the previous valid snapshot untouched).
    pub fn reload_now(&self) -> Result<bool> {
        let _guard = self
            .reload_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("{}: reload lock poisoned", self.label))?;
        let read = read_secret_file(&self.path, self.max_bytes, self.policy)
            .with_context(|| format!("{}: hot-reload read rejected fail-closed", self.label))?;
        let prev = self.current.load();
        if read.stamp() == &prev.stamp && read.sha256() == &prev.sha256 {
            return Ok(false);
        }
        let parsed = (self.parser)(read.bytes()).with_context(|| {
            format!("{}: hot-reload validation rejected fail-closed", self.label)
        })?;
        let changed = read.sha256() != &prev.sha256;
        self.current.store(Arc::new(LoadedSecret {
            value: Arc::new(parsed),
            stamp: read.stamp().clone(),
            sha256: *read.sha256(),
        }));
        Ok(changed || read.stamp() != &prev.stamp)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Zero-Secret worker guard (`M189`): rejects any Kubernetes worker ServiceAccount
/// or mounted Secret name that references OpenBao or ESO staging/auth resources.
pub fn ensure_zero_secret_worker_bindings(
    service_account_name: &str,
    secret_names: &[&str],
) -> Result<(), String> {
    let sa_lower = service_account_name.to_ascii_lowercase();
    if sa_lower.starts_with("eso-")
        || sa_lower.contains("openbao")
        || sa_lower.contains("external-secrets")
        || sa_lower.contains("ovtp-secrets")
    {
        return Err(format!(
            "Zero-Secret worker violation: worker serviceAccountName '{service_account_name}' must never bind an ESO/OpenBao identity"
        ));
    }
    for secret in secret_names {
        let lower = secret.to_ascii_lowercase();
        if lower.ends_with("-eso-staging")
            || lower.contains("eso-staging")
            || lower.contains("openbao")
            || lower.contains("ovtp-secrets")
        {
            return Err(format!(
                "Zero-Secret worker violation: worker must never mount OpenBao/ESO secret '{secret}'"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn make_k8s_secret_dir(root: &Path, stamp_name: &str, files: &[(&str, &[u8], u32)]) {
        let data_dir = root.join(stamp_name);
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        for (name, content, mode) in files {
            let f = data_dir.join(name);
            std::fs::write(&f, content).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(*mode)).unwrap();
        }
        let tmp_link = root.join("..data_tmp");
        let _ = std::fs::remove_file(&tmp_link);
        symlink(stamp_name, &tmp_link).unwrap();
        std::fs::rename(&tmp_link, root.join("..data")).unwrap();
        for (name, _, _) in files {
            let entry = root.join(name);
            if std::fs::symlink_metadata(&entry).is_err() {
                symlink(format!("..data/{name}"), &entry).unwrap();
            }
        }
    }

    #[test]
    fn k8s_dot_data_hot_reload_and_fail_closed_preservation() {
        let tmp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let mount = tmp.path().join("mount");
        std::fs::create_dir(&mount).unwrap();
        std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o755)).unwrap();

        let v1 = "token-v1-secret-material-0123456789";
        let v2 = "token-v2-secret-material-9876543210";
        make_k8s_secret_dir(
            &mount,
            "..2026_12_25_18_00_00.000000001",
            &[("api.token", format!("{v1}\n").as_bytes(), 0o440)],
        );

        let hot = HotSecretFile::open(
            "test-token",
            &mount.join("api.token"),
            4096,
            SecretFilePolicy::PrivateOrK8sAtomicData,
            |bytes| {
                let text = std::str::from_utf8(bytes)?.trim().to_owned();
                ensure!(text.len() >= 16, "token too short or empty");
                Ok(Zeroizing::new(text))
            },
        )
        .expect("initial load from K8s ..data 0440 must succeed");
        assert_eq!(hot.get().as_str(), v1);

        // Debug MUST NOT leak secret bytes.
        let dbg = format!("{hot:?}");
        assert!(!dbg.contains(v1), "Debug leaked secret: {dbg}");
        assert!(dbg.contains("<redacted>"));

        // Atomic Kubernetes ..data swap to v2 -> picked up immediately.
        make_k8s_secret_dir(
            &mount,
            "..2026_12_25_18_00_15.000000002",
            &[("api.token", format!("{v2}\n").as_bytes(), 0o440)],
        );
        assert_eq!(hot.get().as_str(), v2);
        let dbg2 = format!("{hot:?}");
        assert!(!dbg2.contains(v2), "Debug leaked rotated secret: {dbg2}");

        // Empty rotated file -> rejected fail-closed, v2 preserved!
        make_k8s_secret_dir(
            &mount,
            "..2026_12_25_18_00_30.000000003",
            &[("api.token", b"", 0o440)],
        );
        assert!(hot.reload_now().is_err());
        assert_eq!(hot.get().as_str(), v2);

        // World-readable 0644 rotated file -> rejected fail-closed, v2 preserved!
        make_k8s_secret_dir(
            &mount,
            "..2026_12_25_18_00_45.000000004",
            &[("api.token", b"token-v3-world-readable-0123456789", 0o644)],
        );
        assert!(hot.reload_now().is_err());
        assert_eq!(hot.get().as_str(), v2);

        // Arbitrary non-..data symlink -> rejected fail-closed!
        let real = tmp.path().join("outside.token");
        std::fs::write(&real, "outside-secret-0123456789abcdef").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bad_sym = tmp.path().join("bad.token");
        symlink(&real, &bad_sym).unwrap();
        assert!(
            read_secret_file(&bad_sym, 4096, SecretFilePolicy::PrivateOrK8sAtomicData).is_err()
        );
    }

    #[test]
    fn zero_secret_worker_guard_rejects_eso_and_openbao_bindings() {
        assert!(
            ensure_zero_secret_worker_bindings(
                "ai-guard-unleash-workspace-worker",
                &["unleash-worker-mtls"]
            )
            .is_ok()
        );
        assert!(ensure_zero_secret_worker_bindings("eso-ai-guard-auth", &[]).is_err());
        assert!(
            ensure_zero_secret_worker_bindings(
                "unleash-worker",
                &["unleash-worker-mtls-eso-staging"]
            )
            .is_err()
        );
        assert!(ensure_zero_secret_worker_bindings("unleash-worker", &["openbao-token"]).is_err());
    }
}
