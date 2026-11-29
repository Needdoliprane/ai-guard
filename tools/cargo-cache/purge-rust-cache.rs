//! Standalone macOS tool. Install the executable under the repository's `.git/cache-tools`.
//! Usage: purge-rust-cache plan|apply [--worktree-targets] ROOTS.tsv PRESERVE.txt [ALLOW-DIRECT.txt]
//!        purge-rust-cache plan|apply --shared-build ROOTS.tsv PRESERVE.txt
//! ROOTS has one absolute target path and decimal inode per line, separated by a tab.
//! The other manifests have one absolute path per line. A protected directory protects its subtree.

#[cfg(not(target_os = "macos"))]
compile_error!("purge-rust-cache supports macOS only");

use std::collections::HashSet;
use std::env;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::slice;
use std::time::{Duration, Instant};

const STANDARD: [&str; 5] = ["deps", "build", ".fingerprint", "incremental", "examples"];
const BUILD_LOCK: &str = ".cargo-build-lock";
const LOCKS: [&str; 3] = [BUILD_LOCK, ".cargo-artifact-lock", ".cargo-lock"];
const NOFOLLOW: i32 = 0x100;
const DIRECTORY: i32 = 0x100000;
const CLOEXEC: i32 = 0x1000000;
const NOFOLLOW_ANY: i32 = 0x20000000;
const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
const CARGO_TAG: &[u8] = b"# This file is a cache directory tag created by cargo.";
type Result<T> = io::Result<T>;
fn bad(s: impl Into<String>) -> io::Error {
    io::Error::other(s.into())
}

#[repr(C)]
struct Dirent {
    ino: u64,
    seek: u64,
    record_len: u16,
    name_len: u16,
    kind: u8,
    name: [u8; 1024],
}
unsafe extern "C" {
    fn fdopendir(fd: c_int) -> *mut c_void;
    fn readdir(dir: *mut c_void) -> *const Dirent;
    fn closedir(dir: *mut c_void) -> c_int;
    fn __error() -> *mut c_int;
    fn killpg(group: c_int, signal: c_int) -> c_int;
    fn openat(fd: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
    fn unlinkat(fd: c_int, path: *const c_char, flags: c_int) -> c_int;
    fn fgetattrlist(
        fd: c_int,
        attrs: *const DarwinAttrs,
        buf: *mut c_void,
        size: usize,
        options: usize,
    ) -> c_int;
}

#[repr(C)]
struct DarwinAttrs {
    bitmap_count: u16,
    reserved: u16,
    common: u32,
    volume: u32,
    directory: u32,
    file: u32,
    fork: u32,
}

// Darwin returns the on-volume parent object ID. A mounted or aliased subtree must
// prove the same parent as the registered checkout path, even on the same device.
fn verify_parent(dir: &File, parent: &File) -> Result<()> {
    const ATTR_CMN_PARENTID: u32 = 0x04000000;
    let attrs = DarwinAttrs {
        bitmap_count: 5,
        reserved: 0,
        common: ATTR_CMN_PARENTID,
        volume: 0,
        directory: 0,
        file: 0,
        fork: 0,
    };
    // getattrlist packs attributes on four-byte boundaries after the length.
    let mut data = [0u32; 3];
    if unsafe {
        fgetattrlist(
            dir.as_raw_fd(),
            &attrs,
            data.as_mut_ptr().cast(),
            size_of_val(&data),
            0,
        )
    } != 0
    {
        return Err(bad(format!(
            "cannot verify on-volume parent: {}",
            io::Error::last_os_error()
        )));
    }
    let parent_id = (u64::from(data[2]) << 32) | u64::from(data[1]);
    let expected = dir_id(parent)?;
    if data[0] != 12 || (dir.metadata()?.dev(), parent_id) != expected {
        return Err(bad("directory has a different on-volume parent"));
    }
    Ok(())
}
struct DirStream(*mut c_void);
impl Drop for DirStream {
    fn drop(&mut self) {
        unsafe {
            closedir(self.0);
        }
    }
}

fn anchored_dir(p: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY | NOFOLLOW_ANY)
        .open(p)
}
fn c_name(s: &OsStr) -> Result<CString> {
    if s.as_bytes().contains(&b'/') || s == "." || s == ".." {
        return Err(bad("invalid child name"));
    }
    CString::new(s.as_bytes()).map_err(|_| bad("NUL in name"))
}
fn child(parent: &File, name: &OsStr, dir: bool) -> Result<File> {
    let n = c_name(name)?;
    let fd = unsafe {
        openat(
            parent.as_raw_fd(),
            n.as_ptr(),
            NOFOLLOW | CLOEXEC | 4 | if dir { DIRECTORY } else { 0 },
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn names(dir: &File) -> Result<Vec<OsString>> {
    let fd = dir.try_clone()?.into_raw_fd();
    let raw = unsafe { fdopendir(fd) };
    if raw.is_null() {
        let e = io::Error::last_os_error();
        drop(unsafe { File::from_raw_fd(fd) });
        return Err(e);
    }
    let stream = DirStream(raw);
    let mut found = Vec::new();
    loop {
        unsafe {
            *__error() = 0;
        }
        let e = unsafe { readdir(stream.0) };
        if e.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(0) {
                return Err(err);
            }
            break;
        }
        let n = unsafe { (*e).name_len } as usize;
        if n > 1023 || n + 22 > unsafe { (*e).record_len } as usize {
            return Err(bad("invalid directory entry"));
        }
        let bytes = unsafe { slice::from_raw_parts(std::ptr::addr_of!((*e).name).cast::<u8>(), n) };
        if bytes != b"." && bytes != b".." {
            found.push(OsString::from_vec(bytes.to_vec()));
        }
    }
    found.sort();
    Ok(found)
}
fn normal(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && !p
            .as_os_str()
            .as_bytes()
            .split(|v| *v == b'/')
            .any(|n| n == b"." || n == b"..")
}
fn path_set(p: &Path) -> Result<HashSet<PathBuf>> {
    let mut set = HashSet::new();
    for line in fs::read_to_string(p)?.lines().filter(|l| !l.is_empty()) {
        let item = PathBuf::from(line);
        if !normal(&item) {
            return Err(bad(format!("invalid manifest path {line}")));
        }
        set.insert(item);
    }
    Ok(set)
}
fn namespace(p: &Path, base: &Path) -> bool {
    let Some(owner) = p.parent() else {
        return false;
    };
    let n = owner.file_name().and_then(OsStr::to_str).unwrap_or("");
    normal(p)
        && owner.parent() == Some(base)
        && p.file_name() == Some(OsStr::new("target"))
        && (n.strip_prefix("ag-v1-").is_some_and(|s| !s.is_empty())
            || n.strip_prefix("ai-guard-v1-session-cargo.")
                .is_some_and(|s| !s.is_empty()))
}
#[derive(Clone)]
struct Root {
    path: PathBuf,
    ino: u64,
}
fn roots_tsv(file: &Path) -> Result<Vec<Root>> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for s in fs::read_to_string(file)?.lines().filter(|v| !v.is_empty()) {
        let (p, n) = s
            .split_once('\t')
            .ok_or_else(|| bad("expected path<TAB>inode"))?;
        let path = PathBuf::from(p);
        let ino = n.parse().map_err(|_| bad("invalid inode"))?;
        if !seen.insert(path.clone()) {
            return Err(bad("duplicate cache root"));
        }
        result.push(Root { path, ino });
    }
    if result.is_empty() {
        return Err(bad("empty root list"));
    }
    Ok(result)
}
type DirId = (u64, u64);

fn dir_id(dir: &File) -> Result<DirId> {
    let m = dir.metadata()?;
    Ok((m.dev(), m.ino()))
}

// The executable is installed in this repository's private cache-tools directory.
// Neither the caller's working directory nor its Git environment selects a repository.
fn installation_git_dir() -> Result<PathBuf> {
    let exe = fs::canonicalize(env::current_exe()?)?;
    exe.ancestors()
        .filter(|p| p.file_name() == Some(OsStr::new("cache-tools")))
        .filter_map(Path::parent)
        .find(|p| p.file_name() == Some(OsStr::new(".git")))
        .map(Path::to_path_buf)
        .ok_or_else(|| bad("install the executable under the repository's .git/cache-tools"))
}

fn git() -> Command {
    let mut git = Command::new("/usr/bin/git");
    git.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.fsmonitor=false"]);
    git
}

fn helper_output(cmd: &mut Command, timeout: Duration, limit: usize) -> Result<Output> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let started = Instant::now();
    let (stdout, stdout_writer) = UnixStream::pair()?;
    let (stderr, stderr_writer) = UnixStream::pair()?;
    stdout.set_nonblocking(true)?;
    stderr.set_nonblocking(true)?;
    let spawned = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(OwnedFd::from(stdout_writer))
        .stderr(OwnedFd::from(stderr_writer))
        .spawn();
    // Command retains its copies of redirected descriptors, including on spawn failure.
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = spawned?;
    let result = (|| {
        let mut pipes = [Some(stdout), Some(stderr)];
        let mut buffers = [Vec::new(), Vec::new()];
        let mut remaining = limit;
        let mut chunk = [0; 16 * 1024];
        loop {
            if started.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{program} timed out after {timeout:?}"),
                ));
            }
            let mut progress = false;
            for (pipe, bytes) in pipes.iter_mut().zip(&mut buffers) {
                let Some(reader) = pipe else { continue };
                match reader.read(&mut chunk) {
                    Ok(0) => *pipe = None,
                    Ok(n) if n > remaining => {
                        return Err(io::Error::new(
                            io::ErrorKind::FileTooLarge,
                            format!("{program} output exceeds {limit} bytes"),
                        ));
                    }
                    Ok(n) => {
                        bytes.extend_from_slice(&chunk[..n]);
                        remaining -= n;
                        progress = true;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        ()
                    }
                    Err(e) => return Err(e),
                }
            }
            // Keep the group leader unreaped while descendants can still hold a writer.
            if pipes.iter().all(Option::is_none)
                && let Some(status) = child.try_wait()?
            {
                let [stdout, stderr] = buffers;
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            if !progress {
                std::thread::sleep(
                    Duration::from_millis(5).min(timeout.saturating_sub(started.elapsed())),
                );
            }
        }
    })();
    if let Err(cause) = result {
        const SIGKILL: c_int = 9;
        const ESRCH: i32 = 3;
        let group_error =
            (unsafe { killpg(child.id() as c_int, SIGKILL) } < 0).then(io::Error::last_os_error);
        if group_error.is_some()
            && let Err(err) = child.kill()
            && child.try_wait()?.is_none()
        {
            return Err(io::Error::new(
                cause.kind(),
                format!("{cause}, could not stop helper: {err}"),
            ));
        }
        child.wait()?;
        if let Some(err) = group_error.filter(|e| e.raw_os_error() != Some(ESRCH)) {
            return Err(io::Error::new(
                cause.kind(),
                format!("{cause}, group signal returned {err}, direct child reaped"),
            ));
        }
        return Err(cause);
    }
    result
}

fn git_data(cmd: &mut Command, operation: &str) -> Result<Vec<u8>> {
    let output = helper_output(cmd, Duration::from_secs(30), 1024 * 1024)?;
    if !output.status.success() || !output.stderr.is_empty() {
        return Err(bad(format!("Git could not verify {operation}")));
    }
    Ok(output.stdout)
}

// Discover only ordinary registered worktrees. Porcelain -z preserves arbitrary path bytes.
fn worktrees(common: &Path) -> Result<HashSet<PathBuf>> {
    let data = git_data(
        git()
            .arg("--git-dir")
            .arg(common)
            .args(["worktree", "list", "--porcelain", "-z"]),
        "the worktree registry",
    )?;
    let mut fields = data
        .strip_suffix(b"\0")
        .ok_or_else(|| bad("incomplete worktree registry"))?
        .split(|b| *b == 0);
    let mut result = HashSet::new();
    while let Some(start) = fields.next() {
        let path = start
            .strip_prefix(b"worktree ")
            .ok_or_else(|| bad("invalid worktree record"))?;
        let path = PathBuf::from(OsStr::from_bytes(path));
        if !normal(&path) {
            return Err(bad("invalid registered worktree path"));
        }
        let mut active = true;
        loop {
            let field = fields
                .next()
                .ok_or_else(|| bad("incomplete worktree record"))?;
            if field.is_empty() {
                break;
            }
            if field == b"bare" || field == b"prunable" || field.starts_with(b"prunable ") {
                active = false;
            }
        }
        if active {
            result.insert(path);
        }
    }
    Ok(result)
}

// Compare the complete path bytes. A worktree or a Git directory may contain newlines.
fn git_path(checkout: &Path, field: &str) -> Result<PathBuf> {
    let data = git_data(
        git()
            .arg("-C")
            .arg(checkout)
            .args(["rev-parse", "--path-format=absolute", field]),
        field,
    )?;
    let bytes = data
        .strip_suffix(b"\n")
        .ok_or_else(|| bad("invalid Git path"))?;
    let path = Path::new(OsStr::from_bytes(bytes));
    if !normal(path) {
        return Err(bad("invalid Git path"));
    }
    Ok(path.to_owned())
}

#[derive(Default)]
struct CargoDirectories {
    build: Option<PathBuf>,
    target: Option<PathBuf>,
}

// Accept only literal directory settings in [build]. This also rejects includes
// and other TOML forms whose effective output directory cannot be verified here.
fn cargo_directories(dir: &Path, shared_build: bool) -> Result<Option<CargoDirectories>> {
    for name in ["config", "config.toml"] {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(_) => (),
        }
        let file = OpenOptions::new().read(true).custom_flags(4).open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(bad("invalid local Cargo configuration"));
        }
        let unsupported = || {
            if shared_build {
                bad(format!(
                    "cannot verify the final Cargo target-dir in configuration {}",
                    path.display()
                ))
            } else {
                bad("unsupported local Cargo build-dir configuration")
            }
        };
        let mut text = String::new();
        file.take(4097).read_to_string(&mut text).map_err(|e| {
            bad(format!(
                "cannot read Cargo configuration {}: {e}",
                path.display()
            ))
        })?;
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let section = lines.next();
        if text.len() > 4096 || (section != Some("[build]") && !(shared_build && section.is_none()))
        {
            return Err(unsupported());
        }
        let mut directories = CargoDirectories::default();
        for line in lines {
            let (key, value) = line.split_once('=').ok_or_else(&unsupported)?;
            let slot = match key.trim() {
                "build-dir" => &mut directories.build,
                "target-dir" if shared_build => &mut directories.target,
                _ => return Err(unsupported()),
            };
            if slot.is_some() {
                return Err(unsupported());
            }
            let literal = value
                .trim()
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .filter(|v| !v.contains(['"', '\\', '{', '}']) && !v.chars().any(char::is_control))
                .map(Path::new)
                .filter(|p| normal(p))
                .ok_or_else(&unsupported)?;
            *slot = Some(literal.to_owned());
        }
        if !shared_build && directories.build.is_none() {
            return Err(unsupported());
        }
        return Ok(Some(directories));
    }
    Ok(None)
}

fn build_directory(checkout: &Path, primary: &Path) -> Result<PathBuf> {
    let boundary = if checkout.starts_with(primary) {
        primary
    } else {
        checkout
    };
    for ancestor in checkout.ancestors().take_while(|p| p.starts_with(boundary)) {
        if let Some(config) = cargo_directories(&ancestor.join(".cargo"), false)?
            && let Some(path) = config.build
        {
            return Ok(path);
        }
    }
    Err(bad(
        "missing managed Cargo build-dir configuration for this worktree",
    ))
}

#[derive(Default)]
struct ProtectedDirs {
    roots: HashSet<DirId>,
    ancestors: HashSet<DirId>,
}

impl ProtectedDirs {
    fn protect(&mut self, path: &Path) -> Result<()> {
        let canonical = fs::canonicalize(path)?;
        self.roots.insert(dir_id(&anchored_dir(&canonical)?)?);
        for p in canonical.ancestors() {
            self.ancestors.insert(dir_id(&anchored_dir(p)?)?);
        }
        Ok(())
    }

    // Inspect only immediate cache entries and physical ancestors, never build artifacts.
    fn shared(common: &Path) -> Result<Self> {
        let parent = fs::canonicalize(common.join("cargo-cache"))?;
        let mut shared = Self::default();
        shared.protect(&parent)?;
        let dir = anchored_dir(&parent)?;
        for name in names(&dir)? {
            let path = parent.join(name);
            if fs::metadata(&path)?.is_dir() {
                shared.protect(&path)?;
            }
        }
        Ok(shared)
    }

    fn protect_existing(&mut self, path: &Path) -> Result<()> {
        match fs::canonicalize(path) {
            Ok(physical) => self.protect(&physical),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn overlaps(&self, path: &Path) -> Result<bool> {
        if self.ancestors.contains(&dir_id(&anchored_dir(path)?)?) {
            return Ok(true);
        }
        for p in path.ancestors() {
            if self.roots.contains(&dir_id(&anchored_dir(p)?)?) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Clone, Copy)]
enum Scope<'a> {
    Legacy(&'a Path),
    WorktreeTargets,
    SharedBuild,
}

impl Scope<'_> {
    fn overlap_error(self) -> &'static str {
        match self {
            Self::SharedBuild => "shared build directory overlaps a final Cargo target",
            _ => "target overlaps the shared Cargo build directory",
        }
    }
}

struct RepositoryTargets<'a> {
    common: &'a Path,
    primary: &'a Path,
    build_dir: PathBuf,
    primary_ancestors: HashSet<DirId>,
    registered: HashSet<PathBuf>,
    configured_shared: HashSet<PathBuf>,
    protected: ProtectedDirs,
}

impl<'a> RepositoryTargets<'a> {
    fn load(common: &'a Path, scope: Scope<'_>) -> Result<Self> {
        let primary = common
            .parent()
            .ok_or_else(|| bad("missing main checkout"))?;
        let shared_build = matches!(scope, Scope::SharedBuild);
        let build_dir = if shared_build {
            cargo_directories(&primary.join(".cargo"), true)?
                .and_then(|config| config.build)
                .ok_or_else(|| bad("missing managed Cargo build-dir in the main checkout"))?
        } else {
            build_directory(primary, primary)?
        };
        let cache_parent = common.join("cargo-cache");
        if build_dir.parent() != Some(cache_parent.as_path()) {
            return Err(bad(
                "configured build-dir is outside the repository's shared cargo-cache",
            ));
        }
        let registered = worktrees(common)?;
        let mut configured_shared = HashSet::new();
        let protected = if shared_build {
            let mut finals = ProtectedDirs::default();
            let cargo_home = env::var_os("CARGO_HOME")
                .map(PathBuf::from)
                .or_else(|| env::home_dir().map(|home| home.join(".cargo")))
                .filter(|path| normal(path))
                .ok_or_else(|| {
                    bad("cannot verify the final Cargo target-dir without an absolute Cargo home")
                })?;
            if let Some(config) = cargo_directories(&cargo_home, true)?
                && let Some(target) = config.target
            {
                finals.protect_existing(&target)?;
            }
            for checkout in registered.iter().map(PathBuf::as_path).chain([primary]) {
                let boundary = if checkout.starts_with(primary) {
                    primary
                } else {
                    checkout
                };
                let mut declared = None;
                for ancestor in checkout.ancestors() {
                    let Some(config) = cargo_directories(&ancestor.join(".cargo"), true)? else {
                        continue;
                    };
                    if let Some(target) = config.target {
                        finals.protect_existing(&target)?;
                    }
                    if ancestor.starts_with(boundary) && declared.is_none() {
                        declared = config.build;
                    }
                }
                if let Some(declared) = declared
                    && declared.parent() == Some(cache_parent.as_path())
                {
                    configured_shared.insert(declared);
                }
                finals.protect_existing(&checkout.join("target"))?;
            }
            for variable in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"] {
                if let Some(value) = env::var_os(variable) {
                    let path = Path::new(&value);
                    if !normal(path) {
                        return Err(bad(format!("expected an absolute {variable} path")));
                    }
                    finals.protect_existing(path)?;
                }
            }
            finals
        } else {
            let mut shared = ProtectedDirs::shared(common)?;
            shared.protect(&build_dir)?;
            for variable in ["CARGO_BUILD_DIR", "CARGO_BUILD_BUILD_DIR"] {
                if let Some(value) = env::var_os(variable) {
                    let path = Path::new(&value);
                    if !normal(path) {
                        return Err(bad(format!("expected an absolute {variable} path")));
                    }
                    shared.protect(path)?;
                }
            }
            if matches!(scope, Scope::Legacy(_)) {
                // A temporary target has no owning checkout.
                for checkout in &registered {
                    let declared = build_directory(checkout, primary)?;
                    if declared != build_dir {
                        shared.protect(&declared)?;
                    }
                }
            }
            shared
        };
        let mut primary_ancestors = HashSet::new();
        let device = dir_id(&anchored_dir(common)?)?.0;
        for path in primary.ancestors() {
            let id = dir_id(&anchored_dir(path)?)?;
            if id.0 == device {
                primary_ancestors.insert(id);
            }
        }
        Ok(Self {
            common,
            primary,
            build_dir,
            primary_ancestors,
            registered,
            configured_shared,
            protected,
        })
    }

    fn verify_disjoint(&self, path: &Path, scope: Scope<'_>) -> Result<()> {
        if self.protected.overlaps(path)? {
            return Err(bad(scope.overlap_error()));
        }
        Ok(())
    }

    fn verify(&self, target: &Path) -> Result<()> {
        let checkout = target
            .parent()
            .ok_or_else(|| bad("missing worktree parent"))?;
        if target.file_name() != Some(OsStr::new("target")) || !self.registered.contains(checkout) {
            return Err(bad(
                "expected the target directory of a registered worktree",
            ));
        }
        // Follow every filesystem edge to a known ancestor, including edges above
        // an external worktree. This also rejects a mount exposing a shared subtree.
        let mut dir = anchored_dir(target)?;
        for ancestor in checkout.ancestors() {
            let parent = anchored_dir(ancestor)?;
            verify_parent(&dir, &parent)?;
            dir = parent;
            if self.primary_ancestors.contains(&dir_id(&dir)?) {
                break;
            }
        }
        if !self.primary_ancestors.contains(&dir_id(&dir)?) {
            return Err(bad(
                "no verified common filesystem ancestor for this worktree",
            ));
        }
        if git_path(checkout, "--show-toplevel")?.as_os_str() != checkout.as_os_str()
            || dir_id(&anchored_dir(&git_path(checkout, "--git-common-dir")?)?)?
                != dir_id(&anchored_dir(self.common)?)?
        {
            return Err(bad("worktree registration and checkout disagree"));
        }
        if build_directory(checkout, self.primary)? != self.build_dir {
            return Err(bad("checkout uses a different Cargo build-dir"));
        }
        // Also check the index. Git can ignore the directory while it contains tracked files.
        git_data(
            git()
                .arg("-C")
                .arg(checkout)
                .args(["check-ignore", "-q", "--", "target"]),
            "that target is ignored",
        )?;
        let files = git_data(
            git().arg("-C").arg(checkout).args([
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                ":(icase,literal)target",
            ]),
            "target contents against the index and ignore rules",
        )?;
        if !files.is_empty() {
            return Err(bad("target contains tracked or unignored files"));
        }
        Ok(())
    }
}

fn validate(
    root: &Root,
    base: &Path,
    device: u64,
    repo: &RepositoryTargets<'_>,
    scope: Scope<'_>,
) -> Result<()> {
    if matches!(scope, Scope::SharedBuild) && !repo.configured_shared.contains(&root.path) {
        return Err(bad(format!(
            "expected an explicitly configured shared Cargo build-dir: {}",
            root.path.display()
        )));
    }
    if !normal(&root.path)
        || (matches!(scope, Scope::Legacy(_)) && !namespace(&root.path, base))
        || fs::canonicalize(&root.path)?.as_os_str() != root.path.as_os_str()
    {
        return Err(bad(format!(
            "outside permitted namespace: {}",
            root.path.display()
        )));
    }
    repo.verify_disjoint(&root.path, scope)?;
    let handle = anchored_dir(&root.path)?;
    match scope {
        Scope::Legacy(_) => {
            let owner = anchored_dir(
                root.path
                    .parent()
                    .ok_or_else(|| bad("missing legacy target parent"))?,
            )?;
            verify_parent(&handle, &owner)?;
            verify_parent(&owner, &anchored_dir(base)?)?;
        }
        Scope::WorktreeTargets => repo.verify(&root.path)?,
        Scope::SharedBuild => {
            let parent = anchored_dir(&repo.common.join("cargo-cache"))?;
            verify_parent(&parent, &anchored_dir(repo.common)?)?;
            verify_parent(&handle, &parent)?;
        }
    }
    let m = handle.metadata()?;
    if (m.dev(), m.ino()) != (device, root.ino) {
        return Err(bad(format!(
            "root identity changed: {}",
            root.path.display()
        )));
    }
    let tag = child(&handle, OsStr::new("CACHEDIR.TAG"), false)?;
    if !tag.metadata()?.is_file() {
        return Err(bad("CACHEDIR.TAG is not regular"));
    }
    let mut b = Vec::new();
    tag.take(512).read_to_end(&mut b)?;
    let mut lines = b
        .split(|v| *v == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    if lines.next() != Some(TAG) {
        return Err(bad("invalid CACHEDIR.TAG signature"));
    }
    if !matches!(scope, Scope::Legacy(_)) && lines.next() != Some(CARGO_TAG) {
        return Err(bad("missing Cargo CACHEDIR.TAG creator line"));
    }
    Ok(())
}
#[derive(Clone, Copy, PartialEq)]
struct Identity {
    dev: u64,
    ino: u64,
    mode: u32,
    links: u64,
    bytes: u64,
    time: (i64, i64),
    change: (i64, i64),
}
impl Identity {
    fn get(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            links: m.nlink(),
            bytes: m.len(),
            time: (m.mtime(), m.mtime_nsec()),
            change: (m.ctime(), m.ctime_nsec()),
        }
    }
}
struct Entry {
    path: PathBuf,
    id: Identity,
    parent: (u64, u64),
    directory: bool,
    blocks: u64,
}
#[derive(Default)]
struct Plan {
    entries: Vec<Entry>,
    skipped: u64,
}
fn direct_artifact(name: &OsStr, m: &Metadata, file: &File) -> Result<bool> {
    let n = name.to_string_lossy();
    if n.starts_with('.') {
        return Ok(false);
    }
    if [".d", ".rlib", ".rmeta", ".o", ".a", ".so", ".dylib", ".pdb"]
        .iter()
        .any(|s| n.ends_with(s))
    {
        return Ok(true);
    }
    if m.mode() & 0o111 == 0 {
        return Ok(false);
    }
    let mut header = [0; 4];
    if file.read_at(&mut header, 0)? != header.len() {
        return Ok(false);
    }
    Ok(matches!(
        u32::from_be_bytes(header),
        0x7f454c46
            | 0xfeedface
            | 0xcefaedfe
            | 0xfeedfacf
            | 0xcffaedfe
            | 0xcafebabe
            | 0xbebafeca
            | 0xcafebabf
            | 0xbfbafeca
    ))
}
struct Policy<'a> {
    keep: &'a HashSet<PathBuf>,
    direct: &'a HashSet<PathBuf>,
    keep_parents: &'a HashSet<PathBuf>,
    dev: u64,
    protected: &'a ProtectedDirs,
    preserved_ids: HashSet<DirId>,
    preserved_parent_ids: HashSet<DirId>,
}

fn existing_ids(paths: &HashSet<PathBuf>) -> Result<HashSet<DirId>> {
    let mut ids = HashSet::new();
    for p in paths {
        match fs::metadata(p) {
            Ok(m) => {
                ids.insert((m.dev(), m.ino()));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(ids)
}
fn collect(
    dir: &File,
    p: &Path,
    name: &OsStr,
    recursive: bool,
    policy: &Policy<'_>,
    plan: &mut Plan,
) -> Result<bool> {
    let full = p.join(name);
    if full.ancestors().any(|a| policy.keep.contains(a)) {
        plan.skipped += 1;
        return Ok(false);
    }
    let m = fs::symlink_metadata(&full)?;
    if policy.preserved_ids.contains(&(m.dev(), m.ino()))
        || m.dev() != policy.dev
        || (!m.is_dir() && !m.is_file())
        || (m.is_file() && m.nlink() != 1)
    {
        plan.skipped += 1;
        return Ok(false);
    }
    if !recursive && (!m.is_file() || !policy.direct.contains(&full)) {
        plan.skipped += 1;
        return Ok(false);
    }
    let h = child(dir, name, m.is_dir())?;
    if !recursive && !direct_artifact(name, &m, &h)? {
        plan.skipped += 1;
        return Ok(false);
    }
    if Identity::get(&m) != Identity::get(&h.metadata()?) {
        return Err(bad(format!("changed while scanning {}", full.display())));
    }
    if m.is_dir() {
        verify_parent(&h, dir)?;
        if policy.protected.roots.contains(&(m.dev(), m.ino()))
            || policy.protected.ancestors.contains(&(m.dev(), m.ino()))
        {
            return Err(bad("directory overlaps a protected Cargo directory"));
        }
        let mut empty = true;
        for sub in names(&h)? {
            if !collect(&h, &full, &sub, true, policy, plan)? {
                empty = false;
            }
        }
        // An archived file may already be absent. Its restoration can still require this parent inode.
        if !empty
            || policy.keep_parents.contains(&full)
            || policy.preserved_parent_ids.contains(&(m.dev(), m.ino()))
        {
            return Ok(false);
        }
    }
    let parent = dir.metadata()?;
    plan.entries.push(Entry {
        path: full,
        id: Identity::get(&m),
        parent: (parent.dev(), parent.ino()),
        directory: m.is_dir(),
        blocks: if m.is_file() { m.blocks() } else { 0 },
    });
    Ok(true)
}
fn consumers(roots: &[Root], guarded: bool) -> Result<()> {
    if guarded {
        // +D matches files by device and inode, including a descriptor opened via another name.
        // macOS lsof 4.91 returns 1 even with matches when some +D entries are idle.
        // Each profile has an open lock descriptor in this process in both modes.
        // Require this positive control for every root before interpreting the scan.
        for root in roots {
            let q = helper_output(
                Command::new("/usr/sbin/lsof")
                    .args(["-nP", "-Fp", "+D"])
                    .arg(&root.path),
                Duration::from_secs(60),
                1024 * 1024,
            )?;
            if !matches!(q.status.code(), Some(0 | 1)) || !q.stderr.is_empty() {
                return Err(bad(
                    "could not verify open files under the selected Cargo root",
                ));
            }
            let mut own_process = false;
            let mut own_file = false;
            for line in q.stdout.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                if own_process && line.starts_with(b"f") && line.len() > 1 {
                    own_file = true;
                    continue;
                }
                let pid: u32 = line
                    .strip_prefix(b"p")
                    .and_then(|p| std::str::from_utf8(p).ok())
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| bad("invalid lsof process ID"))?;
                if pid != std::process::id() {
                    return Err(bad(format!(
                        "active consumer pid {pid} under {}",
                        root.path.display()
                    )));
                }
                own_process = true;
            }
            if !own_file {
                return Err(bad("lsof did not observe the held Cargo descriptor"));
            }
        }
        return Ok(());
    }
    let q = helper_output(
        Command::new("/usr/sbin/lsof").args(["-nP", "-Fpn"]),
        Duration::from_secs(60),
        64 * 1024 * 1024,
    )?;
    if !q.status.success() || !q.stderr.is_empty() {
        return Err(bad("could not verify system open-file inventory"));
    }
    let mut pid = 0;
    for l in q.stdout.split(|c| *c == b'\n') {
        if let Some(v) = l.strip_prefix(b"p") {
            pid = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
        if pid == std::process::id() {
            continue;
        }
        if let Some(v) = l.strip_prefix(b"n") {
            let p = Path::new(OsStr::from_bytes(v));
            let canonical_tmp = p
                .strip_prefix("/tmp")
                .ok()
                .map(|x| Path::new("/private/tmp").join(x));
            if roots.iter().any(|r| {
                p.starts_with(&r.path)
                    || canonical_tmp
                        .as_ref()
                        .is_some_and(|x| x.starts_with(&r.path))
            }) {
                return Err(bad(format!(
                    "active consumer pid {pid} under {}",
                    p.display()
                )));
            }
        }
    }
    Ok(())
}
fn profiles(root: &Root) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for n in ["debug", "release"] {
        let p = root.path.join(n);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => found.push(p),
            Ok(_) => return Err(bad(format!("invalid profile {}", p.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}

struct ProfileLocks {
    path: PathBuf,
    dir: File,
    locks: Vec<(&'static str, File)>,
}

impl ProfileLocks {
    fn verify_build_lock(&self) -> Result<()> {
        let dir = anchored_dir(&self.path)?;
        if dir_id(&dir)? != dir_id(&self.dir)? {
            return Err(bad(format!(
                "Cargo profile identity changed: {}",
                self.path.display()
            )));
        }
        let root = self
            .path
            .parent()
            .ok_or_else(|| bad("missing cache root"))?;
        verify_parent(&dir, &anchored_dir(root)?)?;
        let lock = self
            .locks
            .iter()
            .find(|(name, _)| *name == BUILD_LOCK)
            .ok_or_else(|| bad("missing held Cargo build lock"))?;
        let changed = || {
            bad(format!(
                "Cargo build lock identity changed: {}",
                self.path.join(BUILD_LOCK).display()
            ))
        };
        let current = child(&dir, OsStr::new(BUILD_LOCK), false)
            .map_err(|_| changed())?
            .metadata()?;
        if !current.is_file()
            || current.nlink() != 1
            || current.len() != 0
            || Identity::get(&current) != Identity::get(&lock.1.metadata()?)
        {
            return Err(changed());
        }
        Ok(())
    }
}

fn lock_profiles(
    profiles: &[PathBuf],
    device: u64,
    acquire: bool,
    shared_build: bool,
) -> Result<Vec<ProfileLocks>> {
    let mut held = Vec::new();
    for p in profiles {
        let dir = anchored_dir(p)?;
        let mut locks = Vec::new();
        for n in LOCKS {
            match child(&dir, OsStr::new(n), false) {
                Ok(f) => {
                    let m = f.metadata()?;
                    if !m.is_file() || m.dev() != device || m.nlink() != 1 || m.len() != 0 {
                        return Err(bad("changed Cargo lock file"));
                    }
                    if acquire {
                        f.try_lock().map_err(|e| {
                            bad(format!("busy Cargo lock {}: {e}", p.join(n).display()))
                        })?;
                    }
                    locks.push((n, f));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if shared_build && n == BUILD_LOCK {
                        return Err(bad(format!("no Cargo build lock under {}", p.display())));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if locks.is_empty() {
            return Err(bad(format!("no Cargo locks under {}", p.display())));
        }
        held.push(ProfileLocks {
            path: p.clone(),
            dir,
            locks,
        });
    }
    Ok(held)
}
fn remove(entry: &Entry) -> Result<()> {
    let parent = anchored_dir(entry.path.parent().ok_or_else(|| bad("missing parent"))?)?;
    let pm = parent.metadata()?;
    if (pm.dev(), pm.ino()) != entry.parent {
        return Err(bad("replaced parent"));
    }
    let name = entry
        .path
        .file_name()
        .ok_or_else(|| bad("missing basename"))?;
    let item = child(&parent, name, entry.directory)?;
    let m = item.metadata()?;
    let now = Identity::get(&m);
    if if entry.directory {
        (now.dev, now.ino, now.mode) != (entry.id.dev, entry.id.ino, entry.id.mode)
    } else {
        now != entry.id
    } {
        return Err(bad(format!(
            "changed before retirement: {}",
            entry.path.display()
        )));
    }
    let named = fs::symlink_metadata(&entry.path)?;
    if named.dev() != now.dev || named.ino() != now.ino {
        return Err(bad("name no longer points to held inode"));
    }
    let n = c_name(name)?;
    let ret = unsafe {
        unlinkat(
            parent.as_raw_fd(),
            n.as_ptr(),
            if entry.directory { 0x80 } else { 0 },
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    if !entry.directory && item.metadata()?.nlink() != 0 {
        return Err(bad("removed inode retained an unexpected link"));
    }
    Ok(())
}
fn free_kib(base: &Path) -> Result<i64> {
    let o = helper_output(
        Command::new("/bin/df").arg("-kP").arg(base),
        Duration::from_secs(10),
        16 * 1024,
    )?;
    if !o.status.success() || !o.stderr.is_empty() {
        return Err(bad("df could not measure free space"));
    }
    std::str::from_utf8(&o.stdout)
        .ok()
        .and_then(|text| text.lines().last())
        .and_then(|line| line.split_whitespace().nth(3)?.parse().ok())
        .filter(|n| *n >= 0)
        .ok_or_else(|| bad("invalid df free-space measurement"))
}
fn run(
    apply: bool,
    roots: &[Root],
    keep: &HashSet<PathBuf>,
    direct: &HashSet<PathBuf>,
    common: &Path,
    scope: Scope<'_>,
) -> Result<()> {
    let legacy = matches!(scope, Scope::Legacy(_));
    let shared_build = matches!(scope, Scope::SharedBuild);
    let base = match scope {
        Scope::Legacy(base) => base,
        _ => common,
    };
    let dev = fs::metadata(base)?.dev();
    let repo = RepositoryTargets::load(common, scope)?;
    let mut identities = HashSet::new();
    let mut ps = Vec::new();
    for r in roots {
        validate(r, base, dev, &repo, scope)?;
        let found = profiles(r)?;
        if !identities.insert((dev, r.ino)) {
            return Err(bad("duplicate physical target"));
        }
        if !legacy && found.is_empty() {
            return Err(bad("selected root has no Cargo profiles"));
        }
        let target = anchored_dir(&r.path)?;
        for p in &found {
            verify_parent(&anchored_dir(p)?, &target)?;
            repo.verify_disjoint(p, scope)?;
        }
        ps.extend(found);
    }
    if ps.is_empty() {
        return Err(bad("no Cargo profiles in selection"));
    }
    let held = if apply || !legacy {
        lock_profiles(&ps, dev, apply, shared_build)?
    } else {
        Vec::new()
    };
    consumers(roots, !legacy)?;
    let keep_parents: HashSet<PathBuf> = keep
        .iter()
        .flat_map(|x| x.ancestors().skip(1).map(Path::to_path_buf))
        .collect();
    let policy = Policy {
        keep,
        direct,
        keep_parents: &keep_parents,
        dev,
        protected: &repo.protected,
        preserved_ids: existing_ids(keep)?,
        preserved_parent_ids: existing_ids(&keep_parents)?,
    };
    let mut plan = Plan::default();
    for p in &ps {
        if p.ancestors()
            .map(|p| dir_id(&anchored_dir(p)?))
            .collect::<Result<Vec<_>>>()?
            .iter()
            .any(|id| policy.preserved_ids.contains(id))
        {
            plan.skipped += 1;
            continue;
        }
        let dir = anchored_dir(p)?;
        for name in names(&dir)? {
            let deep = STANDARD.iter().any(|n| name == *n)
                && fs::symlink_metadata(p.join(&name))?.is_dir();
            if deep || direct.contains(&p.join(&name)) {
                collect(&dir, p, &name, deep, &policy, &mut plan)?;
            }
        }
    }
    let files = plan.entries.iter().filter(|e| !e.directory).count();
    let dirs = plan.entries.len() - files;
    let blocks: u64 = plan.entries.iter().map(|e| e.blocks).sum();
    let bytes: u64 = plan
        .entries
        .iter()
        .filter(|e| !e.directory)
        .map(|e| e.id.bytes)
        .sum();
    if shared_build {
        for root in roots {
            println!("shared_build_root={:?} inode={}", root.path, root.ino);
        }
    }
    println!(
        "mode={} roots={} files={} dirs={} logical_bytes={} allocated_kib_by_name={} preserved_or_special={}",
        if apply { "apply" } else { "plan" },
        roots.len(),
        files,
        dirs,
        bytes,
        blocks / 2,
        plan.skipped
    );
    if !apply {
        return Ok(());
    }
    let current = RepositoryTargets::load(common, scope)?;
    for r in roots {
        validate(r, base, dev, &current, scope)?;
    }
    for p in &ps {
        current.verify_disjoint(p, scope)?;
    }
    for e in plan.entries.iter().filter(|e| e.directory) {
        if current.protected.roots.contains(&(e.id.dev, e.id.ino))
            || current.protected.ancestors.contains(&(e.id.dev, e.id.ino))
        {
            return Err(bad(scope.overlap_error()));
        }
    }
    consumers(roots, !legacy)?;
    let before = free_kib(base)?;
    if shared_build {
        for profile in &held {
            profile.verify_build_lock()?;
        }
    }
    let mut done = 0;
    let mut done_dirs = 0;
    let mut done_blocks = 0;
    for e in &plan.entries {
        if let Err(err) = remove(e) {
            return Err(bad(format!(
                "after {done} files, {done_dirs} dirs, {} KiB by name, at {}: {err}",
                done_blocks / 2,
                e.path.display()
            )));
        }
        if e.directory {
            done_dirs += 1;
        } else {
            done += 1;
            done_blocks += e.blocks;
        }
    }
    drop(held);
    let after = free_kib(base).map_err(|err| bad(format!(
        "removed_files={done} removed_dirs={done_dirs} allocated_kib_by_name={} volume_free_before_kib=Some({before}), final measurement failed: {err}", done_blocks / 2
    )))?;
    println!(
        "removed_files={done} removed_dirs={done_dirs} allocated_kib_by_name={} volume_free_before_kib=Some({before}) volume_free_after_kib=Some({after}) shared_volume_delta_kib=Some({})",
        done_blocks / 2,
        after - before
    );
    Ok(())
}
fn main() -> std::process::ExitCode {
    let mut args: Vec<_> = env::args_os().collect();
    let res = (|| {
        let scope = match args.get(2).and_then(|s| s.to_str()) {
            Some("--worktree-targets") => Scope::WorktreeTargets,
            Some("--shared-build") => Scope::SharedBuild,
            _ => Scope::Legacy(Path::new("/private/tmp")),
        };
        if !matches!(scope, Scope::Legacy(_)) {
            args.remove(2);
        }
        let direct_allowed = !matches!(scope, Scope::SharedBuild);
        if !(args.len() == 4 || (direct_allowed && args.len() == 5))
            || (args[1] != "plan" && args[1] != "apply")
        {
            return Err(bad(
                "usage: purge-rust-cache plan|apply [--worktree-targets] ROOTS.tsv PRESERVE.txt [ALLOW-DIRECT.txt]\n       purge-rust-cache plan|apply --shared-build ROOTS.tsv PRESERVE.txt",
            ));
        }
        let roots = roots_tsv(Path::new(&args[2]))?;
        let mut keep = path_set(Path::new(&args[3]))?;
        if matches!(scope, Scope::SharedBuild) {
            keep.insert(fs::canonicalize(&args[2])?);
            keep.insert(fs::canonicalize(&args[3])?);
        }
        let allow = if args.len() == 5 {
            path_set(Path::new(&args[4]))?
        } else {
            HashSet::new()
        };
        let common = installation_git_dir()?;
        run(args[1] == "apply", &roots, &keep, &allow, &common, scope)
    })();
    match res {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("purge-rust-cache: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::fs::symlink;
    use std::process::Output;

    fn fixture_dir() -> PathBuf {
        PathBuf::from(env::var_os("AI_GUARD_PURGE_TEST_DIR").expect("private fixture parent"))
    }

    #[test]
    fn helper_deadline_terminates_and_reaps_the_child() {
        let pid_file = fixture_dir().join(format!("helper-{}.pid", std::process::id()));
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo $$ > \"$1\"; exec /bin/sleep 3", "fixture"])
            .arg(&pid_file);
        let started = Instant::now();
        let err = helper_output(&mut cmd, Duration::from_millis(350), 128).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        let pid = fs::read_to_string(&pid_file).unwrap();
        assert!(
            !Command::new("/bin/kill")
                .args(["-0", pid.trim()])
                .output()
                .unwrap()
                .status
                .success()
        );
        fs::remove_file(pid_file).unwrap();
    }

    #[test]
    fn helper_bounds_both_streams_and_preserves_the_exit_status() {
        let script = "printf 1234; printf 5678 >&2; exit 1";
        let invoke = |limit| {
            helper_output(
                Command::new("/bin/sh").args(["-c", script]),
                Duration::from_secs(3),
                limit,
            )
        };
        let err = invoke(7).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge, "{err}");
        let out = invoke(8).unwrap();
        assert_eq!(
            (out.status.code(), &out.stdout[..], &out.stderr[..]),
            (Some(1), &b"1234"[..], &b"5678"[..])
        );
    }

    struct GitFixture {
        scratch: PathBuf,
        main: PathBuf,
        worktree: PathBuf,
        shared: PathBuf,
        tool: PathBuf,
    }

    fn fixture_git(dir: &Path, args: &[&str]) {
        let output = git()
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@invalid",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "fixture git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn cargo_target(target: &Path) {
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), [TAG, CARGO_TAG].join(&b'\n')).unwrap();
        fs::write(target.join("debug/.cargo-artifact-lock"), []).unwrap();
        fs::write(target.join("debug/deps/candidate.o"), "candidate").unwrap();
    }

    impl GitFixture {
        fn new(name: &str, external: bool) -> Self {
            Self::create(
                fixture_dir().join(format!(".fixture-{}-{name}", std::process::id())),
                external,
            )
        }

        fn create(scratch: PathBuf, external: bool) -> Self {
            fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
            let main = scratch.join("main");
            fs::create_dir(&main).unwrap();
            fixture_git(&main, &["init", "-q", "--template=", "."]);
            fs::write(
                main.join(".gitignore"),
                "/target/\n/.worktrees/\n/.cargo/\n",
            )
            .unwrap();
            fixture_git(&main, &["add", ".gitignore"]);
            fixture_git(&main, &["commit", "-qm", "fixture"]);
            let worktree = if external {
                scratch.join("registered outside")
            } else {
                main.join(".worktrees/registered inside")
            };
            fs::create_dir_all(worktree.parent().unwrap()).unwrap();
            fixture_git(
                &main,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "--detach",
                    worktree.to_str().unwrap(),
                    "HEAD",
                ],
            );
            let shared = main.join(".git/cargo-cache/1.99.1-aarch64-apple-darwin");
            cargo_target(&shared);
            fs::create_dir(main.join(".cargo")).unwrap();
            fs::write(
                main.join(".cargo/config.toml"),
                format!("[build]\nbuild-dir = \"{}\"\n", shared.display()),
            )
            .unwrap();
            if external {
                fs::create_dir(worktree.join(".cargo")).unwrap();
                symlink(
                    main.join(".cargo/config.toml"),
                    worktree.join(".cargo/config.toml"),
                )
                .unwrap();
            }
            let tool = main.join(".git/cache-tools/purge-rust-cache");
            fs::create_dir(tool.parent().unwrap()).unwrap();
            fs::copy(fixture_dir().join("purge-rust-cache"), &tool).unwrap();
            fs::write(scratch.join("keep.txt"), "").unwrap();
            fs::write(scratch.join("direct.txt"), "").unwrap();
            cargo_target(&worktree.join("target"));
            Self {
                scratch,
                main,
                worktree,
                shared,
                tool,
            }
        }

        fn target(&self) -> PathBuf {
            self.worktree.join("target")
        }

        fn run(&self, mode: &str, target: &Path, ino: u64, opt: bool) -> Output {
            self.manifest(mode, &format!("{}\t{ino}\n", target.display()), opt)
        }

        fn manifest(&self, mode: &str, contents: &str, opt: bool) -> Output {
            let list = self.scratch.join("roots.tsv");
            fs::write(&list, contents).unwrap();
            self.command(mode, opt).output().unwrap()
        }

        fn command(&self, mode: &str, opt: bool) -> Command {
            let mut cmd = Command::new(&self.tool);
            // A caller's cwd and Git environment must not replace the installed repository.
            cmd.current_dir(&self.scratch)
                .env("GIT_DIR", self.scratch.join("nonexistent"))
                .env_remove("CARGO_BUILD_DIR")
                .env_remove("CARGO_BUILD_BUILD_DIR")
                .arg(mode);
            if opt {
                cmd.arg("--worktree-targets");
            }
            cmd.arg(self.scratch.join("roots.tsv"))
                .arg(self.scratch.join("keep.txt"))
                .arg(self.scratch.join("direct.txt"));
            cmd
        }

        fn check(&self, mode: &str, target: &Path, opt: bool) -> Output {
            self.run(mode, target, fs::metadata(target).unwrap().ino(), opt)
        }

        fn shared_plan(&self, roots: &[&Path]) -> Command {
            let list = self.scratch.join("roots.tsv");
            let mut lines = String::new();
            for root in roots {
                let ino = fs::metadata(root).unwrap().ino();
                lines.push_str(&format!("{}\t{ino}\n", root.display()));
            }
            fs::write(&list, lines).unwrap();
            let mut cmd = Command::new(&self.tool);
            cmd.current_dir(&self.main)
                .env("CARGO_HOME", self.scratch.join("cargo-home"))
                .env_remove("CARGO_TARGET_DIR")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .args(["plan", "--shared-build"])
                .arg(list)
                .arg(self.scratch.join("keep.txt"));
            cmd
        }
    }

    impl Drop for GitFixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.scratch).unwrap();
        }
    }

    fn accepted(out: Output) -> String {
        assert!(
            out.status.success(),
            "unexpected refusal: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn refused(out: Output, expected: &str) {
        assert!(
            !out.status.success(),
            "unexpected success: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "expected {expected:?}, received {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn registered_plan_is_nonmutating_and_legacy_still_refuses_worktree() {
        let f = GitFixture::new("plan", true);
        let target = f.target();
        let kept = target.join("debug/deps/proof");
        let candidate = target.join("debug/deps/candidate.o");
        fs::write(&kept, "evidence").unwrap();
        fs::write(f.scratch.join("keep.txt"), format!("{}\n", kept.display())).unwrap();
        let before = Identity::get(&fs::metadata(&candidate).unwrap());
        let tag = fs::read(target.join("CACHEDIR.TAG")).unwrap();
        let index_path = git_path(&f.worktree, "--git-dir").unwrap().join("index");
        let index = fs::read(&index_path).unwrap();
        refused(
            f.check("plan", &target, false),
            "outside permitted namespace",
        );
        assert!(accepted(f.check("plan", &target, true)).contains("mode=plan roots=1 files=1"));
        assert!(before == Identity::get(&fs::metadata(&candidate).unwrap()));
        assert_eq!(fs::read(candidate).unwrap(), b"candidate");
        assert_eq!(fs::read(kept).unwrap(), b"evidence");
        assert_eq!(fs::read(target.join("CACHEDIR.TAG")).unwrap(), tag);
        assert_eq!(fs::read(index_path).unwrap(), index);
    }

    #[test]
    fn shared_plan_cannot_select_adjacent_targets_or_undesignated_cache() {
        let f = GitFixture::new("shared-selection", false);
        let primary_target = f.main.join("target");
        let linked_target = f.target();
        let unrelated = f.main.join(".git/cargo-cache/other");
        cargo_target(&primary_target);
        cargo_target(&unrelated);
        fs::write(f.shared.join("debug/.cargo-build-lock"), []).unwrap();
        let intermediate = f.shared.join("debug/deps/candidate.o");
        let evidence = f.shared.join("debug/deps/proof");
        let direct = f.shared.join("debug/final.o");
        let linked_evidence = linked_target.join("qa-evidence");
        fs::write(&evidence, "evidence").unwrap();
        fs::write(&linked_evidence, "linked evidence").unwrap();
        fs::write(&direct, "outside intermediate directories").unwrap();
        fs::write(
            f.scratch.join("keep.txt"),
            format!("{}\n", evidence.display()),
        )
        .unwrap();

        let output = accepted(f.shared_plan(&[&f.shared]).output().unwrap());
        assert!(output.contains(&format!("shared_build_root={:?}", f.shared)));
        assert!(output.contains("mode=plan roots=1 files=1 dirs=0 logical_bytes=9 "));
        for excluded in [&primary_target, &linked_target, &unrelated] {
            let output = f.shared_plan(&[&f.shared, excluded]).output().unwrap();
            assert!(output.stdout.is_empty());
            refused(output, "explicitly configured shared Cargo build-dir");
            assert_eq!(
                fs::read(excluded.join("debug/deps/candidate.o")).unwrap(),
                b"candidate"
            );
        }
        refused(
            f.shared_plan(&[&f.shared])
                .arg(f.scratch.join("direct.txt"))
                .output()
                .unwrap(),
            "usage:",
        );
        assert_eq!(fs::read(intermediate).unwrap(), b"candidate");
        assert_eq!(fs::read(evidence).unwrap(), b"evidence");
        assert_eq!(fs::read(linked_evidence).unwrap(), b"linked evidence");
        assert!(direct.is_file());
    }

    #[test]
    fn shared_plan_requires_build_lock_and_rejects_final_target_alias() {
        let f = GitFixture::new("shared-guard", false);
        refused(
            f.shared_plan(&[&f.shared]).output().unwrap(),
            "no Cargo build lock",
        );
        fs::write(f.shared.join("debug/.cargo-build-lock"), []).unwrap();
        let candidate = f.shared.join("debug/deps/candidate.o");
        let open = File::open(&candidate).unwrap();
        refused(
            f.shared_plan(&[&f.shared]).output().unwrap(),
            "active consumer pid",
        );
        drop(open);
        symlink(f.shared.join("debug/deps"), f.main.join("target")).unwrap();
        refused(
            f.shared_plan(&[&f.shared]).output().unwrap(),
            "overlaps a final Cargo target",
        );
        assert_eq!(fs::read(candidate).unwrap(), b"candidate");
    }

    #[test]
    fn shared_build_lock_is_bound_to_its_original_name_and_profile() {
        let f = GitFixture::new("shared-lock", false);
        let profile = f.shared.join("debug");
        let lock = profile.join(BUILD_LOCK);
        fs::write(&lock, []).unwrap();
        let held = lock_profiles(
            std::slice::from_ref(&profile),
            fs::metadata(&profile).unwrap().dev(),
            true,
            true,
        )
        .unwrap();
        held[0].verify_build_lock().unwrap();
        fs::rename(&lock, profile.join("previous.lock")).unwrap();
        fs::write(&lock, []).unwrap();
        assert!(
            held[0]
                .verify_build_lock()
                .unwrap_err()
                .to_string()
                .contains("Cargo build lock identity changed")
        );

        let moved = f.shared.join("previous-profile");
        fs::rename(profile, &moved).unwrap();
        fs::create_dir(f.shared.join("debug")).unwrap();
        fs::write(lock, []).unwrap();
        assert!(
            held[0]
                .verify_build_lock()
                .unwrap_err()
                .to_string()
                .contains("Cargo profile identity changed")
        );
        assert_eq!(
            fs::read(moved.join("deps/candidate.o")).unwrap(),
            b"candidate"
        );
    }

    #[test]
    fn refuses_unregistered_unignored_and_tracked_targets() {
        let f = GitFixture::new("ignore", false);
        let target = f.target();
        let foreign = f.scratch.join("outside/target");
        cargo_target(&foreign);
        refused(f.check("plan", &foreign, true), "registered worktree");
        let rules = f.worktree.join(".gitignore");
        let original = fs::read(&rules).unwrap();
        fs::write(&rules, "# target is unignored\n").unwrap();
        refused(f.check("plan", &target, true), "target is ignored");
        fs::write(rules, original).unwrap();
        fixture_git(
            &f.worktree,
            &["add", "-f", "--", "target/debug/deps/candidate.o"],
        );
        refused(f.check("apply", &target, true), "target");
        assert_eq!(
            fs::read(target.join("debug/deps/candidate.o")).unwrap(),
            b"candidate"
        );
    }

    #[test]
    fn main_and_linked_batch_is_validated_before_any_removal() {
        let f = GitFixture::new("batch", false);
        let first = f.main.join("target");
        let second = f.target();
        cargo_target(&first);
        let line = |p: &Path| format!("{}\t{}\n", p.display(), fs::metadata(p).unwrap().ino());
        let both = line(&first) + &line(&second);
        assert!(accepted(f.manifest("plan", &both, true)).contains("mode=plan roots=2 files=2"));
        fs::remove_file(second.join("debug/.cargo-artifact-lock")).unwrap();
        refused(f.manifest("apply", &both, true), "no Cargo locks");
        assert_eq!(
            fs::read(first.join("debug/deps/candidate.o")).unwrap(),
            b"candidate"
        );
        assert_eq!(
            fs::read(second.join("debug/deps/candidate.o")).unwrap(),
            b"candidate"
        );
    }

    #[test]
    fn refuses_target_link_and_shared_directory_pointing_into_target() {
        let f = GitFixture::new("shared", true);
        let target = f.target();
        let saved = f.scratch.join("saved-target");
        fs::rename(&target, &saved).unwrap();
        symlink(&f.shared, &target).unwrap();
        refused(
            f.check("apply", &target, true),
            "outside permitted namespace",
        );
        fs::remove_file(&target).unwrap();
        fs::rename(saved, &target).unwrap();
        let saved = f.scratch.join("saved-build-directory");
        fs::rename(&f.shared, &saved).unwrap();
        symlink(target.join("debug"), &f.shared).unwrap();
        refused(
            f.check("apply", &target, true),
            "overlaps the shared Cargo build directory",
        );
        assert_eq!(
            fs::read(target.join("debug/deps/candidate.o")).unwrap(),
            b"candidate"
        );
        assert_eq!(
            fs::read(saved.join("debug/deps/candidate.o")).unwrap(),
            b"candidate"
        );
    }

    #[test]
    fn legacy_protects_shared_aliases_build_dirs_and_physical_evidence() {
        let f = GitFixture::create(
            Path::new("/private/tmp").join(format!("ag-v1-purge-fixture-{}", std::process::id())),
            false,
        );
        let target = f.scratch.join("target");
        cargo_target(&target);
        let candidate = target.join("debug/deps/candidate.o");
        let alias = f.main.join(".git/cargo-cache/legacy-alias");
        symlink(target.join("debug/deps"), &alias).unwrap();
        refused(
            f.check("plan", &target, false),
            "overlaps the shared Cargo build directory",
        );
        refused(
            f.check("apply", &target, false),
            "overlaps the shared Cargo build directory",
        );
        fs::remove_file(alias).unwrap();
        for variable in ["CARGO_BUILD_DIR", "CARGO_BUILD_BUILD_DIR"] {
            refused(
                f.command("apply", false)
                    .env(variable, &target)
                    .output()
                    .unwrap(),
                "overlaps the shared Cargo build directory",
            );
        }
        let config = f.worktree.join(".cargo/config.toml");
        fs::create_dir(config.parent().unwrap()).unwrap();
        fs::write(
            &config,
            format!("[build]\nbuild-dir = \"{}\"\n", target.display()),
        )
        .unwrap();
        refused(
            f.check("apply", &target, false),
            "overlaps the shared Cargo build directory",
        );
        fs::remove_file(config).unwrap();
        let evidence = f.scratch.join("proof-alias");
        symlink(&candidate, &evidence).unwrap();
        fs::write(
            f.scratch.join("keep.txt"),
            format!("{}\n", evidence.display()),
        )
        .unwrap();
        assert!(accepted(f.check("apply", &target, false)).contains("removed_files=0"));
        assert_eq!(fs::read(candidate).unwrap(), b"candidate");
    }

    #[test]
    fn refuses_wrong_identity_generic_tag_unsafe_config_and_missing_lock() {
        let f = GitFixture::new("guards", false);
        let target = f.target();
        refused(
            f.run(
                "plan",
                &target,
                fs::metadata(&target).unwrap().ino() + 1,
                true,
            ),
            "root identity changed",
        );
        let tag = target.join("CACHEDIR.TAG");
        let original = fs::read(&tag).unwrap();
        fs::write(&tag, TAG).unwrap();
        refused(f.check("plan", &target, true), "Cargo CACHEDIR.TAG creator");
        fs::write(&tag, b"bad signature\n").unwrap();
        refused(
            f.check("plan", &target, true),
            "invalid CACHEDIR.TAG signature",
        );
        fs::write(tag, original).unwrap();
        let config = f.main.join(".cargo/config.toml");
        let original = fs::read(&config).unwrap();
        fs::write(
            &config,
            format!("[build]\nbuild-dir = \"{}\"\n", target.display()),
        )
        .unwrap();
        refused(
            f.check("plan", &target, true),
            "outside the repository's shared cargo-cache",
        );
        fs::write(config, original).unwrap();
        for key in ["CARGO_BUILD_DIR", "CARGO_BUILD_BUILD_DIR"] {
            refused(
                f.command("plan", true).env(key, &target).output().unwrap(),
                "overlaps the shared Cargo build directory",
            );
        }
        fs::remove_file(target.join("debug/.cargo-artifact-lock")).unwrap();
        refused(f.check("plan", &target, true), "no Cargo locks");
        assert!(target.join("debug/deps/candidate.o").is_file());
    }

    #[test]
    fn refuses_open_consumer_via_hardlink_and_held_cargo_lock() {
        let f = GitFixture::new("busy", true);
        let target = f.target();
        let alias = f.scratch.join("other-name.o");
        fs::hard_link(target.join("debug/deps/candidate.o"), &alias).unwrap();
        let open = File::open(&alias).unwrap();
        refused(f.check("plan", &target, true), "active consumer pid");
        drop(open);
        let lock = File::open(target.join("debug/.cargo-artifact-lock")).unwrap();
        lock.try_lock().unwrap();
        refused(f.check("apply", &target, true), "busy Cargo lock");
        assert_eq!(fs::read(alias).unwrap(), b"candidate");
    }

    #[test]
    fn fixture_apply_preserves_evidence_and_shared_files() {
        let f = GitFixture::new("apply", false);
        let target = f.target();
        let proof = target.join("debug/deps/proof");
        let alias = f.scratch.join("proof-alias");
        fs::write(&proof, "retain this").unwrap();
        symlink(&proof, &alias).unwrap();
        let archived = target.join("debug/examples/archived");
        fs::create_dir(archived.parent().unwrap()).unwrap();
        fs::write(
            f.scratch.join("keep.txt"),
            format!("{}\n{}\n", alias.display(), archived.display()),
        )
        .unwrap();
        let shared = f.shared.join("debug/deps/candidate.o");
        let hard = target.join("debug/deps/shared.o");
        let soft = target.join("debug/deps/shared-directory");
        fs::hard_link(&shared, &hard).unwrap();
        symlink(&f.shared, &soft).unwrap();
        let direct = target.join("debug/app.d");
        fs::write(&direct, "allow-listed").unwrap();
        fs::write(
            f.scratch.join("direct.txt"),
            format!("{}\n", direct.display()),
        )
        .unwrap();
        let shared_id = Identity::get(&fs::metadata(&shared).unwrap());
        assert!(accepted(f.check("apply", &target, true)).contains("removed_files=2"));
        assert!(!target.join("debug/deps/candidate.o").exists() && !direct.exists());
        assert_eq!(fs::read(proof).unwrap(), b"retain this");
        assert!(archived.parent().unwrap().is_dir() && soft.is_symlink());
        assert!(hard.is_file() && shared_id == Identity::get(&fs::metadata(shared).unwrap()));
        assert!(accepted(f.check("apply", &target, true)).contains("removed_files=0"));
    }
    fn fixture(name: &str) -> (GitFixture, PathBuf, Root) {
        let repo = GitFixture::new(name, false);
        let root = repo.scratch.join(format!("ag-v1-{name}/target"));
        let d = root.join("debug/deps/sub");
        fs::create_dir_all(&d).unwrap();
        fs::write(root.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(root.join("debug/.cargo-lock"), "").unwrap();
        let r = Root {
            path: root.clone(),
            ino: fs::metadata(&root).unwrap().ino(),
        };
        (repo, root, r)
    }
    #[test]
    fn plan_and_protected_apply() {
        let (repo, root, r) = fixture("preserve");
        let common = repo.main.join(".git");
        let keep = root.join("debug/deps/sub/proof");
        let trash = root.join("debug/deps/sub/object");
        let custom = root.join("custom");
        let dirout = root.join("debug/example.d");
        let untouched = root.join("debug/operator.txt");
        for p in [&keep, &trash, &custom, &dirout, &untouched] {
            fs::write(p, "payload").unwrap();
        }
        let symlink = root.join("debug/deps/outside");
        std::os::unix::fs::symlink(&custom, &symlink).unwrap();
        let restore_dir = root.join("debug/examples");
        fs::create_dir(&restore_dir).unwrap();
        let dest = restore_dir.join("already-archived");
        fs::write(restore_dir.join("unused"), "object").unwrap();
        let parent_ino = fs::metadata(&restore_dir).unwrap().ino();
        let before = fs::metadata(&trash).unwrap();
        let ks = HashSet::from([keep.clone(), dest]);
        let al = HashSet::from([dirout.clone()]);
        run(
            false,
            std::slice::from_ref(&r),
            &ks,
            &al,
            &common,
            Scope::Legacy(&repo.scratch),
        )
        .unwrap();
        assert!(trash.is_file() && dirout.is_file());
        assert_eq!(
            Identity::get(&before).ino,
            fs::metadata(&trash).unwrap().ino()
        );
        run(true, &[r], &ks, &al, &common, Scope::Legacy(&repo.scratch)).unwrap();
        assert!(
            !trash.exists()
                && !dirout.exists()
                && keep.is_file()
                && custom.is_file()
                && untouched.is_file()
                && symlink.is_symlink()
        );
        assert_eq!(fs::metadata(&restore_dir).unwrap().ino(), parent_ino);
        assert!(!restore_dir.join("unused").exists());
    }
    #[test]
    fn reject_active_links_busy_and_wrong_identity() {
        let (repo, root, r) = fixture("guard");
        let common = repo.main.join(".git");
        let scope = &repo.scratch;
        let a = HashSet::new();
        assert!(!namespace(
            Path::new("/private/tmp/unregistered-build/target"),
            Path::new("/private/tmp")
        ));
        let wrong = Root {
            path: r.path.clone(),
            ino: r.ino + 1,
        };
        assert!(run(false, &[wrong], &a, &a, &common, Scope::Legacy(scope)).is_err());
        let locked = File::open(root.join("debug/.cargo-lock")).unwrap();
        locked.try_lock().unwrap();
        assert!(
            run(
                true,
                std::slice::from_ref(&r),
                &a,
                &a,
                &common,
                Scope::Legacy(scope)
            )
            .is_err()
        );
        drop(locked);
        let alias = scope.join("ag-v1-alias");
        std::os::unix::fs::symlink(root.parent().unwrap(), &alias).unwrap();
        assert!(
            run(
                false,
                &[Root {
                    path: alias.join("target"),
                    ino: r.ino
                }],
                &a,
                &a,
                &common,
                Scope::Legacy(scope)
            )
            .is_err()
        );
        fs::write(root.join("CACHEDIR.TAG"), "invalid").unwrap();
        assert!(run(false, &[r], &a, &a, &common, Scope::Legacy(scope)).is_err());
    }
}
