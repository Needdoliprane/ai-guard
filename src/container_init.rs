//! Native zero-shell container initialization and readiness probes for distroless
//! `images/control.Dockerfile` (`gcr.io/distroless/cc-debian13:nonroot`).
//!
//! Replaces `/bin/sh -c` in Kubernetes `initContainers` (`mkprivate`, `setup-prepare`,
//! `interconnect-prepare`, `stage-private`, `stage-private-inputs`) and file-freshness
//! probes (`warm-pool-controller`).

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

const MAX_STAGED_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SETUP_MANIFEST_BYTES: u64 = 262_144;

#[derive(Args)]
pub struct ContainerInitArgs {
    #[command(subcommand)]
    command: ContainerInitCommand,
}

#[derive(Subcommand)]
enum ContainerInitCommand {
    /// Create or verify a private mode 0700 directory (clearing setgid bit, refusing symlinks).
    Mkprivate {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Idempotent gateway installation bootstrap matching `setup prepare` semantics.
    SetupPrepare {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Create private 0700 directories and stage all non-hidden regular files from source directories at 0600.
    StageDir {
        #[arg(long = "mkdir")]
        mkdirs: Vec<PathBuf>,
        #[arg(long = "copy-dir", value_name = "SRC:DST")]
        copy_dirs: Vec<String>,
    },
    /// Create optional private 0700 directories and stage explicit regular files at mode 0600.
    StageFiles {
        #[arg(long = "mkdir")]
        mkdirs: Vec<PathBuf>,
        #[arg(long = "copy", value_name = "SRC:DST", required = true)]
        copies: Vec<String>,
    },
    /// Verify a readiness marker file exists (non-symlink regular file) and its mtime age is in 0..=max_age_secs.
    ProbeReadyFile {
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value_t = 120)]
        max_age_secs: u64,
    },
}

#[derive(Parser)]
struct SetupCliBridge {
    #[command(flatten)]
    setup: crate::setup::SetupArgs,
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn execute(args: ContainerInitArgs) -> Result<()> {
    set_private_umask();
    match args.command {
        ContainerInitCommand::Mkprivate { dir } => ensure_private_dir(&dir),
        ContainerInitCommand::SetupPrepare {
            manifest,
            output_dir,
        } => run_setup_prepare(&manifest, &output_dir),
        ContainerInitCommand::StageDir { mkdirs, copy_dirs } => run_stage_dir(&mkdirs, &copy_dirs),
        ContainerInitCommand::StageFiles { mkdirs, copies } => run_stage_files(&mkdirs, &copies),
        ContainerInitCommand::ProbeReadyFile { path, max_age_secs } => {
            probe_ready_file(&path, max_age_secs)
        }
    }
}

fn set_private_umask() {
    #[cfg(unix)]
    // SAFETY: `libc::umask` is always safe to call and has no pointer preconditions.
    unsafe {
        libc::umask(0o077);
    }
}

fn validate_clean_absolute(path: &Path, label: &str) -> Result<()> {
    ensure!(
        path.is_absolute(),
        "{label} must be an absolute path: {}",
        path.display()
    );
    for comp in path.components() {
        ensure!(
            !matches!(comp, Component::ParentDir),
            "{label} must not contain parent traversal: {}",
            path.display()
        );
    }
    Ok(())
}

fn parse_src_dst(spec: &str, label: &str) -> Result<(PathBuf, PathBuf)> {
    let (src, dst) = spec
        .split_once(':')
        .with_context(|| format!("{label} must use SRC:DST format"))?;
    ensure!(
        !src.is_empty() && !dst.is_empty() && !dst.contains(':'),
        "{label} must contain exactly one non-empty SRC:DST pair"
    );
    let src_path = PathBuf::from(src);
    let dst_path = PathBuf::from(dst);
    validate_clean_absolute(&src_path, "source path")?;
    validate_clean_absolute(&dst_path, "destination path")?;
    Ok((src_path, dst_path))
}

/// Ensure `dir` exists as a non-symlink directory with exact mode `0o0700` (clearing `g-s` / `u-s` / `t`).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    validate_clean_absolute(dir, "private directory")?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "private target must be a real directory, not a symlink or file: {}",
                dir.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(dir)
                .with_context(|| format!("failed to create private directory {}", dir.display()))?;
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to inspect directory {}", dir.display()));
        }
    }

    #[cfg(unix)]
    {
        // `fs::set_permissions` on Unix calls `chmod` with the full mode bits, explicitly
        // clearing S_ISGID (g-s), S_ISUID, S_ISVTX, and group/other bits.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o0700))
            .with_context(|| format!("failed to chmod 00700 {}", dir.display()))?;
        let final_meta = fs::symlink_metadata(dir)
            .with_context(|| format!("failed to re-stat {}", dir.display()))?;
        ensure!(
            !final_meta.file_type().is_symlink() && final_meta.is_dir(),
            "private directory changed type during setup: {}",
            dir.display()
        );
        ensure!(
            (final_meta.mode() & 0o7777) == 0o0700,
            "private directory {} expected mode 0700, got {:04o}",
            dir.display(),
            final_meta.mode() & 0o7777
        );
    }
    Ok(())
}

fn read_regular_bounded(src: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    validate_clean_absolute(src, "source file")?;
    // Follow read-only kubelet `..data/` projection symlinks on the source ONLY,
    // verifying the resolved target is a regular file within `max_bytes`.
    let meta =
        fs::metadata(src).with_context(|| format!("source file unavailable: {}", src.display()))?;
    ensure!(
        meta.is_file(),
        "source must resolve to a regular file: {}",
        src.display()
    );
    ensure!(
        meta.len() <= max_bytes,
        "source file exceeds {max_bytes} bytes: {}",
        src.display()
    );
    let mut file =
        File::open(src).with_context(|| format!("failed to open source {}", src.display()))?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    Read::by_ref(&mut file)
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read source {}", src.display()))?;
    ensure!(
        bytes.len() as u64 <= max_bytes,
        "source file grew beyond {max_bytes} bytes: {}",
        src.display()
    );
    Ok(bytes)
}

fn write_private_file_0600(dst: &Path, bytes: &[u8]) -> Result<()> {
    validate_clean_absolute(dst, "destination file")?;
    let parent = dst
        .parent()
        .context("destination file requires a parent directory")?;
    let parent_meta = fs::symlink_metadata(parent)
        .with_context(|| format!("destination parent unavailable: {}", parent.display()))?;
    ensure!(
        !parent_meta.file_type().is_symlink() && parent_meta.is_dir(),
        "destination parent must be a real directory: {}",
        parent.display()
    );
    if let Ok(existing) = fs::symlink_metadata(dst) {
        ensure!(
            !existing.file_type().is_symlink() && existing.is_file(),
            "refusing to overwrite symlink or non-regular destination: {}",
            dst.display()
        );
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = opts
        .open(dst)
        .with_context(|| format!("failed to open destination {}", dst.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write destination {}", dst.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync destination {}", dst.display()))?;

    #[cfg(unix)]
    {
        fs::set_permissions(dst, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to chmod 0600 {}", dst.display()))?;
        let meta = fs::symlink_metadata(dst)?;
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file() && (meta.mode() & 0o7777) == 0o600,
            "destination {} failed post-write 0600 verification",
            dst.display()
        );
    }
    Ok(())
}

fn run_stage_dir(mkdirs: &[PathBuf], copy_dirs: &[String]) -> Result<()> {
    for dir in mkdirs {
        ensure_private_dir(dir)?;
    }
    for spec in copy_dirs {
        let (src_dir, dst_dir) = parse_src_dst(spec, "--copy-dir")?;
        ensure_private_dir(&dst_dir)?;
        let entries = fs::read_dir(&src_dir)
            .with_context(|| format!("failed to read source dir {}", src_dir.display()))?;
        for entry in entries {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            // Skip kubelet internal projection directories/symlinks (`..data`, `..2026_...`).
            if name_str.starts_with('.') {
                continue;
            }
            let src_path = entry.path();
            if !fs::metadata(&src_path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let bytes = read_regular_bounded(&src_path, MAX_STAGED_FILE_BYTES)?;
            let dst_path = dst_dir.join(file_name);
            write_private_file_0600(&dst_path, &bytes)?;
        }
    }
    Ok(())
}

fn run_stage_files(mkdirs: &[PathBuf], copies: &[String]) -> Result<()> {
    for dir in mkdirs {
        ensure_private_dir(dir)?;
    }
    for spec in copies {
        let (src, dst) = parse_src_dst(spec, "--copy")?;
        let bytes = read_regular_bounded(&src, MAX_STAGED_FILE_BYTES)?;
        write_private_file_0600(&dst, &bytes)?;
    }
    Ok(())
}

fn run_setup_prepare(manifest: &Path, output_dir: &Path) -> Result<()> {
    validate_clean_absolute(manifest, "setup manifest")?;
    validate_clean_absolute(output_dir, "setup output-dir")?;

    let closure_manifest = output_dir.join("closure").join("manifest.json");
    if fs::metadata(&closure_manifest).is_ok_and(|m| m.is_file()) {
        let line = serde_json::json!({
            "timestamp": crate::observability::now_rfc3339_utc(),
            "level": "info",
            "service": crate::observability::SERVICE_SETUP_PREPARE,
            "message": "installation.preserved",
        });
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}")?;
        return Ok(());
    }

    if fs::symlink_metadata(output_dir).is_ok() {
        let line = serde_json::json!({
            "timestamp": crate::observability::now_rfc3339_utc(),
            "level": "error",
            "service": crate::observability::SERVICE_SETUP_PREPARE,
            "message": "installation.manifest_missing",
            "error_code": "INSTALLATION_MANIFEST_MISSING",
        });
        let mut err = std::io::stderr().lock();
        writeln!(err, "{line}")?;
        bail!("installation directory exists without closure/manifest.json");
    }

    let parent = output_dir
        .parent()
        .context("setup output-dir requires a private parent directory")?;
    let manifest_bytes = read_regular_bounded(manifest, MAX_SETUP_MANIFEST_BYTES)?;
    let staged_path = parent.join(format!(
        ".setup-manifest-stage-{}-{}.json",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let _guard = TempFileGuard(staged_path.clone());
    write_private_file_0600(&staged_path, &manifest_bytes)?;

    let bridge = SetupCliBridge::try_parse_from([
        std::ffi::OsStr::new("setup"),
        std::ffi::OsStr::new("prepare"),
        std::ffi::OsStr::new("--input"),
        staged_path.as_os_str(),
        std::ffi::OsStr::new("--output-dir"),
        output_dir.as_os_str(),
    ])
    .context("internal setup prepare argument bridge failed")?;
    crate::setup::execute(bridge.setup)
}

/// Verify `path` is an existing regular non-symlink file whose mtime age is within `0..=max_age_secs`.
pub fn probe_ready_file(path: &Path, max_age_secs: u64) -> Result<()> {
    validate_clean_absolute(path, "ready marker path")?;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("ready marker unavailable: {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "ready marker must be a regular non-symlink file: {}",
        path.display()
    );
    let modified = meta
        .modified()
        .context("ready marker modification timestamp unavailable")?;
    let now = SystemTime::now();
    let age = now
        .duration_since(modified)
        .map_err(|_| anyhow::anyhow!("ready marker mtime is in the future"))?;
    ensure!(
        age <= Duration::from_secs(max_age_secs),
        "ready marker is stale ({}s > {}s)",
        age.as_secs(),
        max_age_secs
    );
    Ok(())
}
