use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use flate2::read::MultiGzDecoder;

const MAX_COMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_NATIVE_DECOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_FRONTEND_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_METADATA_DECOMPRESSED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 2_048;
const MAX_PATH_BYTES: usize = 512;
const MAX_TRAILING_ZERO_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy)]
enum Member {
    Directory,
    File { size: u64, mode: u32 },
}

struct BoundedReader<R> {
    inner: R,
    remaining: u64,
    limit: u64,
    label: &'static str,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: u64, label: &'static str) -> Self {
        Self {
            inner,
            remaining: limit,
            limit,
            label,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_read = usize::try_from(self.remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        if max_read == 0 {
            let mut probe = [0u8; 1];
            loop {
                match self.inner.read(&mut probe) {
                    Ok(0) => return Ok(0),
                    Ok(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "release archive exceeds maximum {} size ({} bytes)",
                                self.label, self.limit
                            ),
                        ));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
        }
        let count = self.inner.read(&mut buf[..max_read])?;
        self.remaining = self.remaining.saturating_sub(count as u64);
        Ok(count)
    }
}

fn open_archive_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.file_type().is_file(),
        "release archive must be a regular file"
    );
    ensure!(
        metadata.len() <= MAX_COMPRESSED_BYTES,
        "release archive exceeds maximum compressed size ({MAX_COMPRESSED_BYTES} bytes)"
    );
    Ok(file)
}

pub(super) fn verify(archive: &Path, root: &str, target: &str, native_bins: &str) -> Result<()> {
    verify_members(archive, root, target, native_bins)
        .with_context(|| format!("invalid release archive {}", archive.display()))
}

fn verify_members(archive: &Path, root: &str, target: &str, native_bins: &str) -> Result<()> {
    ensure!(valid_component(root), "invalid release root {root:?}");
    let mut required = vec!["BUILD-INFO", "LICENSE", "NOTICE"];
    let mut binaries = BTreeSet::new();
    let max_decompressed_bytes = match target {
        "release-metadata" => {
            required.extend([
                "manifest/release-manifest.json",
                "manifest/sbom.cdx.json",
                "manifest/SHA256SUMS",
            ]);
            MAX_METADATA_DECOMPRESSED_BYTES
        }
        "frontend" => {
            required.extend([
                "index.html",
                "licenses/vite-LICENSE.md",
                "licenses/FRONTEND-THIRD-PARTY-NOTICES.txt",
            ]);
            MAX_FRONTEND_DECOMPRESSED_BYTES
        }
        "x86_64-unknown-linux-gnu"
        | "aarch64-unknown-linux-gnu"
        | "aarch64-apple-darwin"
        | "x86_64-apple-darwin" => {
            required.push("THIRD-PARTY-NOTICES");
            for program in native_bins.split_ascii_whitespace() {
                ensure!(
                    valid_component(program) && binaries.insert(format!("bin/{program}")),
                    "invalid or duplicate native binary name {program:?}"
                );
            }
            ensure!(
                binaries.contains("bin/agentsandbox"),
                "missing verified agentsandbox binary"
            );
            MAX_NATIVE_DECOMPRESSED_BYTES
        }
        _ => anyhow::bail!("unknown release target {target:?}"),
    };

    let compressed = BoundedReader::new(
        open_archive_file(archive)?,
        MAX_COMPRESSED_BYTES,
        "compressed",
    );
    let decompressed = BoundedReader::new(
        MultiGzDecoder::new(compressed),
        max_decompressed_bytes,
        "decompressed",
    );
    let mut archive = tar::Archive::new(decompressed);
    let mut members = BTreeMap::new();
    let mut root_seen = false;
    let prefix = format!("{root}/");
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path_bytes();
        ensure!(
            path.len() <= MAX_PATH_BYTES,
            "release member path exceeds maximum length ({MAX_PATH_BYTES} bytes)"
        );
        let path = std::str::from_utf8(&path).context("release member path must be UTF-8")?;
        let kind = entry.header().entry_type();
        let mode = entry.header().mode()?;
        ensure!(
            mode & 0o7000 == 0,
            "release member {path:?} has forbidden special mode bits ({mode:#o})"
        );
        ensure!(
            mode & 0o022 == 0,
            "release member {path:?} is group- or world-writable ({mode:#o})"
        );
        let member = if kind.is_dir() {
            ensure!(entry.size() == 0, "directory member {path:?} must be empty");
            Member::Directory
        } else if kind.is_file() {
            let size = entry.size();
            ensure!(
                size <= max_decompressed_bytes,
                "release member {path:?} exceeds maximum entry size ({max_decompressed_bytes} bytes)"
            );
            Member::File { size, mode }
        } else {
            anyhow::bail!("unsupported member type for {path:?}");
        };
        let path = if kind.is_dir() {
            path.strip_suffix('/').unwrap_or(path)
        } else {
            path
        };
        if path == root {
            ensure!(kind.is_dir(), "root must be a directory");
            ensure!(!root_seen, "duplicate root directory");
            root_seen = true;
            continue;
        }
        let relative = path
            .strip_prefix(&prefix)
            .filter(|p| {
                p.split('/').all(|part| {
                    !matches!(part, "" | "." | "..") && !part.chars().any(char::is_control)
                })
            })
            .with_context(|| format!("invalid member path {path:?}"))?;
        ensure!(
            members.len() < MAX_MEMBERS,
            "release archive exceeds maximum member count ({MAX_MEMBERS})"
        );
        ensure!(
            members.insert(relative.to_owned(), member).is_none(),
            "duplicate member {relative:?}"
        );
    }

    // tar stops at the first end block. Consume bounded zero padding and verify the gzip trailer.
    let mut decoder = archive.into_inner();
    let mut padding = [0; 8192];
    let mut trailing_zero_bytes = 0u64;
    loop {
        let count = decoder.read(&mut padding)?;
        if count == 0 {
            break;
        }
        ensure!(
            padding[..count].iter().all(|&byte| byte == 0),
            "unexpected data after tar end marker"
        );
        trailing_zero_bytes = trailing_zero_bytes
            .checked_add(count as u64)
            .context("trailing tar padding overflow")?;
        ensure!(
            trailing_zero_bytes <= MAX_TRAILING_ZERO_BYTES,
            "release archive exceeds maximum trailing tar padding ({MAX_TRAILING_ZERO_BYTES} bytes)"
        );
    }

    ensure!(root_seen, "missing root directory");
    for (path, member) in &members {
        if let Some((parent, _)) = path.rsplit_once('/') {
            ensure!(
                matches!(members.get(parent), Some(Member::Directory)),
                "parent is not a declared directory for {path:?}: {parent:?}"
            );
        }
        if !binaries.is_empty() {
            if (path == "bin" && !matches!(member, Member::Directory))
                || (path.starts_with("bin/") && !binaries.contains(path))
            {
                anyhow::bail!("Unexpected native bin member {path}");
            }
            if path != "bin" && !binaries.contains(path) && !required.contains(&path.as_str()) {
                anyhow::bail!("Unexpected native archive member {path}");
            }
        }
    }
    for &path in &required {
        ensure!(
            matches!(members.get(path), Some(Member::File { size, .. }) if *size > 0),
            "expected one nonempty regular member: {path}"
        );
    }
    for path in binaries {
        ensure!(
            matches!(members.get(&path), Some(Member::File { size, mode }) if *size > 0 && mode & 0o100 != 0),
            "expected one nonempty owner-executable regular member: {path}"
        );
    }
    if matches!(target, "release-metadata" | "frontend") {
        verify_non_native_layout(target, &required, &members)?;
    }
    Ok(())
}

fn verify_non_native_layout(
    target: &str,
    required: &[&str],
    members: &BTreeMap<String, Member>,
) -> Result<()> {
    let mut has_script = false;
    for (path, member) in members {
        if let Member::File { mode, .. } = member {
            ensure!(
                mode & 0o111 == 0,
                "unexpected executable file in {target} archive: {path:?}"
            );
        }
        if required.contains(&path.as_str()) {
            continue;
        }
        let allowed = match (target, member) {
            ("release-metadata", Member::Directory) => path == "manifest",
            ("frontend", Member::Directory) => matches!(path.as_str(), "assets" | "licenses"),
            ("frontend", Member::File { size, .. }) if *size > 0 => {
                if let Some(extension) = frontend_asset_extension(path) {
                    has_script |= extension == "js";
                    true
                } else {
                    matches!(
                        path.as_str(),
                        "favicon.svg" | "favicon.ico" | "apple-touch-icon.png"
                    )
                }
            }
            _ => false,
        };
        ensure!(allowed, "Unexpected {target} archive member {path:?}");
    }
    if target == "frontend" {
        ensure!(
            has_script,
            "expected a nonempty regular JavaScript asset under assets/"
        );
    }
    Ok(())
}

fn frontend_asset_extension(path: &str) -> Option<&str> {
    let filename = path.strip_prefix("assets/")?;
    let (stem, extension) = filename.rsplit_once('.')?;
    if !matches!(extension, "js" | "css") {
        return None;
    }
    if filename == "app.js" {
        return Some(extension);
    }
    // Vite's eight-character suffix can itself contain a hyphen.
    let (prefix, hash) = stem.split_at_checked(stem.len().checked_sub(8)?)?;
    let entry = prefix.strip_suffix('-')?;
    (valid_component(entry)
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then_some(extension)
}

fn valid_component(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    fn add_dir(builder: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(mode);
        header.set_cksum();
        builder
            .append_data(&mut header, path, std::io::empty())
            .unwrap();
    }

    fn add_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn base_tar_bytes(root: &str, extra_files: usize) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        add_dir(&mut builder, root, 0o755);
        add_dir(&mut builder, &format!("{root}/manifest"), 0o755);
        for req in [
            "BUILD-INFO",
            "LICENSE",
            "NOTICE",
            "manifest/release-manifest.json",
            "manifest/sbom.cdx.json",
            "manifest/SHA256SUMS",
        ] {
            add_file(&mut builder, &format!("{root}/{req}"), b"ok\n", 0o644);
        }
        for index in 0..extra_files {
            add_file(&mut builder, &format!("{root}/f{index}"), b"", 0o644);
        }
        builder.into_inner().unwrap()
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn assert_metadata_rejected(path: &Path, root: &str, expected: &str) {
        let error = verify(path, root, "release-metadata", "").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains(expected),
            "expected {expected:?}, got {message}"
        );
    }

    #[test]
    fn verify_rejects_gzip_zero_bomb_and_decompressed_oversize_member() {
        let tmp = tempfile::tempdir().unwrap();
        let root = "ai-guard-test";

        let valid_path = tmp.path().join("valid.tar.gz");
        std::fs::write(&valid_path, gz(&base_tar_bytes(root, 0))).unwrap();
        verify(&valid_path, root, "release-metadata", "").unwrap();

        let mut amp_bytes = gz(&base_tar_bytes(root, 0));
        let zeros_chunk = vec![0u8; 1024 * 1024];
        let gz_1m_zeros = gz(&zeros_chunk);
        for _ in 0..32 {
            amp_bytes.extend_from_slice(&gz_1m_zeros);
        }
        let amp_path = tmp.path().join("amp-32m.tar.gz");
        std::fs::write(&amp_path, &amp_bytes).unwrap();
        assert!(verify(&amp_path, root, "release-metadata", "").is_err());

        let mut oversize_builder = tar::Builder::new(Vec::new());
        add_dir(&mut oversize_builder, root, 0o755);
        add_dir(&mut oversize_builder, &format!("{root}/manifest"), 0o755);
        for req in [
            "BUILD-INFO",
            "LICENSE",
            "NOTICE",
            "manifest/release-manifest.json",
            "manifest/sbom.cdx.json",
            "manifest/SHA256SUMS",
        ] {
            add_file(
                &mut oversize_builder,
                &format!("{root}/{req}"),
                b"ok\n",
                0o644,
            );
        }
        let big = vec![b'a'; 17 * 1024 * 1024];
        add_file(
            &mut oversize_builder,
            &format!("{root}/oversize.bin"),
            &big,
            0o644,
        );
        let oversize_path = tmp.path().join("oversize.tar.gz");
        std::fs::write(&oversize_path, gz(&oversize_builder.into_inner().unwrap())).unwrap();
        assert!(verify(&oversize_path, root, "release-metadata", "").is_err());
    }

    #[test]
    fn verify_rejects_excessive_member_counts_and_unsafe_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = "ai-guard-test";

        let many_path = tmp.path().join("many-20k.tar.gz");
        std::fs::write(&many_path, gz(&base_tar_bytes(root, 20_000))).unwrap();
        assert_metadata_rejected(&many_path, root, "exceeds maximum member count");

        for (label, bad_mode, expected) in [
            ("setuid", 0o4755, "forbidden special mode bits"),
            ("setgid", 0o2755, "forbidden special mode bits"),
            ("sticky", 0o1755, "forbidden special mode bits"),
            ("group-write", 0o664, "group- or world-writable"),
            ("world-write", 0o646, "group- or world-writable"),
        ] {
            let mut builder = tar::Builder::new(Vec::new());
            add_dir(&mut builder, root, 0o755);
            add_dir(&mut builder, &format!("{root}/manifest"), 0o755);
            for req in [
                "BUILD-INFO",
                "LICENSE",
                "NOTICE",
                "manifest/release-manifest.json",
                "manifest/sbom.cdx.json",
                "manifest/SHA256SUMS",
            ] {
                let mode = if req == "NOTICE" { bad_mode } else { 0o644 };
                add_file(&mut builder, &format!("{root}/{req}"), b"ok\n", mode);
            }
            let bad_path = tmp.path().join(format!("{label}.tar.gz"));
            std::fs::write(&bad_path, gz(&builder.into_inner().unwrap())).unwrap();
            assert_metadata_rejected(&bad_path, root, expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn verify_rejects_symlinked_archive_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = "ai-guard-test";
        let valid_path = tmp.path().join("valid.tar.gz");
        std::fs::write(&valid_path, gz(&base_tar_bytes(root, 0))).unwrap();

        let link_path = tmp.path().join("symlink.tar.gz");
        std::os::unix::fs::symlink(&valid_path, &link_path).unwrap();
        assert!(verify(&link_path, root, "release-metadata", "").is_err());
    }
}
