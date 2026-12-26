//! M299-B2 integration tests for native zero-shell `agentsandbox container-init`
//! subcommands used by distroless `images/control.Dockerfile` initContainers & probes.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    process::Command,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentsandbox")
}

#[test]
fn mkprivate_creates_0700_clears_setgid_and_rejects_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let target = root.join("vol").join("private");

    // 1. Create fresh private directory.
    let out = Command::new(bin())
        .args(["container-init", "mkprivate", "--dir"])
        .arg(&target)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mkprivate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o0700);

    // 2. Existing directory with loose/setgid bits is tightened back to 0700 (g-s cleared).
    fs::set_permissions(&target, fs::Permissions::from_mode(0o2775)).unwrap();
    let out2 = Command::new(bin())
        .args(["container-init", "mkprivate", "--dir"])
        .arg(&target)
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "mkprivate tighten failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let mode2 = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode2, 0o0700, "setgid/group/other bits must be cleared");

    // 3. Symlink target is refused fail-closed.
    let link = root.join("evil-link");
    symlink(&target, &link).unwrap();
    let out3 = Command::new(bin())
        .args(["container-init", "mkprivate", "--dir"])
        .arg(&link)
        .output()
        .unwrap();
    assert!(!out3.status.success(), "mkprivate must reject symlink");
}

#[test]
fn stage_dir_and_stage_files_materialize_0600_regular_files_from_kubelet_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();

    // Simulate kubelet atomic Secret volume layout (`..data/` symlink indirection).
    let raw_dir = root.join("interconnect-raw");
    let dot_data = raw_dir.join("..2026_12_25");
    fs::create_dir_all(&dot_data).unwrap();
    fs::write(dot_data.join("aifm-read.token"), "token-alpha\n").unwrap();
    fs::write(dot_data.join("guard-v1-hmac.key"), "hmac-secret-beta\n").unwrap();
    symlink(&dot_data, raw_dir.join("..data")).unwrap();
    symlink("..data/aifm-read.token", raw_dir.join("aifm-read.token")).unwrap();
    symlink(
        "..data/guard-v1-hmac.key",
        raw_dir.join("guard-v1-hmac.key"),
    )
    .unwrap();

    let dst_secrets = root.join("data").join("interconnect-secrets");
    let dst_state = root.join("data").join("aifm-state");
    let out = Command::new(bin())
        .args([
            "container-init",
            "stage-dir",
            "--mkdir",
            dst_secrets.to_str().unwrap(),
            "--mkdir",
            dst_state.to_str().unwrap(),
            "--copy-dir",
            &format!("{}:{}", raw_dir.display(), dst_secrets.display()),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stage-dir failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::symlink_metadata(&dst_secrets)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o0700
    );
    assert_eq!(
        fs::symlink_metadata(&dst_state)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o0700
    );
    // Dotfiles (`..data`, `..2026_12_25`) are NOT copied into destination.
    assert!(!dst_secrets.join("..data").exists());
    for (name, expected) in [
        ("aifm-read.token", "token-alpha\n"),
        ("guard-v1-hmac.key", "hmac-secret-beta\n"),
    ] {
        let p = dst_secrets.join(name);
        let meta = fs::symlink_metadata(&p).unwrap();
        assert!(!meta.file_type().is_symlink() && meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o7777, 0o0600);
        assert_eq!(fs::read_to_string(&p).unwrap(), expected);
    }

    // Now exercise `stage-files` (warm-pool-controller / web-egress-mediator pattern).
    let staged_dir = root.join("private-files");
    let staged_one = staged_dir.join("aifm-read.token");
    let out_files = Command::new(bin())
        .args([
            "container-init",
            "stage-files",
            "--mkdir",
            staged_dir.to_str().unwrap(),
            "--copy",
            &format!(
                "{}:{}",
                raw_dir.join("aifm-read.token").display(),
                staged_one.display()
            ),
        ])
        .output()
        .unwrap();
    assert!(
        out_files.status.success(),
        "stage-files failed: {}",
        String::from_utf8_lossy(&out_files.stderr)
    );
    let m = fs::symlink_metadata(&staged_one).unwrap();
    assert!(!m.file_type().is_symlink() && m.is_file());
    assert_eq!(m.permissions().mode() & 0o7777, 0o0600);
    assert_eq!(fs::read_to_string(&staged_one).unwrap(), "token-alpha\n");
}

#[test]
fn setup_prepare_preserves_existing_and_fails_closed_when_closure_manifest_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let data = root.join("data");
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    let install_dir = data.join("installation");
    let manifest_src = root.join("manifest.json");
    fs::write(&manifest_src, "{}").unwrap();

    // 1. Existing directory WITHOUT closure/manifest.json -> fail closed with exact NDJSON error_code.
    fs::create_dir(&install_dir).unwrap();
    let out_bad = Command::new(bin())
        .args(["container-init", "setup-prepare", "--manifest"])
        .arg(&manifest_src)
        .args(["--output-dir"])
        .arg(&install_dir)
        .output()
        .unwrap();
    assert!(!out_bad.status.success());
    let stderr = String::from_utf8_lossy(&out_bad.stderr);
    assert!(
        stderr.contains("\"INSTALLATION_MANIFEST_MISSING\"")
            && stderr.contains("\"installation.manifest_missing\""),
        "unexpected stderr: {stderr}"
    );

    // 2. Existing installation WITH closure/manifest.json -> preserved cleanly with NDJSON on stdout.
    let closure_dir = install_dir.join("closure");
    fs::create_dir(&closure_dir).unwrap();
    fs::write(closure_dir.join("manifest.json"), "{}").unwrap();
    let out_ok = Command::new(bin())
        .args(["container-init", "setup-prepare", "--manifest"])
        .arg(&manifest_src)
        .args(["--output-dir"])
        .arg(&install_dir)
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "preserved installation should exit 0: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let stdout = String::from_utf8_lossy(&out_ok.stdout);
    assert!(
        stdout.contains("\"installation.preserved\""),
        "unexpected stdout: {stdout}"
    );
}

#[test]
fn probe_ready_file_enforces_freshness_bounds_and_rejects_symlinks_and_stale_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let marker = root.join("warm-pool-controller.ready");

    // 1. Missing marker -> fails.
    assert!(
        !Command::new(bin())
            .args([
                "container-init",
                "probe-ready-file",
                "--path",
                marker.to_str().unwrap(),
                "--max-age-secs",
                "120",
            ])
            .status()
            .unwrap()
            .success()
    );

    // 2. Fresh regular file -> passes.
    fs::write(&marker, "ready\n").unwrap();
    assert!(
        Command::new(bin())
            .args([
                "container-init",
                "probe-ready-file",
                "--path",
                marker.to_str().unwrap(),
                "--max-age-secs",
                "120",
            ])
            .status()
            .unwrap()
            .success()
    );

    // 3. Symlink -> refused fail-closed.
    let link = root.join("marker-link");
    symlink(&marker, &link).unwrap();
    assert!(
        !Command::new(bin())
            .args([
                "container-init",
                "probe-ready-file",
                "--path",
                link.to_str().unwrap(),
                "--max-age-secs",
                "120",
            ])
            .status()
            .unwrap()
            .success()
    );

    // 4. Stale file (mtime 300s ago > 120s) -> fails.
    let stale_ts = libc::timespec {
        tv_sec: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as libc::time_t
            - 300,
        tv_nsec: 0,
    };
    set_mtime(&marker, stale_ts);
    assert!(
        !Command::new(bin())
            .args([
                "container-init",
                "probe-ready-file",
                "--path",
                marker.to_str().unwrap(),
                "--max-age-secs",
                "120",
            ])
            .status()
            .unwrap()
            .success()
    );

    // 5. Future mtime (+300s, age < 0) -> fails.
    let future_ts = libc::timespec {
        tv_sec: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as libc::time_t
            + 300,
        tv_nsec: 0,
    };
    set_mtime(&marker, future_ts);
    assert!(
        !Command::new(bin())
            .args([
                "container-init",
                "probe-ready-file",
                "--path",
                marker.to_str().unwrap(),
                "--max-age-secs",
                "120",
            ])
            .status()
            .unwrap()
            .success()
    );
}

fn set_mtime(path: &std::path::Path, ts: libc::timespec) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [ts, ts];
    // SAFETY: valid NUL-terminated path and initialized 2-element timespec array.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0, "utimensat failed");
}
