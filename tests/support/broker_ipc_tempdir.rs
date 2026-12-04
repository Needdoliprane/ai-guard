use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

/// The broker admits 103 path bytes before the sun_path terminator on both hosts.
/// Include the six random characters that tempfile adds and the real role layout.
pub(crate) fn fixture(prefix: &str, role: &str) -> TempDir {
    const RANDOM_LENGTH: usize = 6;
    let suffix = PathBuf::from(format!("{prefix}{}", "x".repeat(RANDOM_LENGTH)))
        .join(role)
        .join("endpoints/i-0000000000000000/s");
    let fits = |root: &Path| root.join(&suffix).as_os_str().as_encoded_bytes().len() <= 103;

    let configured = env::var_os("AI_GUARD_TEST_D5_IPC_ROOT");
    let requested = configured
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    assert!(requested.is_absolute(), "IPC test root must be absolute");
    let root = requested.canonicalize().expect("resolve IPC test root");
    assert!(root.is_dir(), "IPC test root must be a directory");
    if configured.is_some() {
        assert_eq!(
            requested, root,
            "AI_GUARD_TEST_D5_IPC_ROOT must be canonical"
        );
    }

    // On Darwin, TMPDIR is normally populated by the OS even without a test
    // override. Preserve the historical short system root only for that case.
    #[cfg(target_os = "macos")]
    let root = if configured.is_none() && !fits(&root) && is_darwin_user_temp(&root) {
        fs::canonicalize("/tmp").expect("resolve short system temporary directory")
    } else {
        root
    };
    assert!(
        fits(&root),
        "choose a shorter TMPDIR or AI_GUARD_TEST_D5_IPC_ROOT for broker IPC"
    );
    tempfile::Builder::new()
        .prefix(prefix)
        .rand_bytes(RANDOM_LENGTH)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(root)
        .expect("create private IPC test directory")
}

#[cfg(target_os = "macos")]
fn is_darwin_user_temp(root: &Path) -> bool {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, process::Command};

    let Ok(result) = Command::new("/usr/bin/getconf")
        .arg("DARWIN_USER_TEMP_DIR")
        .output()
    else {
        return false;
    };
    result.status.success()
        && fs::canonicalize(OsStr::from_bytes(result.stdout.trim_ascii_end()))
            .is_ok_and(|system| system == root)
}
