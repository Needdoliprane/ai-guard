#![cfg(any(target_os = "linux", target_os = "macos"))]

use agentsandbox::workspace::{
    Limits, extract_workspace, prepare_workspace, validate_relative_path,
};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

#[test]
fn normal_unix_files_round_trip_and_original_modes_remain_intact() -> anyhow::Result<()> {
    let source = tempfile::tempdir()?;
    let parent = tempfile::tempdir()?;
    let sub = source.path().join("docs équipe");
    fs::create_dir(&sub)?;
    let long = format!("{} fin 😀.bin", "x".repeat(165));
    let payload = [0, 1, 0x80, 0xff];
    fs::write(sub.join(&long), payload)?;
    fs::set_permissions(sub.join(&long), fs::Permissions::from_mode(0o640))?;
    fs::write(sub.join("notes vides.txt"), [])?;
    // An empty, unreadable sentinel is created only in this test's private directory.
    // The test checks its absence from output and never reads the sentinel.
    drop(fs::File::create(sub.join(".env"))?);
    fs::set_permissions(sub.join(".env"), fs::Permissions::from_mode(0o000))?;

    let prepared = prepare_workspace(source.path(), Limits::default())?;
    assert_eq!(prepared.excluded_count, 1);
    assert_eq!(prepared.manifest.len(), 2);
    let target = parent.path().join("nouvelle destination");
    let exported = extract_workspace(
        prepared.archive.reopen()?,
        &target,
        source.path(),
        Limits::default(),
    )?;
    assert_eq!(exported.len(), 2);
    let published = target.join("docs équipe");
    assert_eq!(fs::read(published.join(&long))?, payload);
    assert_eq!(fs::metadata(published.join("notes vides.txt"))?.len(), 0);
    assert!(!published.join(".env").exists());
    assert_eq!(fs::read(sub.join(&long))?, payload);
    assert_eq!(
        fs::metadata(sub.join(&long))?.permissions().mode() & 0o777,
        0o640
    );
    Ok(())
}

#[test]
fn unix_names_outside_the_manifest_encoding_are_refused() {
    let invalid = OsStr::from_bytes(&[b'd', 0xff]);
    assert!(validate_relative_path(Path::new(invalid)).is_err());
    let long_component = "a".repeat(4097);
    assert!(validate_relative_path(Path::new(&long_component)).is_err());
}

#[test]
fn a_link_to_an_ordinary_project_file_is_refused_without_changing_the_project() -> anyhow::Result<()>
{
    let source = tempfile::tempdir()?;
    let regular = source.path().join("note.txt");
    fs::write(&regular, b"preserve")?;
    symlink("note.txt", source.path().join("reference.txt"))?;
    assert!(prepare_workspace(source.path(), Limits::default()).is_err());
    assert_eq!(fs::read(&regular)?, b"preserve");
    assert!(fs::symlink_metadata(source.path().join("reference.txt"))?.is_symlink());
    Ok(())
}
