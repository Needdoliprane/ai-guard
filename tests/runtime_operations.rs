use agentsandbox::operations::{initialize_config, validate_provider_version};
use std::fs;

#[cfg(target_os = "macos")]
#[test]
fn init_refuses_extended_source_acl_before_refreshing_projections_without_removing_acl() {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("config");
    initialize_config(&config).unwrap();
    let source = config.join("secrets/jev");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&source)
        .unwrap();
    writeln!(file, "{}", "j".repeat(64)).unwrap();
    drop(file);
    initialize_config(&config).unwrap();
    let projected = config.join("mounted-secrets/jev");
    let original = fs::read(&source).unwrap();
    let projected_identity = fs::metadata(&projected).unwrap().ino();
    let result = std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone allow read"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "owned ACL test fixture could not be prepared"
    );
    assert!(
        initialize_config(&config).is_err(),
        "initialization accepted a source its private reader rejects"
    );
    assert!(
        fs::read(&source).unwrap() == original,
        "initialization changed an existing source value"
    );
    assert_eq!(
        fs::metadata(&projected).unwrap().ino(),
        projected_identity,
        "projection refreshed despite source rejection"
    );
    let acl = std::process::Command::new("/bin/ls")
        .args(["-le"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(acl.status.success());
    assert!(
        String::from_utf8(acl.stdout)
            .unwrap()
            .contains("everyone allow read"),
        "initialization silently removed an ACL"
    );
}

#[test]
fn init_creates_private_directories_and_zero_shared_runner_or_viewer_tokens() {
    let parent = tempfile::tempdir().unwrap();
    let config = parent.path().join("config");
    initialize_config(&config).unwrap();
    for forbidden in [
        "secrets/runner",
        "secrets/viewer",
        "mounted-secrets/runner",
        "mounted-secrets/viewer",
    ] {
        assert!(
            !config.join(forbidden).exists(),
            "init must not create legacy technical credential file {forbidden}"
        );
    }
    initialize_config(&config).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in ["secrets", "mounted-secrets", "sessions", "pending"] {
            assert_eq!(
                fs::metadata(config.join(dir)).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn secret_projection_refresh_is_atomic_and_never_replaces_source_values() {
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let parent = tempfile::tempdir().unwrap();
    let config = parent.path().join("config");
    initialize_config(&config).unwrap();
    let source = config.join("secrets/jev");
    let projected = config.join("mounted-secrets/jev");
    let initial = format!("{}\n", "j".repeat(64));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&source)
        .unwrap();
    file.write_all(initial.as_bytes()).unwrap();
    drop(file);
    initialize_config(&config).unwrap();
    let source_meta = fs::metadata(&source).unwrap();
    let projected_meta = fs::metadata(&projected).unwrap();
    assert_ne!(source_meta.ino(), projected_meta.ino());
    assert_eq!(projected_meta.nlink(), 1);
    assert_eq!(projected_meta.permissions().mode() & 0o777, 0o444);

    let mut old_mount = fs::File::open(&projected).unwrap();
    let replacement = format!("{}\n", "a".repeat(64));
    fs::write(&source, &replacement).unwrap();
    initialize_config(&config).unwrap();
    let mut still_mounted = String::new();
    old_mount.read_to_string(&mut still_mounted).unwrap();
    assert_eq!(
        still_mounted, initial,
        "an existing bind must keep its old inode until recreation"
    );
    assert_eq!(fs::read_to_string(&projected).unwrap(), replacement);
    assert_eq!(fs::read_to_string(&source).unwrap(), replacement);
    assert_eq!(
        fs::metadata(source).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn optional_jev_is_projected_only_when_a_private_source_exists() {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = tempfile::tempdir().unwrap();
    let config = parent.path().join("config");
    initialize_config(&config).unwrap();
    assert!(!config.join("secrets/jev").exists());
    assert!(!config.join("mounted-secrets/jev").exists());
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(config.join("secrets/jev"))
        .unwrap();
    writeln!(file, "{}", "j".repeat(64)).unwrap();
    drop(file);
    initialize_config(&config).unwrap();
    assert_eq!(
        fs::read(config.join("secrets/jev")).unwrap(),
        fs::read(config.join("mounted-secrets/jev")).unwrap()
    );
    assert_eq!(
        fs::metadata(config.join("mounted-secrets/jev"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    let original = fs::read(config.join("secrets/jev")).unwrap();
    initialize_config(&config).unwrap();
    assert_eq!(fs::read(config.join("secrets/jev")).unwrap(), original);
    assert_eq!(
        fs::read(config.join("mounted-secrets/jev")).unwrap(),
        original
    );
    fs::remove_file(config.join("secrets/jev")).unwrap();
    initialize_config(&config).unwrap();
    assert!(
        !config.join("mounted-secrets/jev").exists(),
        "a removed optional source must not leave a stale mount projection"
    );
}

#[cfg(unix)]
#[test]
fn public_projection_directory_and_linked_projection_are_rejected() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let parent = tempfile::tempdir().unwrap();
    let config = parent.path().join("config");
    initialize_config(&config).unwrap();
    let mounted = config.join("mounted-secrets");
    fs::create_dir_all(&mounted).unwrap();
    fs::set_permissions(&mounted, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(initialize_config(&config).is_err());
    fs::set_permissions(&mounted, fs::Permissions::from_mode(0o700)).unwrap();
    let projected = mounted.join("jev");
    let victim = parent.path().join("keep.txt");
    fs::write(&victim, "must remain untouched").unwrap();
    symlink(&victim, &projected).unwrap();
    assert!(initialize_config(&config).is_err());
    assert_eq!(fs::read_to_string(victim).unwrap(), "must remain untouched");
}

#[cfg(unix)]
#[test]
fn init_refuses_existing_public_secret_directory_and_symlink() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let parent = tempfile::tempdir().unwrap();
    let config = parent.path().join("public");
    fs::create_dir_all(config.join("secrets")).unwrap();
    fs::set_permissions(config.join("secrets"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(initialize_config(&config).is_err());
    let config = parent.path().join("linked");
    fs::create_dir(&config).unwrap();
    symlink(parent.path(), config.join("secrets")).unwrap();
    assert!(initialize_config(&config).is_err());
}

#[test]
fn optional_provider_build_rejects_latest_ranges_and_shell_arguments() {
    for version in [
        "latest",
        "*",
        "^1.2.3",
        "1.2",
        "1.2.3 --ignore-scripts",
        "1.2.3; touch /tmp/x",
        "",
    ] {
        assert!(
            validate_provider_version(version).is_err(),
            "accepted {version}"
        );
    }
    for version in ["1.2.3", "0.10.0-beta.1"] {
        assert!(validate_provider_version(version).is_ok());
    }
}
