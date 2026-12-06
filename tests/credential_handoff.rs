#![cfg(unix)]
use agentsandbox::runtime::{ContainerPurpose, ContainerSpec, NetworkMode, RuntimeKind};
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn direct_secret_handle_cannot_bypass_the_64_kib_credential_limit() {
    use agentsandbox::control_fs::Directory;
    let temporary = tempfile::tempdir().unwrap();
    let config =
        Directory::open_or_create(&temporary.path().canonicalize().unwrap().join("config"))
            .unwrap();
    let oversized = config.snapshot(&vec![b'x'; 64 * 1024 + 1]).unwrap();
    let spec = ContainerSpec::new(
        uuid::Uuid::new_v4(),
        ContainerPurpose::Run,
        "worker:fixture",
        vec!["/usr/bin/id".into()],
        NetworkMode::Bridge,
    )
    .unwrap();
    assert!(
        spec.with_secret_env_handle(oversized.private_file())
            .is_err(),
        "direct handle bypassed the credential size limit"
    );
}

#[test]
fn egress_credentials_reach_a_none_worker_only_through_the_broker_egress_profile() {
    use agentsandbox::{control::EgressLaunchV1, control_fs::Directory};
    let temporary = tempfile::tempdir().unwrap();
    let config =
        Directory::open_or_create(&temporary.path().canonicalize().unwrap().join("config"))
            .unwrap();
    let snapshot = config
        .snapshot(b"OPENAI_API_KEY=fixture-private-provider-value\n")
        .unwrap();
    let spec = |network| {
        ContainerSpec::new(
            uuid::Uuid::new_v4(),
            ContainerPurpose::Run,
            "worker:fixture",
            vec!["/usr/bin/id".into()],
            network,
        )
        .unwrap()
    };
    let egress = EgressLaunchV1::broker_proxy(3128).unwrap();
    // Without the egress profile, network none still refuses credentials.
    assert!(
        spec(NetworkMode::None)
            .with_secret_env_handle(snapshot.private_file())
            .is_err()
    );
    // The egress profile never applies to bridge or to import/export helpers.
    assert!(
        spec(NetworkMode::Bridge)
            .with_broker_egress(&egress)
            .is_err()
    );
    let import = ContainerSpec::new(
        uuid::Uuid::new_v4(),
        ContainerPurpose::Import,
        "worker:fixture",
        vec!["/usr/bin/id".into()],
        NetworkMode::None,
    )
    .unwrap();
    assert!(import.with_broker_egress(&egress).is_err());
    let mediated = spec(NetworkMode::None)
        .with_broker_egress(&egress)
        .unwrap()
        .with_secret_env_handle(snapshot.private_file())
        .unwrap();
    assert_eq!(mediated.egress_proxy_port(), Some(3128));
    for runtime in [RuntimeKind::Docker, RuntimeKind::Podman] {
        let args = mediated.create_args(runtime).unwrap();
        let position = args.iter().position(|arg| arg == "--network").unwrap();
        assert_eq!(
            args[position + 1],
            "none",
            "the physical network stays none"
        );
        assert!(!args.iter().any(|arg| arg == "bridge"));
        assert!(args.iter().any(|arg| arg == "--env-file"));
        for expected in [
            "HTTPS_PROXY=http://127.0.0.1:3128",
            "https_proxy=http://127.0.0.1:3128",
            "HTTP_PROXY=http://127.0.0.1:3128",
            "http_proxy=http://127.0.0.1:3128",
            "NO_PROXY=localhost,127.0.0.1,::1",
            "no_proxy=localhost,127.0.0.1,::1",
            "AI_GUARD_EGRESS_PROXY=http://127.0.0.1:3128",
        ] {
            let found = args
                .windows(2)
                .any(|pair| pair[0] == "--env" && pair[1] == expected);
            assert!(found, "{expected}");
        }
        assert!(!args.join(" ").contains("fixture-private-provider-value"));
    }
}

#[tokio::test]
async fn export_refuses_a_fifo_checkpoint_without_blocking_or_contacting_runtime() {
    use std::os::unix::ffi::OsStrExt;
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("config");
    agentsandbox::operations::initialize_config(&config).unwrap();
    let session = uuid::Uuid::new_v4();
    let record = config.join("sessions").join(format!("{session}.json"));
    let name = std::ffi::CString::new(record.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let record_check = record.clone();
    let open_result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::task::spawn_blocking(move || {
            agentsandbox::control_fs::PrivateFile::open(&record_check, 4096)
        }),
    )
    .await
    .expect("private file opener blocked on FIFO")
    .unwrap();
    assert!(
        open_result.is_err(),
        "private file opener must reject a FIFO without blocking"
    );
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
            .args(["export-workspace", "--session", &session.to_string()])
            .arg("--config-dir")
            .arg(&config)
            .arg("--output")
            .arg(temporary.path().join("exported"))
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("checkpoint FIFO blocked before validation")
    .unwrap();
    assert!(!output.status.success());
    assert!(!temporary.path().join("exported").exists());
}

fn native_client(root: &std::path::Path, source: &str) -> std::path::PathBuf {
    let input = root.join("client.rs");
    fs::write(&input, source).unwrap();
    let binary = root.join("engine");
    let compiled =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args([
                "--edition=2024",
                "--crate-name",
                "credential_handoff_fixture",
            ])
            .arg(input)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
    assert!(
        compiled.status.success(),
        "Rust handoff fixture failed to compile"
    );
    binary
}

#[tokio::test]
async fn up_rejects_a_config_root_replaced_after_doctor_without_compose_or_secret_rotation() {
    let temporary = tempfile::tempdir().unwrap();
    for trigger in [3, 4] {
        let root = temporary
            .path()
            .canonicalize()
            .unwrap()
            .join(trigger.to_string());
        fs::create_dir(&root).unwrap();
        let config = root.join("config");
        agentsandbox::operations::initialize_config(&config).unwrap();
        let jev_secret = config.join("secrets/jev");
        fs::write(&jev_secret, format!("{}\n", "j".repeat(48))).unwrap();
        fs::set_permissions(&jev_secret, fs::Permissions::from_mode(0o600)).unwrap();
        agentsandbox::operations::initialize_config(&config).unwrap();
        let original = fs::read(&jev_secret).unwrap();
        assert!(
            config.join("mounted-secrets/jev").exists(),
            "initialize_config must project the private jev secret"
        );
        let binary = native_client(
            &root,
            r#"use std::{fs,io::Write,os::unix::fs::PermissionsExt};
fn main() {
 let executable = std::env::current_exe().unwrap();
 let args:Vec<_> = std::env::args().collect();
 if args.iter().any(|arg|arg=="context") { println!("\"unix:///fixture.sock\""); }
 else if args.iter().any(|arg|arg=="info") {
  let count_path=executable.with_extension("count");
  let count=fs::read_to_string(&count_path).unwrap_or_default().parse::<usize>().unwrap_or(0)+1;
  fs::write(count_path,count.to_string()).unwrap();
  let trigger=fs::read_to_string(executable.with_extension("trigger")).unwrap().parse::<usize>().unwrap();
  if count==trigger {
   let config=std::path::PathBuf::from(fs::read_to_string(executable.with_extension("config")).unwrap());
   fs::rename(&config,config.with_extension("retained")).unwrap();
   fs::create_dir(&config).unwrap(); fs::set_permissions(&config,fs::Permissions::from_mode(0o700)).unwrap();
   fs::write(config.join("successor"),"do-not-touch").unwrap();
  }
  println!("{{\"ID\":\"fixture\",\"SecurityOptions\":[\"name=rootless\"],\"ServerVersion\":\"fixture\"}}");
 } else if args.iter().any(|arg|arg=="compose") {
  fs::File::create(executable.with_extension("compose-effect")).unwrap().write_all(b"effect").unwrap();
  std::process::exit(125);
 } else { std::process::exit(126); }
}"#,
        );
        fs::write(binary.with_extension("config"), config.to_str().unwrap()).unwrap();
        fs::write(binary.with_extension("trigger"), trigger.to_string()).unwrap();
        let source = root.join("project");
        fs::create_dir_all(source.join("deploy/docker")).unwrap();
        fs::write(source.join("deploy/docker/compose.yaml"), "services: {}\n").unwrap();
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
                .args([
                    "up",
                    "--initialize-new",
                    "--initial-operator-name",
                    "Fixture Operator",
                    "--initial-operator-organization",
                    "fixture-org",
                    "--runtime-program",
                ])
                .arg(&binary)
                .arg("--source")
                .arg(&source)
                .arg("--config-dir")
                .arg(&config)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::read_to_string(binary.with_extension("count"))
                .expect("up reached the fixture runtime")
                .parse::<usize>()
                .unwrap(),
            trigger,
            "up must stop at the probe that replaced the configuration"
        );
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("control directory path identity changed"),
            "up must refuse the replaced configuration at the retained directory guard"
        );
        assert!(
            !binary.with_extension("compose-effect").exists(),
            "Compose used the replacement configuration"
        );
        let retained = config.with_extension("retained").join("secrets");
        assert!(
            fs::read(retained.join("jev")).unwrap() == original,
            "the jev source token was rotated or modified"
        );
        assert_eq!(fs::read(config.join("successor")).unwrap(), b"do-not-touch");
        assert_eq!(fs::read_dir(&config).unwrap().count(), 1);
    }
}

#[tokio::test]
async fn shared_snapshot_survives_handoff_and_native_cli_reads_its_exact_prepared_bytes() {
    use agentsandbox::{control_fs::Directory, runtime::Runtime};
    use sha2::{Digest, Sha256};
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let config = Directory::open_or_create(&root.join("config")).unwrap();
    let bytes = b"OPENAI_API_KEY=fixture-private-provider-value\n";
    let snapshot = config
        .child("credential-snapshots")
        .unwrap()
        .snapshot(bytes)
        .unwrap();
    assert_eq!(snapshot.digest(), hex::encode(Sha256::digest(bytes)));
    let path = snapshot.path().to_owned();
    let spec = ContainerSpec::new(
        uuid::Uuid::new_v4(),
        ContainerPurpose::Run,
        "worker:fixture",
        vec!["/usr/bin/id".into()],
        NetworkMode::Bridge,
    )
    .unwrap()
    .with_secret_env_handle(snapshot.private_file())
    .unwrap();
    drop(snapshot);
    assert!(
        path.exists(),
        "the spec lost the snapshot capability before create"
    );
    assert!(!format!("{spec:?}").contains("fixture-private-provider-value"));
    let source = root.join("client.rs");
    fs::write(
        &source,
        r#"fn main() {
        let args:Vec<_> = std::env::args().collect();
        let path = &args[args.iter().position(|arg|arg=="--env-file").unwrap()+1];
        let executable=std::env::current_exe().unwrap();
        std::fs::write(executable.with_extension("waiting"), b"ready").unwrap();
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(5);
        while !executable.with_extension("release").exists() {
            if std::time::Instant::now()>deadline { std::process::exit(125); }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let bytes = std::fs::read(path).unwrap();
        std::fs::write(std::env::current_exe().unwrap().with_extension("received"), bytes).unwrap();
        println!("created-fixture");
    }"#,
    )
    .unwrap();
    let binary = root.join("engine");
    let compiled =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args([
                "--edition=2024",
                "--crate-name",
                "credential_handoff_fixture",
            ])
            .arg(source)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
    assert!(compiled.status.success());
    let runtime = Runtime::with_program(RuntimeKind::Docker, &binary).unwrap();
    let args = spec.create_args(RuntimeKind::Docker).unwrap();
    let running =
        tokio::spawn(async move { runtime.cli(&args, std::time::Duration::from_secs(8)).await });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while !binary.with_extension("waiting").exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "native fixture did not reach the handoff"
        );
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    assert!(
        path.exists(),
        "snapshot disappeared while the native CLI was waiting"
    );
    fs::write(binary.with_extension("release"), b"continue").unwrap();
    running.await.unwrap().unwrap();
    assert_eq!(fs::read(binary.with_extension("received")).unwrap(), bytes);
    drop(spec);
    assert!(
        !path.exists(),
        "created snapshot was not cleaned after its last handle"
    );
}

#[test]
fn snapshot_cleanup_does_not_remove_a_successor_after_detecting_substitution() {
    use agentsandbox::control_fs::Directory;
    let temporary = tempfile::tempdir().unwrap();
    let config =
        Directory::open_or_create(&temporary.path().canonicalize().unwrap().join("config"))
            .unwrap();
    let snapshot = config
        .snapshot(b"OPENAI_API_KEY=fixture-original-value\n")
        .unwrap();
    let path = snapshot.path().to_owned();
    let spec = ContainerSpec::new(
        uuid::Uuid::new_v4(),
        ContainerPurpose::Run,
        "worker:fixture",
        vec!["/usr/bin/id".into()],
        NetworkMode::Bridge,
    )
    .unwrap()
    .with_secret_env_handle(snapshot.private_file())
    .unwrap();
    drop(snapshot);
    let original = config.path().join("retained-original");
    fs::rename(&path, &original).unwrap();
    fs::write(&path, b"successor-controlled-by-test").unwrap();
    assert!(spec.create_args(RuntimeKind::Docker).is_err());
    drop(spec);
    assert_eq!(fs::read(&path).unwrap(), b"successor-controlled-by-test");
    assert_eq!(
        fs::read(original).unwrap(),
        b"OPENAI_API_KEY=fixture-original-value\n"
    );
}

#[test]
fn env_file_substitution_is_refused_before_create_arguments_can_reach_the_cli() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("provider.env");
    fs::write(&source, "OPENAI_API_KEY=private-original-value\n").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
    let spec = ContainerSpec::new(
        uuid::Uuid::new_v4(),
        ContainerPurpose::Run,
        "worker:fixture",
        vec!["/usr/bin/id".into()],
        NetworkMode::Bridge,
    )
    .unwrap()
    .with_secret_env_file(&source)
    .unwrap();
    fs::rename(&source, temporary.path().join("retained-original")).unwrap();
    fs::write(&source, "OPENAI_API_KEY=private-substitute-value\n").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        spec.create_args(RuntimeKind::Docker).is_err(),
        "a substituted pathname reached create --env-file"
    );
}

#[test]
fn init_refuses_a_private_leaf_below_a_parent_writable_by_another_uid() {
    let temporary = tempfile::tempdir().unwrap();
    let shared = temporary.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let config = shared.join("config");
    assert!(agentsandbox::operations::initialize_config(&config).is_err());
    assert!(
        !config.exists(),
        "control directory was created under a replaceable parent"
    );
}
