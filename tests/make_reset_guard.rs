use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

fn script(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn reset_refuses_unattributed_resources_and_only_removes_owned_containers() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let tools = root.join("tools");
    let config = root.join(".claude/resettable-docker");
    let trace = root.join("effects");
    fs::create_dir_all(&tools).unwrap();
    fs::create_dir_all(&config).unwrap();

    let makefile = include_str!("../Makefile");
    let declaration = "export AIGUARD_CONFIG STACK_DOCKER_SQLITE CONFIRM\nreset:\n";
    let recipe = makefile
        .split_once(declaration)
        .unwrap()
        .1
        .split_once(
            "\n# ---------------------------------------------------------------------------",
        )
        .unwrap()
        .0;
    fs::write(
        root.join("Makefile"),
        format!(
            "{declaration}{recipe}\ndown-all:\n\t@printf 'forbidden-down-all\\n' >> \"$$TRACE\"\n"
        ),
    )
    .unwrap();
    script(
        &tools.join("rm"),
        "#!/bin/sh\nprintf 'forbidden-rm\\n' >> \"$TRACE\"\nexit 88\n",
    );
    script(
        &tools.join("docker"),
        r##"#!/bin/sh
case "$1" in
  info) exit 0;;
  ps) case "$*" in *--no-trunc*) printf '%s\n' fixture-owned-container fixture-stopped-container;; *) exit 84;; esac;;
  inspect)
    [ "${FIXTURE_FAILURE:-0}" = 0 ] || exit 87
    case "$*" in
      *com.docker.compose.project*) printf '%s\n' "$FIXTURE_PROJECT";;
      *ai-guard.config*) printf '%s\n' "$FIXTURE_CONFIG";;
      *State.Running*fixture-stopped-container*) printf '%s\n' false;;
      *State.Running*) printf '%s\n' true;;
      *) exit 85;;
    esac;;
  stop) printf 'docker-stop %s\n' "$*" >> "$TRACE";;
  rm) printf 'docker-rm %s\n' "$*" >> "$TRACE";;
  compose) printf 'forbidden-compose %s\n' "$*" >> "$TRACE";;
  *) exit 86;;
esac
"##,
    );
    let project = "aig-reset-fixture";
    fs::write(config.join("preserved-data"), "fixture data").unwrap();
    fs::write(
        config.join("reset-owner"),
        format!("{}\n{}\n{project}\n", root.display(), config.display()),
    )
    .unwrap();
    let link = root.join("config-link");
    symlink(&config, &link).unwrap();

    let run =
        |config_path: &Path, requested_project: &str, observed_config: &Path, failure: bool| {
            let _ = fs::remove_file(&trace);
            let output = Command::new("/usr/bin/make")
                .current_dir(&root)
                .arg("reset")
                .env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
                .env("HOME", &root)
                .env("CONFIRM", "1")
                .env("AIGUARD_CONFIG", config_path)
                .env("STACK_DOCKER_SQLITE", requested_project)
                .env("TRACE", &trace)
                .env("FIXTURE_PROJECT", project)
                .env("FIXTURE_CONFIG", observed_config.join("docker-sqlite"))
                .env("FIXTURE_FAILURE", if failure { "1" } else { "0" })
                .output()
                .unwrap();
            let effects = fs::read_to_string(&trace).unwrap_or_default();
            (output.status, effects)
        };

    for (path, selected, observed) in [
        (root.join("arbitrary"), project, config.clone()),
        (link, project, config.clone()),
        (config.clone(), "foreign-project", config.clone()),
        (config.clone(), project, root.join("foreign-config")),
    ] {
        let (status, effects) = run(&path, selected, &observed, false);
        assert!(!status.success(), "unattributed reset was accepted");
        assert!(effects.is_empty(), "a refused reset attempted an effect");
    }
    let (status, effects) = run(&config, project, &config, true);
    assert!(!status.success(), "inspection error was swallowed");
    assert!(
        effects.is_empty(),
        "inspection error still caused an effect"
    );
    let owner = config.join("reset-owner");
    let contents = fs::read(&owner).unwrap();
    fs::remove_file(&owner).unwrap();
    let (status, effects) = run(&config, project, &config, false);
    assert!(!status.success(), "missing owner was accepted");
    assert!(effects.is_empty(), "missing owner still caused an effect");
    fs::write(&owner, contents).unwrap();
    let (status, effects) = run(&config, project, &config, false);
    assert!(status.success(), "owned reset failed: {:?}", status.code());
    assert_eq!(
        effects,
        "docker-stop stop fixture-owned-container\ndocker-rm rm fixture-owned-container fixture-stopped-container\n"
    );
    assert!(owner.exists());
    assert_eq!(
        fs::read_to_string(config.join("preserved-data")).unwrap(),
        "fixture data"
    );
    fs::rename(root.join(".claude"), root.join("claude-real")).unwrap();
    symlink(root.join("claude-real"), root.join(".claude")).unwrap();
    let (status, effects) = run(&config, project, &config, false);
    assert!(!status.success(), "symlinked parent was accepted");
    assert!(effects.is_empty(), "symlinked parent caused an effect");
}

#[test]
fn resettable_start_export_is_a_make_declaration() {
    let temp = tempfile::tempdir().unwrap();
    let stacks = include_str!("../mk/stacks.mk");
    let declaration = stacks
        .lines()
        .find(|line| *line == "export RESETTABLE_DOCKER")
        .expect("resettable startup export missing");
    fs::write(
        temp.path().join("Makefile"),
        format!("{declaration}\nRESETTABLE_DOCKER = fixture\nprobe:\n\t@test \"$$RESETTABLE_DOCKER\" = fixture\n"),
    )
    .unwrap();
    let status = Command::new("/usr/bin/make")
        .current_dir(temp.path())
        .arg("probe")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .status()
        .unwrap();
    assert!(status.success(), "startup export did not reach the recipe");
}
