use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn executable(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn quickstart_authenticates_without_putting_the_bearer_in_process_arguments_or_environment() {
    let temp = tempfile::Builder::new()
        .prefix("quickstart-scenario-")
        .tempdir()
        .unwrap();
    let tools = temp.path().join("tools");
    let config = temp.path().join("config");
    let credential = config.join("native-sqlite/native/closure/initial-operator/credential");
    fs::create_dir_all(credential.parent().unwrap()).unwrap();
    fs::create_dir_all(&tools).unwrap();
    fs::write(&credential, "fixture-quickstart-operator-token\n").unwrap();
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();

    executable(
        &tools.join("curl"),
        r##"#!/bin/bash
set -eu
secret=fixture-quickstart-operator-token
for arg in "$@"; do
    case "$arg" in *"$secret"*) exit 91;; esac
done
environment="$(/usr/bin/env)"
case "$environment" in *"$secret"*) exit 92;; esac
args=" $* "
case "$args" in
  *"/healthz "*) exit 0;;
  *" -w %{http_code} "*) printf '401'; exit 0;;
esac
auth=""
while [ "$#" -gt 0 ]; do
    case "$1" in
      --config|-K) shift; if [ "$1" = - ]; then auth="$(cat)"; else auth="$(cat "$1")"; fi;;
      -H|--header) shift; case "$1" in @*) auth="$(cat "${1#@}")";; esac;;
    esac
    shift
done
case "$auth" in *"Authorization: Bearer $secret"*) ;; *) exit 93;; esac
case "$args" in *"/api/v1/human/identity "*) exit 42;; *) exit 94;; esac
"##,
    );

    let output = Command::new("/bin/bash")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("examples/scenarios/01-quickstart-first-run/run.sh"),
        )
        .args(["--config-root", config.to_str().unwrap()])
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("HOME", temp.path())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(42),
        "expected the controlled first authenticated call to stop with 42; 91=credential in argv, 92=credential in environment, 93=missing private header, 94=wrong endpoint"
    );
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("fixture-quickstart-operator-token"));
    }
}
