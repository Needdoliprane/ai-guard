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
    assert_private_operator_header("01-quickstart-first-run");
}

#[test]
fn egress_authenticates_without_putting_the_bearer_in_process_arguments_or_environment() {
    assert_private_operator_header("02-egress-policy-and-ssrf");
}

fn assert_private_operator_header(scenario: &str) {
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
                .join("examples/scenarios")
                .join(scenario)
                .join("run.sh"),
        )
        .args(["--config-root", config.to_str().unwrap()])
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("HOME", temp.path())
        .env("TOKEN", "previous-exported-placeholder")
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

#[test]
fn guardport_routes_bearer_through_private_stdin_without_consuming_request_bodies() {
    // Executing the complete scenario would create a PKI and start a gateway.
    let source = include_str!("../examples/scenarios/06-unleash-guardport-mtls/run.sh");
    assert!(!source.contains("-H \"Authorization: Bearer"));
    assert!(source.contains("curl -K -"));
    assert!(source.matches("curl_guard ").count() >= 5);
    assert!(source.contains("-d \"$body\""));
    assert!(source.contains("-d \"$REV_BODY\""));
}

#[test]
fn operator_guidance_keeps_credentials_out_of_terminal_output_and_curl_arguments() {
    for guide in [
        include_str!("../Makefile"),
        include_str!("../mk/stacks.mk"),
        include_str!("../docs/quickstart.md"),
        include_str!("../docs/quickstart.en.md"),
    ] {
        for line in guide.lines() {
            assert!(!line.contains("curl -sS -H \"Authorization: Bearer"));
            if line.trim_start().starts_with("printf") || line.trim_start().starts_with("cat ") {
                assert!(!line.contains("cat ") || !line.contains("/credential"));
            }
            assert!(!line.contains("Commande locale : cat"));
            assert!(!line.contains("cat <path-printed-by-quickstart>"));
        }
    }
}

#[test]
fn down_does_not_report_success_when_the_engine_fails() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let default = include_str!("../Makefile")
        .split_once("\ndown: down-native-local-sqlite\n")
        .unwrap()
        .1
        .split_once("\n\n")
        .unwrap()
        .0;
    let engines = include_str!("../mk/stacks.mk")
        .split_once("\ndown-docker-local-sqlite:")
        .unwrap()
        .1
        .split_once("\ndown-k8s-local:")
        .unwrap()
        .0;
    let (_, all) = include_str!("../mk/stacks.mk")
        .split_once("\ndown-all:")
        .unwrap();
    fs::write(
        root.join("Makefile"),
        format!("down:\n{default}\n\ndown-docker-local-sqlite:{engines}\ndown-all:{all}\ndown-native-%:\n\t@true\ndown-broker-%:\n\t@true\n"),
    )
    .unwrap();
    executable(&root.join("docker"), "#!/bin/sh\nexit \"$ENGINE_RC\"\n");
    executable(&root.join("python3"), "#!/bin/sh\nexit \"$ENGINE_RC\"\n");
    fs::write(root.join("sso.env"), "").unwrap();
    let run = |target: &str, rc: &str| {
        Command::new("/usr/bin/make")
            .current_dir(root)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .env("HOME", root)
            .env("ENGINE_RC", rc)
            .env("PODMAN_BIN", "./docker")
            .env("CFG_DOCKER_SQLITE", ".")
            .env("CFG_PODMAN_SQLITE", ".")
            .env("CFG_DOCKER_SSO", ".")
            .env("CFG_PODMAN_SSO", ".")
            .env("CFG_MYSQL", ".")
            .args(["-B", target])
            .output()
            .unwrap()
    };
    for engine in ["docker", "podman"] {
        for stack in ["sqlite", "qwen", "sso", "mysql"] {
            let target = format!("down-{engine}-local-{stack}");
            assert!(!run(&target, "7").status.success(), "{target}");
            assert!(run(&target, "0").status.success(), "{target}");
        }
    }
    for target in ["down", "down-all"] {
        assert!(!run(target, "7").status.success(), "{target}");
        assert!(run(target, "0").status.success(), "{target}");
    }
}

#[test]
fn diagnose_reports_missing_installations_and_preserves_earlier_failures() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let recipe = include_str!("../mk/stacks.mk")
        .split_once("\ndiagnose: build-cli\n")
        .unwrap()
        .1
        .split_once("\n\n")
        .unwrap()
        .0;
    fs::write(root.join("Makefile"), format!("diagnose:\n{recipe}\n")).unwrap();
    executable(
        &root.join("diagnose"),
        "#!/bin/sh\necho \"checked $2\"\n[ \"$2\" != \"$FAIL_AT\" ]\n",
    );
    let run = |fail_at: &str| {
        Command::new("/usr/bin/make")
            .current_dir(root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root)
            .env("DIAGNOSE_BIN", "./diagnose")
            .env("CFG_NATIVE_SQLITE", "first")
            .env("CFG_NATIVE_GUARDPORT", "missing")
            .env("CFG_NATIVE_AIFM", "missing")
            .env("CFG_BROKER_DOCKER", "missing")
            .env("CFG_BROKER_PODMAN", "missing")
            .env("CFG_DOCKER_SQLITE", "last")
            .env("CFG_PODMAN_SQLITE", "missing")
            .env("FAIL_AT", fail_at)
            .arg("-B")
            .arg("diagnose")
            .output()
            .unwrap()
    };
    let empty = run("");
    fs::create_dir_all(root.join("first/native")).unwrap();
    fs::write(root.join("first/native/tenants.json"), "{}").unwrap();
    fs::create_dir(root.join("last")).unwrap();
    let failed = run("first/native/tenants.json");
    assert!(
        !failed.status.success(),
        "a later success hid the first failure"
    );
    assert!(String::from_utf8_lossy(&failed.stdout).contains("checked last"));
    assert!(!run("last").status.success());
    assert!(run("").status.success());
    assert!(!empty.status.success());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("NOT_RUN"));
}

#[test]
fn test_quick_requires_the_live_scenario_and_propagates_its_result() {
    let temp = tempfile::tempdir().unwrap();
    let tools = temp.path().join("tools");
    let trace = temp.path().join("trace");
    let config = temp.path().join("no-credentials");
    let target = temp.path().join("target");
    fs::create_dir_all(&tools).unwrap();
    let recipe = include_str!("../Makefile")
        .split_once("\ntest-quick:\n")
        .unwrap()
        .1
        .split_once("\ntest-quick-ci:")
        .unwrap()
        .0;
    fs::write(
        temp.path().join("Makefile"),
        format!("test-quick:\n{recipe}\n"),
    )
    .unwrap();
    executable(
        &tools.join("curl"),
        "#!/bin/sh\nprintf 'curl %s\\n' \"$*\" >> \"$TRACE\"\n[ \"$ONLINE\" != 0 ] || exit 7\ncase \"$ONLINE:$*\" in dashboard-down:*:14009/healthz*) exit 7;; esac\ncase \"$*\" in *http_code*) printf '401';; esac\n",
    );
    executable(
        &tools.join("bash"),
        "#!/bin/sh\nprintf 'scenario %s\\n' \"$*\" >> \"$TRACE\"\nexit \"$SCENARIO_EXIT\"\n",
    );
    executable(
        &tools.join("cargo"),
        "#!/bin/sh\nprintf 'cargo %s\\n' \"$*\" >> \"$TRACE\"\n",
    );
    let run = |online: &str, scenario_exit: &str| {
        let _ = fs::remove_file(&trace);
        let output = Command::new("/usr/bin/make")
            .current_dir(temp.path())
            .arg("test-quick")
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
            .env("HOME", temp.path())
            .env("TRACE", &trace)
            .env("ONLINE", online)
            .env("SCENARIO_EXIT", scenario_exit)
            .env("AIGUARD_CONFIG", &config)
            .env("CFG_NATIVE_SQLITE", &config)
            .env("CFG_DOCKER_SQLITE", &config)
            .env("CFG_BROKER_DOCKER", &config)
            .env("CFG_NATIVE_AIFM", &config)
            .env("CARGO_TARGET_DIR", &target)
            .env("GATEWAY_PORT", "18789")
            .env("DASHBOARD_PORT", "14009")
            .output()
            .unwrap();
        (output, fs::read_to_string(&trace).unwrap_or_default())
    };

    let (offline, trace_offline) = run("0", "0");
    assert!(!offline.status.success(), "offline must not pass");
    assert!(String::from_utf8_lossy(&offline.stderr).contains("NOT_RUN"));
    assert!(!trace_offline.contains("scenario "));

    let (dashboard_down, dashboard_trace) = run("dashboard-down", "0");
    assert!(
        !dashboard_down.status.success(),
        "dashboard failure must not pass"
    );
    assert!(String::from_utf8_lossy(&dashboard_down.stderr).contains("NOT_RUN"));
    assert!(!dashboard_trace.contains("scenario "));

    let (online, trace_online) = run("1", "0");
    assert!(online.status.success(), "live scenario should pass");
    assert!(trace_online.contains(&format!(
        "scenario examples/scenarios/01-quickstart-first-run/run.sh --gateway-port 18789 --dashboard-port 14009 --config-root {} --target-dir {}",
        config.display(), target.display()
    )));
    assert!(!trace_online.contains("Authorization:"));

    let (failed, _) = run("1", "12");
    assert!(!failed.status.success(), "scenario failure must propagate");
    assert!(!String::from_utf8_lossy(&failed.stdout).contains("PASS"));
}
