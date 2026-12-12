use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn executable(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn missing_scenario_prerequisites_report_not_run_without_success() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(target).unwrap();
    let temp = tempfile::Builder::new()
        .prefix("scenario-prerequisites-")
        .tempdir_in(target)
        .unwrap();
    let tools = temp.path().join("tools");
    let scratch = temp.path().join("scratch");
    fs::create_dir(&tools).unwrap();
    fs::create_dir(&scratch).unwrap();

    // The closed PATH has no real network, engine, Kubernetes, Python or
    // temporary-file command. Every path below belongs to this test's target.
    executable(
        &tools.join("curl"),
        r#"#!/bin/bash
if [ "$PROVIDER_PRESENT" = 1 ]; then
  case "$*" in
    *openid-configuration*) printf '{"issuer":"https://issuer.example.invalid/realm","code_challenge_methods_supported":["S256"]}'; exit 0;;
  esac
fi
exit 7
"#,
    );
    executable(
        &tools.join("kubectl"),
        "#!/bin/bash\n[ \"${1:-}\" = kustomize ] && exit 0\nexit 1\n",
    );
    executable(
        &tools.join("python3"),
        "#!/bin/bash\nprintf '%s' 'https://issuer.example.invalid/realm'\n",
    );
    executable(
        &tools.join("mktemp"),
        "#!/bin/bash\nprintf '%s\\n' \"$SCENARIO_SCRATCH\"\n",
    );
    for tool in ["docker", "grep"] {
        executable(&tools.join(tool), "#!/bin/bash\nexit 1\n");
    }
    for tool in ["chmod", "rm"] {
        executable(&tools.join(tool), "#!/bin/bash\nexit 0\n");
    }

    let scenarios = [
        ("05-sso-oidc-multi-tenant", false, "provider absent"),
        ("05-sso-oidc-multi-tenant", true, "gateway absent"),
        ("07-kubernetes-local-and-aifm", false, "cluster absent"),
    ];
    let mut failures = Vec::new();
    for (scenario, provider_present, absence) in scenarios {
        let output = Command::new("/bin/bash")
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("examples/scenarios")
                    .join(scenario)
                    .join("run.sh"),
            )
            .current_dir(temp.path())
            .env_clear()
            .env("PATH", &tools)
            .env("SCENARIO_SCRATCH", &scratch)
            .env("PROVIDER_PRESENT", if provider_present { "1" } else { "0" })
            .env("OIDC_ISSUER", "https://issuer.example.invalid/realm")
            .env("K8S_CONTEXT", "synthetic-unavailable")
            .env("CARGO_TARGET_DIR", temp.path().join("target"))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success()
            || !(stdout.contains("[NOT_RUN]") || stderr.contains("[NOT_RUN]"))
            || stdout.contains("[PASS]")
            || stderr.contains("[PASS]")
        {
            failures.push(format!(
                "{scenario} ({absence}): status={:?}, stdout={stdout:?}, stderr={stderr:?}",
                output.status.code()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn scenario_04_rejects_runtime_failures_in_both_negative_checks() {
    let tail = include_str!("../examples/scenarios/04-persistent-session-and-killswitch/run.sh")
        .split_once("printf '      -> Detach + Attach : OK\\n'")
        .unwrap()
        .1;
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("cli");
    executable(
        &stub,
        r#"#!/bin/bash
if [ "$2" = revoke ]; then exit 0; fi
case "$*" in *tenant-demo-b*) stage=first; reason='not found';;
  *) stage=last; reason='has been revoked by kill-switch';;
esac
if [ "$FAIL_AT" = "$stage" ]; then echo "runtime unavailable" >&2; exit 1; fi
printf 'Error: persistent session `fixture` %s\n' "$reason" >&2
exit 1
"#,
    );
    for (fail_at, should_pass) in [("first", false), ("last", false), ("none", true)] {
        let output = Command::new("/bin/bash")
            .current_dir(dir.path())
            .env_clear()
            .env("BIN", &stub)
            .env("FAIL_AT", fail_at)
            .arg("-c")
            .arg(format!(
                "set -eu; SESSION_ID=fixture; PS_ARGS=(persistent-session); {tail}"
            ))
            .output()
            .unwrap();
        assert_eq!(output.status.success(), should_pass, "{fail_at}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).contains("[PASS]"),
            should_pass,
            "{fail_at}"
        );
    }
}

#[test]
fn scenario_03_reports_missing_probe_and_limits_its_claims() {
    let script = include_str!("../examples/scenarios/03-broker-confined-worker-and-export/run.sh");
    let readme =
        include_str!("../examples/scenarios/03-broker-confined-worker-and-export/README.md");
    let probe_fallback = script
        .split_once("elif command -v wget")
        .unwrap()
        .1
        .split_once("    printf \"status=traite")
        .unwrap()
        .0;
    assert!(
        probe_fallback.contains("else\n      echo \"[NOT_RUN]")
            && probe_fallback.contains("exit 1"),
        "missing probe must report NOT_RUN and fail"
    );
    for unsupported_claim in [
        "Copie filtrée",
        "network=none confirmé",
        "source 100 %% intacte",
        "volume nettoyé",
    ] {
        assert!(
            !script.contains(unsupported_claim),
            "unsupported script claim: {unsupported_claim}"
        );
    }
    for unsupported_claim in [
        "Copie filtrée",
        "copie filtrée",
        "100 % intact",
        "Preuve que le réseau sortant est coupé",
    ] {
        assert!(
            !readme.contains(unsupported_claim),
            "unsupported README claim: {unsupported_claim}"
        );
    }
}
