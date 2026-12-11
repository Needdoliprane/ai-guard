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
