#[test]
fn rust_workflows_allocate_short_private_job_temporaries() {
    for (name, workflow, count) in [
        ("ci", include_str!("../.github/workflows/ci.yaml"), 1),
        (
            "lane-check",
            include_str!("../.github/workflows/lane-check.yaml"),
            1,
        ),
        (
            "lot-verify",
            include_str!("../.github/workflows/lot-verify.yaml"),
            2,
        ),
    ] {
        let steps: Vec<_> = workflow
            .split("\n      - ")
            .filter(|step| step.contains("TMPDIR=\"$(mktemp"))
            .collect();
        assert_eq!(steps.len(), count, "{name}");
        for step in steps {
            assert!(
                step.contains("TMPDIR=\"$(mktemp -d \"${RUNNER_TEMP:?}/a.XXXXXX\")\" || exit 1"),
                "{name}: allocate the directory under the job root with a short basename",
            );
            assert!(step.contains("export TMPDIR"), "{name}");
            assert!(step.contains("chmod 700 \"$TMPDIR\""), "{name}");
            assert!(step.contains("trap 'rm -rf \"$TMPDIR\"' EXIT"), "{name}");
        }
    }

    // Broker-presence shape: tempfile, broker registry, role endpoint, socket.
    const SOCKET_SUFFIX: &str =
        "/a.123456/.tmp123456/b0/broker-state/endpoints/i-0000000000000000/s";
    const LIMIT: usize = 103;
    let max_root_bytes = LIMIT - SOCKET_SUFFIX.len();
    let socket_bytes = |root: &str| format!("{root}{SOCKET_SUFFIX}").len();
    for root in ["/runner/_work/_temp", "/home/runner/work/_temp"] {
        assert!(socket_bytes(root) < LIMIT);
    }
    let at_limit = format!("/{}", "x".repeat(max_root_bytes - 1));
    assert_eq!(socket_bytes(&at_limit), LIMIT);
    assert_eq!(socket_bytes(&format!("{at_limit}x")), LIMIT + 1);
}

const OCI_PUBLICATION: &str = include_str!("../.github/workflows/publish-oci-control.yaml");

fn publication_step(heading: &str) -> &str {
    OCI_PUBLICATION
        .split("\n      - name: ")
        .find(|step| step.starts_with(heading))
        .expect("publication step exists")
}

#[test]
fn oci_scan_alias_is_attempt_scoped_and_removed_after_use() {
    assert!(
        OCI_PUBLICATION.contains(
            "LOCAL_SCAN_IMAGE: ai-guard-control-scan:${{ github.run_id }}-${{ github.run_attempt }}"
        ),
        "local scan image is named by run and attempt",
    );
    let load = publication_step("Build linux/amd64 control image locally");
    assert!(load.contains("load: true"));
    assert!(load.contains("tags: ${{ env.LOCAL_SCAN_IMAGE }}"));
    let scan = publication_step("Pre-publish CVE gate");
    assert!(scan.contains("\"local://${LOCAL_SCAN_IMAGE}\""));
    assert!(scan.contains("\"${LOCAL_SCAN_IMAGE}\""));
    let verify = publication_step("Verify candidate attestations");
    assert!(verify.contains(
        "scanned_image_id=$(docker image inspect --format '{{.Id}}' \"${LOCAL_SCAN_IMAGE}\")"
    ));
    assert!(verify.contains("IMAGE_REF: ${{ steps.meta.outputs.image_ref }}"));
    assert!(verify.contains("\"$pushed_config_digest\" != \"$scanned_image_id\""));
    let cleanup = publication_step("Remove local CVE scan image");
    assert!(cleanup.contains("if: always()"));
    assert!(cleanup.contains("docker image rm -- \"${LOCAL_SCAN_IMAGE}\""));
    assert!(!cleanup.contains("IMAGE_REF"));
    assert!(
        OCI_PUBLICATION.find("Remove local CVE scan image")
            > OCI_PUBLICATION.find("scanned_image_id=")
    );
}

#[test]
fn oci_publication_initializes_job_owned_docker_config_before_consumers() {
    let setup_position = OCI_PUBLICATION
        .find("\n      - name: Allocate private Docker client config\n")
        .expect("Docker client config is allocated in the publication job");
    for consumer in [
        "docker/setup-buildx-action@",
        "docker/login-action@",
        "docker/build-push-action@",
    ] {
        assert!(
            setup_position
                < OCI_PUBLICATION
                    .find(consumer)
                    .expect("Docker consumer exists")
        );
    }
    let setup = publication_step("Allocate private Docker client config");
    assert!(setup.contains("mktemp -d \"${RUNNER_TEMP:?}/docker.XXXXXX\""));
    assert!(setup.contains("chmod 0700 \"$docker_config\""));
    assert!(setup.contains("printf 'DOCKER_CONFIG=%s\\n' \"$docker_config\" >>\"$GITHUB_ENV\""));
    let post_scan = publication_step("Replicate attested OCI index");
    assert!(post_scan.contains("cp \"$DOCKER_CONFIG/config.json\" \"$scout_cfg/config.json\""));
    assert!(!post_scan.contains("${HOME}/.docker"));
}
