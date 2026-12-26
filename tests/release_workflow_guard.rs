//! Guards on release archive contents and on the workflow wiring for tagging and drafts.
//! No GitHub call is made.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn rootless_control_build_prepares_public_files_before_the_final_layer() {
    let recipe = include_str!("../images/control.Dockerfile");
    let (build, runtime) = recipe.rsplit_once("\nFROM ").unwrap();
    assert!(!runtime.contains("chmod -R a+rX /app/front /app/policies"));
    assert!(!build.contains("chmod -R"));
    assert!(build.contains("COPY --chown=0:0 --chmod=0644 front/public/ ./public/"));
    assert!(build.contains("RUN umask 022 && npm run build"));
    assert!(
        runtime.contains("COPY --chown=0:0 --chmod=0444 policies/ /app/policies/")
            || runtime
                .contains("COPY --chown=0:0 --chmod=0444 policies/default.json /app/policies/")
    );
    // M299-B2: control runtime is distroless `cc-debian13:nonroot` (zero shell / zero `RUN`, 0C/0H Scout),
    // so private 0700 directories are prepared in `/rootfs/` during `rust-build` and copied cleanly.
    assert!(
        build
            .contains("chmod 0700 /rootfs/data /rootfs/run/secrets /rootfs/app/native-projections")
    );
    assert!(runtime.starts_with("gcr.io/distroless/cc-debian13:nonroot@sha256:"));
    assert!(runtime.contains("COPY --from=rust-build /rootfs/ /"));
    assert!(!runtime.contains("\nRUN "));
    assert!(!runtime.contains("apt-get"));
    assert!(runtime.contains("USER 1000:1000"));
}

#[test]
fn podman_and_docker_use_the_same_pinned_public_bases() {
    for dockerfile in [
        include_str!("../images/worker.Dockerfile"),
        include_str!("../images/control.Dockerfile"),
    ] {
        let mut stages = Vec::new();
        for line in dockerfile.lines().filter_map(|s| s.strip_prefix("FROM ")) {
            let mut words = line.split_whitespace();
            let image = words.next().unwrap();
            if !stages.contains(&image) {
                assert!(
                    image.starts_with("docker.io/library/")
                        || image.starts_with("gcr.io/distroless/"),
                    "{image}"
                );
                let (_, digest) = image.split_once("@sha256:").expect("digest pin");
                assert_eq!(digest.len(), 64);
                assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
            }
            if words.next() == Some("AS") {
                stages.push(words.next().unwrap());
            }
        }
        assert!(!stages.is_empty());
    }
}

#[test]
fn release_checklist_matches_ci_and_selected_archive_contents() {
    let checklist = include_str!("../docs/engineering/RELEASE_CHECKLIST.md");
    let ci = run_blocks(&job(&workflow("ci.yaml"), "rust-check")).join("\n");
    let clippy = checklist
        .lines()
        .find(|line| line.contains("Clippy") && line.contains("`-D warnings`"))
        .expect("checklist Clippy profiles");
    assert!(
        clippy.contains("par défaut (`mysql-storage`)")
            && clippy.contains("`--no-default-features`")
    );
    assert!(
        include_str!("../Cargo.toml")
            .lines()
            .any(|line| line == r#"default = ["mysql-storage"]"#)
    );
    for features in ["", " --no-default-features"] {
        let command =
            format!("cargo clippy --locked --offline --all-targets{features} -- -D warnings");
        assert!(ci.lines().any(|line| line == command), "{command}");
    }

    let release = workflow("release.yaml");
    let verify = job(&release, "verify");
    let selection = run_blocks(&verify).join("\n");
    let archives = run_blocks(&job(&release, "archive_checks")).join("\n");
    assert!(
        archives.contains(r#"for target in "${native_targets[@]}" frontend release-metadata; do"#)
    );
    let archive_step = checklist
        .lines()
        .find(|line| {
            line.contains("`archive_checks`")
                && line.contains("`agentsandbox release verify-archive`")
        })
        .expect("checklist archive verification");
    for (profile, native_count, total) in [("core", 2, "quatre"), ("all", 4, "six")] {
        let case = format!("{profile})");
        let targets = selection
            .lines()
            .skip_while(|line| *line != case)
            .nth(1)
            .and_then(|line| line.strip_prefix("native_targets=\""))
            .and_then(|line| line.strip_suffix('"'))
            .expect("selected native targets");
        assert_eq!(
            targets.split_whitespace().count(),
            native_count,
            "{profile}"
        );
        assert!(
            archive_step.contains(&format!("{total} avec `platforms={profile}`")),
            "{profile} must count native archives, frontend and release metadata"
        );
    }

    let excluded = verify
        .iter()
        .find_map(|line| line.trim().strip_prefix("EXCLUDED_BINARIES: "))
        .expect("declared distribution exclusion");
    assert_eq!(excluded, "ai-guard-demo-pki");
    assert!(
        checklist
            .lines()
            .any(|line| line.contains(&format!("`{excluded}`"))
                && line.contains("exclu des archives"))
    );
    let native_rule = archive_step
        .split(". ")
        .find(|sentence| sentence.contains("exécutable par le propriétaire"))
        .expect("native archive member rule");
    assert!(
        native_rule.contains("`EXCLUDED_BINARIES`"),
        "the native member rule must apply the distribution exclusions: {native_rule}"
    );
}

const TAG: &str = "v0.0.1";

fn workflow(name: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".github/workflows")
            .join(name),
    )
    .unwrap_or_else(|error| panic!("{name}: {error}"))
}

struct Member<'a> {
    path: &'a str,
    content: &'a str,
    mode: u32,
}

const FIXTURE_NOTICE: Member<'static> = Member {
    path: "NOTICE",
    content: "Copyright 2000 Synthetic test fixture\n",
    mode: 0o644,
};

fn archive(parent: &Path, root: &str, members: &[Member]) -> PathBuf {
    let base = parent.join(root);
    fs::create_dir_all(&base).unwrap();
    for member in members {
        let path = base.join(member.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, member.content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(member.mode)).unwrap();
    }
    let file = parent.join(format!("{root}.tar.gz"));
    let status = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .arg("-C")
        .arg(parent)
        .arg("-czf")
        .arg(&file)
        .arg(root)
        .status()
        .expect("tar");
    assert!(status.success());
    fs::remove_dir_all(&base).unwrap();
    file
}

fn check(archive: &Path, root: &str, target: &str) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
        .args(["release", "verify-archive", "--archive"])
        .arg(archive)
        .args([
            "--root",
            root,
            "--target",
            target,
            "--native-binaries",
            "agentsandbox ai-guard-provider",
        ])
        .output()
        .expect("run agentsandbox release verify-archive");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn native(notices: Option<&str>) -> Vec<Member<'_>> {
    let mut members = vec![
        Member {
            path: "BUILD-INFO",
            content: "tag\n",
            mode: 0o644,
        },
        Member {
            path: "LICENSE",
            content: "licence\n",
            mode: 0o644,
        },
        FIXTURE_NOTICE,
        Member {
            path: "bin/agentsandbox",
            content: "binary\n",
            mode: 0o755,
        },
        Member {
            path: "bin/ai-guard-provider",
            content: "binary\n",
            mode: 0o755,
        },
    ];
    if let Some(content) = notices {
        members.push(Member {
            path: "THIRD-PARTY-NOTICES",
            content,
            mode: 0o644,
        });
    }
    members
}

fn metadata(with_sbom: bool) -> Vec<Member<'static>> {
    let mut members = vec![
        Member {
            path: "BUILD-INFO",
            content: "tag\n",
            mode: 0o644,
        },
        Member {
            path: "LICENSE",
            content: "licence\n",
            mode: 0o644,
        },
        FIXTURE_NOTICE,
        Member {
            path: "manifest/release-manifest.json",
            content: "{}\n",
            mode: 0o644,
        },
        Member {
            path: "manifest/SHA256SUMS",
            content: "sums\n",
            mode: 0o644,
        },
    ];
    if with_sbom {
        members.push(Member {
            path: "manifest/sbom.cdx.json",
            content: "{}\n",
            mode: 0o644,
        });
    }
    members
}

#[test]
fn native_archive_needs_a_nonempty_third_party_notices_member() {
    let dir = tempfile::tempdir().unwrap();
    let root = format!("ai-guard-{TAG}-x86_64-unknown-linux-gnu");
    let target = "x86_64-unknown-linux-gnu".to_string();

    let green = archive(&dir.path().join("green"), &root, &native(Some("notices\n")));
    let (ok, output) = check(&green, &root, &target);
    assert!(ok, "green native archive refused: {output}");
    for (target, label) in [
        ("aarch64-unknown-linux-gnu", "Linux ARM64"),
        ("aarch64-apple-darwin", "Apple silicon"),
        ("x86_64-apple-darwin", "Intel macOS"),
    ] {
        let target_root = format!("ai-guard-{TAG}-{target}");
        let pkg = archive(
            &dir.path().join(target),
            &target_root,
            &native(Some("notices\n")),
        );
        let (ok, output) = check(&pkg, &target_root, target);
        assert!(ok, "green {label} native archive refused: {output}");
    }

    let missing = archive(&dir.path().join("missing"), &root, &native(None));
    let (ok, output) = check(&missing, &root, &target);
    assert!(
        !ok && output.contains("THIRD-PARTY-NOTICES"),
        "missing notices accepted: {output}"
    );

    let empty = archive(&dir.path().join("empty"), &root, &native(Some("")));
    let (ok, output) = check(&empty, &root, &target);
    assert!(
        !ok && output.contains("THIRD-PARTY-NOTICES"),
        "empty notices accepted: {output}"
    );
}

#[test]
fn native_archive_refuses_bin_members_outside_the_verified_list() {
    let dir = tempfile::tempdir().unwrap();
    let target = "x86_64-unknown-linux-gnu";
    let root = format!("ai-guard-{TAG}-{target}");
    let mut members = native(Some("notices\n"));
    members.push(Member {
        path: "bin/ai-guard-demo-pki",
        content: "unlisted companion\n",
        mode: 0o755,
    });

    let extra = archive(dir.path(), &root, &members);
    let (ok, output) = check(&extra, &root, target);
    assert!(
        !ok && output.contains("Unexpected native bin member bin/ai-guard-demo-pki"),
        "unexpected companion accepted: {output}"
    );
}

#[test]
fn metadata_archive_needs_manifest_sbom_and_sums() {
    let dir = tempfile::tempdir().unwrap();
    let root = format!("ai-guard-{TAG}-release-metadata");

    let green = archive(&dir.path().join("green"), &root, &metadata(true));
    let (ok, output) = check(&green, &root, "release-metadata");
    assert!(ok, "green metadata archive refused: {output}");

    let red = archive(&dir.path().join("red"), &root, &metadata(false));
    let (ok, output) = check(&red, &root, "release-metadata");
    assert!(
        !ok && output.contains("manifest/sbom.cdx.json"),
        "missing SBOM accepted: {output}"
    );
}

fn frontend(with_vite: bool) -> Vec<Member<'static>> {
    let mut members = vec![
        Member {
            path: "BUILD-INFO",
            content: "tag\n",
            mode: 0o644,
        },
        Member {
            path: "LICENSE",
            content: "licence\n",
            mode: 0o644,
        },
        FIXTURE_NOTICE,
        Member {
            path: "index.html",
            content: "<html>\n",
            mode: 0o644,
        },
        Member {
            path: "assets/app.js",
            content: "js\n",
            mode: 0o644,
        },
    ];
    if with_vite {
        members.push(Member {
            path: "licenses/vite-LICENSE.md",
            content: "vite\n",
            mode: 0o644,
        });
    }
    members.push(Member {
        path: "licenses/FRONTEND-THIRD-PARTY-NOTICES.txt",
        content: "ai-guard frontend bundled runtime third-party notices\n",
        mode: 0o644,
    });
    members
}

#[test]
fn frontend_archive_keeps_its_vite_and_runtime_notices_requirements() {
    let dir = tempfile::tempdir().unwrap();
    let root = format!("ai-guard-{TAG}-frontend");
    let green = archive(&dir.path().join("green"), &root, &frontend(true));
    assert!(check(&green, &root, "frontend").0);
    let red = archive(&dir.path().join("red"), &root, &frontend(false));
    let (ok, output) = check(&red, &root, "frontend");
    assert!(
        !ok && output.contains("vite-LICENSE.md"),
        "missing Vite licence accepted: {output}"
    );
    let mut without_notices = frontend(true);
    without_notices.retain(|m| m.path != "licenses/FRONTEND-THIRD-PARTY-NOTICES.txt");
    let red_notices = archive(&dir.path().join("red-notices"), &root, &without_notices);
    let (ok, output) = check(&red_notices, &root, "frontend");
    assert!(
        !ok && output.contains("FRONTEND-THIRD-PARTY-NOTICES.txt"),
        "missing frontend third-party notices accepted: {output}"
    );
}

#[test]
fn non_native_release_metadata_refuses_unlisted_documents() {
    let dir = tempfile::tempdir().unwrap();
    let root = format!("ai-guard-{TAG}-release-metadata");
    for path in ["README.txt", "manifest/README.txt"] {
        let mut members = metadata(true);
        members.push(Member {
            path,
            content: "release notes fixture\n",
            mode: 0o644,
        });
        let file = archive(dir.path(), &root, &members);
        let (ok, output) = check(&file, &root, "release-metadata");
        assert!(!ok && output.contains(path), "unexpected {path}: {output}");
    }
}

#[test]
fn non_native_release_frontend_accepts_shipped_icons_and_assets_and_refuses_extra_documents() {
    let dir = tempfile::tempdir().unwrap();
    let root = format!("ai-guard-{TAG}-frontend");
    let mut members = frontend(true);
    members.retain(|member| member.path != "assets/app.js");
    for path in [
        "favicon.svg",
        "favicon.ico",
        "apple-touch-icon.png",
        "assets/index-BH-7UWYv.js",
        "assets/index-BvklI-JP.css",
        "assets/vendor-D4A9_y8-.js",
    ] {
        members.push(Member {
            path,
            content: "public fixture\n",
            mode: 0o644,
        });
    }
    let issued = archive(dir.path(), &root, &members);
    let (ok, output) = check(&issued, &root, "frontend");
    assert!(ok, "shipped frontend layout refused: {output}");
    for path in [
        "README.txt",
        "assets/README.txt",
        "assets/fiche.css",
        "licenses/README.txt",
    ] {
        members.push(Member {
            path,
            content: "public fixture\n",
            mode: 0o644,
        });
        let file = archive(dir.path(), &root, &members);
        let (ok, output) = check(&file, &root, "frontend");
        assert!(!ok && output.contains(path), "unexpected {path}: {output}");
        members.pop();
    }
    members.retain(|member| !member.path.ends_with(".js"));
    let file = archive(dir.path(), &root, &members);
    let (ok, output) = check(&file, &root, "frontend");
    assert!(!ok && output.contains("JavaScript asset"), "{output}");
}

#[test]
fn non_native_release_refuses_each_execute_bit_on_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    for (target, mut members, path, execute_bit) in [
        ("release-metadata", metadata(true), "NOTICE", 0o100),
        (
            "release-metadata",
            metadata(true),
            "manifest/SHA256SUMS",
            0o010,
        ),
        ("release-metadata", metadata(true), "BUILD-INFO", 0o001),
        (
            "frontend",
            frontend(true),
            "licenses/vite-LICENSE.md",
            0o100,
        ),
        ("frontend", frontend(true), "assets/app.js", 0o010),
        ("frontend", frontend(true), "NOTICE", 0o001),
    ] {
        let member = members
            .iter_mut()
            .find(|member| member.path == path)
            .unwrap();
        member.mode |= execute_bit;
        let root = format!("ai-guard-{TAG}-{target}");
        let file = archive(dir.path(), &root, &members);
        let (ok, output) = check(&file, &root, target);
        assert!(
            !ok && output.contains(path) && output.contains("executable"),
            "{target} {path} (execute bit {execute_bit:o}): {output}"
        );
    }
}

#[test]
fn every_release_archive_requires_a_nonempty_project_notice() {
    let dir = tempfile::tempdir().unwrap();
    for (target, mut members) in [
        ("x86_64-unknown-linux-gnu", native(Some("notices\n"))),
        ("aarch64-unknown-linux-gnu", native(Some("notices\n"))),
        ("aarch64-apple-darwin", native(Some("notices\n"))),
        ("x86_64-apple-darwin", native(Some("notices\n"))),
        ("frontend", frontend(true)),
        ("release-metadata", metadata(true)),
    ] {
        let root = format!("ai-guard-{TAG}-{target}");
        let fixtures = dir.path().join(target);
        let green = archive(&fixtures.join("green"), &root, &members);
        let (ok, output) = check(&green, &root, target);
        assert!(ok, "{target} with project NOTICE refused: {output}");

        members.retain(|member| member.path != "NOTICE");
        let missing = archive(&fixtures.join("missing"), &root, &members);
        let (ok, output) = check(&missing, &root, target);
        assert!(
            !ok && output.contains("expected one nonempty regular member: NOTICE"),
            "{target} without project NOTICE: {output}"
        );

        members.push(Member {
            content: "",
            ..FIXTURE_NOTICE
        });
        let empty = archive(&fixtures.join("empty"), &root, &members);
        let (ok, output) = check(&empty, &root, target);
        assert!(
            !ok && output.contains("expected one nonempty regular member: NOTICE"),
            "{target} with empty project NOTICE: {output}"
        );
    }
}

#[test]
fn release_archive_requires_one_directory_root_and_unique_ordinary_members() {
    use flate2::{Compression, write::GzEncoder};
    use tar::{Builder, EntryType, Header};

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("release.tar.gz");
    let directory = EntryType::Directory;
    let regular = EntryType::Regular;
    let contents = [
        ("release/BUILD-INFO", regular),
        ("release/LICENSE", regular),
        ("release/manifest/release-manifest.json", regular),
        ("release/manifest/sbom.cdx.json", regular),
        ("release/manifest/SHA256SUMS", regular),
        ("release/NOTICE", regular),
    ];
    let root = ("release/", directory);
    let parent = ("release/manifest/", directory);
    let check_tree = |prefix: &[(&str, EntryType)]| {
        let writer = GzEncoder::new(fs::File::create(&file).unwrap(), Compression::fast());
        let mut archive = Builder::new(writer);
        for &(path, kind) in prefix.iter().chain(&contents) {
            let bytes: &[u8] = if path == "release/NOTICE" {
                FIXTURE_NOTICE.content.as_bytes()
            } else if kind.is_file() {
                b"x"
            } else {
                b""
            };
            let mut header = Header::new_ustar();
            header.set_entry_type(kind);
            header.set_size(bytes.len() as u64);
            header.set_mode(if kind.is_dir() { 0o755 } else { 0o644 });
            archive.append_data(&mut header, path, bytes).unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap();
        check(&file, "release", "release-metadata")
    };
    let (ok, output) = check_tree(&[root, parent]);
    assert!(ok, "{output}");
    for (prefix, reason) in [
        (vec![parent], "missing root directory"),
        (
            vec![("release", regular), parent],
            "root must be a directory",
        ),
        (vec![root, root, parent], "duplicate root directory"),
        (vec![root, parent, contents[5]], "duplicate member"),
        (
            vec![root, parent, ("release/other", EntryType::Fifo)],
            "unsupported member type",
        ),
        (
            vec![root, ("release/manifest", regular)],
            "parent is not a declared directory",
        ),
        (vec![root], "parent is not a declared directory"),
    ] {
        let (ok, output) = check_tree(&prefix);
        assert!(
            !ok && output.contains(reason),
            "expected {reason}: {output}"
        );
    }
}

/// The lines of one job of a workflow (two-space `jobs:` children, as these workflows are written).
fn job(text: &str, name: &str) -> Vec<String> {
    let header = format!("  {name}:");
    let mut lines = text.lines().skip_while(|line| *line != header);
    let mut body = vec![
        lines
            .next()
            .unwrap_or_else(|| panic!("job {name}"))
            .to_owned(),
    ];
    for line in lines {
        let top_level =
            line.starts_with("  ") && !line.starts_with("   ") && !line.starts_with("  #");
        if top_level || (!line.starts_with(' ') && !line.is_empty()) {
            break;
        }
        body.push(line.to_owned());
    }
    body
}

/// `needs:` of a job as a set, read only from the job's own four-space key (not from comments or steps).
fn needs(job: &[String]) -> std::collections::BTreeSet<String> {
    let line = job
        .iter()
        .find(|line| line.starts_with("    needs:"))
        .expect("job has needs");
    line.trim_start_matches("    needs:")
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect()
}

/// The shell text of every `run:` step of a job, without shell comment lines.
fn run_blocks(job: &[String]) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut index = 0;
    while index < job.len() {
        let line = &job[index];
        let trimmed = line.trim_start();
        let key = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if let Some(rest) = key.strip_prefix("run:") {
            let indent = line.len() - trimmed.len();
            let mut block = vec![rest.trim().to_owned()];
            index += 1;
            while index < job.len() {
                let next = &job[index];
                let next_indent = next.len() - next.trim_start().len();
                if !next.trim().is_empty() && next_indent <= indent + 1 {
                    break;
                }
                if !next.trim_start().starts_with('#') {
                    block.push(next.trim().to_owned());
                }
                index += 1;
            }
            blocks.push(block.join("\n"));
        } else {
            index += 1;
        }
    }
    blocks
}

fn names(items: &[&str]) -> std::collections::BTreeSet<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn no_tag_can_exist_before_the_metadata_job_succeeds() {
    let release = workflow("release.yaml");
    assert_eq!(needs(&job(&release, "tag")), names(&["verify", "metadata"]));
    assert_eq!(needs(&job(&release, "build")), names(&["verify", "tag"]));
    assert_eq!(
        needs(&job(&release, "draft")),
        names(&["verify", "tag", "metadata", "build", "archive_checks"])
    );
    let checks = job(&release, "archive_checks");
    assert_eq!(needs(&checks), names(&["verify", "metadata", "build"]));
    assert!(checks.iter().any(|line| line.trim() == "contents: read"));
    assert!(
        run_blocks(&checks)
            .join("\n")
            .contains("release verify-archive")
    );
    let metadata = run_blocks(&job(&release, "metadata")).join("\n");
    assert!(metadata.contains("release manifest") && metadata.contains("release verify"));
    assert!(metadata.contains("--source-only"));
}

#[test]
fn release_checks_and_packages_notices_without_missing_text_exceptions() {
    let release = workflow("release.yaml");
    let metadata = run_blocks(&job(&release, "metadata")).join("\n");
    assert!(metadata.contains(
        "--example third_party_notices -- check --for-release --project-notice \"$RUNNER_TEMP/private/project-NOTICE\" --allowed"
    ));
    assert!(metadata.contains(
        "git show --no-textconv \"$RELEASE_SHA:NOTICE\" > \"$RUNNER_TEMP/private/project-NOTICE\""
    ));
    assert!(
        metadata.contains(
            "install -m 0644 \"$RUNNER_TEMP/private/project-NOTICE\" \"$package/NOTICE\""
        )
    );
    let build = run_blocks(&job(&release, "build")).join("\n");
    assert!(build.contains("--example third_party_notices -- notices --for-release --allowed"));

    let transfer = workflow("g12-transfer.yaml");
    let transfer_metadata = run_blocks(&job(&transfer, "metadata")).join("\n");
    assert!(transfer_metadata.contains("install -m 0644 LICENSE NOTICE"));
    for (workflow, selected_commit, final_job) in [
        (&release, "$GITHUB_SHA", "draft"),
        (&transfer, "$SOURCE_SHA", "transfer"),
    ] {
        let verify = job(workflow, "verify");
        let final_job = job(workflow, final_job);
        let build = run_blocks(&job(workflow, "build")).join("\n");
        let final_checks = run_blocks(&final_job).join("\n");
        assert!(verify.iter().any(|line| {
            line.trim() == "notice_sha256: ${{ steps.gate.outputs.notice_sha256 }}"
        }));
        assert!(run_blocks(&verify).join("\n").contains(&format!(
            "git show --no-textconv \"{selected_commit}:NOTICE\" | shasum -a 256"
        )));
        assert!(final_job.iter().any(|line| {
            line.trim() == "NOTICE_SHA256: ${{ needs.verify.outputs.notice_sha256 }}"
        }));
        assert!(build.contains("install -m 0644 LICENSE NOTICE"));
        assert!(build.contains("install -m 0644 ../LICENSE ../NOTICE"));
        assert!(final_checks.contains("\"$name/NOTICE\" | shasum -a 256"));
        assert!(final_checks.contains("!= \"$NOTICE_SHA256\""));
    }
}

#[test]
fn draft_publishes_and_digest_checks_the_metadata_assets() {
    let release = workflow("release.yaml");
    let draft = run_blocks(&job(&release, "draft")).join("\n");
    for needle in [
        "ai-guard-$RELEASE_TAG-release-metadata.tar.gz",
        "ai-guard-$RELEASE_TAG-sbom.cdx.json",
        "files=(\"${archives[@]}\" \"$sbom\" SHA256SUMS)",
        "shasum -a 256 \"${archives[@]}\" \"$sbom\" > SHA256SUMS",
        "run=%s\\nrepository=%s",
        "!= \"$VERIFIED_ASSETS_SHA256\"",
        ".metadata.component.version == $version",
    ] {
        assert!(
            draft.contains(needle),
            "the draft job's run steps lost: {needle}"
        );
    }
    let build = run_blocks(&job(&release, "build")).join("\n");
    assert!(build.contains("run=%s\\nrepository=%s") && build.contains("THIRD-PARTY-NOTICES"));
    assert!(build.contains("COPYFILE_DISABLE=1 tar -C"));
}

#[test]
fn ci_runs_the_licence_guard_and_its_unit_tests_in_the_rust_job() {
    let ci = workflow("ci.yaml");
    let rust = run_blocks(&job(&ci, "rust-check")).join("\n");
    assert!(rust.contains(
        "--example third_party_notices -- check --allowed .github/third-party-license-expressions.txt"
    ));
    assert!(rust.contains("--example third_party_notices"));
    let list = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/third-party-license-expressions.txt"),
    )
    .expect("reviewed licence list is committed");
    assert!(list.lines().any(|line| line.trim() == "MIT OR Apache-2.0"));
}

fn bin_stems() -> Vec<String> {
    let mut stems: Vec<String> =
        fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin"))
            .unwrap()
            .filter_map(|entry| {
                let path = entry.unwrap().path();
                (path.extension().is_some_and(|ext| ext == "rs"))
                    .then(|| path.file_stem().unwrap().to_string_lossy().into_owned())
            })
            .collect();
    stems.sort();
    stems
}

#[test]
fn native_binary_list_comes_from_cargo_and_is_not_hard_coded() {
    let release = workflow("release.yaml");
    let verify = run_blocks(&job(&release, "verify")).join("\n");
    assert!(
        verify.contains("select(.kind | index(\"bin\"))") && verify.contains(". - ($excluded"),
        "the list must come from cargo metadata minus the declared exclusions"
    );
    // No binary named anywhere in the workflow, except the single exclusion declaration and the
    // mandatory `bin/agentsandbox`.
    let outside: String = release
        .lines()
        .filter(|line| !line.contains("EXCLUDED_BINARIES:"))
        .collect::<Vec<_>>()
        .join("\n");
    for stem in bin_stems() {
        assert!(
            !outside.contains(&stem),
            "{stem} is named in release.yaml outside EXCLUDED_BINARIES"
        );
    }
    let mut at = 0;
    while let Some(found) = outside[at..].find("bin/") {
        let name: String = outside[at + found + 4..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        assert!(
            name.is_empty() || name == "agentsandbox",
            "release.yaml names a literal bin/{name}"
        );
        at += found + 4;
    }
}

#[test]
fn the_demo_ca_generator_is_excluded_from_the_archives_and_the_exclusion_is_not_stale() {
    let release = workflow("release.yaml");
    let line = release
        .lines()
        .find(|line| line.trim_start().starts_with("EXCLUDED_BINARIES:"))
        .expect("the exclusion is declared once, in the verify job");
    let excluded: Vec<&str> = line
        .trim_start()
        .trim_start_matches("EXCLUDED_BINARIES:")
        .split_whitespace()
        .collect();
    assert_eq!(excluded, ["ai-guard-demo-pki"]);
    let stems = bin_stems();
    for name in excluded {
        assert!(
            stems.iter().any(|stem| stem == name),
            "{name} no longer exists: drop the exclusion"
        );
    }
    assert!(
        job(&release, "verify")
            .iter()
            .any(|l| l.contains("EXCLUDED_BINARIES"))
    );
}

#[test]
fn qualification_validates_the_release_tag_and_uploads_only_an_allow_list() {
    let qualification = workflow("linux-qualification.yaml");
    let runs = run_blocks(&job(&qualification, "qualify")).join("\n");
    // The tag is validated and compared with the dispatched commit before it is used.
    let validate = runs
        .find("release_tag must look like")
        .expect("tag validation");
    let download = runs.find("gh release download").expect("download");
    assert!(validate < download);
    assert!(runs.contains("release_tag_commit"));
    // Upload: only the assembled directory, never the fixture tree.
    assert!(qualification.contains("qa-evidence/${{ matrix.engine }}/upload/"));
    assert!(!qualification.contains("qa-evidence/${{ matrix.engine }}/\n"));
    assert!(runs.contains("looks like it holds a credential"));
    assert!(runs.contains("sysctl_fallback_used"));
    // The job that runs sudo and the tests never receives a write token.
    assert!(!qualification.contains("contents: write"));
}

#[test]
fn manual_release_notes_limit_counts_utf8_bytes() {
    let steps = run_blocks(&job(&workflow("release.yaml"), "verify"));
    let selection = steps
        .iter()
        .find(|step| step.contains("INPUT_RELEASE_NOTES"))
        .and_then(|step| step.strip_prefix("|\n"))
        .expect("manual release selection script");
    let scratch = tempfile::tempdir().unwrap();
    let at_limit = "é".repeat(4096);
    for (ending, expected_code) in [("", 0), (".", 1), ("é", 1)] {
        let notes = format!("{at_limit}{ending}");
        let receipt = scratch.path().join(format!("output-{}", notes.len()));
        let result = Command::new("/bin/bash")
            .arg("-c")
            .arg(selection)
            .env_clear()
            .envs([
                ("PATH", "/usr/bin:/bin"),
                ("LC_ALL", "C.UTF-8"),
                ("GITHUB_REF", "refs/heads/main"),
                ("INPUT_VERSION", "26.12.20.0"),
                ("INPUT_TAG", ""),
                ("INPUT_RELEASE_NAME", ""),
                ("INPUT_PRERELEASE", "auto"),
                ("INPUT_DRAFT", "true"),
                ("INPUT_PLATFORMS", "core"),
            ])
            .env("TMPDIR", scratch.path())
            .env("GITHUB_OUTPUT", &receipt)
            .env("INPUT_RELEASE_NOTES", &notes)
            .output()
            .expect("run manual selection without Git or GitHub");
        assert_eq!(
            result.status.code(),
            Some(expected_code),
            "release notes of {} UTF-8 bytes",
            notes.len()
        );
        if expected_code == 0 {
            assert!(
                fs::read_to_string(receipt)
                    .unwrap()
                    .lines()
                    .any(|line| line == "tag=v26.12.20.0")
            );
        } else {
            assert!(String::from_utf8_lossy(&result.stdout).contains("exceeds 8192 bytes"));
            assert!(!receipt.exists());
        }
    }
}

#[test]
fn manual_release_workflow_supports_tag_dispatch_inputs_and_multi_platform_builds() {
    let release = workflow("release.yaml");
    for input in [
        "tag:",
        "version:",
        "release_name:",
        "prerelease:",
        "draft:",
        "release_notes:",
        "platforms:",
    ] {
        assert!(
            release.contains(input),
            "release.yaml missing workflow_dispatch input {input}"
        );
    }

    let verify = run_blocks(&job(&release, "verify")).join("\n");
    assert!(
        verify.contains("refs/tags/*") && verify.contains("refs/heads/main"),
        "verify must allow manual dispatch on an existing release tag or on main"
    );
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
    ] {
        assert!(
            verify.contains(target),
            "verify build matrix must cover {target}"
        );
    }

    let tag_job = run_blocks(&job(&release, "tag")).join("\n");
    assert!(
        tag_job.contains("TAG_MODE") && tag_job.contains("existing"),
        "tag job must verify existing dispatched tags against the commit SHA"
    );

    let draft_job = run_blocks(&job(&release, "draft")).join("\n");
    assert!(
        draft_job.contains("--prerelease") && draft_job.contains("--title \"$RELEASE_TITLE\""),
        "draft job must wire prerelease and title inputs"
    );
    let final_check = draft_job
        .find("final=$(find_release)")
        .expect("final draft check");
    let publish = draft_job
        .find("-F draft=false")
        .expect("post-verification publish option");
    assert!(
        final_check < publish,
        "draft release must only be published after final asset and digest verification"
    );
}

#[test]
fn publish_oci_control_workflow_enforces_supply_chain_attestations_oat_and_scout_gates() {
    let wf = workflow("publish-oci-control.yaml");

    // Automatic `main` build trigger + manual dispatch preserved; release tags `v*` and
    // `release: published` are owned exclusively by `release.yaml` (single-writer promotion
    // without rebuild, eliminating the `v26.12.21.0` OCI re-tag race condition).
    for needle in [
        "workflow_dispatch:",
        "branches:\n      - main",
        "- images/control.Dockerfile",
        "- .dockerignore",
        "- Cargo.toml",
        "- Cargo.lock",
        "- src/**",
        "- front/**",
        "- policies/**",
        "- .github/workflows/publish-oci-control.yaml",
    ] {
        assert!(
            wf.contains(needle),
            "publish-oci-control.yaml missing trigger clause: {needle}"
        );
    }
    for forbidden_trigger in [
        "tags:\n      - \"v*\"",
        "tags:\n      - 'v*'",
        "release:\n    types:\n      - published",
    ] {
        assert!(
            !wf.contains(forbidden_trigger),
            "publish-oci-control.yaml must not race release.yaml on {forbidden_trigger}"
        );
    }

    // Every GitHub Action reference must be pinned to a full 40-hex commit SHA.
    let uses_lines: Vec<&str> = wf
        .lines()
        .filter_map(|line| line.trim().strip_prefix("uses: "))
        .collect();
    assert!(
        uses_lines.len() >= 6,
        "expected pinned Buildx/login/checkout/upload actions, got {}",
        uses_lines.len()
    );
    for action in &uses_lines {
        let spec = action.split_whitespace().next().unwrap_or("");
        if spec.starts_with("./.github/workflows/") && spec.ends_with(".yaml") {
            continue;
        }
        let (_, sha) = spec
            .split_once('@')
            .unwrap_or_else(|| panic!("action not SHA-pinned: {action}"));
        assert!(
            sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "action not pinned to 40-hex commit SHA: {action}"
        );
    }
    for required_action in [
        "docker/setup-buildx-action@",
        "docker/login-action@",
        "docker/build-push-action@",
        "actions/upload-artifact@",
    ] {
        assert!(
            uses_lines
                .iter()
                .any(|line| line.starts_with(required_action)),
            "publish-oci-control.yaml missing {required_action}"
        );
    }

    // Buildx GHA cache + SLSA provenance max + SPDX SBOM + linux/amd64.
    for needle in [
        "platforms: linux/amd64",
        "provenance: mode=max",
        "sbom: true",
        "cache-from: ${{ runner.environment == 'github-hosted' && 'type=gha,scope=ai-guard-control' || '' }}",
        "cache-to: ${{ runner.environment == 'github-hosted' && 'type=gha,mode=max,scope=ai-guard-control' || '' }}",
        "provenance_predicate=%s",
        "provenance_build_type=%s",
        "sbom_predicate=%s",
        "sbom_spdx_version=%s",
        "sbom_spdx_packages=%s",
        "scout_gate=%s",
        "https://spdx.dev/Document",
        "https://slsa.dev/provenance/",
        "docker scout cves",
        "--only-severity critical,high",
        "--only-fixed",
        "--exit-code",
        "\"${PINNED_REF}\"",
    ] {
        assert!(
            wf.contains(needle),
            "publish-oci-control.yaml missing supply-chain/Scout setting: {needle}"
        );
    }

    // Docker Hub OAT scoping invariant: docker.io login must happen strictly AFTER
    // BuildKit finishes pulling docker.io/library/* base images and pushing to GHCR.
    let ghcr_push = wf
        .find("Push attested linux/amd64 control image to GHCR")
        .expect("GHCR attested push step");
    let dh_login = wf
        .find("Log in to Docker Hub (conditional, after Buildx base-image pulls)")
        .expect("Docker Hub conditional login step");
    let dh_replicate = wf
        .find("Replicate attested OCI index to Docker Hub & run post-push Docker Scout gate")
        .expect("Docker Hub replicate & post-push Scout step");
    assert!(
        ghcr_push < dh_login && dh_login < dh_replicate,
        "Docker Hub login must execute after GHCR Buildx push and before Docker Hub replication"
    );

    // Anti-TOCTOU parity and anonymous public verification checks.
    let runs = run_blocks(&job(&wf, "publish-control-amd64")).join("\n");
    assert!(
        runs.contains("pushed_config_digest\" != \"$scanned_image_id\""),
        "missing anti-TOCTOU config digest parity check"
    );
    assert!(
        runs.contains("DOCKER_CONFIG=\"$anon_cfg\" docker buildx imagetools inspect --raw \"${DOCKERHUB_REPO}@${ATTESTATION_DIGEST}\""),
        "missing anonymous Docker Hub attestation-manifest verification"
    );
}

#[test]
fn publish_oci_control_isolates_docker_scout_cache_and_docker_config_per_run() {
    let wf = workflow("publish-oci-control.yaml");
    let job_lines = job(&wf, "publish-control-amd64");
    let runs = run_blocks(&job_lines);

    // CI NAS multi-runner invariant (#5): every step invoking `docker scout cves`
    // must isolate TMPDIR and DOCKER_SCOUT_CACHE_DIR under $RUNNER_TEMP so shared
    // `/tmp/docker-scout` directories owned by another runner UID never cause EACCES.
    let scout_steps: Vec<&String> = runs
        .iter()
        .filter(|step| step.contains("docker scout cves"))
        .collect();
    assert!(
        scout_steps.len() >= 2,
        "expected pre-publish and post-push Docker Scout steps, got {}",
        scout_steps.len()
    );
    for step in scout_steps {
        assert!(
            step.contains("TMPDIR=\"$RUNNER_TEMP/docker-scout-tmp\""),
            "Docker Scout step must isolate TMPDIR under $RUNNER_TEMP:\n{step}"
        );
        assert!(
            step.contains("DOCKER_SCOUT_CACHE_DIR=\"$RUNNER_TEMP/docker-scout-cache\""),
            "Docker Scout step must isolate DOCKER_SCOUT_CACHE_DIR under $RUNNER_TEMP:\n{step}"
        );
    }

    // CI NAS multi-runner invariant (#8) & ASTRA-118/119: allocate private DOCKER_CONFIG
    // per run under $RUNNER_TEMP before Buildx/login consumers, and remove attempt-scoped
    // LOCAL_SCAN_IMAGE with if: always().
    let isolate_pos = wf
        .find("printf 'DOCKER_CONFIG=%s\\n' \"$docker_config\" >>\"$GITHUB_ENV\"")
        .expect("per-run DOCKER_CONFIG isolation via GITHUB_ENV");
    let login_pos = wf
        .find("uses: docker/login-action@")
        .expect("docker/login-action step");
    assert!(
        isolate_pos < login_pos,
        "DOCKER_CONFIG isolation must run before docker/login-action"
    );
    assert!(
        wf.contains("docker image rm -- \"${LOCAL_SCAN_IMAGE}\""),
        "publish-control-amd64 must clean up attempt-scoped local scan image with if: always()"
    );

    // CLD-066 / M276: privileged OCI publish must run on the isolated `CI_RELEASE_RUNS_ON`
    // pool (anti-fork guard, fallback `ubuntu-24.04`), never on the shared `CI_RUNS_ON` pool
    // or hardcoded `self-hosted`.
    let expected_release_runs_on = "runs-on: ${{ vars.CI_RELEASE_RUNS_ON && !github.event.pull_request.head.repo.fork && fromJSON(vars.CI_RELEASE_RUNS_ON) || 'ubuntu-24.04' }}";
    assert!(
        job_lines
            .iter()
            .any(|line| line.trim() == expected_release_runs_on),
        "publish-control-amd64 must route via isolated CI_RELEASE_RUNS_ON (anti-fork) with ubuntu-24.04 fallback"
    );
    assert!(
        !job_lines.iter().any(|line| line.contains("CI_RUNS_ON")),
        "publish-control-amd64 must never reference the shared CI_RUNS_ON pool (CLD-066)"
    );
}

#[test]
fn publish_oci_control_meta_step_validates_tags_triggers_and_oat_credentials() {
    let wf = workflow("publish-oci-control.yaml");
    let steps = run_blocks(&job(&wf, "publish-control-amd64"));
    let meta = steps
        .iter()
        .find(|step| step.contains("DOCKERHUB_TOKEN is a Docker OAT"))
        .and_then(|step| step.strip_prefix("|\n"))
        .expect("publish-oci-control meta step script");

    let scratch = tempfile::tempdir().unwrap();
    let bin_dir = scratch.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let uname_shim = bin_dir.join("uname");
    fs::write(
        &uname_shim,
        "#!/bin/sh\nif [ \"$1\" = \"-s\" ]; then echo Linux; elif [ \"$1\" = \"-m\" ]; then echo x86_64; else echo Linux; fi\n",
    )
    .unwrap();
    fs::set_permissions(&uname_shim, fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
    let sha = "34eb0a2eea37f18411e2b02a1f98dd850ad708f5";

    struct Case<'a> {
        name: &'a str,
        envs: &'a [(&'a str, &'a str)],
        expected_rc: i32,
        expected_outputs: &'a [&'a str],
    }

    let cases = [
        Case {
            name: "dispatch_default_sha_no_dockerhub",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("GITHUB_REF_TYPE", "branch"),
                ("GITHUB_REF_NAME", "main"),
            ],
            expected_rc: 0,
            expected_outputs: &[
                "image_tag=sha-34eb0a2eea37",
                "dockerhub_enabled=false",
                "dockerhub_repo=docker.io/dolicorp/ai-guard-control",
            ],
        },
        Case {
            name: "dispatch_rejects_latest_prefix",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("TAG_PREFIX", "latest"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "dispatch_rejects_uppercase_latest_prefix",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("TAG_PREFIX", "LATEST"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "dispatch_rejects_path_traversal_prefix",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("TAG_PREFIX", "../bad"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "push_main_branch_produces_sha_tag",
            envs: &[
                ("GITHUB_EVENT_NAME", "push"),
                ("GITHUB_REF_TYPE", "branch"),
                ("GITHUB_REF_NAME", "main"),
            ],
            expected_rc: 0,
            expected_outputs: &["image_tag=sha-34eb0a2eea37"],
        },
        Case {
            name: "push_v_tag_produces_immutable_tag",
            envs: &[
                ("GITHUB_EVENT_NAME", "push"),
                ("GITHUB_REF_TYPE", "tag"),
                ("GITHUB_REF_NAME", "v0.1.0"),
            ],
            expected_rc: 0,
            expected_outputs: &[
                "image_tag=v0.1.0",
                "dockerhub_ref=docker.io/dolicorp/ai-guard-control:v0.1.0",
            ],
        },
        Case {
            name: "push_tag_rejects_latest",
            envs: &[
                ("GITHUB_EVENT_NAME", "push"),
                ("GITHUB_REF_TYPE", "tag"),
                ("GITHUB_REF_NAME", "latest"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "push_tag_rejects_malformed_v_dot",
            envs: &[
                ("GITHUB_EVENT_NAME", "push"),
                ("GITHUB_REF_TYPE", "tag"),
                ("GITHUB_REF_NAME", "v.bad"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "release_published_v_tag",
            envs: &[
                ("GITHUB_EVENT_NAME", "release"),
                ("RELEASE_TAG", "v0.2.0-rc.1"),
            ],
            expected_rc: 0,
            expected_outputs: &["image_tag=v0.2.0-rc.1"],
        },
        Case {
            name: "release_published_rejects_latest",
            envs: &[("GITHUB_EVENT_NAME", "release"), ("RELEASE_TAG", "latest")],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "oat_valid_matching_dolicorp_username",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("DOCKERHUB_USERNAME", "dolicorp"),
                ("DOCKERHUB_TOKEN", "dckr_oat_synthetic_test_only"),
            ],
            expected_rc: 0,
            expected_outputs: &["dockerhub_enabled=true"],
        },
        Case {
            name: "oat_rejects_mismatched_username",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("DOCKERHUB_USERNAME", "wronguser"),
                ("DOCKERHUB_TOKEN", "dckr_oat_synthetic_test_only"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "rejects_half_set_dockerhub_user_only",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("DOCKERHUB_USERNAME", "dolicorp"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "rejects_half_set_dockerhub_token_only",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("DOCKERHUB_TOKEN", "dckr_pat_synthetic_test_only"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "rejects_half_set_scout_user_only",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("DOCKER_SCOUT_HUB_USER", "dolicorp"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
        Case {
            name: "rejects_scout_oat_with_wrong_username",
            envs: &[
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("DOCKER_SCOUT_HUB_USER", "wronguser"),
                ("DOCKER_SCOUT_HUB_PASSWORD", "dckr_oat_synthetic_test_only"),
            ],
            expected_rc: 1,
            expected_outputs: &[],
        },
    ];

    for case in cases {
        let out_file = scratch.path().join(format!("out-{}.txt", case.name));
        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-c")
            .arg(meta)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .env_clear()
            .envs([
                ("PATH", path_env.as_str()),
                ("LC_ALL", "C"),
                ("GITHUB_SHA", sha),
                ("GITHUB_REPOSITORY", "ovpt-production/ai-guard"),
                ("TAG_PREFIX", ""),
                ("RELEASE_TAG", ""),
                ("DOCKERHUB_NAMESPACE", ""),
                ("DOCKERHUB_USERNAME", ""),
                ("DOCKERHUB_TOKEN", ""),
                ("DOCKER_SCOUT_HUB_USER", ""),
                ("DOCKER_SCOUT_HUB_PASSWORD", ""),
            ])
            .env("GITHUB_OUTPUT", &out_file);
        for &(k, v) in case.envs {
            cmd.env(k, v);
        }
        let result = cmd.output().expect("run publish-oci-control meta script");
        assert_eq!(
            result.status.code(),
            Some(case.expected_rc),
            "case {} failed: stderr={}",
            case.name,
            String::from_utf8_lossy(&result.stderr)
        );
        if case.expected_rc == 0 {
            let text = fs::read_to_string(&out_file).unwrap();
            for expected in case.expected_outputs {
                assert!(
                    text.lines().any(|line| line == *expected),
                    "case {} missing output line {expected:?}; got:\n{text}",
                    case.name
                );
            }
        }
    }
}

#[test]
fn publish_oci_control_attestation_predicate_jq_rejects_incomplete_manifests() {
    let wf = workflow("publish-oci-control.yaml");
    let filter = r#"
        (.subject.digest == $d) and
        ([.layers[] | select(.mediaType == "application/vnd.in-toto+json" and .annotations["in-toto.io/predicate-type"] == "https://spdx.dev/Document")] | length >= 1) and
        ([.layers[] | select(.mediaType == "application/vnd.in-toto+json" and ((.annotations["in-toto.io/predicate-type"] // "") | startswith("https://slsa.dev/provenance/")))] | length >= 1)
    "#;
    assert!(
        wf.contains("https://spdx.dev/Document")
            && wf.contains("startswith(\"https://slsa.dev/provenance/\")")
            && wf.contains(".subject.digest == $d"),
        "workflow attestation verification filter drifted from guard"
    );

    let subject = "sha256:f27f3be25c3c72260dbea6df2a1671773f678deed5c9bd43a1b7a64387e95b37";
    let spdx_layer = r#"{"mediaType":"application/vnd.in-toto+json","annotations":{"in-toto.io/predicate-type":"https://spdx.dev/Document"}}"#;
    let slsa_layer = r#"{"mediaType":"application/vnd.in-toto+json","annotations":{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v1"}}"#;

    let cases = [
        (
            "valid_both_predicates_and_subject",
            format!(
                r#"{{"subject":{{"digest":"{subject}"}},"layers":[{spdx_layer},{slsa_layer}]}}"#
            ),
            true,
        ),
        (
            "missing_spdx_sbom",
            format!(r#"{{"subject":{{"digest":"{subject}"}},"layers":[{slsa_layer}]}}"#),
            false,
        ),
        (
            "missing_slsa_provenance",
            format!(r#"{{"subject":{{"digest":"{subject}"}},"layers":[{spdx_layer}]}}"#),
            false,
        ),
        (
            "mismatched_subject_digest",
            format!(
                r#"{{"subject":{{"digest":"sha256:0000"}},"layers":[{spdx_layer},{slsa_layer}]}}"#
            ),
            false,
        ),
        (
            "missing_subject",
            format!(r#"{{"layers":[{spdx_layer},{slsa_layer}]}}"#),
            false,
        ),
    ];

    for (name, payload, should_pass) in cases {
        let mut child = Command::new("jq")
            .args(["-e", "--arg", "d", subject, filter])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn jq");
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.success(),
            should_pass,
            "jq attestation predicate case {name} unexpected result (stderr={})",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn aud_guard_004_010_011_ci_sharding_and_oci_publish_gates_and_dynamic_receipts() {
    // AUD-GUARD-004: CI must support workflow_call, shard ALL tests/*.rs on main/dev/PR,
    // and run frontend wire + live Playwright approvals E2E.
    let ci = workflow("ci.yaml");
    assert!(
        ci.contains("workflow_call:"),
        "ci.yaml must expose workflow_call so publish-oci-control can gate on it"
    );
    assert!(
        ci.contains("rust-integration-tests:")
            && ci.contains("shard: [0, 1, 2, 3]")
            && ci.contains("find tests -maxdepth 1 -name '*.rs'"),
        "ci.yaml must discover and execute 100% of tests/*.rs across shards on main/dev/PR"
    );
    assert!(
        ci.contains("frontend-wire-and-e2e:")
            && ci.contains("node front/tests/run_rust_wire.mjs all")
            && ci.contains("bash front/e2e/run-approvals-ci-e2e.sh"),
        "ci.yaml must run frontend wire parity and live Playwright approvals E2E"
    );

    // AUD-GUARD-010: publish-oci-control.yaml must require green CI, protected refs,
    // environment gate, and fail-closed collision checks (never swallowing non-404 errors).
    let pub_wf = workflow("publish-oci-control.yaml");
    for required in [
        "ci-gate:",
        "uses: ./.github/workflows/ci.yaml",
        "needs: [ci-gate]",
        "github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v')",
        "environment: oci-publish",
        "Protected environment: `oci-publish`",
        "Refuse overwrite of existing immutable GHCR tag",
        "not found|manifest unknown|NAME_UNKNOWN|404",
        "GHCR tag collision check failed closed",
        "Docker Hub tag collision check failed closed",
        "refusing overwrite",
    ] {
        assert!(
            pub_wf.contains(required),
            "publish-oci-control.yaml missing AUD-GUARD-010 guard: {required}"
        );
    }

    // AUD-GUARD-011: publish-oci-control.yaml must inspect structured SLSA Provenance fields
    // (never `tostring | contains`) and SPDX SBOM metadata, with zero hardcoded attestation constants.
    for required in [
        "--format '{{json .Provenance}}'",
        "vcs.revision",
        "SLSA provenance vcs.revision does not match GITHUB_SHA",
        "SLSA provenance missing structured buildType URL",
        "--format '{{json .SBOM}}'",
        "SPDX SBOM missing valid spdxVersion",
        "SPDX SBOM contains zero packages",
        "printf 'provenance_predicate=%s\\n' \"$slsa_predicate_type\"",
        "printf 'provenance_build_type=%s\\n' \"$slsa_build_type\"",
        "printf 'sbom_spdx_version=%s\\n' \"$spdx_version\"",
        "printf 'sbom_spdx_packages=%s\\n' \"$spdx_package_count\"",
    ] {
        assert!(
            pub_wf.contains(required),
            "publish-oci-control.yaml missing AUD-GUARD-011 dynamic attestation check: {required}"
        );
    }
    for forbidden in [
        "printf 'provenance=mode=max\\n'",
        "printf 'attestations=provenance-max,sbom-spdx\\n'",
        "printf 'attestations_verified=true\\n'",
        "tostring | contains($sha)",
        "\"slsa-verified\"",
    ] {
        assert!(
            !pub_wf.contains(forbidden),
            "publish-oci-control.yaml must not contain forbidden constant/tautology: {forbidden}"
        );
    }
}

#[test]
fn cdx_guard_015_017_verify_before_tag_and_slsa_builder_repo_revision_jq_guard() {
    use std::io::Write;

    let pub_wf = workflow("publish-oci-control.yaml");
    // CDX-GUARD-015: untagged candidate pushed by digest first, verified BEFORE tagging GHCR or Docker Hub.
    assert!(
        pub_wf.contains("push=true,push-by-digest=true,name-canonical=true"),
        "publish-oci-control.yaml must push candidate by digest before tagging"
    );
    let verify_pos = pub_wf
        .find("Verify candidate attestations, SLSA provenance & config parity before tagging GHCR")
        .expect("verify_ghcr step");
    let ghcr_tag_pos = pub_wf
        .find(r#"docker buildx imagetools create --tag "${IMAGE_REF}" "${repo_digest}""#)
        .expect("GHCR tag promotion after verification");
    let dh_scout_pos = pub_wf
        .find(r#"docker scout cves"#)
        .expect("Docker Scout gate");
    let dh_tag_pos = pub_wf
        .find(r#"docker buildx imagetools create --tag "${DOCKERHUB_REF}" "${IMAGE_REPO}@${INDEX_DIGEST}""#)
        .expect("Docker Hub tag promotion");
    assert!(
        verify_pos < ghcr_tag_pos && ghcr_tag_pos < dh_tag_pos && dh_scout_pos < dh_tag_pos,
        "verify & scout gates must precede public GHCR and Docker Hub tag creation"
    );

    let sha = "af242a821e10b0c47c80c9b16a05e857d146b961";
    let wrong_sha = "ffffffffffffffffffffffffffffffffffffffff";
    let repo = "ovpt-production/ai-guard";
    let source = "https://github.com/ovpt-production/ai-guard";
    let builder = "https://github.com/ovpt-production/ai-guard/actions/runs/48899230168/attempts/1";
    let slsa_filter = r#"
        (if type == "object" and has("linux/amd64") then .["linux/amd64"] else . end)
        | (if type == "object" and has("SLSA") then .SLSA else . end) as $p
        | ($p.buildType // $p.buildDefinition.buildType // "") as $bt
        | ($p.runDetails.builder.id // $p.builder.id // "") as $bid
        | ($p.buildDefinition.internalParameters.github_repository // null) as $gh_repo
        | ($p.buildDefinition.externalParameters.request.root.request.args["vcs:source"]
            // $p.metadata["https://mobyproject.org/buildkit@v1#metadata"].vcs.source
            // null) as $vcs_src
        | ($p.metadata["https://mobyproject.org/buildkit@v1#metadata"].vcs.revision
            // $p.buildDefinition.externalParameters.request.root.request.args["vcs:revision"]
            // $p.buildDefinition.internalParameters.github_workflow_sha
            // null) as $vcs_rev
        | ($p.buildDefinition.internalParameters.github_workflow_sha // null) as $wf_sha
        | if (($bt != "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md")
              and ($bt != "https://mobyproject.org/buildkit@v1")
              and (($bt | startswith("https://slsa.dev/provenance/")) | not))
          then error("SLSA provenance missing structured buildType URL")
          elif ($bid != $builder)
          then error("SLSA provenance builder.id does not match current GitHub Actions run")
          elif ($gh_repo != $repo and $vcs_src != $source)
          then error("SLSA provenance repository/source does not match GITHUB_REPOSITORY")
          elif ($gh_repo != null and $gh_repo != $repo)
          then error("SLSA provenance github_repository does not match GITHUB_REPOSITORY")
          elif ($vcs_src != null and $vcs_src != $source)
          then error("SLSA provenance vcs:source does not match GITHUB_REPOSITORY")
          elif ($vcs_rev != $sha)
          then error("SLSA provenance vcs.revision does not match GITHUB_SHA")
          elif ($wf_sha != null and $wf_sha != $sha)
          then error("SLSA provenance github_workflow_sha does not match GITHUB_SHA")
          else $bt
          end
    "#;

    let run_slsa_jq = |payload: &str| -> bool {
        let mut child = Command::new("jq")
            .args([
                "-er",
                "--arg",
                "sha",
                sha,
                "--arg",
                "repo",
                repo,
                "--arg",
                "source",
                source,
                "--arg",
                "builder",
                builder,
                slsa_filter,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn jq");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap().status.success()
    };

    let cases = [
        (
            "valid_real_gha_buildkit_slsa_v1",
            format!(
                r#"{{"linux/amd64":{{"SLSA":{{"buildDefinition":{{"buildType":"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md","externalParameters":{{"request":{{"root":{{"request":{{"args":{{"vcs:revision":"{sha}","vcs:source":"{source}"}}}}}}}}}},"internalParameters":{{"github_repository":"{repo}","github_workflow_sha":"{sha}"}}}},"runDetails":{{"builder":{{"id":"{builder}"}}}}}}}}}}"#
            ),
            true,
        ),
        (
            "reject_wrong_builder_id",
            format!(
                r#"{{"linux/amd64":{{"SLSA":{{"buildDefinition":{{"buildType":"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md","externalParameters":{{"request":{{"root":{{"request":{{"args":{{"vcs:revision":"{sha}","vcs:source":"{source}"}}}}}}}}}},"internalParameters":{{"github_repository":"{repo}","github_workflow_sha":"{sha}"}}}},"runDetails":{{"builder":{{"id":"https://evil.example/runner/1"}}}}}}}}}}"#
            ),
            false,
        ),
        (
            "reject_wrong_repository",
            format!(
                r#"{{"linux/amd64":{{"SLSA":{{"buildDefinition":{{"buildType":"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md","externalParameters":{{"request":{{"root":{{"request":{{"args":{{"vcs:revision":"{sha}","vcs:source":"https://github.com/evil/fork"}}}}}}}}}},"internalParameters":{{"github_repository":"evil/fork","github_workflow_sha":"{sha}"}}}},"runDetails":{{"builder":{{"id":"{builder}"}}}}}}}}}}"#
            ),
            false,
        ),
        (
            "reject_wrong_revision_with_sha_in_ancillary_field",
            format!(
                r#"{{"linux/amd64":{{"SLSA":{{"buildDefinition":{{"buildType":"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md","externalParameters":{{"request":{{"root":{{"request":{{"args":{{"vcs:revision":"{wrong_sha}","vcs:source":"{source}","note":"{sha}"}}}}}}}}}},"internalParameters":{{"github_repository":"{repo}","github_workflow_sha":"{wrong_sha}"}}}},"runDetails":{{"builder":{{"id":"{builder}"}}}}}}}}}}"#
            ),
            false,
        ),
    ];
    for (name, payload, expect_ok) in cases {
        assert_eq!(
            run_slsa_jq(&payload),
            expect_ok,
            "CDX-GUARD-017 SLSA jq case {name} failed"
        );
    }
}

#[test]
fn aud_guard_011_slsa_and_spdx_jq_filters_reject_wrong_revision_and_missing_fields() {
    use std::io::Write;

    let sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
    let wrong_sha = "ffffffffffffffffffffffffffffffffffffffff";
    let slsa_filter = r#"
        (if type == "object" and has("linux/amd64") then .["linux/amd64"] else . end)
        | (if type == "object" and has("SLSA") then .SLSA else . end) as $p
        | ($p.buildType // $p.buildDefinition.buildType // "") as $bt
        | ($p.metadata["https://mobyproject.org/buildkit@v1#metadata"].vcs.revision
            // $p.buildDefinition.externalParameters.request.root.request.args["vcs:revision"]
            // $p.buildDefinition.internalParameters.github_workflow_sha
            // null) as $vcs_rev
        | ([($p.buildDefinition.resolvedDependencies // [])[] | (.digest.gitCommit // .digest.sha1 // empty)] | map(select(. == $sha)) | length > 0) as $slsa_v1_sha
        | (($p.invocation.parameters.args // $p.buildDefinition.externalParameters.request.args // {}) as $args
            | (($args["build-arg:AI_GUARD_BUILD_REVISION"] // "") == $sha and ($args["label:org.opencontainers.image.revision"] // "") == $sha)) as $bk_args_sha
        | if ($bt | startswith("https://")) | not then error("SLSA provenance missing structured buildType URL")
          elif ($vcs_rev != null and $vcs_rev != $sha) then error("SLSA provenance vcs.revision does not match GITHUB_SHA")
          elif ($vcs_rev == $sha or $slsa_v1_sha or $bk_args_sha) then $bt
          else error("SLSA provenance does not attest GITHUB_SHA in structured revision fields")
          end
    "#;
    let spdx_ver_filter = r#"
        (if type == "object" and has("linux/amd64") then .["linux/amd64"] else . end)
        | (if type == "object" and has("SPDX") then .SPDX else . end) as $s
        | ($s.spdxVersion // "") as $ver
        | if ($ver | startswith("SPDX-")) then $ver else error("SPDX SBOM missing valid spdxVersion") end
    "#;

    let run_jq = |filter: &str, payload: &str, with_sha: bool| -> bool {
        let mut cmd = Command::new("jq");
        cmd.arg("-er");
        if with_sha {
            cmd.args(["--arg", "sha", sha]);
        }
        cmd.arg(filter)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn jq");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap().status.success()
    };

    let slsa_cases = [
        (
            "valid_buildkit_v02_platform_wrapped",
            format!(
                r#"{{"linux/amd64":{{"SLSA":{{"buildType":"https://mobyproject.org/buildkit@v1","metadata":{{"https://mobyproject.org/buildkit@v1#metadata":{{"vcs":{{"revision":"{sha}"}}}}}}}}}}}}"#
            ),
            true,
        ),
        (
            "valid_slsa_v1_resolved_dependencies",
            format!(
                r#"{{"SLSA":{{"buildDefinition":{{"buildType":"https://slsa.dev/provenance/v1","resolvedDependencies":[{{"uri":"git+https://github.com/ovpt-production/ai-guard","digest":{{"gitCommit":"{sha}"}}}}]}}}}}}"#
            ),
            true,
        ),
        (
            "valid_buildkit_slsa_v1_gha_vcs_revision",
            format!(
                r#"{{"SLSA":{{"buildDefinition":{{"buildType":"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md","externalParameters":{{"request":{{"root":{{"request":{{"args":{{"vcs:revision":"{sha}"}}}}}}}}}}}}}}}}"#
            ),
            true,
        ),
        (
            "reject_buildkit_slsa_v1_wrong_vcs_revision",
            format!(
                r#"{{"SLSA":{{"buildDefinition":{{"buildType":"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md","externalParameters":{{"request":{{"args":{{"build-arg:AI_GUARD_BUILD_REVISION":"{sha}","label:org.opencontainers.image.revision":"{sha}"}},"root":{{"request":{{"args":{{"vcs:revision":"{wrong_sha}"}}}}}}}}}}}}}}}}"#
            ),
            false,
        ),
        (
            "reject_wrong_vcs_revision_even_if_args_match",
            format!(
                r#"{{"linux/amd64":{{"SLSA":{{"buildType":"https://mobyproject.org/buildkit@v1","invocation":{{"parameters":{{"args":{{"build-arg:AI_GUARD_BUILD_REVISION":"{sha}","label:org.opencontainers.image.revision":"{sha}"}}}}}},"metadata":{{"https://mobyproject.org/buildkit@v1#metadata":{{"vcs":{{"revision":"{wrong_sha}"}}}}}}}}}}}}"#
            ),
            false,
        ),
        (
            "reject_sha_smuggled_in_unrelated_field",
            format!(
                r#"{{"SLSA":{{"buildType":"https://mobyproject.org/buildkit@v1","unrelated_comment":"contains {sha} as substring"}}}}"#
            ),
            false,
        ),
        (
            "reject_missing_build_type",
            format!(
                r#"{{"SLSA":{{"metadata":{{"https://mobyproject.org/buildkit@v1#metadata":{{"vcs":{{"revision":"{sha}"}}}}}}}}}}"#
            ),
            false,
        ),
    ];
    for (name, payload, expect_ok) in slsa_cases {
        assert_eq!(
            run_jq(slsa_filter, &payload, true),
            expect_ok,
            "SLSA jq fixture {name} failed"
        );
    }

    assert!(run_jq(
        spdx_ver_filter,
        r#"{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.3","packages":[{"name":"agentsandbox"}]}}}"#,
        false
    ));
    assert!(!run_jq(
        spdx_ver_filter,
        r#"{"linux/amd64":{"SPDX":{"packages":[{"name":"agentsandbox"}]}}}"#,
        false
    ));
}

const CANONICAL_RENDER_SCRIPT_SHA256: &str =
    "6f49355502f1aee1b78258b54df946017b3abf365033e658e98c335ba7bbdda2";

#[test]
fn ovpt_release_v1_canonical_script_sha256_and_manifest_contract() {
    use sha2::{Digest, Sha256};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script_bytes = fs::read(root.join(".github/scripts/render_release_notes.py"))
        .expect(".github/scripts/render_release_notes.py must be committed");
    let actual_sha = hex::encode(Sha256::digest(&script_bytes));
    assert_eq!(
        actual_sha, CANONICAL_RENDER_SCRIPT_SHA256,
        ".github/scripts/render_release_notes.py must match canonical OVPT SHA-256 byte-for-byte"
    );

    let manifest_raw = fs::read_to_string(root.join(".github/release-manifest.json"))
        .expect(".github/release-manifest.json must be committed");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("valid release-manifest.json");
    assert_eq!(manifest["schema"], "ovpt.release.v1");
    assert_eq!(manifest["product_name"], "OVPT AI-Guard");
    assert_eq!(manifest["slug"], "ai-guard");
    assert_eq!(manifest["github_repository"], "ovpt-production/ai-guard");
    assert_eq!(
        manifest["profiles"],
        serde_json::json!(["Local Open-Source", "OVPT Cloud", "OVPT Airgap"])
    );

    let images = manifest["images"]
        .as_array()
        .expect("release-manifest.json must declare images");
    assert!(
        images.iter().any(|img| img["registry"] == "dockerhub"
            && img["repository"] == "dolicorp/ai-guard-control"
            && img["url"] == "https://hub.docker.com/r/dolicorp/ai-guard-control"),
        "release-manifest.json must declare Docker Hub dolicorp/ai-guard-control"
    );
    assert!(
        images.iter().any(|img| img["registry"] == "ghcr"
            && img["repository"] == "ovpt-production/ai-guard-control"),
        "release-manifest.json must declare GHCR ovpt-production/ai-guard-control"
    );

    let globs: Vec<&str> = manifest["migrations_globs"]
        .as_array()
        .expect("migrations_globs array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for expected in ["schema/**", "deploy/kubernetes/**", "deploy/k8s/**"] {
        assert!(
            globs.contains(&expected),
            "release-manifest.json migrations_globs missing {expected}"
        );
    }
}

#[test]
fn ovpt_release_v1_workflow_enforces_github_hosted_sha_pinning_scout_sbom_slsa_and_dry_run() {
    let wf = workflow("release.yaml");

    // 1. CLD-066 isolation: isolated CI_RELEASE_RUNS_ON pool (anti-fork) with ubuntu-24.04
    // fallback; zero hardcoded self-hosted / NAS and zero shared CI_RUNS_ON pool.
    for forbidden in ["self-hosted", "CI_RUNS_ON", "nas-runner", "homelab-runner"] {
        assert!(
            !wf.contains(forbidden),
            "Public release.yaml must never reference {forbidden}"
        );
    }
    let expected_release_runner = "${{ vars.CI_RELEASE_RUNS_ON && !github.event.pull_request.head.repo.fork && fromJSON(vars.CI_RELEASE_RUNS_ON) || 'ubuntu-24.04' }}";
    let allowed_runners = [
        expected_release_runner,
        "ubuntu-22.04",
        "ubuntu-24.04-arm",
        "macos-15",
        "macos-15-intel",
        "${{ matrix.runner }}",
    ];
    let runs_on_lines: Vec<&str> = wf
        .lines()
        .filter_map(|line| line.trim().strip_prefix("runs-on: "))
        .collect();
    assert!(
        runs_on_lines.len() >= 6,
        "expected >= 6 runs-on clauses in release.yaml, got {}",
        runs_on_lines.len()
    );
    for runner in runs_on_lines {
        assert!(
            allowed_runners.contains(&runner),
            "release.yaml uses disallowed release runner: {runner}"
        );
    }

    // 2. Every GitHub Action reference must be pinned to a full 40-hex commit SHA.
    let uses_lines: Vec<&str> = wf
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            trimmed
                .strip_prefix("uses: ")
                .or_else(|| trimmed.strip_prefix("- uses: "))
        })
        .collect();
    assert!(
        uses_lines.len() >= 10,
        "expected >= 10 SHA-pinned actions in release.yaml, got {}",
        uses_lines.len()
    );
    for action in &uses_lines {
        let spec = action.split_whitespace().next().unwrap_or("");
        let (_, sha) = spec
            .split_once('@')
            .unwrap_or_else(|| panic!("action not SHA-pinned: {action}"));
        assert!(
            sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "action not pinned to 40-hex commit SHA: {action}"
        );
    }
    assert!(
        uses_lines
            .iter()
            .any(|line| line.starts_with("actions/attest-build-provenance@")),
        "release.yaml must invoke SHA-pinned actions/attest-build-provenance"
    );

    // 3. Triggers, dry_run safety, and ovpt.release.v1 deliverables + fail-closed gates.
    for required in [
        "push:\n    tags:\n      - 'v[0-9]+.[0-9]+.[0-9]+*'",
        "dry_run:",
        "RENDER_SCRIPT_SHA256: 6f49355502f1aee1b78258b54df946017b3abf365033e658e98c335ba7bbdda2",
        "COSIGN_VERSION: v3.1.7",
        "COSIGN_SHA256: 51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe",
        "is_valid_calver_date",
        "python3 .github/scripts/render_release_notes.py",
        "--manifest .github/release-manifest.json",
        "--fail-on-gate",
        "--only-severity critical,high",
        "--only-fixed",
        "--exit-code",
        "cyclonedx-json@1.5=",
        "sbom-source-$RELEASE_TAG.cdx.json",
        "sbom-images-$RELEASE_TAG.tar.gz",
        "security-reports-$RELEASE_TAG.tar.gz",
        "third-party-licenses-$RELEASE_TAG.txt",
        "release-manifest-$RELEASE_TAG.json",
        "SHA256SUMS.txt",
        "shasum -a 256 -c SHA256SUMS.txt",
        "Zero-secret audit",
        "GITHUB_STEP_SUMMARY",
        "release-bundle-${{ needs.verify.outputs.tag }}",
        "if: needs.verify.outputs.dry_run != 'true'",
        "Dry-run mode enabled: zero Git tag created or mutated",
        "gh release edit \"$RELEASE_TAG\"",
        "git diff --quiet \"$latest_build_sha\" \"$RELEASE_SHA\" -- \"${build_paths[@]}\"",
        "verify_revision_label \"${GHCR_REPO}@${ghcr_d}\" \"$RELEASE_SHA\"",
        "verify_revision_label \"${GHCR_REPO}@${build_d}\" \"$latest_build_sha\"",
    ] {
        assert!(
            wf.contains(required),
            "release.yaml missing ovpt.release.v1 requirement: {required}"
        );
    }

    // 3b. Ordering & dry-run isolation invariant:
    // Live OCI re-tag (promote_tag), SLSA provenance attestation, and GitHub Release publication
    // must run STRICTLY AFTER Docker Scout, cargo-deny/npm audit, render_release_notes.py --fail-on-gate,
    // and Zero-secret audit, and must all be gated on dry_run != 'true'.
    let scout_pos = wf
        .find("Docker Scout CVE scan (SARIF + JSON) and fail-closed 0C/0H fixable gate")
        .expect("Docker Scout gate step");
    let deps_pos = wf
        .find("Audit dependencies (cargo-deny + npm) and package licences and security reports")
        .expect("deps audit step");
    let render_pos = wf
        .find("--fail-on-gate")
        .expect("render_release_notes --fail-on-gate");
    let secret_pos = wf
        .find("Zero-secret audit across all release outputs")
        .expect("zero-secret audit step");
    let retag_pos = wf
        .find("Re-tag verified OCI image to release tag without rebuild (post-gate live release only)")
        .expect("post-gate OCI re-tag step");
    let attest_pos = wf
        .find("Attest SLSA v1 Build Provenance (live release only)")
        .expect("post-gate SLSA attestation step");
    let publish_pos = wf
        .find("Verify assets and prepare or publish the GitHub Release")
        .expect("GitHub Release publish step");
    assert!(
        scout_pos < deps_pos
            && deps_pos < render_pos
            && render_pos < secret_pos
            && secret_pos < retag_pos
            && retag_pos < attest_pos
            && attest_pos < publish_pos,
        "Live OCI re-tag, SLSA attestation, and GitHub Release publication must strictly follow all security gates"
    );
    assert!(
        wf[retag_pos..attest_pos].contains("if: needs.verify.outputs.dry_run != 'true'")
            && wf[attest_pos..publish_pos].contains("if: needs.verify.outputs.dry_run != 'true'"),
        "OCI re-tag and SLSA attestation must be gated out during dry_run"
    );

    // 4. Functional test of verify selection step in dry_run=true and push:tags modes.
    let steps = run_blocks(&job(&wf, "verify"));
    let selection = steps
        .iter()
        .find(|step| step.contains("INPUT_DRY_RUN"))
        .and_then(|step| step.strip_prefix("|\n"))
        .expect("verify selection script");
    let scratch = tempfile::tempdir().unwrap();

    // Case A (FIAB-049): workflow_dispatch on main with dry_run=true and leap-year CalVer RC tag
    let out_dry = scratch.path().join("out-dry.txt");
    let res_dry = Command::new("/bin/bash")
        .arg("-c")
        .arg(selection)
        .env_clear()
        .envs([
            ("PATH", "/usr/bin:/bin"),
            ("LC_ALL", "C.UTF-8"),
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_REF", "refs/heads/main"),
            ("INPUT_TAG", "v28.02.29.2-rc.1"),
            ("INPUT_VERSION", ""),
            ("INPUT_RELEASE_NAME", ""),
            ("INPUT_PRERELEASE", "auto"),
            ("INPUT_DRAFT", "true"),
            ("INPUT_DRY_RUN", "true"),
            ("INPUT_RELEASE_NOTES", ""),
            ("INPUT_PLATFORMS", "all"),
        ])
        .env("TMPDIR", scratch.path())
        .env("GITHUB_OUTPUT", &out_dry)
        .output()
        .expect("run verify selection for dry_run=true");
    assert_eq!(
        res_dry.status.code(),
        Some(0),
        "leap-year CalVer dry_run selection failed: {}",
        String::from_utf8_lossy(&res_dry.stderr)
    );
    let dry_text = fs::read_to_string(&out_dry).unwrap();
    for expected in [
        "tag=v28.02.29.2-rc.1",
        "tag_mode=dry_run",
        "dry_run=true",
        "prerelease=true",
    ] {
        assert!(
            dry_text.lines().any(|line| line == expected),
            "dry_run selection missing {expected}; got:\n{dry_text}"
        );
    }

    // Case B (FIAB-049): push on refs/tags/v26.12.20.0 forces live non-draft non-prerelease release
    let out_push = scratch.path().join("out-push.txt");
    let res_push = Command::new("/bin/bash")
        .arg("-c")
        .arg(selection)
        .env_clear()
        .envs([
            ("PATH", "/usr/bin:/bin"),
            ("LC_ALL", "C.UTF-8"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_REF", "refs/tags/v26.12.20.0"),
            ("INPUT_TAG", ""),
            ("INPUT_VERSION", ""),
            ("INPUT_RELEASE_NAME", ""),
            ("INPUT_PRERELEASE", ""),
            ("INPUT_DRAFT", ""),
            ("INPUT_DRY_RUN", "true"),
            ("INPUT_RELEASE_NOTES", ""),
            ("INPUT_PLATFORMS", ""),
        ])
        .env("TMPDIR", scratch.path())
        .env("GITHUB_OUTPUT", &out_push)
        .output()
        .expect("run verify selection for push tag");
    assert_eq!(
        res_push.status.code(),
        Some(0),
        "push tag selection failed: {}",
        String::from_utf8_lossy(&res_push.stderr)
    );
    let push_text = fs::read_to_string(&out_push).unwrap();
    for expected in [
        "tag=v26.12.20.0",
        "tag_mode=existing",
        "dry_run=false",
        "keep_draft=false",
        "prerelease=false",
    ] {
        assert!(
            push_text.lines().any(|line| line == expected),
            "push tag selection missing {expected}; got:\n{push_text}"
        );
    }

    // Case C: CalVer vYY.MM.DD.FIX dry_run=true (v26.12.20.0-rc.0) and live push (v26.12.20.0)
    let out_calver_dry = scratch.path().join("out-calver-dry.txt");
    let res_calver_dry = Command::new("/bin/bash")
        .arg("-c")
        .arg(selection)
        .env_clear()
        .envs([
            ("PATH", "/usr/bin:/bin"),
            ("LC_ALL", "C.UTF-8"),
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_REF", "refs/heads/main"),
            ("INPUT_TAG", "v26.12.20.0-rc.0"),
            ("INPUT_VERSION", ""),
            ("INPUT_RELEASE_NAME", ""),
            ("INPUT_PRERELEASE", "auto"),
            ("INPUT_DRAFT", "true"),
            ("INPUT_DRY_RUN", "true"),
            ("INPUT_RELEASE_NOTES", ""),
            ("INPUT_PLATFORMS", "all"),
        ])
        .env("TMPDIR", scratch.path())
        .env("GITHUB_OUTPUT", &out_calver_dry)
        .output()
        .expect("run verify selection for CalVer dry_run=true");
    assert_eq!(
        res_calver_dry.status.code(),
        Some(0),
        "CalVer dry_run selection failed: {}",
        String::from_utf8_lossy(&res_calver_dry.stderr)
    );
    let calver_dry_text = fs::read_to_string(&out_calver_dry).unwrap();
    for expected in [
        "tag=v26.12.20.0-rc.0",
        "tag_mode=dry_run",
        "dry_run=true",
        "prerelease=true",
    ] {
        assert!(
            calver_dry_text.lines().any(|line| line == expected),
            "CalVer dry_run selection missing {expected}; got:\n{calver_dry_text}"
        );
    }

    let out_calver_push = scratch.path().join("out-calver-push.txt");
    let res_calver_push = Command::new("/bin/bash")
        .arg("-c")
        .arg(selection)
        .env_clear()
        .envs([
            ("PATH", "/usr/bin:/bin"),
            ("LC_ALL", "C.UTF-8"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_REF", "refs/tags/v26.12.20.0"),
            ("INPUT_TAG", ""),
            ("INPUT_VERSION", ""),
            ("INPUT_RELEASE_NAME", ""),
            ("INPUT_PRERELEASE", ""),
            ("INPUT_DRAFT", ""),
            ("INPUT_DRY_RUN", "true"),
            ("INPUT_RELEASE_NOTES", ""),
            ("INPUT_PLATFORMS", ""),
        ])
        .env("TMPDIR", scratch.path())
        .env("GITHUB_OUTPUT", &out_calver_push)
        .output()
        .expect("run verify selection for CalVer push tag");
    assert_eq!(
        res_calver_push.status.code(),
        Some(0),
        "CalVer push tag selection failed: {}",
        String::from_utf8_lossy(&res_calver_push.stderr)
    );
    let calver_push_text = fs::read_to_string(&out_calver_push).unwrap();
    for expected in [
        "tag=v26.12.20.0",
        "tag_mode=existing",
        "dry_run=false",
        "keep_draft=false",
        "prerelease=false",
    ] {
        assert!(
            calver_push_text.lines().any(|line| line == expected),
            "CalVer push tag selection missing {expected}; got:\n{calver_push_text}"
        );
    }

    // Case D (FIAB-049): Reject invalid Gregorian dates, legacy SemVer, and malformed CalVer tags
    for bad_tag in [
        "v26.02.29.0",
        "v1.2.3",
        "v26.04.31.0",
        "v2026.12.20.0",
        "v26.13.01.0",
        "26.12.20.0",
        "v26.12.32.0",
    ] {
        let out_bad = scratch.path().join(format!("out-bad-{bad_tag}.txt"));
        let res_bad = Command::new("/bin/bash")
            .arg("-c")
            .arg(selection)
            .env_clear()
            .envs([
                ("PATH", "/usr/bin:/bin"),
                ("LC_ALL", "C.UTF-8"),
                ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                ("GITHUB_REF", "refs/heads/main"),
                ("INPUT_TAG", bad_tag),
                ("INPUT_VERSION", ""),
                ("INPUT_RELEASE_NAME", ""),
                ("INPUT_PRERELEASE", "auto"),
                ("INPUT_DRAFT", "true"),
                ("INPUT_DRY_RUN", "true"),
                ("INPUT_RELEASE_NOTES", ""),
                ("INPUT_PLATFORMS", "all"),
            ])
            .env("TMPDIR", scratch.path())
            .env("GITHUB_OUTPUT", &out_bad)
            .output()
            .expect("run verify selection for bad CalVer tag");
        assert_eq!(
            res_bad.status.code(),
            Some(1),
            "invalid CalVer tag {bad_tag} must be rejected"
        );
    }
}

#[test]
fn publish_oci_control_uses_docker_container_driver_and_containerd_toctou_parity_and_release_build_timeout()
 {
    let pub_wf = workflow("publish-oci-control.yaml");

    // 1. M293: Buildx must unconditionally use `driver: docker-container` so
    // `push=true,push-by-digest=true,name-canonical=true` (CDX-GUARD-015) works on
    // self-hosted `nas-release-public` runners (Docker 29 + containerd-snapshotter)
    // as well as GitHub-hosted fallback runners.
    let buildx_step = pub_wf
        .split("\n      - name: ")
        .find(|step| step.starts_with("Set up Docker Buildx\n"))
        .expect("Set up Docker Buildx step");
    assert!(
        buildx_step.contains("driver: docker-container"),
        "Set up Docker Buildx must unconditionally set `driver: docker-container`"
    );
    assert!(
        !buildx_step.contains("|| 'docker'"),
        "Set up Docker Buildx must not fall back to the `docker` driver (breaks push-by-digest)"
    );
    assert!(
        !pub_wf.contains("|| 'docker'"),
        "publish-oci-control.yaml must not contain legacy `|| 'docker'` driver fallback"
    );

    // 2. Preserve CLD-066 isolated release pool routing and CDX-GUARD-015 digest push.
    assert!(
        pub_wf.contains("runs-on: ${{ vars.CI_RELEASE_RUNS_ON && !github.event.pull_request.head.repo.fork && fromJSON(vars.CI_RELEASE_RUNS_ON) || 'ubuntu-24.04' }}"),
        "publish-oci-control.yaml must preserve CLD-066 CI_RELEASE_RUNS_ON routing"
    );
    assert!(
        pub_wf.contains("outputs: type=image,name=${{ steps.meta.outputs.image_repo }},push=true,push-by-digest=true,name-canonical=true"),
        "publish-oci-control.yaml must preserve CDX-GUARD-015 push-by-digest output"
    );

    // 3. Containerd-snapshotter anti-TOCTOU parity guard alongside classic graphdriver fallback.
    let verify_step = pub_wf
        .split("\n      - name: ")
        .find(|step| {
            step.starts_with(
                "Verify candidate attestations, SLSA provenance & config parity before tagging GHCR",
            )
        })
        .expect("verify_ghcr step");
    for required in [
        "scanned_image_id=$(docker image inspect --format '{{.Id}}' \"${LOCAL_SCAN_IMAGE}\")",
        "scanned_descriptor_mt=$(docker image inspect --format '{{if .Descriptor}}{{.Descriptor.MediaType}}{{end}}' \"${LOCAL_SCAN_IMAGE}\")",
        "if [[ -n \"$scanned_descriptor_mt\" ]]; then",
        "if [[ \"$amd64_manifest_digest\" != \"$scanned_image_id\" ]]; then",
        "scanned_config_digest=$(docker save \"${LOCAL_SCAN_IMAGE}\" | tar -xOf - manifest.json | jq -er '.[0].Config' | sed 's|^blobs/sha256/|sha256:|; s|\\.json$||')",
        "\"$pushed_config_digest\" != \"$scanned_config_digest\"",
        "elif [[ \"$pushed_config_digest\" != \"$scanned_image_id\" ]]; then",
    ] {
        assert!(
            verify_step.contains(required),
            "publish-oci-control.yaml verify_ghcr step missing containerd anti-TOCTOU guard: {required}"
        );
    }

    // 4. Behavioral verification of the exact anti-TOCTOU parity bash snippet extracted from the workflow.
    let block_start = verify_step
        .find("if [[ -n \"$scanned_descriptor_mt\" ]]; then")
        .expect("containerd parity branch start");
    let block_end = verify_step[block_start..]
        .find("# CDX-GUARD-015: Promote the verified candidate digest")
        .map(|rel| block_start + rel)
        .expect("containerd parity branch end");
    let parity_snippet = &verify_step[block_start..block_end];

    let scratch = tempfile::tempdir().unwrap();
    let bin_dir = scratch.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let docker_shim = bin_dir.join("docker");
    fs::write(
        &docker_shim,
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "save" ]]; then
  if [[ "${FORBID_DOCKER_SAVE:-0}" == "1" ]]; then
    echo "docker save should not have been called" >&2
    exit 99
  fi
  td=$(mktemp -d "${TMPDIR:-/tmp}/fake-docker-save.XXXXXX")
  trap 'rm -rf "$td"' EXIT
  printf '[{"Config":"%s"}]' "${FAKE_SAVE_CONFIG:?}" >"$td/manifest.json"
  COPYFILE_DISABLE=1 tar -C "$td" -cf - manifest.json
  exit 0
fi
echo "unexpected docker invocation: $*" >&2
exit 98
"#,
    )
    .unwrap();
    fs::set_permissions(&docker_shim, fs::Permissions::from_mode(0o755)).unwrap();

    let hex_a = "a".repeat(64);
    let hex_b = "b".repeat(64);
    let hex_c = "c".repeat(64);
    let digest_a = format!("sha256:{hex_a}");
    let digest_b = format!("sha256:{hex_b}");
    let digest_c = format!("sha256:{hex_c}");
    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
    );

    let cases = [
        (
            "containerd_manifest_digest_match",
            "application/vnd.oci.image.manifest.v1+json",
            digest_a.as_str(),
            digest_a.as_str(),
            digest_b.as_str(),
            "",
            "1",
            true,
        ),
        (
            "containerd_index_wrapper_config_match_blobs_prefix",
            "application/vnd.oci.image.index.v1+json",
            digest_c.as_str(),
            digest_a.as_str(),
            digest_b.as_str(),
            &format!("blobs/sha256/{hex_b}"),
            "0",
            true,
        ),
        (
            "containerd_manifest_v2_config_match_json_suffix",
            "application/vnd.docker.distribution.manifest.v2+json",
            digest_c.as_str(),
            digest_a.as_str(),
            digest_b.as_str(),
            &format!("blobs/sha256/{hex_b}.json"),
            "0",
            true,
        ),
        (
            "containerd_config_mismatch_fails_closed",
            "application/vnd.oci.image.manifest.v1+json",
            digest_c.as_str(),
            digest_a.as_str(),
            digest_b.as_str(),
            &format!("blobs/sha256/{hex_a}"),
            "0",
            false,
        ),
        (
            "containerd_malformed_config_fails_closed",
            "application/vnd.oci.image.manifest.v1+json",
            digest_c.as_str(),
            digest_a.as_str(),
            digest_b.as_str(),
            "not-a-valid-digest",
            "0",
            false,
        ),
        (
            "graphdriver_config_match",
            "",
            digest_b.as_str(),
            digest_a.as_str(),
            digest_b.as_str(),
            "",
            "1",
            true,
        ),
        (
            "graphdriver_config_mismatch_fails_closed",
            "",
            digest_a.as_str(),
            digest_a.as_str(),
            digest_b.as_str(),
            "",
            "1",
            false,
        ),
    ];

    for (
        name,
        descriptor_mt,
        scanned_id,
        amd64_digest,
        pushed_cfg,
        save_cfg,
        forbid_save,
        expect_ok,
    ) in cases
    {
        let script = format!("set -euo pipefail\n{parity_snippet}\n");
        let output = Command::new("/bin/bash")
            .arg("-c")
            .arg(&script)
            .env_clear()
            .envs([
                ("PATH", path_env.as_str()),
                ("LC_ALL", "C"),
                ("LOCAL_SCAN_IMAGE", "ai-guard-control-scan:1-1"),
                ("scanned_descriptor_mt", descriptor_mt),
                ("scanned_image_id", scanned_id),
                ("amd64_manifest_digest", amd64_digest),
                ("pushed_config_digest", pushed_cfg),
                ("FAKE_SAVE_CONFIG", save_cfg),
                ("FORBID_DOCKER_SAVE", forbid_save),
            ])
            .env("TMPDIR", scratch.path())
            .output()
            .expect("run anti-TOCTOU parity bash snippet");
        assert_eq!(
            output.status.success(),
            expect_ok,
            "anti-TOCTOU parity case {name} failed (status={:?}, stderr={})",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // 5. M293 reliability: release.yaml `build` job must allow 90 minutes so `macos-15-intel`
    // does not hit the 60-minute wall-clock timeout during `platforms=all` release trains.
    let release_wf = workflow("release.yaml");
    let build_job = job(&release_wf, "build");
    assert!(
        build_job
            .iter()
            .any(|line| line.trim() == "timeout-minutes: 90"),
        "release.yaml `build` job must set `timeout-minutes: 90`"
    );
}
