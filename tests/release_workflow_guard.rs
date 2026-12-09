//! Guards on release archive contents and on the workflow wiring for tagging and drafts.
//! No GitHub call is made.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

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
                ("INPUT_VERSION", "0.0.1"),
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
                    .any(|line| line == "tag=v0.0.1")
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
