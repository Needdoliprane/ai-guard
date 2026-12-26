#!/usr/bin/env python3
"""Unit tests for the OVPT AI-Guard zero-AI release pipeline (ovpt.release.v1).

Stdlib only; runs cleanly without network or external packages.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RENDER_SCRIPT = REPO_ROOT / ".github" / "scripts" / "render_release_notes.py"
MANIFEST_PATH = REPO_ROOT / ".github" / "release-manifest.json"
RELEASE_WF_PATH = REPO_ROOT / ".github" / "workflows" / "release.yaml"
OCI_WF_PATH = REPO_ROOT / ".github" / "workflows" / "publish-oci-control.yaml"

CANONICAL_SCRIPT_SHA256 = (
    "6f49355502f1aee1b78258b54df946017b3abf365033e658e98c335ba7bbdda2"
)
EXPECTED_RELEASE_LINUX_RUNNER = (
    "${{ vars.CI_RELEASE_RUNS_ON && !github.event.pull_request.head.repo.fork "
    "&& fromJSON(vars.CI_RELEASE_RUNS_ON) || 'ubuntu-24.04' }}"
)
ALLOWED_RELEASE_RUNNERS = {
    EXPECTED_RELEASE_LINUX_RUNNER,
    "ubuntu-22.04",
    "ubuntu-24.04-arm",
    "macos-15",
    "macos-15-intel",
    "${{ matrix.runner }}",
}
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SECRET_PATTERNS = [
    re.compile(r"dckr_oat_[A-Za-z0-9_-]{8,}"),
    re.compile(r"dckr_pat_[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


class TestOvptReleasePipeline(unittest.TestCase):
    def test_canonical_script_sha256_exact(self) -> None:
        self.assertTrue(RENDER_SCRIPT.is_file(), f"Missing {RENDER_SCRIPT}")
        self.assertEqual(
            _sha256(RENDER_SCRIPT),
            CANONICAL_SCRIPT_SHA256,
            "render_release_notes.py must match the canonical OVPT SHA-256 byte-for-byte",
        )

    def test_release_manifest_declarative_contract(self) -> None:
        self.assertTrue(MANIFEST_PATH.is_file(), f"Missing {MANIFEST_PATH}")
        data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema"), "ovpt.release.v1")
        self.assertEqual(data.get("product_name"), "OVPT AI-Guard")
        self.assertEqual(data.get("slug"), "ai-guard")
        self.assertEqual(data.get("github_repository"), "ovpt-production/ai-guard")
        self.assertEqual(data.get("visibility"), "public")
        self.assertEqual(data.get("license"), "Apache-2.0")
        self.assertEqual(
            data.get("profiles"),
            ["Local Open-Source", "OVPT Cloud", "OVPT Airgap"],
        )

        images = {img["service"]: img for img in data.get("images", [])}
        self.assertIn("ai-guard-control-dockerhub", images)
        self.assertIn("ai-guard-control-ghcr", images)

        dh = images["ai-guard-control-dockerhub"]
        self.assertEqual(dh["registry"], "dockerhub")
        self.assertEqual(dh["repository"], "dolicorp/ai-guard-control")
        self.assertEqual(dh["url"], "https://hub.docker.com/r/dolicorp/ai-guard-control")
        self.assertEqual(dh["platforms"], ["linux/amd64"])

        ghcr = images["ai-guard-control-ghcr"]
        self.assertEqual(ghcr["registry"], "ghcr")
        self.assertEqual(ghcr["repository"], "ovpt-production/ai-guard-control")
        self.assertIn("ovpt-production/ai-guard", ghcr["url"])
        self.assertEqual(ghcr["platforms"], ["linux/amd64"])

        globs = set(data.get("migrations_globs", []))
        self.assertIn("schema/**", globs)
        self.assertIn("deploy/kubernetes/**", globs)
        self.assertIn("deploy/k8s/**", globs)

    def test_render_release_notes_full_pass_all_ovpt_v1_sections(self) -> None:
        digest = "sha256:" + "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            digests_path = tdir / "images-digests.json"
            scout_path = tdir / "scout-summary.json"
            deps_path = tdir / "deps-audit.json"
            binaries_path = tdir / "binaries.json"
            assets_dir = tdir / "assets"
            assets_dir.mkdir()

            digests_path.write_text(
                json.dumps(
                    {
                        "ai-guard-control-dockerhub": {
                            "digest": digest,
                            "platforms": ["linux/amd64"],
                        },
                        "ai-guard-control-ghcr": {
                            "digest": digest,
                            "platforms": ["linux/amd64"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            scout_path.write_text(
                json.dumps(
                    {
                        "ai-guard-control-dockerhub": {
                            "critical": 0,
                            "high_fixable": 0,
                            "high_unfixed": 3,
                            "medium": 7,
                            "gate": "PASS",
                        },
                        "ai-guard-control-ghcr": {
                            "critical": 0,
                            "high_fixable": 0,
                            "high_unfixed": 3,
                            "medium": 7,
                            "gate": "PASS",
                        },
                    }
                ),
                encoding="utf-8",
            )
            deps_path.write_text(
                json.dumps(
                    {
                        "critical": 0,
                        "high_fixable": 0,
                        "high_unfixed": 0,
                        "medium": 0,
                        "gate": "PASS",
                    }
                ),
                encoding="utf-8",
            )
            binaries_payload = [
                {
                    "name": "ai-guard-v26.12.20.0-rc.0-x86_64-unknown-linux-gnu.tar.gz",
                    "platform": "linux/amd64",
                    "size_bytes": 12_500_000,
                    "sha256": "1" * 64,
                },
                {
                    "name": "ai-guard-v26.12.20.0-rc.0-aarch64-unknown-linux-gnu.tar.gz",
                    "platform": "linux/arm64",
                    "size_bytes": 11_900_000,
                    "sha256": "2" * 64,
                },
                {
                    "name": "ai-guard-v26.12.20.0-rc.0-aarch64-apple-darwin.tar.gz",
                    "platform": "darwin/arm64",
                    "size_bytes": 11_400_000,
                    "sha256": "3" * 64,
                },
                {
                    "name": "ai-guard-v26.12.20.0-rc.0-x86_64-apple-darwin.tar.gz",
                    "platform": "darwin/amd64",
                    "size_bytes": 12_100_000,
                    "sha256": "4" * 64,
                },
                {
                    "name": "ai-guard-v26.12.20.0-rc.0-frontend.tar.gz",
                    "platform": "web/static",
                    "size_bytes": 820_000,
                    "sha256": "5" * 64,
                },
            ]
            binaries_path.write_text(json.dumps(binaries_payload), encoding="utf-8")

            for fname in (
                "sbom-source-v26.12.20.0-rc.0.cdx.json",
                "sbom-images-v26.12.20.0-rc.0.tar.gz",
                "security-reports-v26.12.20.0-rc.0.tar.gz",
                "third-party-licenses-v26.12.20.0-rc.0.txt",
            ):
                (assets_dir / fname).write_text("fixture-payload\n", encoding="utf-8")

            out_md = tdir / "release-notes-v26.12.20.0-rc.0.md"
            out_json = tdir / "release-manifest-v26.12.20.0-rc.0.json"
            head_sha = _run_git(REPO_ROOT, "rev-parse", "HEAD")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_SCRIPT),
                    "--manifest",
                    str(MANIFEST_PATH),
                    "--tag",
                    "v26.12.20.0-rc.0",
                    "--commit-sha",
                    head_sha,
                    "--released-at",
                    "2026-12-20T12:00:00Z",
                    "--prerelease",
                    "auto",
                    "--ci-run-url",
                    "https://github.com/ovpt-production/ai-guard/actions/runs/99999999",
                    "--repo-dir",
                    str(REPO_ROOT),
                    "--images-digests",
                    str(digests_path),
                    "--scout-summary",
                    str(scout_path),
                    "--deps-audit",
                    str(deps_path),
                    "--binaries",
                    str(binaries_path),
                    "--assets-dir",
                    str(assets_dir),
                    "--out-md",
                    str(out_md),
                    "--out-json",
                    str(out_json),
                    "--fail-on-gate",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")

            md = out_md.read_text(encoding="utf-8")
            receipt = json.loads(out_json.read_text(encoding="utf-8"))

            for needle in [
                "# OVPT AI-Guard — `v26.12.20.0-rc.0`",
                "**Canal** : `Pre-release`",
                "`Local Open-Source` · `OVPT Cloud` · `OVPT Airgap`",
                "## 1. Nouveautés & Changements",
                "## 2. Images Conteneur (Registres & Digests Immuables)",
                "Docker Hub (`dolicorp/ai-guard-control`)",
                "https://hub.docker.com/r/dolicorp/ai-guard-control",
                "GHCR (`ghcr.io/ovpt-production/ai-guard-control`)",
                f"docker pull dolicorp/ai-guard-control:v26.12.20.0-rc.0@{digest}",
                f"docker pull ghcr.io/ovpt-production/ai-guard-control:v26.12.20.0-rc.0@{digest}",
                "## 3. Binaires & Installeurs Natifs",
                "ai-guard-v26.12.20.0-rc.0-x86_64-unknown-linux-gnu.tar.gz",
                "ai-guard-v26.12.20.0-rc.0-frontend.tar.gz",
                "## 4. Sécurité & Supply Chain (Docker Scout · Trivy · Dépendances)",
                "`PASS — 0 Critique · 0 Élevée corrigeable`",
                "## 5. SBOM, Licences, Intégrité & Provenance",
                "`sbom-source-v26.12.20.0-rc.0.cdx.json`",
                "`sbom-images-v26.12.20.0-rc.0.tar.gz`",
                "`security-reports-v26.12.20.0-rc.0.tar.gz`",
                "`third-party-licenses-v26.12.20.0-rc.0.txt`",
                "`release-manifest-v26.12.20.0-rc.0.json`",
                "`SHA256SUMS.txt`",
                "`actions/attest-build-provenance`",
                "gh attestation verify SHA256SUMS.txt -R ovpt-production/ai-guard",
                "## 6. Exploitation, Migrations & Airgap",
            ]:
                self.assertIn(needle, md, f"Missing expected section/item: {needle}")

            self.assertEqual(receipt["schema"], "ovpt.release.v1")
            self.assertEqual(receipt["product"], "ai-guard")
            self.assertEqual(receipt["repository"], "ovpt-production/ai-guard")
            self.assertEqual(receipt["tag"], "v26.12.20.0-rc.0")
            self.assertTrue(receipt["prerelease"])
            self.assertEqual(receipt["security_gate"], "PASS")
            self.assertEqual(len(receipt["images"]), 2)
            self.assertEqual(len(receipt["binaries"]), 5)
            self.assertEqual(len(receipt["assets"]), 4)
            for rx in SECRET_PATTERNS:
                self.assertIsNone(rx.search(md))
                self.assertIsNone(rx.search(json.dumps(receipt)))

    def test_render_release_notes_stable_tag_and_migrations_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            repo = tdir / "repo"
            repo.mkdir()
            _run_git(repo, "init")
            _run_git(repo, "config", "user.name", "OVPT Test")
            _run_git(repo, "config", "user.email", "test@ovpt.invalid")

            (repo / "README.md").write_text("init\n", encoding="utf-8")
            _run_git(repo, "add", "README.md")
            _run_git(repo, "commit", "-m", "chore: initial commit")
            _run_git(repo, "tag", "v1.0.0")

            (repo / "schema" / "mysql").mkdir(parents=True)
            (repo / "schema" / "mysql" / "audit-v1.sql").write_text(
                "CREATE TABLE t(id INT);\n", encoding="utf-8"
            )
            (repo / "deploy" / "k8s").mkdir(parents=True)
            (repo / "deploy" / "k8s" / "gateway.yaml").write_text(
                "kind: Deployment\n", encoding="utf-8"
            )
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "fix(sec): tighten CVE-2026-99999 schema guard")

            (repo / "README.md").write_text("v1.0.1\n", encoding="utf-8")
            _run_git(repo, "add", "README.md")
            _run_git(repo, "commit", "-m", "feat(release)!: adopt ovpt.release.v1 contract")
            head_sha = _run_git(repo, "rev-parse", "HEAD")

            out_md = tdir / "notes.md"
            out_json = tdir / "manifest.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_SCRIPT),
                    "--manifest",
                    str(MANIFEST_PATH),
                    "--tag",
                    "v26.12.20.0",
                    "--commit-sha",
                    head_sha,
                    "--prerelease",
                    "auto",
                    "--repo-dir",
                    str(repo),
                    "--out-md",
                    str(out_md),
                    "--out-json",
                    str(out_json),
                    "--fail-on-gate",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            md = out_md.read_text(encoding="utf-8")
            receipt = json.loads(out_json.read_text(encoding="utf-8"))

            self.assertFalse(receipt["prerelease"])
            self.assertEqual(receipt["previous_tag"], "v1.0.0")
            self.assertIn("**Canal** : `Stable`", md)
            self.assertIn("### Breaking Changes", md)
            self.assertIn("### Sécurité", md)
            self.assertIn("`schema/mysql/audit-v1.sql`", md)
            self.assertIn("`deploy/k8s/gateway.yaml`", md)
            self.assertEqual(len(receipt["migrations_changed"]), 2)

    def test_render_release_notes_fail_closed_on_security_gate(self) -> None:
        cases = [
            (
                "scout_critical_fixable",
                {
                    "ai-guard-control-dockerhub": {
                        "critical": 1,
                        "high_fixable": 0,
                        "high_unfixed": 0,
                        "medium": 0,
                        "gate": "FAIL",
                    },
                    "ai-guard-control-ghcr": {
                        "critical": 1,
                        "high_fixable": 0,
                        "high_unfixed": 0,
                        "medium": 0,
                        "gate": "FAIL",
                    },
                },
                {"critical": 0, "high_fixable": 0, "high_unfixed": 0, "medium": 0, "gate": "PASS"},
            ),
            (
                "scout_high_fixable",
                {
                    "ai-guard-control-dockerhub": {
                        "critical": 0,
                        "high_fixable": 2,
                        "high_unfixed": 0,
                        "medium": 0,
                    },
                    "ai-guard-control-ghcr": {
                        "critical": 0,
                        "high_fixable": 2,
                        "high_unfixed": 0,
                        "medium": 0,
                    },
                },
                {"critical": 0, "high_fixable": 0, "high_unfixed": 0, "medium": 0, "gate": "PASS"},
            ),
            (
                "deps_audit_fail",
                {
                    "ai-guard-control-dockerhub": {
                        "critical": 0,
                        "high_fixable": 0,
                        "high_unfixed": 0,
                        "medium": 0,
                        "gate": "PASS",
                    },
                    "ai-guard-control-ghcr": {
                        "critical": 0,
                        "high_fixable": 0,
                        "high_unfixed": 0,
                        "medium": 0,
                        "gate": "PASS",
                    },
                },
                {"critical": 0, "high_fixable": 1, "high_unfixed": 0, "medium": 0, "gate": "FAIL"},
            ),
        ]
        for label, scout_obj, deps_obj in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tdir = Path(tmp)
                scout_path = tdir / "scout.json"
                deps_path = tdir / "deps.json"
                out_md = tdir / "notes.md"
                out_json = tdir / "manifest.json"
                scout_path.write_text(json.dumps(scout_obj), encoding="utf-8")
                deps_path.write_text(json.dumps(deps_obj), encoding="utf-8")

                proc = subprocess.run(
                    [
                        sys.executable,
                        str(RENDER_SCRIPT),
                        "--manifest",
                        str(MANIFEST_PATH),
                        "--tag",
                        "v26.12.20.0",
                        "--commit-sha",
                        _run_git(REPO_ROOT, "rev-parse", "HEAD"),
                        "--repo-dir",
                        str(REPO_ROOT),
                        "--scout-summary",
                        str(scout_path),
                        "--deps-audit",
                        str(deps_path),
                        "--out-md",
                        str(out_md),
                        "--out-json",
                        str(out_json),
                        "--fail-on-gate",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    2,
                    f"{label} must fail closed with exit code 2 (got {proc.returncode})",
                )
                receipt = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(receipt["security_gate"], "FAIL")

    def test_release_workflow_github_hosted_only_sha_pinned_and_ovpt_v1(self) -> None:
        wf = RELEASE_WF_PATH.read_text(encoding="utf-8")
        # 1. CLD-066 isolation: isolated CI_RELEASE_RUNS_ON pool (anti-fork) with ubuntu-24.04
        # fallback, ZERO hardcoded self-hosted / NAS and ZERO shared CI_RUNS_ON pool.
        for forbidden in ("self-hosted", "CI_RUNS_ON", "nas-runner", "homelab-runner"):
            self.assertNotIn(
                forbidden,
                wf,
                f"Public release.yaml must never reference {forbidden}",
            )
        runs_on_lines = [
            line.split("runs-on:", 1)[1].strip()
            for line in wf.splitlines()
            if line.strip().startswith("runs-on:")
        ]
        self.assertGreaterEqual(len(runs_on_lines), 6)
        for runner in runs_on_lines:
            self.assertIn(
                runner,
                ALLOWED_RELEASE_RUNNERS,
                f"Unexpected release runs-on: {runner}",
            )

        # 2. Every GitHub Action must be pinned to a full 40-hex commit SHA.
        uses_lines = [
            line.split("uses:", 1)[1].strip()
            for line in wf.splitlines()
            if line.strip().startswith("uses:") or line.strip().startswith("- uses:")
        ]
        self.assertGreaterEqual(len(uses_lines), 10)
        for action in uses_lines:
            spec = action.split()[0]
            self.assertIn("@", spec, f"Action missing SHA pin: {action}")
            _, sha = spec.split("@", 1)
            self.assertRegex(
                sha, HEX40_RE, f"Action not pinned to 40-hex SHA: {action}"
            )

        # 3. Triggers, dry_run safety, ovpt.release.v1 deliverables & SLSA provenance.
        for required in [
            "tags:\n      - 'v[0-9]+.[0-9]+.[0-9]+*'",
            "dry_run:",
            "default: true",
            "RENDER_SCRIPT_SHA256: " + CANONICAL_SCRIPT_SHA256,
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
            "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
            "GITHUB_STEP_SUMMARY",
            "if: needs.verify.outputs.dry_run != 'true'",
            "Zero-secret audit",
            "COSIGN_VERSION: v3.1.7",
            "COSIGN_SHA256: 51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe",
            "is_valid_calver_date",
        ]:
            self.assertIn(required, wf, f"release.yaml missing required ovpt.release.v1 element: {required}")

        # 3b. Ordering invariant: all live mutations (OCI re-tag, SLSA attestation, GitHub Release)
        #     strictly follow Scout, deps audit, render --fail-on-gate, and Zero-secret audit.
        positions = [
            wf.index("Docker Scout CVE scan (SARIF + JSON) and fail-closed 0C/0H fixable gate"),
            wf.index("Audit dependencies (cargo-deny + npm) and package licences and security reports"),
            wf.index("--fail-on-gate"),
            wf.index("Zero-secret audit across all release outputs"),
            wf.index("Re-tag verified OCI image to release tag without rebuild (post-gate live release only)"),
            wf.index("Attest SLSA v1 Build Provenance (live release only)"),
            wf.index("Verify assets and prepare or publish the GitHub Release"),
        ]
        self.assertEqual(
            positions,
            sorted(positions),
            "Live OCI re-tag, SLSA attestation, and GitHub Release must run strictly after all security gates",
        )

        # 4. publish-oci-control.yaml remains preserved as single main-branch OCI builder
        #    and MUST NOT race release.yaml on `push: tags: v*` or `release: published`.
        oci_wf = OCI_WF_PATH.read_text(encoding="utf-8")
        self.assertIn("publish-control-amd64:", oci_wf)
        self.assertIn("docker.io/${dh_ns}/ai-guard-control", oci_wf)
        self.assertIn("ghcr.io/${repo_lc}-control", oci_wf)
        self.assertIn("branches:\n      - main", oci_wf)
        self.assertNotIn('tags:\n      - "v*"', oci_wf)
        self.assertNotIn("tags:\n      - 'v*'", oci_wf)
        self.assertNotIn("release:\n    types:\n      - published", oci_wf)
        self.assertIn(
            'git diff --quiet "$latest_build_sha" "$RELEASE_SHA" -- "${build_paths[@]}"',
            wf,
            "release.yaml must verify zero build-path diff before promoting a build-path ancestor",
        )
        self.assertIn(
            'verify_revision_label "${GHCR_REPO}@${ghcr_d}" "$RELEASE_SHA"',
            wf,
            "release.yaml must verify SLSA provenance revision for resolved sha-<short12> digest",
        )

    def test_release_workflow_inline_scout_and_zero_secret_scripts(self) -> None:
        import textwrap

        wf = RELEASE_WF_PATH.read_text(encoding="utf-8")
        blocks = re.findall(r"<<'PY'\n(.*?)\n[ \t]*PY\n", wf, flags=re.S)
        self.assertEqual(len(blocks), 3, "Expected 3 inline Python blocks in release.yaml")

        scout_script = textwrap.dedent(blocks[0])
        zero_secret_script = textwrap.dedent(blocks[2])

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            full_s = t / "full.sarif.json"
            gate_s = t / "gate.sarif.json"
            norm_j = t / "norm.json"
            sum_j = t / "summary.json"
            full_s.write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "tool": {
                                    "driver": {
                                        "rules": [
                                            {
                                                "id": "CVE-2026-0001",
                                                "properties": {
                                                    "cvssV3_severity": "CRITICAL",
                                                    "fixed_version": "not fixed",
                                                    "purls": ["pkg:deb/debian/perl-base@5.40"],
                                                },
                                            },
                                            {
                                                "id": "CVE-2026-0002",
                                                "properties": {
                                                    "cvssV3_severity": "HIGH",
                                                    "fixed_version": "not fixed",
                                                    "purls": ["pkg:deb/debian/openssl@3.0"],
                                                },
                                            },
                                        ]
                                    }
                                },
                                "results": [
                                    {"ruleId": "CVE-2026-0001"},
                                    {"ruleId": "CVE-2026-0002"},
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            gate_s.write_text(
                json.dumps({"runs": [{"tool": {"driver": {"rules": []}}, "results": []}]}),
                encoding="utf-8",
            )
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    scout_script,
                    str(full_s),
                    str(gate_s),
                    str(norm_j),
                    str(sum_j),
                    "0",
                    "sha256:" + "b" * 64,
                ],
                check=True,
            )
            summary = json.loads(sum_j.read_text(encoding="utf-8"))
            self.assertEqual(summary["ai-guard-control-dockerhub"]["gate"], "PASS")
            self.assertEqual(summary["ai-guard-control-dockerhub"]["critical"], 0)
            self.assertEqual(summary["ai-guard-control-dockerhub"]["high_fixable"], 0)
            self.assertEqual(summary["ai-guard-control-dockerhub"]["high_unfixed"], 1)

            # Fixable HIGH triggers FAIL closed.
            gate_s.write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "tool": {
                                    "driver": {
                                        "rules": [
                                            {
                                                "id": "CVE-2026-9999",
                                                "properties": {
                                                    "cvssV3_severity": "HIGH",
                                                    "fixed_version": "3.0.15",
                                                    "purls": ["pkg:deb/debian/openssl@3.0"],
                                                },
                                            }
                                        ]
                                    }
                                },
                                "results": [{"ruleId": "CVE-2026-9999"}],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    scout_script,
                    str(full_s),
                    str(gate_s),
                    str(norm_j),
                    str(sum_j),
                    "2",
                    "sha256:" + "b" * 64,
                ],
                check=True,
            )
            summary_fail = json.loads(sum_j.read_text(encoding="utf-8"))
            self.assertEqual(summary_fail["ai-guard-control-dockerhub"]["gate"], "FAIL")
            self.assertEqual(summary_fail["ai-guard-control-dockerhub"]["high_fixable"], 1)

            # Zero-secret scanner blocks leaked token and passes clean outputs.
            notes = t / "notes.md"
            adir = t / "assets"
            sdir = t / "sec"
            idir = t / "img"
            adir.mkdir()
            sdir.mkdir()
            idir.mkdir()
            notes.write_text("# Clean\n", encoding="utf-8")
            (adir / "release-manifest-v1.0.1-rc.0.json").write_text("{}\n", encoding="utf-8")
            ok_proc = subprocess.run(
                [sys.executable, "-c", zero_secret_script, str(notes), str(adir), str(sdir), str(idir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

            (sdir / "bad.json").write_text('{"leak": "dckr_oat_synthetic123456"}', encoding="utf-8")
            fail_proc = subprocess.run(
                [sys.executable, "-c", zero_secret_script, str(notes), str(adir), str(sdir), str(idir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)
            self.assertIn("docker_oat", fail_proc.stderr)

    def test_render_release_notes_calver_v1_1_and_legacy_previous_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            repo = tdir / "repo"
            repo.mkdir()
            _run_git(repo, "init")
            _run_git(repo, "config", "user.name", "OVPT Test")
            _run_git(repo, "config", "user.email", "test@ovpt.invalid")

            (repo / "README.md").write_text("v1.0.0\n", encoding="utf-8")
            _run_git(repo, "add", "README.md")
            _run_git(repo, "commit", "-m", "chore: release 1.0.0")
            _run_git(repo, "tag", "v1.0.0")

            (repo / "README.md").write_text("v26.12.20.0\n", encoding="utf-8")
            _run_git(repo, "add", "README.md")
            _run_git(repo, "commit", "-m", "fix(conc): resolve P2-CONC-01 OIDC write-epoch contention")
            head_sha = _run_git(repo, "rev-parse", "HEAD")

            for tag, expect_pre in (("v26.12.20.0-rc.0", True), ("v26.12.20.0", False)):
                out_md = tdir / f"notes-{tag}.md"
                out_json = tdir / f"manifest-{tag}.json"
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(RENDER_SCRIPT),
                        "--manifest",
                        str(MANIFEST_PATH),
                        "--tag",
                        tag,
                        "--commit-sha",
                        head_sha,
                        "--prerelease",
                        "auto",
                        "--repo-dir",
                        str(repo),
                        "--out-md",
                        str(out_md),
                        "--out-json",
                        str(out_json),
                        "--fail-on-gate",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"tag={tag} stderr={proc.stderr}")
                receipt = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(receipt["tag"], tag)
                self.assertEqual(receipt["previous_tag"], "v1.0.0")
                self.assertEqual(receipt["prerelease"], expect_pre)

            for bad_tag in ("26.12.20.0", "v2026.12.20.0", "v26.13.01.0"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(RENDER_SCRIPT),
                        "--manifest",
                        str(MANIFEST_PATH),
                        "--tag",
                        bad_tag,
                        "--commit-sha",
                        head_sha,
                        "--repo-dir",
                        str(repo),
                        "--out-md",
                        str(tdir / "bad.md"),
                        "--out-json",
                        str(tdir / "bad.json"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"invalid tag {bad_tag} must be rejected")

    def test_release_workflow_oci_resolve_single_writer_and_fail_closed_behavior(self) -> None:
        import os
        import stat
        import textwrap

        wf = RELEASE_WF_PATH.read_text(encoding="utf-8")
        marker = "      - name: Resolve OCI digests without rebuild (read-only pre-gate)\n"
        start = wf.index(marker)
        end = wf.index("\n      - name: Docker Scout CVE scan", start)
        step_block = wf[start:end]
        run_marker = "        run: |\n"
        script = textwrap.dedent(step_block[step_block.index(run_marker) + len(run_marker) :])

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            repo = tdir / "repo"
            repo.mkdir()
            _run_git(repo, "init")
            _run_git(repo, "config", "user.name", "OVPT Test")
            _run_git(repo, "config", "user.email", "test@ovpt.invalid")

            # Commit 1: touches build path (src/)
            (repo / "src").mkdir()
            (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "feat: build commit 1")
            c1 = _run_git(repo, "rev-parse", "HEAD")

            # Commit 2: docs-only (zero build-path diff vs c1)
            (repo / "HANDOFF.md").write_text("docs update\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "docs: update handoff")
            c2 = _run_git(repo, "rev-parse", "HEAD")

            # Commit 3: touches build path (src/)
            (repo / "src" / "main.rs").write_text("fn main() { let _ = 1; }\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "fix: build commit 3")
            c3 = _run_git(repo, "rev-parse", "HEAD")

            bin_dir = tdir / "bin"
            bin_dir.mkdir()
            docker_shim = bin_dir / "docker"
            docker_shim.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env python3
                    import json, os, sys
                    state = json.loads(open(os.environ["FAKE_OCI_STATE"], encoding="utf-8").read())
                    # Expected: docker buildx imagetools inspect <ref> --format <fmt>
                    args = sys.argv[1:]
                    ref = args[3]
                    fmt = args[5]
                    if fmt == "{{.Manifest.Digest}}":
                        entry = state.get(ref)
                        if not entry:
                            print("ERROR: manifest unknown", file=sys.stderr)
                            sys.exit(1)
                        print(entry["digest"])
                        sys.exit(0)
                    if fmt == "{{json .Provenance}}":
                        entry = state.get(ref)
                        if not entry:
                            print("ERROR: manifest unknown", file=sys.stderr)
                            sys.exit(1)
                        print(json.dumps({
                            "SLSA": {
                                "metadata": {
                                    "https://mobyproject.org/buildkit@v1#metadata": {
                                        "vcs": {"revision": entry["revision"]}
                                    }
                                }
                            }
                        }))
                        sys.exit(0)
                    sys.exit(2)
                    """
                ),
                encoding="utf-8",
            )
            docker_shim.chmod(docker_shim.stat().st_mode | stat.S_IXUSR)

            d1 = "sha256:" + "1" * 64
            d3 = "sha256:" + "3" * 64
            d_bad = "sha256:" + "9" * 64
            ghcr = "ghcr.io/ovpt-production/ai-guard-control"
            dh = "docker.io/dolicorp/ai-guard-control"

            def run_case(
                name: str,
                release_sha: str,
                release_tag: str,
                dry_run: str,
                registry: dict[str, dict[str, str]],
            ) -> tuple[int, dict[str, str], str]:
                case_tmp = tdir / f"tmp-{name}"
                (case_tmp / "ovpt-work").mkdir(parents=True)
                state_file = case_tmp / "oci-state.json"
                state_file.write_text(json.dumps(registry), encoding="utf-8")
                gh_out = case_tmp / "github_output.txt"
                gh_out.write_text("", encoding="utf-8")
                env = {
                    "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "LC_ALL": "C",
                    "RUNNER_TEMP": str(case_tmp),
                    "GITHUB_OUTPUT": str(gh_out),
                    "GHCR_REPO": ghcr,
                    "DOCKERHUB_REPO": dh,
                    "RELEASE_SHA": release_sha,
                    "RELEASE_TAG": release_tag,
                    "DRY_RUN": dry_run,
                    "FAKE_OCI_STATE": str(state_file),
                }
                proc = subprocess.run(
                    ["/bin/bash", "-c", script],
                    cwd=str(repo),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                outputs = {}
                for line in gh_out.read_text(encoding="utf-8").splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        outputs[k] = v
                return proc.returncode, outputs, proc.stdout + proc.stderr

            # Case 1: Normal live tag cut on build commit c1 (sha-<c1> on GHCR & Docker Hub)
            rc, out, log = run_case(
                "live_exact_sha",
                c1,
                "v26.12.22.0",
                "false",
                {
                    f"{ghcr}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                    f"{ghcr}@{d1}": {"digest": d1, "revision": c1},
                    f"{dh}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                },
            )
            self.assertEqual(rc, 0, log)
            self.assertEqual(out["digest"], d1)
            self.assertEqual(out["source_tag"], f"sha-{c1[:12]}")
            self.assertEqual(out["source_commit"], c1)

            # Case 2: Live tag cut on docs-only commit c2 promotes zero-diff latest_build_sha c1
            rc, out, log = run_case(
                "live_docs_only_promotes_zero_diff_build",
                c2,
                "v26.12.22.0",
                "false",
                {
                    f"{ghcr}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                    f"{ghcr}@{d1}": {"digest": d1, "revision": c1},
                    f"{dh}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                },
            )
            self.assertEqual(rc, 0, log)
            self.assertEqual(out["digest"], d1)
            self.assertEqual(out["source_tag"], f"sha-{c1[:12]}")
            self.assertEqual(out["source_commit"], c1)

            # Case 3: Fail-closed when build commit c3 lacks sha-<c3> in live mode (never uses stale c1)
            rc, _, log = run_case(
                "live_build_commit_missing_fails_closed",
                c3,
                "v26.12.22.0",
                "false",
                {
                    f"{ghcr}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                    f"{ghcr}@{d1}": {"digest": d1, "revision": c1},
                    f"{dh}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                },
            )
            self.assertNotEqual(rc, 0, "Live release must fail closed when latest build commit is unpublished")
            self.assertIn("No published GHCR OCI digest found", log)

            # Case 4: Pre-existing :<tag> pointing to wrong commit fails closed immediately
            rc, _, log = run_case(
                "live_existing_tag_wrong_commit_fails_closed",
                c3,
                "v26.12.22.0",
                "false",
                {
                    f"{ghcr}:v26.12.22.0": {"digest": d_bad, "revision": c1},
                    f"{ghcr}@{d_bad}": {"digest": d_bad, "revision": c1},
                    f"{ghcr}:sha-{c3[:12]}": {"digest": d3, "revision": c3},
                    f"{ghcr}@{d3}": {"digest": d3, "revision": c3},
                    f"{dh}:sha-{c3[:12]}": {"digest": d3, "revision": c3},
                },
            )
            self.assertNotEqual(rc, 0, "Pre-existing tag with mismatched revision must fail closed")
            self.assertIn("does not match commit", log)

            # Case 5: Idempotent live retry when :<tag> already matches c3 on both GHCR & Docker Hub
            rc, out, log = run_case(
                "live_existing_tag_matching_commit_idempotent",
                c3,
                "v26.12.22.0",
                "false",
                {
                    f"{ghcr}:v26.12.22.0": {"digest": d3, "revision": c3},
                    f"{ghcr}@{d3}": {"digest": d3, "revision": c3},
                    f"{dh}:v26.12.22.0": {"digest": d3, "revision": c3},
                },
            )
            self.assertEqual(rc, 0, log)
            self.assertEqual(out["digest"], d3)
            self.assertEqual(out["source_tag"], "v26.12.22.0")
            self.assertEqual(out["source_commit"], c3)

            # Case 6: Dry-run on unpublished build commit c3 falls back cleanly to ancestor c1
            rc, out, log = run_case(
                "dry_run_ancestor_fallback",
                c3,
                "v26.12.22.0-rc.0",
                "true",
                {
                    f"{ghcr}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                    f"{ghcr}@{d1}": {"digest": d1, "revision": c1},
                    f"{dh}:sha-{c1[:12]}": {"digest": d1, "revision": c1},
                },
            )
            self.assertEqual(rc, 0, log)
            self.assertEqual(out["digest"], d1)
            self.assertEqual(out["source_commit"], c1)

    def test_fiab049_calver_gregorian_validation_and_macos_monotonic_version_policy(self) -> None:
        import textwrap

        wf = RELEASE_WF_PATH.read_text(encoding="utf-8")
        m = re.search(
            r"- name: Validate manual release selection\n.*?run: \|\n(.*?)\n      - ",
            wf,
            re.S,
        )
        self.assertIsNotNone(m, "release.yaml selection step missing")
        assert m is not None
        script = textwrap.dedent(m.group(1))

        for tag, expected_rc in [
            ("v26.12.20.0", 0),
            ("v28.02.29.2-rc.1", 0),
            ("v26.02.29.0", 1),
            ("v1.2.3", 1),
            ("v26.04.31.0", 1),
        ]:
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as td:
                out = Path(td) / "out.txt"
                proc = subprocess.run(
                    ["/bin/bash", "-c", script],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "LC_ALL": "C.UTF-8",
                        "GITHUB_EVENT_NAME": "workflow_dispatch",
                        "GITHUB_REF": "refs/heads/main",
                        "INPUT_TAG": tag,
                        "INPUT_VERSION": "",
                        "INPUT_RELEASE_NAME": "",
                        "INPUT_PRERELEASE": "auto",
                        "INPUT_DRAFT": "true",
                        "INPUT_DRY_RUN": "true",
                        "INPUT_RELEASE_NOTES": "",
                        "INPUT_PLATFORMS": "all",
                        "TMPDIR": td,
                        "GITHUB_OUTPUT": str(out),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    expected_rc,
                    f"tag={tag} expected rc={expected_rc}, got {proc.returncode}: {proc.stdout} {proc.stderr}",
                )

        # Renderer fail-closed Gregorian validation matches release.yaml
        head_sha = _run_git(REPO_ROOT, "rev-parse", "HEAD")
        for bad_tag in ("v26.02.29.0", "v1.2.3"):
            with self.subTest(renderer_bad_tag=bad_tag), tempfile.TemporaryDirectory() as td:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(RENDER_SCRIPT),
                        "--manifest",
                        str(MANIFEST_PATH),
                        "--tag",
                        bad_tag,
                        "--commit-sha",
                        head_sha,
                        "--repo-dir",
                        str(REPO_ROOT),
                        "--out-md",
                        str(Path(td) / "n.md"),
                        "--out-json",
                        str(Path(td) / "m.json"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"renderer must reject {bad_tag}")

        # Locked OVPT macOS strictly monotonic mapping policy (ai-guard ships CLI tarballs only;
        # no .app/.dmg/Info.plist; CFBundle mapping locked for strict monotonicity across
        # transition from legacy v1.0.0, 2 days, 2 fixes, month/year boundaries, RC < stable).
        def macos_bundle_tuple(calver_tag: str) -> tuple[int, int, int]:
            mt = re.fullmatch(
                r"v(\d{2})\.(\d{2})\.(\d{2})\.(\d+)(?:-rc\.(\d+))?",
                calver_tag,
            )
            assert mt is not None, f"bad calver {calver_tag}"
            yy, mm, dd, fix = int(mt.group(1)), int(mt.group(2)), int(mt.group(3)), int(mt.group(4))
            rc = int(mt.group(5)) if mt.group(5) is not None else None
            offset = (1 + rc) if rc is not None else 99_999
            assert offset <= 99_999
            return (yy, mm * 100 + dd, fix * 100_000 + offset)

        ordered_tags = [
            "v26.12.20.0-rc.0",
            "v26.12.20.0-rc.1",
            "v26.12.20.0",
            "v26.12.20.1-rc.0",
            "v26.12.20.1",
            "v26.12.21.0",
            "v26.12.31.0",
            "v27.01.01.0",
            "v28.02.29.2-rc.1",
            "v28.02.29.2",
        ]
        tuples = [(1, 0, 0)] + [macos_bundle_tuple(t) for t in ordered_tags]
        for prev, curr in zip(tuples, tuples[1:]):
            self.assertLess(prev, curr, f"macOS monotonic version violation: {prev} >= {curr}")

    def test_comp008_license_notice_deny_and_front_runtime_licenses_coherent(self) -> None:
        self.assertTrue((REPO_ROOT / "LICENSE").is_file())
        self.assertTrue((REPO_ROOT / "NOTICE").is_file())
        self.assertTrue((REPO_ROOT / "deny.toml").is_file())
        self.assertIn("Apache License", (REPO_ROOT / "LICENSE").read_text(encoding="utf-8"))
        self.assertIn("Apache License", (REPO_ROOT / "NOTICE").read_text(encoding="utf-8"))
        allowed = {
            "MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "0BSD",
            "Apache-2.0", "CC0-1.0", "BlueOak-1.0.0", "Python-2.0",
        }
        lock = json.loads((REPO_ROOT / "front" / "package-lock.json").read_text(encoding="utf-8"))
        runtime_count = 0
        for pkg_path, meta in lock.get("packages", {}).items():
            if not pkg_path or meta.get("dev"):
                continue
            runtime_count += 1
            lic = str(meta.get("license") or "").strip()
            tokens = [t.strip("()") for t in lic.replace(" AND ", " ").replace(" OR ", " ").split() if t]
            self.assertTrue(tokens, f"Missing license for runtime npm package {pkg_path}")
            for tok in tokens:
                self.assertIn(tok, allowed, f"Incompatible runtime npm license {lic} on {pkg_path}")
        self.assertGreater(runtime_count, 0)

    def test_m183_cosign_verify_backoff_retry_and_fail_closed(self) -> None:
        import textwrap

        wf = RELEASE_WF_PATH.read_text(encoding="utf-8")
        m = re.search(
            r"- name: Sign and verify promoted OCI digests via pinned Cosign \(COMP-041, live release only\)\n"
            r".*?run: \|\n(.*?)\n      - name: Attest SLSA v1 Build Provenance",
            wf,
            re.S,
        )
        self.assertIsNotNone(m, "release.yaml Cosign sign/verify step missing")
        assert m is not None
        script = textwrap.dedent(m.group(1))

        self.assertIn("verify_cosign_with_retry", script)
        self.assertNotIn("|| true", script)
        self.assertIn("backoff_delays=(5 5 10 10)", script)

        digest = "sha256:" + ("a" * 64)

        def run_case(
            *,
            mode: str,
            fail_count_before_ok: int,
            dockerhub_enabled: str = "true",
        ) -> tuple[int, str, list[str], list[str]]:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                tools_dir = td_path / "tools"
                shim_bin = td_path / "shim-bin"
                tools_dir.mkdir()
                shim_bin.mkdir()
                cosign_log = td_path / "cosign.log"
                sleep_log = td_path / "sleep.log"
                state_dir = td_path / "state"
                state_dir.mkdir()

                cosign_shim = tools_dir / "cosign"
                cosign_shim.write_text(
                    "#!/usr/bin/env python3\n"
                    "import hashlib, os, pathlib, sys\n"
                    "args = sys.argv[1:]\n"
                    "log = pathlib.Path(os.environ['TEST_COSIGN_LOG'])\n"
                    "with log.open('a', encoding='utf-8') as fh:\n"
                    "    fh.write(' '.join(args) + '\\n')\n"
                    "cmd = args[0] if args else ''\n"
                    "if cmd == 'public-key':\n"
                    "    print('-----BEGIN PUBLIC KEY-----\\nTEST\\n-----END PUBLIC KEY-----')\n"
                    "    raise SystemExit(0)\n"
                    "if cmd == 'sign':\n"
                    "    raise SystemExit(0)\n"
                    "if cmd == 'verify':\n"
                    "    target = args[-1]\n"
                    "    key = hashlib.sha256(target.encode()).hexdigest()[:16]\n"
                    "    cfile = pathlib.Path(os.environ['TEST_STATE_DIR']) / key\n"
                    "    n = int(cfile.read_text()) + 1 if cfile.exists() else 1\n"
                    "    cfile.write_text(str(n))\n"
                    "    fail_n = int(os.environ['TEST_VERIFY_FAIL_COUNT'])\n"
                    "    if n <= fail_n:\n"
                    "        sys.stderr.write(f'transient propagation delay attempt={n} ref={target}\\n')\n"
                    "        raise SystemExit(1)\n"
                    "    raise SystemExit(0)\n"
                    "raise SystemExit(2)\n",
                    encoding="utf-8",
                )
                cosign_shim.chmod(0o755)

                sleep_shim = shim_bin / "sleep"
                sleep_shim.write_text(
                    "#!/usr/bin/env python3\n"
                    "import os, pathlib, sys\n"
                    "with pathlib.Path(os.environ['TEST_SLEEP_LOG']).open('a', encoding='utf-8') as fh:\n"
                    "    fh.write(' '.join(sys.argv[1:]) + '\\n')\n",
                    encoding="utf-8",
                )
                sleep_shim.chmod(0o755)

                env = {
                    "PATH": f"{shim_bin}:/usr/bin:/bin",
                    "LC_ALL": "C.UTF-8",
                    "RUNNER_TEMP": str(td_path),
                    "GHCR_REPO": "ghcr.io/ovpt-production/ai-guard-control",
                    "DOCKERHUB_REPO": "docker.io/dolicorp/ai-guard-control",
                    "DOCKERHUB_ENABLED": dockerhub_enabled,
                    "RESOLVED_DIGEST": digest,
                    "RELEASE_TAG": "v26.12.26.0",
                    "GITHUB_REPOSITORY": "ovpt-production/ai-guard",
                    "COSIGN_PRIVATE_KEY": "FAKE-SOVEREIGN-KEY" if mode == "sovereign-key" else "",
                    "COSIGN_PASSWORD": "" if mode == "sovereign-key" else "",
                    "TEST_COSIGN_LOG": str(cosign_log),
                    "TEST_SLEEP_LOG": str(sleep_log),
                    "TEST_STATE_DIR": str(state_dir),
                    "TEST_VERIFY_FAIL_COUNT": str(fail_count_before_ok),
                }
                proc = subprocess.run(
                    ["/bin/bash", "-c", script],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                c_lines = cosign_log.read_text(encoding="utf-8").splitlines() if cosign_log.exists() else []
                s_lines = sleep_log.read_text(encoding="utf-8").splitlines() if sleep_log.exists() else []
                return proc.returncode, proc.stdout + "\n" + proc.stderr, c_lines, s_lines

        # 1. Keyless OIDC transient delay: 3 failures then 4th attempt passes on both GHCR & Docker Hub
        rc, out, clines, slines = run_case(mode="keyless-oidc", fail_count_before_ok=3, dockerhub_enabled="true")
        self.assertEqual(rc, 0, out)
        self.assertIn("COSIGN_SIGNED_VERIFIED mode=keyless-oidc ref=ghcr.io/ovpt-production/ai-guard-control@" + digest, out)
        self.assertIn("COSIGN_SIGNED_VERIFIED mode=keyless-oidc ref=docker.io/dolicorp/ai-guard-control@" + digest, out)
        verify_lines = [ln for ln in clines if ln.startswith("verify ")]
        self.assertEqual(len(verify_lines), 8)  # 4 attempts x 2 refs
        self.assertTrue(all("--certificate-oidc-issuer https://token.actions.githubusercontent.com" in ln for ln in verify_lines))
        self.assertEqual(slines, ["5", "5", "10", "5", "5", "10"])

        # 2. Sovereign key transient delay: 4 failures then 5th attempt passes
        rc, out, clines, slines = run_case(mode="sovereign-key", fail_count_before_ok=4, dockerhub_enabled="false")
        self.assertEqual(rc, 0, out)
        self.assertIn("COSIGN_SIGNED_VERIFIED mode=sovereign-key ref=ghcr.io/ovpt-production/ai-guard-control@" + digest, out)
        verify_lines = [ln for ln in clines if ln.startswith("verify ")]
        self.assertEqual(len(verify_lines), 5)
        self.assertTrue(all("--insecure-ignore-tlog" in ln for ln in verify_lines))
        self.assertEqual(slines, ["5", "5", "10", "10"])

        # 3. Fail-closed counterproof: persistent invalid signature fails after exactly 5 attempts (both modes)
        for mode in ("keyless-oidc", "sovereign-key"):
            rc, out, clines, slines = run_case(mode=mode, fail_count_before_ok=99, dockerhub_enabled="false")
            self.assertNotEqual(rc, 0, f"{mode} must fail closed when all 5 verify attempts fail")
            self.assertNotIn("COSIGN_SIGNED_VERIFIED", out)
            self.assertIn("Cosign verify failed after 5/5 attempts", out)
            verify_lines = [ln for ln in clines if ln.startswith("verify ")]
            self.assertEqual(len(verify_lines), 5, f"{mode} must attempt verify exactly 5 times")
            self.assertEqual(slines, ["5", "5", "10", "10"], f"{mode} must not sleep after final 5th failure")


if __name__ == "__main__":
    unittest.main()
