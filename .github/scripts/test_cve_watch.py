#!/usr/bin/env python3
"""Unit tests for canonical cve_watch.py (Python 3 stdlib only, identical across all 7 repos)."""
from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cve_watch as cw  # noqa: E402


class TestSemverAndTags(unittest.TestCase):
    def test_next_tag_computes_calver_from_calver_and_legacy_semver(self) -> None:
        today = dt.date(2026, 12, 19)
        self.assertEqual(
            cw.compute_next_tag(["v1.0.0", "v1.0.2", "v1.0.1", "v0.9.9"], today_utc=today),
            "v26.12.19.0",
        )
        self.assertEqual(
            cw.compute_next_tag(["v26.12.18.2", "v26.12.19.0", "v26.12.19.1"], today_utc=today),
            "v26.12.19.2",
        )
        self.assertEqual(
            cw.compute_next_tag(["v26.12.18.0", "v26.12.18.1"], today_utc=today),
            "v26.12.19.0",
        )

    def test_next_tag_ignores_non_matching_and_returns_no_base_tag(self) -> None:
        today = dt.date(2026, 12, 19)
        self.assertEqual(cw.compute_next_tag([], today_utc=today), "NO_BASE_TAG")
        self.assertEqual(
            cw.compute_next_tag(["V0.0.1", "1.0.0", "v1.0.0-rc1", "v26.12.19.0-rc.0", "release-1"], today_utc=today),
            "NO_BASE_TAG",
        )

    def test_is_safe_remediation_path_rejects_build_artifacts(self) -> None:
        self.assertTrue(cw.is_safe_remediation_path("backend/audit/Cargo.lock"))
        self.assertTrue(cw.is_safe_remediation_path(".github/cve-base-refresh.txt"))
        self.assertTrue(cw.is_safe_remediation_path("infra/v1/Dockerfile.rust-runtime"))
        self.assertFalse(cw.is_safe_remediation_path("backend/models/target/debug/libfoo.rlib"))
        self.assertFalse(cw.is_safe_remediation_path("web/node_modules/pkg/index.js"))
        self.assertFalse(cw.is_safe_remediation_path("web/dist/app.js"))
        self.assertFalse(cw.is_safe_remediation_path(".venv/bin/python"))
        self.assertFalse(cw.is_safe_remediation_path("../outside.txt"))
        self.assertFalse(cw.is_safe_remediation_path("/etc/passwd"))

    def test_current_calendar_version_precedes_the_legacy_train(self) -> None:
        tags = ["v1.0.2", "v26.12.22.9", "v26.12.23.2", "v26.12.23.10", "v26.12.23.11-rc.1"]
        for inventory in (tags, list(reversed(tags))):
            self.assertEqual(cw.select_best_tag(inventory, ["v"]), "v26.12.23.10")
        self.assertEqual(cw.select_best_tag(["v1.0.2", "v1.0.10"], ["v"]), "v1.0.10")
        self.assertEqual(cw.select_best_tag(["main-ref", *tags], ["main-", "v"]), "main-ref")

    def test_semver_compatibility_rules(self) -> None:
        self.assertTrue(cw.is_semver_compatible("1.2.3", "1.2.4", "rust"))
        self.assertTrue(cw.is_semver_compatible("1.2.3", "1.9.0", "rust"))
        self.assertFalse(cw.is_semver_compatible("1.2.3", "2.0.0", "rust"))
        # 0.x minor bump is breaking
        self.assertTrue(cw.is_semver_compatible("0.14.2", "0.14.5", "rust"))
        self.assertFalse(cw.is_semver_compatible("0.14.2", "0.15.0", "rust"))
        self.assertFalse(cw.is_semver_compatible("0.0.3", "0.0.4", "rust"))
        # OS packages remain compatible within distro release
        self.assertTrue(cw.is_semver_compatible("3.0.11-1~deb12u2", "3.0.13-1~deb12u1", "os"))
        self.assertTrue(cw.is_semver_compatible("1:4.13.1-1", "1:4.17.5-0+deb13u1", "os"))

    def test_choose_fixed_version_prefers_minimal_compatible(self) -> None:
        ver, is_major = cw.choose_fixed_version("1.2.0", ["2.0.0", "1.2.5", "1.3.0"], "npm")
        self.assertEqual((ver, is_major), ("1.2.5", False))
        ver, is_major = cw.choose_fixed_version("1.2.0", ["2.1.0", "3.0.0"], "npm")
        self.assertEqual((ver, is_major), ("2.1.0", True))

    def test_calendar_requires_a_real_base_day(self) -> None:
        today = dt.date(2026, 12, 23)
        for tag in ("v26.02.29.4", "v26.04.31.0", "v00.02.30.0"):
            with self.subTest(tag=tag):
                self.assertEqual(cw.compute_next_tag([tag], today_utc=today), "NO_BASE_TAG")
                self.assertIsNone(cw.select_best_tag([tag], ["v"]))
        self.assertEqual(cw.compute_next_tag(["v24.02.29.7"], today_utc=dt.date(2024, 2, 29)), "v24.02.29.8")
        self.assertEqual(cw.compute_next_tag(["v26.02.29.4", "v1.0.2"], today_utc=today), "v26.12.23.0")

    def test_next_refresh_epoch(self) -> None:
        fixed_now = dt.datetime(2026, 12, 17, 12, 0, tzinfo=dt.timezone.utc)
        self.assertEqual(cw.next_refresh_epoch("epoch=2026121700\n", now=fixed_now), "2026121701")
        self.assertEqual(cw.next_refresh_epoch("epoch=2026121705\n", now=fixed_now), "2026121706")
        self.assertEqual(cw.next_refresh_epoch("epoch=2026121699\n", now=fixed_now), "2026121701")


class TestParsersAndClassification(unittest.TestCase):
    def test_trivy_image_parser(self) -> None:
        fixture = {
            "Results": [
                {
                    "Target": "debian:trixie-slim",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0001",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.5.9-1",
                            "FixedVersion": "3.5.10-1~deb13u1",
                            "Severity": "CRITICAL",
                            "Title": "OpenSSL vuln",
                            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2026-0001",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0002",
                            "PkgName": "glibc",
                            "InstalledVersion": "2.41-1",
                            "Severity": "HIGH",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0003",
                            "PkgName": "zlib",
                            "InstalledVersion": "1.3.0",
                            "FixedVersion": "1.3.1",
                            "Severity": "MEDIUM",
                        },
                    ],
                },
                {
                    "Target": "usr/local/bin/app",
                    "Class": "lang-pkgs",
                    "Type": "gobinary",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0004",
                            "PkgName": "golang.org/x/net",
                            "InstalledVersion": "0.30.0",
                            "FixedVersion": "0.31.0",
                            "Severity": "HIGH",
                        }
                    ],
                },
            ]
        }
        parsed = cw.deduplicate_findings(cw.parse_trivy_json(fixture, "app-img", "trivy-image"))
        by_id = {f.vuln_id: f for f in parsed}
        self.assertEqual(by_id["CVE-2026-0001"].category, "fixable_critical")
        self.assertEqual(by_id["CVE-2026-0002"].category, "unfixable_high")
        self.assertEqual(by_id["CVE-2026-0003"].category, "medium_low")
        self.assertEqual(by_id["CVE-2026-0004"].category, "manual_major")

    def test_docker_scout_sarif_parser(self) -> None:
        fixture = {
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "rules": [
                                {
                                    "id": "CVE-2026-1000",
                                    "shortDescription": {"text": "Scout issue"},
                                    "helpUri": "https://scout.docker.com/v/CVE-2026-1000",
                                    "properties": {
                                        "cvssV3_severity": "CRITICAL",
                                        "purl": "pkg:deb/debian/openssl@3.5.9-1?os_name=debian",
                                        "fixed_version": "3.5.10-1~deb13u1",
                                    },
                                }
                            ]
                        }
                    },
                    "results": [{"ruleId": "CVE-2026-1000", "message": {"text": "Vulnerable"}}],
                }
            ]
        }
        parsed = cw.deduplicate_findings(cw.parse_scout_sarif(fixture, "app-img"))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].package, "openssl")
        self.assertEqual(parsed[0].ecosystem, "os")
        self.assertEqual(parsed[0].category, "fixable_critical")

    def test_cargo_deny_and_audit_and_ignores(self) -> None:
        ndjson = json.dumps({
            "type": "diagnostic",
            "fields": {
                "code": "A001",
                "severity": "error",
                "advisory": {
                    "id": "RUSTSEC-2026-0010",
                    "package": "ring",
                    "title": "Minor fix in ring",
                    "versions": {"patched": [">=0.17.12"]},
                },
                "graphs": [{"Krate": {"name": "ring", "version": "0.17.10"}}],
            },
        })
        audit_json = {
            "vulnerabilities": {
                "list": [
                    {
                        "advisory": {"id": "RUSTSEC-2026-0010", "package": "ring", "title": "Minor fix in ring", "cvss": "7.8"},
                        "package": {"name": "ring", "version": "0.17.10"},
                        "versions": {"patched": [">=0.17.12"]},
                    },
                    {
                        "advisory": {"id": "RUSTSEC-2026-0099", "package": "hyper", "title": "Major fix", "cvss": "9.1"},
                        "package": {"name": "hyper", "version": "0.14.28"},
                        "versions": {"patched": [">=1.0.0"]},
                    },
                ]
            }
        }
        merged = cw.deduplicate_findings(
            cw.parse_cargo_deny_ndjson(ndjson, "Cargo.lock") + cw.parse_cargo_audit_json(audit_json, "Cargo.lock")
        )
        by_id = {f.vuln_id: f for f in merged}
        self.assertEqual(by_id["RUSTSEC-2026-0010"].scanner, "cargo-deny+cargo-audit")
        self.assertEqual(by_id["RUSTSEC-2026-0010"].category, "fixable_high")
        self.assertEqual(by_id["RUSTSEC-2026-0099"].category, "manual_major")

        with tempfile.TemporaryDirectory() as td:
            deny = Path(td) / "deny.toml"
            deny.write_text('[advisories]\nignore = [\n  "RUSTSEC-2026-0099", # reviewed\n]\n')
            self.assertEqual(cw.parse_deny_toml_ignores(deny), {"RUSTSEC-2026-0099"})

    def test_npm_and_pnpm_audit_parsers(self) -> None:
        npm_fixture = {
            "vulnerabilities": {
                "lodash": {
                    "severity": "high",
                    "range": "<4.17.22",
                    "fixAvailable": {"name": "lodash", "version": "4.17.22", "isSemVerMajor": False},
                    "via": [{"name": "lodash", "severity": "high", "title": "Proto pollution", "url": "https://github.com/advisories/GHSA-1111"}],
                },
                "vite": {
                    "severity": "critical",
                    "range": "5.0.0",
                    "fixAvailable": {"name": "vite", "version": "6.0.0", "isSemVerMajor": True},
                    "via": [{"name": "vite", "severity": "critical", "title": "FS bypass", "url": "https://github.com/advisories/GHSA-2222"}],
                },
                "transitive": {
                    "severity": "high",
                    "range": "<5.0.0",
                    "fixAvailable": True,
                    "via": [{"name": "transitive", "severity": "high", "title": "Transitive", "url": "https://github.com/advisories/GHSA-4444"}],
                },
            }
        }
        npm_res = {f.vuln_id: f for f in cw.deduplicate_findings(cw.parse_npm_audit_json(npm_fixture, "package-lock.json"))}
        self.assertEqual(npm_res["GHSA-1111"].category, "fixable_high")
        self.assertEqual(npm_res["GHSA-2222"].category, "manual_major")
        self.assertEqual(npm_res["GHSA-4444"].category, "fixable_high")

        pnpm_fixture = {
            "advisories": {
                "123": {
                    "module_name": "cross-spawn",
                    "github_advisory_id": "GHSA-3333",
                    "cves": ["CVE-2024-21538"],
                    "severity": "high",
                    "title": "ReDoS",
                    "patched_versions": ">=7.0.5",
                    "findings": [{"version": "7.0.3"}],
                }
            }
        }
        pnpm_res = cw.deduplicate_findings(cw.parse_pnpm_audit_json(pnpm_fixture, "apps/web/pnpm-lock.yaml"))
        self.assertEqual(len(pnpm_res), 1)
        self.assertEqual(pnpm_res[0].category, "fixable_high")

    def test_pip_audit_parser_and_hashed_flag(self) -> None:
        fixture = {
            "dependencies": [
                {
                    "name": "cryptography",
                    "version": "44.0.0",
                    "vulns": [{"id": "PYSEC-2026-1", "fix_versions": ["44.0.2"], "aliases": ["CVE-2026-7777"]}],
                }
            ]
        }
        plain = cw.deduplicate_findings(cw.parse_pip_audit_json(fixture, "ia/requirements-qa.txt", hashed=False))
        self.assertEqual(plain[0].category, "fixable_high")
        hashed = cw.deduplicate_findings(cw.parse_pip_audit_json(fixture, "req.txt", hashed=True))
        self.assertEqual(hashed[0].category, "manual_major")

    def test_binary_finding_and_sarif_export(self) -> None:
        f_med = cw.Finding(
            vuln_id="BIN-DRIFT-TRIVY",
            scanner="pinned-binaries",
            ecosystem="binary",
            target=".github/scripts/cve_watch.py",
            package="trivy",
            installed_version="0.76.0",
            fixed_version="0.77.0",
            severity="MEDIUM",
        )
        f_high = cw.Finding(
            vuln_id="BIN-DRIFT-COSIGN",
            scanner="pinned-binaries",
            ecosystem="binary",
            target=".github/workflows/release.yaml",
            package="cosign",
            installed_version="v2.4.0",
            fixed_version="v3.1.7",
            severity="HIGH",
        )
        f_high_unfixed = cw.Finding(
            vuln_id="BIN-UNFIXED-TOOL",
            scanner="pinned-binaries",
            ecosystem="binary",
            target=".github/scripts/cve_watch.py",
            package="tool-x",
            installed_version="1.0.0",
            fixed_version="",
            severity="HIGH",
        )
        res = cw.deduplicate_findings([f_med, f_high, f_high_unfixed])
        self.assertEqual([r.category for r in res], ["manual_binary", "manual_binary", "manual_binary"])

        sarif_default = cw.build_sarif(res)
        self.assertEqual(sarif_default["version"], "2.1.0")
        default_results = sarif_default["runs"][0]["results"]
        self.assertEqual(len(default_results), 1)
        self.assertEqual(default_results[0]["ruleId"], "BIN-DRIFT-COSIGN")
        self.assertEqual(
            sarif_default["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "7.5",
        )

        sarif_all = cw.build_sarif(res, actionable_only=False)
        self.assertEqual(len(sarif_all["runs"][0]["results"]), 3)
        self.assertEqual(
            {r["ruleId"] for r in sarif_all["runs"][0]["results"]},
            {"BIN-DRIFT-COSIGN", "BIN-DRIFT-TRIVY", "BIN-UNFIXED-TOOL"},
        )

    def test_build_sarif_filters_unfixed_and_medium_low_prevents_severity_bleed_and_deduplicates(self) -> None:
        # 1. unfixable_critical + medium_low -> 0 SARIF result (empty valid SARIF v2.1.0)
        unfixed_crit = cw.Finding(
            vuln_id="CVE-2026-151128",
            scanner="docker-scout",
            ecosystem="os",
            target="ai-guard-control",
            package="perl-base",
            installed_version=">0",
            fixed_version="",
            severity="CRITICAL",
        )
        unfixed_med = cw.Finding(
            vuln_id="CVE-2026-151128",
            scanner="trivy-image",
            ecosystem="os",
            target="ai-guard-control",
            package="perl-base",
            installed_version="5.40.1-6+deb13u1",
            fixed_version="",
            severity="MEDIUM",
        )
        unfixed_high = cw.Finding(
            vuln_id="CVE-2026-76642",
            scanner="trivy-image",
            ecosystem="os",
            target="ai-guard-control",
            package="bsdutils",
            installed_version="1:2.41.5-0+deb13u1",
            fixed_version="",
            severity="HIGH",
        )
        noise = cw.deduplicate_findings([unfixed_crit, unfixed_med, unfixed_high])
        sarif_empty = cw.build_sarif(noise)
        self.assertEqual(sarif_empty["version"], "2.1.0")
        self.assertEqual(sarif_empty["runs"][0]["tool"]["driver"]["rules"], [])
        self.assertEqual(sarif_empty["runs"][0]["results"], [])

        # 2. fixable_critical + fixable_high + manual_major -> included with exact security-severity
        fix_crit = cw.Finding(
            vuln_id="CVE-2026-9001",
            scanner="trivy-image",
            ecosystem="os",
            target="img-one",
            package="openssl",
            installed_version="3.5.0",
            fixed_version="3.5.1",
            severity="CRITICAL",
        )
        fix_high = cw.Finding(
            vuln_id="CVE-2026-9002",
            scanner="cargo-audit",
            ecosystem="rust",
            target="Cargo.lock",
            package="ring",
            installed_version="0.17.10",
            fixed_version="0.17.12",
            severity="HIGH",
        )
        man_major = cw.Finding(
            vuln_id="CVE-2026-9003",
            scanner="cargo-audit",
            ecosystem="rust",
            target="dam-api",
            package="libsqlite3-sys",
            installed_version="0.30.1",
            fixed_version="0.39.0",
            severity="HIGH",
            manual_only=True,
        )
        # Note: deliberately test unclassified finding (empty category) to prove classify_finding auto-runs
        sarif_act = cw.build_sarif([fix_crit, fix_high, man_major])
        rules_by_id = {r["id"]: r for r in sarif_act["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(set(rules_by_id.keys()), {"CVE-2026-9001", "CVE-2026-9002", "CVE-2026-9003"})
        self.assertEqual(rules_by_id["CVE-2026-9001"]["properties"]["security-severity"], "9.0")
        self.assertEqual(rules_by_id["CVE-2026-9002"]["properties"]["security-severity"], "7.5")
        self.assertEqual(rules_by_id["CVE-2026-9003"]["properties"]["security-severity"], "7.5")

        # 3. Same CVE seen in CRITICAL and HIGH -> 2 distinct ruleIds (-critical 9.0, -high 7.5), zero bleed
        bleed_crit = cw.Finding(
            vuln_id="CVE-2026-8888",
            scanner="docker-scout",
            ecosystem="os",
            target="img-a",
            package="libfoo",
            installed_version="1.0",
            fixed_version="1.1",
            severity="CRITICAL",
        )
        bleed_high = cw.Finding(
            vuln_id="CVE-2026-8888",
            scanner="trivy-image",
            ecosystem="os",
            target="img-b",
            package="libbar",
            installed_version="1.0",
            fixed_version="1.1",
            severity="HIGH",
        )
        bleed_all = cw.deduplicate_findings([bleed_crit, bleed_high])
        sarif_bleed = cw.build_sarif(bleed_all)
        bleed_rules = {r["id"]: r for r in sarif_bleed["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(set(bleed_rules.keys()), {"CVE-2026-8888-critical", "CVE-2026-8888-high"})
        self.assertEqual(bleed_rules["CVE-2026-8888-critical"]["properties"]["security-severity"], "9.0")
        self.assertEqual(bleed_rules["CVE-2026-8888-high"]["properties"]["security-severity"], "7.5")
        bleed_res_ids = {r["ruleId"] for r in sarif_bleed["runs"][0]["results"]}
        self.assertEqual(bleed_res_ids, {"CVE-2026-8888-critical", "CVE-2026-8888-high"})

        # 4. Same (CVE, package, installed, fixed) across 3 images -> 1 SARIF result aggregating all 3 targets
        dup_images = cw.deduplicate_findings([
            cw.Finding("CVE-2026-7777", "trivy-image", "library", "img-c", "libsqlite3-sys", "0.30.1", "0.39.0", "HIGH", manual_only=True),
            cw.Finding("CVE-2026-7777", "docker-scout", "library", "img-a", "libsqlite3-sys", "0.30.1", "0.39.0", "HIGH", manual_only=True),
            cw.Finding("CVE-2026-7777", "trivy-image", "library", "img-b", "libsqlite3-sys", "0.30.1", "0.39.0", "HIGH", manual_only=True),
        ])
        sarif_dup = cw.build_sarif(dup_images)
        dup_results = sarif_dup["runs"][0]["results"]
        self.assertEqual(len(dup_results), 1)
        self.assertEqual(dup_results[0]["ruleId"], "CVE-2026-7777")
        self.assertEqual(
            dup_results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            ".github/cve-watch.json",
        )
        msg = dup_results[0]["message"]["text"]
        self.assertIn("targets: img-a, img-b, img-c", msg)
        self.assertIn("via docker-scout+trivy-image", msg)

        # 5. count_by_category & full findings report remain 100% exhaustive
        combined = cw.deduplicate_findings([unfixed_crit, unfixed_med, unfixed_high, fix_crit, fix_high, man_major])
        counts = cw.count_by_category(combined)
        self.assertEqual(counts["unfixable_critical"], 1)
        self.assertEqual(counts["unfixable_high"], 1)
        self.assertEqual(counts["medium_low"], 1)
        self.assertEqual(counts["fixable_critical"], 1)
        self.assertEqual(counts["fixable_high"], 1)
        self.assertEqual(counts["manual_major"], 1)
        sarif_combined = cw.build_sarif(combined)
        self.assertEqual(len(sarif_combined["runs"][0]["results"]), 3)


class TestDockerfileAndGitHelpers(unittest.TestCase):
    def test_parse_final_base_image_and_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            df = Path(td) / "Dockerfile"
            old_sha = "sha256:" + "a" * 64
            new_sha = "sha256:" + "b" * 64
            df.write_text(
                f"FROM rust:1.94-trixie@{old_sha} AS builder\n"
                f"FROM debian:trixie-slim@{old_sha} AS runtime\n"
                "ARG CVE_BASE_REFRESH=0\n"
                "RUN apt-get update && apt-get upgrade -y\n"
                "FROM runtime AS final\n"
            )
            self.assertEqual(cw.parse_final_base_image(df, "final"), f"debian:trixie-slim@{old_sha}")
            changes = cw.refresh_dockerfile_base_digests(df, digest_resolver=lambda ref: new_sha)
            self.assertEqual(len(changes), 2)
            self.assertTrue(cw.bump_dockerfile_refresh_arg(df, "2026121701"))
            content = df.read_text()
            self.assertIn(f"debian:trixie-slim@{new_sha}", content)
            self.assertIn("ARG CVE_BASE_REFRESH=2026121701", content)

    def test_python_requirement_bump_skips_hashed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plain = Path(td) / "req.txt"
            plain.write_text("cryptography==44.0.0\nidna==3.10\n")
            self.assertTrue(cw.bump_python_requirement_line(plain, "cryptography", "44.0.2"))
            self.assertIn("cryptography==44.0.2", plain.read_text())

            hashed = Path(td) / "req-hash.txt"
            hashed.write_text("cryptography==44.0.0 --hash=sha256:deadbeef\n")
            self.assertFalse(cw.bump_python_requirement_line(hashed, "cryptography", "44.0.2"))

    def test_diff_idempotence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            (repo / "f.txt").write_text("v1\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore(test): initial fixture"], cwd=repo, check=True)
            subprocess.run(["git", "checkout", "-q", "-b", "sec/cve-watch"], cwd=repo, check=True)
            (repo / "f.txt").write_text("v2\n")
            subprocess.run(["git", "commit", "-q", "-am", "fix(test): apply v2 update"], cwd=repo, check=True)
            subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
            subprocess.run(["git", "checkout", "-q", "-b", "candidate"], cwd=repo, check=True)
            (repo / "f.txt").write_text("v2\n")
            subprocess.run(["git", "commit", "-q", "-am", "fix(test): apply identical v2 update"], cwd=repo, check=True)
            self.assertTrue(cw.is_diff_identical_to_branch(repo, "HEAD", "sec/cve-watch"))
            (repo / "f.txt").write_text("v3\n")
            subprocess.run(["git", "commit", "-q", "-am", "fix(test): apply distinct v3 update"], cwd=repo, check=True)
            self.assertFalse(cw.is_diff_identical_to_branch(repo, "HEAD", "sec/cve-watch"))

    def test_select_best_tag_skips_attestations(self) -> None:
        tags = ["sha256-abc.att", "sha256-abc.sig", "dev-12345678", "main-87654321", "v1.0.1", "v1.0.2"]
        self.assertEqual(cw.select_best_tag(tags, ["main-", "v"]), "main-87654321")
        self.assertEqual(cw.select_best_tag(tags, ["v", "main-"]), "v1.0.2")

    def test_validate_catches_bad_workflow_and_accepts_good_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "Dockerfile").write_text("FROM scratch\n")
            (root / ".github/cve-base-refresh.txt").write_text("epoch=2026121700\n")
            (root / ".github/cve-watch.json").write_text(json.dumps({
                "target_branch": "main",
                "images": [{"name": "x", "dockerfile": "Dockerfile", "context": "."}],
                "rust": [], "node": [], "python": [], "pinned_binaries": [],
            }))
            good_wf = (
                "name: test\n"
                "on: workflow_dispatch\n"
                "permissions:\n"
                "  actions: read\n"
                "  contents: read\n"
                "concurrency: {group: g, cancel-in-progress: false}\n"
                "jobs:\n"
                "  j:\n"
                f"    runs-on: {cw.EXPECTED_RUNS_ON}\n"
                "    timeout-minutes: 10\n"
                "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
                "    steps:\n"
                "      - uses: actions/checkout@" + "a" * 40 + "\n"
            )
            (root / ".github/workflows/cve-watch.yml").write_text(good_wf)
            (root / ".github/workflows/cve-auto-tag.yml").write_text(good_wf)
            self.assertEqual(cw.validate_repo(root), [])

            # CLD-066: shared CI_RUNS_ON pool must never route privileged CVE jobs.
            shared_override = "${{ vars.CI_RUNS_ON && !github.event.pull_request.head.repo.fork && fromJSON(vars.CI_RUNS_ON) || 'ubuntu-24.04' }}"
            (root / ".github/workflows/cve-watch.yml").write_text(
                good_wf.replace(cw.EXPECTED_RUNS_ON, shared_override)
            )
            self.assertTrue(any("invalid runs-on" in e for e in cw.validate_repo(root)))

            bad_wf = (
                good_wf.replace(cw.EXPECTED_RUNS_ON, "self-hosted")
                .replace("@" + "a" * 40, "@v4")
                .replace("  actions: read\n", "")
                + "      - run: |\n          git add -A\n          gh pr list\n"
            )
            (root / ".github/workflows/cve-watch.yml").write_text(bad_wf)
            errs = cw.validate_repo(root)
            self.assertTrue(any("invalid runs-on" in e for e in errs))
            self.assertTrue(any("40-hex" in e for e in errs))
            self.assertTrue(any("actions: read" in e for e in errs))
            self.assertTrue(any("git add -A" in e for e in errs))
            self.assertTrue(any("gh CLI" in e for e in errs))

    def test_alias_deduplication_and_pinned_tools(self) -> None:
        f1 = cw.Finding("RUSTSEC-2026-0050", "cargo-audit", "rust", "Cargo.lock", "foo", "1.0.0", "1.0.1", "HIGH", aliases=["CVE-2026-5050"])
        f2 = cw.Finding("CVE-2026-5050", "trivy-fs", "rust", "Cargo.lock", "foo", "1.0.0", "1.0.1", "CRITICAL")
        merged = cw.deduplicate_findings([f1, f2])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].vuln_id, "CVE-2026-5050")
        self.assertEqual(merged[0].severity, "CRITICAL")
        self.assertEqual(merged[0].scanner, "cargo-audit+trivy-fs")
        for name, spec in cw.PINNED_TOOLS.items():
            self.assertRegex(spec["sha256"], r"^[0-9a-f]{64}$", f"bad sha256 for {name}")
            self.assertTrue(spec["url"].startswith("https://"), f"non-https url for {name}")

    def test_remediate_reverts_when_rescan_ineffective_and_succeeds_when_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            (repo / "req.txt").write_text("demo==1.0.0\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore(test): initial fixture"], cwd=repo, check=True)

            cfg = {"images": [], "rust": [], "node": [], "python": [{"path": "req.txt"}], "pinned_binaries": []}
            finding = cw.Finding("CVE-2026-9999", "pip-audit", "python", "req.txt", "demo", "1.0.0", "1.0.1", "HIGH")
            cw.classify_finding(finding)
            ephem = repo / ".ephem"
            ephem.write_text("")

            with mock.patch.object(cw, "scan_repository", return_value=([finding], {}, [], [])):
                res = cw.remediate_and_rescan(cfg, [finding], repo, repo / ".tools", repo / ".out", ephem)
                self.assertTrue(res["reverted"])
                self.assertEqual((repo / "req.txt").read_text(), "demo==1.0.0\n")

            with mock.patch.object(cw, "scan_repository", return_value=([], {}, [], [])):
                res = cw.remediate_and_rescan(cfg, [finding], repo, repo / ".tools", repo / ".out", ephem)
                self.assertFalse(res["reverted"])
                self.assertEqual(res["after_fixable"], 0)
                self.assertEqual(len(res["fixed_findings"]), 1)
                self.assertEqual(res["touched_files"], ["req.txt"])
                self.assertEqual((repo / "req.txt").read_text(), "demo==1.0.1\n")

    def test_sync_pr_and_issue_rest_api_no_gh_cli(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path))
            if method == "GET" and path.startswith("repos/Needdoliprane/ovpt-aifm/pulls?"):
                return 200, []
            if method == "POST" and path.endswith("/labels"):
                return 201, {}
            if method == "POST" and path == "repos/Needdoliprane/ovpt-aifm/pulls":
                return 201, {"number": 88, "node_id": "PR_node_88"}
            if method == "POST" and path == "graphql":
                return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 88}}}}
            return 200, []

        with tempfile.TemporaryDirectory() as td:
            body_f = Path(td) / "pr.md"
            body_f.write_text("body\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-test"}):
                with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                    rc = cw.main([
                        "sync-pr",
                        "--api-url", "https://api.github.com",
                        "--repo", "Needdoliprane/ovpt-aifm",
                        "--base", "main",
                        "--head", "sec/cve-watch",
                        "--title", "fix(security): test",
                        "--body-file", str(body_f),
                        "--auto-merge", "true",
                    ])
            self.assertEqual(rc, 0)
            self.assertTrue(any(m == "POST" and p == "repos/Needdoliprane/ovpt-aifm/pulls" for m, p in calls))
            self.assertTrue(any(m == "POST" and p == "graphql" for m, p in calls))

    def test_enable_pr_auto_merge_graphql_merge_method_validation(self) -> None:
        captured: list[dict] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            captured.append({"method": method, "path": path, "payload": payload})
            return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 1}}}}

        with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
            self.assertTrue(cw._enable_pr_auto_merge_graphql("https://api.github.com", "tok", "PR_1", merge_method="MERGE"))
            self.assertIn("mergeMethod: MERGE", captured[-1]["payload"]["query"])
            self.assertNotIn("SQUASH", captured[-1]["payload"]["query"])
            self.assertNotIn("REBASE", captured[-1]["payload"]["query"])

            self.assertTrue(cw._enable_pr_auto_merge_graphql("https://api.github.com", "tok", "PR_2"))
            self.assertIn("mergeMethod: SQUASH", captured[-1]["payload"]["query"])

            with self.assertRaises(ValueError):
                cw._enable_pr_auto_merge_graphql("https://api.github.com", "tok", "PR_3", merge_method="INVALID")

    def test_sync_promote_pr_creates_pr_with_merge_and_preserves_dev(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path, payload))
            if method == "GET" and path == "repos/Needdoliprane/ai-guard/compare/main...dev":
                return 200, {"status": "ahead", "ahead_by": 2, "behind_by": 0}
            if method == "GET" and path.startswith("repos/Needdoliprane/ai-guard/pulls?"):
                return 200, []
            if method == "POST" and path.endswith("/labels"):
                return 201, {}
            if method == "POST" and path == "repos/Needdoliprane/ai-guard/pulls":
                return 201, {"number": 101, "node_id": "PR_node_101"}
            if method == "POST" and path == "graphql":
                return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 101}}}}
            return 200, {}

        with tempfile.TemporaryDirectory() as td:
            body_f = Path(td) / "promote.md"
            body_f.write_text("promote body\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-test"}):
                with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                    rc = cw.main([
                        "sync-promote-pr",
                        "--api-url", "https://api.github.com",
                        "--repo", "Needdoliprane/ai-guard",
                        "--head", "dev",
                        "--base", "main",
                        "--title", "chore(security): promote dev -> main (CVE-Watch #99)",
                        "--body-file", str(body_f),
                        "--label", "automated-cve-promote",
                        "--auto-merge", "true",
                    ])
        self.assertEqual(rc, 0)
        create_calls = [(m, p, pl) for m, p, pl in calls if m == "POST" and p == "repos/Needdoliprane/ai-guard/pulls"]
        self.assertEqual(len(create_calls), 1)
        self.assertEqual(create_calls[0][2]["head"], "dev")
        self.assertEqual(create_calls[0][2]["base"], "main")
        label_calls = [pl for m, p, pl in calls if m == "POST" and p == "repos/Needdoliprane/ai-guard/issues/101/labels"]
        self.assertEqual(len(label_calls), 1)
        self.assertEqual(label_calls[0]["labels"], ["security", "automated-cve-promote"])
        gql_calls = [pl for m, p, pl in calls if m == "POST" and p == "graphql"]
        self.assertEqual(len(gql_calls), 1)
        self.assertIn("mergeMethod: MERGE", gql_calls[0]["query"])
        self.assertNotIn("SQUASH", gql_calls[0]["query"])
        self.assertNotIn("REBASE", gql_calls[0]["query"])
        self.assertFalse(any(m == "DELETE" for m, _, _ in calls))

    def test_sync_promote_pr_updates_existing_open_pr_idempotently(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path, payload))
            if method == "GET" and path == "repos/Needdoliprane/ai-guard/compare/main...dev":
                return 200, {"status": "ahead", "ahead_by": 1}
            if method == "GET" and path.startswith("repos/Needdoliprane/ai-guard/pulls?"):
                return 200, [{"number": 102, "node_id": "PR_node_102"}]
            if method == "PATCH" and path == "repos/Needdoliprane/ai-guard/pulls/102":
                return 200, {"number": 102, "node_id": "PR_node_102"}
            if method == "POST" and path.endswith("/labels"):
                return 200, {}
            if method == "POST" and path == "graphql":
                return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 102}}}}
            return 200, {}

        with tempfile.TemporaryDirectory() as td:
            body_f = Path(td) / "promote.md"
            body_f.write_text("updated body\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-test"}):
                with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                    rc = cw.main([
                        "sync-promote-pr",
                        "--repo", "Needdoliprane/ai-guard",
                        "--title", "chore(security): promote dev -> main",
                        "--body-file", str(body_f),
                        "--auto-merge", "true",
                    ])
        self.assertEqual(rc, 0)
        self.assertFalse(any(m == "POST" and p == "repos/Needdoliprane/ai-guard/pulls" for m, p, _ in calls))
        self.assertTrue(any(m == "PATCH" and p == "repos/Needdoliprane/ai-guard/pulls/102" for m, p, _ in calls))
        gql_calls = [pl for m, p, pl in calls if m == "POST" and p == "graphql"]
        self.assertEqual(len(gql_calls), 1)
        self.assertIn("mergeMethod: MERGE", gql_calls[0]["query"])
        self.assertFalse(any(m == "DELETE" for m, _, _ in calls))

    def test_sync_promote_pr_noop_when_dev_equals_main(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path))
            if method == "GET" and path == "repos/Needdoliprane/ai-guard/compare/main...dev":
                return 200, {"status": "identical", "ahead_by": 0, "behind_by": 0}
            raise AssertionError(f"unexpected API call when ahead_by == 0: {method} {path}")

        with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-test"}):
            with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                rc = cw.main([
                    "sync-promote-pr",
                    "--repo", "Needdoliprane/ai-guard",
                    "--head", "dev",
                    "--base", "main",
                    "--auto-merge", "true",
                ])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [("GET", "repos/Needdoliprane/ai-guard/compare/main...dev")])

    def test_sync_promote_pr_fail_closed_head_eq_base_and_missing_token(self) -> None:
        with mock.patch.object(cw, "_gh_rest", side_effect=AssertionError("must not call API")):
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-test"}):
                rc = cw.main([
                    "sync-promote-pr",
                    "--repo", "Needdoliprane/ai-guard",
                    "--head", "dev",
                    "--base", "dev",
                ])
                self.assertEqual(rc, 1)

            with mock.patch.dict("os.environ", {"GH_TOKEN": ""}):
                rc = cw.main([
                    "sync-promote-pr",
                    "--repo", "Needdoliprane/ai-guard",
                    "--head", "dev",
                    "--base", "main",
                ])
                self.assertEqual(rc, 1)

    def test_sync_promote_pr_warns_without_failing_when_graphql_unavailable(self) -> None:
        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            if method == "GET" and path.startswith("repos/Needdoliprane/ai-guard/compare/"):
                return 200, {"ahead_by": 1}
            if method == "GET" and path.startswith("repos/Needdoliprane/ai-guard/pulls?"):
                return 200, []
            if method == "POST" and path == "repos/Needdoliprane/ai-guard/pulls":
                return 201, {"number": 105, "node_id": "PR_node_105"}
            if method == "POST" and path.endswith("/labels"):
                return 201, {}
            if method == "POST" and path == "graphql":
                return 200, {"errors": [{"message": "auto-merge disabled"}]}
            return 200, {}

        buf = io.StringIO()
        with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-test"}):
            with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                with contextlib.redirect_stdout(buf):
                    rc = cw.main([
                        "sync-promote-pr",
                        "--repo", "Needdoliprane/ai-guard",
                        "--auto-merge", "true",
                    ])
        self.assertEqual(rc, 0)
        self.assertIn("::warning::", buf.getvalue())

    def test_cmd_run_defaults_target_branch_to_dev(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github").mkdir(parents=True)
            (root / ".github/cve-watch.json").write_text(json.dumps({
                "images": [], "rust": [], "node": [], "python": [], "pinned_binaries": [],
            }))
            out_dir = root / "out"
            tools_dir = root / "tools"
            with mock.patch.dict("os.environ", {"CVE_TARGET_BRANCH": ""}):
                with mock.patch.object(cw, "scan_repository", return_value=([], {}, [], [])):
                    rc = cw.main([
                        "run",
                        "--config", ".github/cve-watch.json",
                        "--repo-root", str(root),
                        "--out-dir", str(out_dir),
                        "--tools-dir", str(tools_dir),
                        "--dry-run",
                    ])
            self.assertEqual(rc, 0)
            report = json.loads((out_dir / "cve-report.json").read_text())
            self.assertEqual(report["target_branch"], "dev")
            self.assertIn("**Branche cible** : `dev`", (out_dir / "cve-summary.md").read_text())

    def test_validate_accepts_dev_target_and_rejects_dev_deletion_and_gh_in_auto_tag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "Dockerfile").write_text("FROM scratch\n")
            (root / ".github/cve-base-refresh.txt").write_text("epoch=2026121700\n")
            (root / ".github/cve-watch.json").write_text(json.dumps({
                "target_branch": "dev",
                "images": [{"name": "x", "dockerfile": "Dockerfile", "context": "."}],
                "rust": [], "node": [], "python": [], "pinned_binaries": [],
            }))
            good_wf = (
                "name: test\n"
                "on: workflow_dispatch\n"
                "permissions:\n"
                "  actions: read\n"
                "  contents: read\n"
                "concurrency: {group: g, cancel-in-progress: false}\n"
                "jobs:\n"
                "  j:\n"
                f"    runs-on: {cw.EXPECTED_RUNS_ON}\n"
                "    timeout-minutes: 10\n"
                "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
                "    steps:\n"
                "      - uses: actions/checkout@" + "a" * 40 + "\n"
            )
            (root / ".github/workflows/cve-watch.yml").write_text(good_wf)
            (root / ".github/workflows/cve-auto-tag.yml").write_text(good_wf)
            self.assertEqual(cw.validate_repo(root), [])

            bad_auto_tag = (
                good_wf
                + "      - run: |\n"
                + "          git push origin --delete dev\n"
                + "          git push origin :refs/heads/main\n"
                + "          git push origin refs/tags/v26.12.21.0\n"
                + "          gh pr merge 1 --merge\n"
            )
            (root / ".github/workflows/cve-auto-tag.yml").write_text(bad_auto_tag)
            errs = cw.validate_repo(root)
            self.assertTrue(any("delete" in e.lower() and ("dev" in e or "main" in e) for e in errs), errs)
            self.assertTrue(any("solitary tags" in e for e in errs), errs)
            self.assertTrue(any("gh CLI" in e for e in errs), errs)

            rest_delete_dev = (
                good_wf
                + "      - run: |\n"
                + '          python3 -c \'cw._gh_rest("DELETE", api, "repos/o/r/git/refs/heads/dev", tok)\'\n'
            )
            (root / ".github/workflows/cve-auto-tag.yml").write_text(rest_delete_dev)
            errs2 = cw.validate_repo(root)
            self.assertTrue(any("delete" in e.lower() and ("dev" in e or "main" in e) for e in errs2), errs2)

    def test_remediate_handles_missing_binaries_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            cfg = {
                "images": [{"name": "img", "dockerfile": "Dockerfile", "context": "."}],
                "rust": [{"manifest": "Cargo.toml", "lockfile": "Cargo.lock"}],
                "node": [{"lockfile": "package-lock.json", "directory": ".", "manager": "npm"}],
                "python": [],
                "pinned_binaries": [],
            }
            (repo / "Dockerfile").write_text("FROM scratch\n")
            findings = [
                cw.Finding("CVE-1", "trivy-image", "os", "img", "openssl", "1.0", "1.1", "HIGH"),
                cw.Finding("RUSTSEC-1", "cargo-audit", "rust", "Cargo.lock", "foo", "1.0.0", "1.0.1", "HIGH"),
                cw.Finding("GHSA-1", "npm-audit", "npm", "package-lock.json", "bar", "1.0.0", "1.0.1", "HIGH", trusted_compatible=True),
            ]
            for f in findings:
                cw.classify_finding(f)
            ephem = repo / ".ephem"
            ephem.write_text("")
            with mock.patch.object(cw.shutil, "which", return_value=None):
                res = cw.remediate_and_rescan(cfg, findings, repo, repo / ".tools", repo / ".out", ephem)
            self.assertEqual(len(res["failures"]), 3)
            self.assertFalse(res["reverted"])

    def test_current_repo_if_configured(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        if (repo_root / ".github/cve-watch.json").is_file():
            self.assertEqual(cw.validate_repo(repo_root), [])
            try:
                import yaml  # type: ignore
            except ImportError:
                return
            for wf in (".github/workflows/cve-watch.yml", ".github/workflows/cve-auto-tag.yml"):
                parsed = yaml.safe_load((repo_root / wf).read_text())
                self.assertIsInstance(parsed, dict)
                for job in (parsed.get("jobs") or {}).values():
                    self.assertEqual(job.get("runs-on"), cw.EXPECTED_RUNS_ON)


class TestPersistentToolCache(unittest.TestCase):
    def test_cached_tools_are_rehashed_before_use_never_trusted_by_stamp(self) -> None:
        import hashlib
        import io
        import tarfile

        genuine, planted = b"#!/bin/sh\necho genuine\n", b"#!/bin/sh\necho planted\n"

        def tgz(content: bytes) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                member = tarfile.TarInfo("trivy_0.0.0/trivy")
                member.size = len(content)
                tf.addfile(member, io.BytesIO(content))
            return buf.getvalue()

        served = [tgz(genuine)]
        sha = hashlib.sha256(served[0]).hexdigest()

        def fake_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "curl":
                Path(cmd[cmd.index("-o") + 1]).write_bytes(served[0])
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as td, \
                mock.patch.dict(cw.PINNED_TOOLS, {"trivy": dict(cw.PINNED_TOOLS["trivy"], sha256=sha)}), \
                mock.patch.object(cw, "run_cmd", side_effect=fake_run) as run:
            tools = Path(td)
            (tools / "bin").mkdir()
            (tools / "bin/trivy").write_bytes(planted)
            (tools / "bin/.trivy.sha256").write_text(sha + "\n")
            (tools / "trivy.download").write_bytes(tgz(planted))
            for _ in range(2):
                self.assertEqual(cw.ensure_pinned_tool("trivy", tools).read_bytes(), genuine)
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["curl"])
            (tools / "bin/trivy").write_bytes(planted)
            self.assertEqual(cw.ensure_pinned_tool("trivy", tools).read_bytes(), genuine)
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["curl"])

            (tools / "trivy.download").write_bytes(tgz(planted))
            served[0] = tgz(planted)
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                cw.ensure_pinned_tool("trivy", tools)

            venv_exe = tools / "pip-audit-venv/bin/pip-audit"
            venv_exe.parent.mkdir(parents=True)
            venv_exe.write_bytes(planted)
            (tools / "pip-audit-venv/.version").write_text(cw.PIP_AUDIT_VERSION + "\n")
            run.reset_mock()
            self.assertNotEqual(cw.ensure_pip_audit(tools), venv_exe)
            self.assertIn("venv", run.call_args_list[0].args[0])


class TestRegistryRefParsing(unittest.TestCase):
    def test_parse_registry_ref_accepts_only_allowlisted_hosts_and_clean_repo_paths(self) -> None:
        self.assertEqual(cw._parse_registry_ref("docker.io/library/node"), ("docker.io", "library/node"))
        self.assertEqual(cw._parse_registry_ref("ghcr.io/ovpt-production/ai-guard"), ("ghcr.io", "ovpt-production/ai-guard"))
        for malicious in [
            "evil.example/docker.io/library/node",
            "docker.io@evil.example/library/node",
            "docker.io/library/../secret",
            "ghcr.io/org/repo?scope=admin",
            "ghcr.io/org/repo#frag",
            "https://ghcr.io/org/repo",
            "docker.io:443/library/node",
            "ghcr.io/",
            "docker.io/%2e%2e/escape",
        ]:
            self.assertIsNone(cw._parse_registry_ref(malicious), f"must reject {malicious}")

    def test_resolve_registry_ref_never_calls_http_for_spoofed_host(self) -> None:
        with mock.patch.object(cw, "http_json") as http_mock:
            res = cw.resolve_registry_ref("evil.example/docker.io/node", ["24-"], None, None)
            self.assertEqual(res, "evil.example/docker.io/node")
            http_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
