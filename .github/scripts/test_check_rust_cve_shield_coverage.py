"""Unit tests for .github/scripts/check_rust_cve_shield_coverage.py (M296 CVE-Shield)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_rust_cve_shield_coverage as cov  # noqa: E402


def _make_summary_entry(filename: str, rc: int, rt: int, lc: int, lt: int) -> dict:
    return {
        "filename": filename,
        "summary": {
            "regions": {"covered": rc, "count": rt, "notcovered": rt - rc, "percent": 100.0 * rc / rt if rt else 0.0},
            "lines": {"covered": lc, "count": lt, "percent": 100.0 * lc / lt if lt else 0.0},
        },
    }


class RustCveShieldCoverageTests(unittest.TestCase):
    def test_normalize_excludes_external_crates_and_test_files(self) -> None:
        self.assertIsNone(cov.normalize_src_relpath("/home/runner/.cargo/registry/src/serde/src/lib.rs"))
        self.assertIsNone(cov.normalize_src_relpath("/rustc/abc/library/core/src/option.rs"))
        self.assertIsNone(cov.normalize_src_relpath("/repo/src/egress/policy_tests.rs"))
        self.assertIsNone(cov.normalize_src_relpath("/repo/src/test_support/mod.rs"))
        self.assertIsNone(cov.normalize_src_relpath("/repo/src/runner/fixture.rs"))
        self.assertEqual(cov.normalize_src_relpath("/repo/src/guard_v1/jcs.rs"), "guard_v1/jcs.rs")
        self.assertEqual(cov.normalize_src_relpath("src/oidc/access.rs"), "oidc/access.rs")
        self.assertEqual(cov.normalize_src_relpath("/repo/src/container_init.rs"), "container_init.rs")

    def test_functions_export_excludes_inline_cfg_test_blocks_and_external_macros(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            src_file = repo / "src" / "redaction.rs"
            src_file.parent.mkdir(parents=True)
            src_file.write_text(
                "\n".join(
                    [
                        "pub fn redact(s: &str) -> String {",  # line 1
                        "    if s.is_empty() {",              # line 2
                        "        return String::new();",      # line 3
                        "    }",                              # line 4
                        "    s.to_owned()",                   # line 5
                        "}",                                  # line 6
                        "#[cfg(test)]",                       # line 7
                        "mod tests {",                        # line 8
                        "    #[test]",                        # line 9
                        "    fn t() { assert_eq!(1, 1); }",   # line 10
                        "}",                                  # line 11
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            payload = {
                "data": [
                    {
                        "functions": [
                            {
                                "filenames": [str(src_file), "/home/runner/.cargo/registry/src/macro.rs"],
                                "regions": [
                                    # Production covered regions (lines 1..5)
                                    [1, 1, 2, 20, 5, 0, 0, 0],
                                    [3, 9, 3, 29, 2, 0, 0, 0],
                                    [5, 5, 5, 17, 3, 0, 0, 0],
                                    # Uncovered code inside #[cfg(test)] (line 10) must be EXCLUDED
                                    [10, 5, 10, 30, 0, 0, 0, 0],
                                    # Macro expansion in external crate (file_id=1) must be EXCLUDED
                                    [1, 1, 5, 5, 0, 1, 0, 0],
                                    # Gap region (kind=3) must be EXCLUDED
                                    [4, 1, 4, 5, 0, 0, 0, 3],
                                ],
                            }
                        ]
                    }
                ]
            }
            res = cov.evaluate_llvm_cov_export(
                payload, repo_root=repo, min_branches_pct=95.0, min_lines_pct=95.0, min_matched_files=1
            )
            self.assertTrue(res["ok"], res["errors"])
            self.assertEqual(res["mode"], "prod_only_regions_excl_cfg_test")
            self.assertEqual(res["regions_covered"], 3)
            self.assertEqual(res["regions_total"], 3)
            self.assertEqual(res["branch_coverage_pct"], 100.0)
            self.assertEqual(res["line_coverage_pct"], 100.0)

    def test_summary_fallback_passes_on_scoped_files_and_ignores_out_of_scope_glue(self) -> None:
        payload = {
            "data": [
                {
                    "files": [
                        _make_summary_entry("/repo/src/guard_v1/jcs.rs", 17, 20, 95, 100),
                        _make_summary_entry("/repo/src/oidc/access.rs", 85, 100, 180, 200),
                        # Out-of-scope live K8s glue at 0% must not pollute core scope
                        _make_summary_entry("/repo/src/runtime/kubernetes/job.rs", 0, 500, 0, 2000),
                        # Test file inside scoped dir must be excluded
                        _make_summary_entry("/repo/src/oidc/access_tests.rs", 100, 100, 100, 100),
                    ]
                }
            ]
        }
        res = cov.evaluate_llvm_cov_export(payload, min_branches_pct=82.0, min_lines_pct=90.0, min_matched_files=2)
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["measured_files"], 2)
        self.assertEqual(res["regions_covered"], 102)
        self.assertEqual(res["regions_total"], 120)
        self.assertEqual(res["branch_coverage_pct"], 85.0)
        self.assertEqual(res["line_coverage_pct"], 91.67)

    def test_fails_closed_when_instrumentation_missing(self) -> None:
        payload = {
            "data": [
                {
                    "files": [
                        _make_summary_entry("/repo/src/guard_v1/jcs.rs", 0, 0, 95, 100),
                    ]
                }
            ]
        }
        res = cov.evaluate_llvm_cov_export(payload, min_branches_pct=80.0, min_lines_pct=85.0, min_matched_files=1)
        self.assertFalse(res["ok"])
        self.assertTrue(any("regions_total == 0" in e for e in res["errors"]))

    def test_fails_when_below_branch_or_line_ratchet(self) -> None:
        payload = {
            "data": [
                {
                    "files": [
                        _make_summary_entry("/repo/src/redaction.rs", 70, 100, 80, 100),
                    ]
                }
            ]
        }
        res = cov.evaluate_llvm_cov_export(payload, min_branches_pct=80.0, min_lines_pct=85.0, min_matched_files=1)
        self.assertFalse(res["ok"])
        self.assertEqual(len(res["errors"]), 2)

    def test_cli_roundtrip_writes_json_out_and_returns_nonzero_on_failure(self) -> None:
        payload = {
            "data": [
                {
                    "files": [
                        _make_summary_entry("/repo/src/redaction.rs", 90, 100, 95, 100),
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            in_path = Path(td) / "export.json"
            out_path = Path(td) / "out.json"
            in_path.write_text(json.dumps(payload), encoding="utf-8")
            rc_ok = cov.main(
                [
                    "--export-json",
                    str(in_path),
                    "--min-branches",
                    "85",
                    "--min-lines",
                    "90",
                    "--min-files",
                    "1",
                    "--json-out",
                    str(out_path),
                ]
            )
            self.assertEqual(rc_ok, 0)
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written["branch_coverage_pct"], 90.0)
            rc_fail = cov.main(["--export-json", str(in_path), "--min-branches", "95", "--min-files", "1"])
            self.assertEqual(rc_fail, 1)


if __name__ == "__main__":
    unittest.main()
