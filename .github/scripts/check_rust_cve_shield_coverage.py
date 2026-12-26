#!/usr/bin/env python3
"""OVPT M296 CI/CD CVE-Shield — Rust LLVM Production Region (Branch) & Line Coverage Ratchet.

Can either:
1. Evaluate an existing `llvm-cov export` JSON (`--export-json <path>`), or
2. Run the full hermetic Rust CVE-Shield suite end-to-end (`--run`) using stable
   `RUSTFLAGS="-C instrument-coverage"` + `llvm-profdata` + `llvm-cov`.

Enforces fail-closed ratchet minimums strictly on the canonical CVE-sensitive
production Rust library surfaces under `src/` — strictly excluding:
- External crates (`/.cargo/`, `/rustc/`),
- Standalone test/fixture files (`tests/`, `*_tests.rs`, `*_test.rs`, `*fixture*.rs`),
- Inline `#[cfg(test)]` blocks/modules inside production `src/*.rs` files (zero test-code inflation),
- Live K8s/Docker/Podman/MySQL/OS-sandbox/CLI glue covered by Homelab DEV/QA E2E
  and the 4-shard `rust-integration-tests` workflow.

Matches the OVPT fleet standard (`ovtp-ops-console`, `ovpt-scribe`, `ovpt-dam`):
stable Rust LLVM MIR CodeRegions (`kind == 0`) represent decision/branch coverage,
paired with deduplicated executable production line coverage.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

# Canonical CVE-sensitive production Rust surfaces (5 backend surfaces of M296 §2bis):
# 1. serialization_parsing: json, guard_v1/{jcs,wire,policy}, policy, build_identity, model, declared_agents
# 2. auth_oidc_tls: oidc, tls, model_tls, identity, secret_reload, guard_v1/approval, aifm/auth
# 3. http_routing_middleware: http_listener_bounds, ingress, observability,
#    egress/{policy,protocol,types,proxy_env,ids,frontend}, activity_channel, relay/validation, jev/{rules,backend}
# 4. persistence_transactions: tenant_store, control_fs, audit/human_summary, audit/human/trends
# 5. security_hostile_inputs: redaction, workspace, workspace/authorized, guard_v1/kill_switch, container_init
CORE_CVE_SCOPE: tuple[str, ...] = (
    "json.rs",
    "guard_v1/jcs.rs",
    "guard_v1/wire.rs",
    "guard_v1/policy.rs",
    "guard_v1/approval.rs",
    "guard_v1/kill_switch.rs",
    "policy.rs",
    "build_identity.rs",
    "model.rs",
    "declared_agents.rs",
    "oidc.rs",
    "oidc/",
    "tls.rs",
    "model_tls.rs",
    "identity/",
    "secret_reload.rs",
    "aifm/auth.rs",
    "http_listener_bounds.rs",
    "ingress.rs",
    "observability.rs",
    "egress/policy.rs",
    "egress/protocol.rs",
    "egress/types.rs",
    "egress/proxy_env.rs",
    "egress/ids.rs",
    "egress/frontend.rs",
    "activity_channel/",
    "relay/validation.rs",
    "jev/rules.rs",
    "jev/backend.rs",
    "tenant_store.rs",
    "control_fs.rs",
    "audit/human_summary.rs",
    "audit/human/trends.rs",
    "redaction.rs",
    "workspace.rs",
    "workspace/authorized.rs",
    "container_init.rs",
)

# 100% hermetic Rust test targets exercising the 5 backend CVE-sensitive surfaces (zero heavy infra).
HERMETIC_INTEGRATION_TARGETS: tuple[str, ...] = (
    "cve_shield_coverage",
    "container_init",
    "declared_agents",
    "worker_relay_contract",
    "worker_relay_api",
    "oidc_transport",
    "oidc_gateway_flow",
    "jev_backends",
    "jev_contract",
    "jev_credentials",
    "jev_protocol",
    "guard_v1_integration",
    "mandate_lot2_approval_killswitch",
    "aifm_023_integration",
    "tenant_storage",
    "storage_security",
    "tenant_api",
    "audit_integrity",
    "human_admin_api",
    "human_access",
    "human_recent_events",
    "usage_ledger",
    "eso_hot_reload_and_zero_secret",
    "model_tls_cli",
    "redaction_boundaries",
    "persistent_page_budget",
)

LIB_SCOPE_FILTERS: tuple[str, ...] = (
    "json::",
    "guard_v1::",
    "policy::",
    "build_identity::",
    "model::",
    "declared_agents::",
    "oidc::",
    "tls::",
    "model_tls::",
    "identity::",
    "secret_reload::",
    "aifm::auth::",
    "http_listener_bounds::",
    "ingress::",
    "observability::",
    "egress::",
    "activity_channel::",
    "relay::channel::",
    "jev::",
    "tenant_store::",
    "control_fs::",
    "audit::human_summary::",
    "audit::human::trends::",
    "redaction::",
    "workspace::",
)

LIB_SKIP_FILTERS: tuple[str, ...] = (
    "api::",
    "runner::",
    "runtime::",
    "audit::egress::tests::capacity_and_sqlite_full",
    "audit::egress::tests::ordinary_control_and_identity",
)

_TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:tests?\.rs|.*_tests\.rs|.*_test\.rs|.*fixture.*\.rs)$|(?:^|/)(?:tests|test_support)/"
)


def normalize_src_relpath(filename: str) -> str | None:
    """Extract the `src/...` relative path inside the repository, or None if external/test."""
    norm = filename.replace("\\", "/")
    if "/.cargo/" in norm or "/rustc/" in norm:
        return None
    marker = "/src/"
    idx = norm.rfind(marker)
    if idx >= 0:
        rel = norm[idx + len(marker) :]
    elif norm.startswith("src/"):
        rel = norm[len("src/") :]
    else:
        return None
    if not rel or not rel.endswith(".rs"):
        return None
    if _TEST_FILE_RE.search(rel):
        return None
    return rel


def matches_scope(rel_src_path: str, scope: tuple[str, ...] = CORE_CVE_SCOPE) -> bool:
    for entry in scope:
        if entry.endswith("/"):
            if rel_src_path.startswith(entry):
                return True
        elif rel_src_path == entry:
            return True
    return False


def find_cfg_test_line_ranges(src_file: Path) -> list[tuple[int, int]]:
    """Return 1-based inclusive line ranges of `#[cfg(test)]` items/modules in a Rust source file."""
    if not src_file.is_file():
        return []
    try:
        lines = src_file.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []

    ranges: list[tuple[int, int]] = []
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        if re.match(r"^#\[cfg\(test\)\]", stripped):
            start = i + 1  # 1-based
            j = i + 1
            while j < n and (
                not lines[j].strip()
                or lines[j].strip().startswith("#[")
                or lines[j].strip().startswith("//")
            ):
                j += 1
            if j >= n:
                break
            depth = 0
            pdepth = 0
            bdepth = 0
            seen_brace = False
            k = j
            in_str = False
            raw_hashes: int | None = None
            block_comment = 0
            closed = False
            while k < n and not closed:
                line = lines[k]
                idx = 0
                ln_len = len(line)
                while idx < ln_len:
                    ch = line[idx]
                    nxt = line[idx + 1] if idx + 1 < ln_len else ""
                    if block_comment > 0:
                        if ch == "/" and nxt == "*":
                            block_comment += 1
                            idx += 2
                            continue
                        if ch == "*" and nxt == "/":
                            block_comment -= 1
                            idx += 2
                            continue
                        idx += 1
                        continue
                    if raw_hashes is not None:
                        if ch == '"' and line[idx + 1 : idx + 1 + raw_hashes] == "#" * raw_hashes:
                            idx += 1 + raw_hashes
                            raw_hashes = None
                            continue
                        idx += 1
                        continue
                    if in_str:
                        if ch == "\\":
                            idx += 2
                            continue
                        if ch == '"':
                            in_str = False
                        idx += 1
                        continue
                    if ch == "/" and nxt == "/":
                        break
                    if ch == "/" and nxt == "*":
                        block_comment += 1
                        idx += 2
                        continue
                    if (ch == "r" or (ch == "b" and nxt == "r")) and (
                        idx == 0 or not (line[idx - 1].isalnum() or line[idx - 1] == "_")
                    ):
                        pos = idx + (2 if ch == "b" else 1)
                        hashes = 0
                        while pos < ln_len and line[pos] == "#":
                            hashes += 1
                            pos += 1
                        if pos < ln_len and line[pos] == '"':
                            raw_hashes = hashes
                            idx = pos + 1
                            continue
                    if ch == "'" and idx + 1 < ln_len:
                        if nxt == "\\":
                            end_ch = line.find("'", idx + 2)
                            if end_ch != -1 and end_ch - idx <= 8:
                                idx = end_ch + 1
                                continue
                        elif idx + 2 < ln_len and line[idx + 2] == "'":
                            idx += 3
                            continue
                    if ch == '"':
                        in_str = True
                        idx += 1
                        continue
                    if ch == "{":
                        depth += 1
                        seen_brace = True
                    elif ch == "}":
                        depth -= 1
                        if seen_brace and depth == 0:
                            ranges.append((start, k + 1))
                            closed = True
                            break
                    elif ch == "(":
                        pdepth += 1
                    elif ch == ")" and pdepth > 0:
                        pdepth -= 1
                    elif ch == "[":
                        bdepth += 1
                    elif ch == "]" and bdepth > 0:
                        bdepth -= 1
                    elif ch in (";", ",") and not seen_brace and depth == 0 and pdepth == 0 and bdepth == 0:
                        ranges.append((start, k + 1))
                        closed = True
                        break
                    idx += 1
                if not closed:
                    k += 1
            if not closed:
                ranges.append((start, n))
            i = k + 1
            continue
        i += 1
    return ranges


def _line_in_ranges(line: int, ranges: list[tuple[int, int]]) -> bool:
    return any(a <= line <= b for a, b in ranges)


def _accumulate_functions_export(
    data_list: list[dict[str, Any]],
    *,
    repo_root: Path | None,
    scope: tuple[str, ...],
    file_regions: dict[str, dict[tuple[int, int, int, int], int]],
    file_lines: dict[str, dict[int, int]],
    excluded_cache: dict[str, list[tuple[int, int]]],
) -> None:
    """Merge prod-only deduplicated CodeRegions (kind==0) & lines from a `llvm-cov export` data array."""

    def get_excluded(rel: str, raw_path: str) -> list[tuple[int, int]]:
        if rel not in excluded_cache:
            candidate = (repo_root / "src" / rel) if repo_root is not None else Path(raw_path)
            excluded_cache[rel] = find_cfg_test_line_ranges(candidate)
        return excluded_cache[rel]

    for datum in data_list:
        if not isinstance(datum, dict):
            continue
        for fn in datum.get("functions") or []:
            if not isinstance(fn, dict):
                continue
            filenames = fn.get("filenames")
            if not isinstance(filenames, list) or not filenames:
                continue
            primary_raw = filenames[0]
            if not isinstance(primary_raw, str):
                continue
            primary_rel = normalize_src_relpath(primary_raw)
            if primary_rel is None or not matches_scope(primary_rel, scope):
                continue
            excl = get_excluded(primary_rel, primary_raw)
            reg_map = file_regions.setdefault(primary_rel, {})
            line_map = file_lines.setdefault(primary_rel, {})
            for region in fn.get("regions") or []:
                if not isinstance(region, list) or len(region) < 8:
                    continue
                ls, cs, le, ce, count, file_id, _exp_id, kind = region[:8]
                if kind != 0:
                    continue
                if isinstance(file_id, int) and 0 <= file_id < len(filenames):
                    reg_rel = normalize_src_relpath(str(filenames[file_id]))
                    if reg_rel != primary_rel:
                        continue
                if _line_in_ranges(int(ls), excl):
                    continue
                key = (int(ls), int(cs), int(le), int(ce))
                cnt = int(count)
                reg_map[key] = max(reg_map.get(key, 0), cnt)
                for ln in range(int(ls), int(le) + 1):
                    if not _line_in_ranges(ln, excl):
                        line_map[ln] = max(line_map.get(ln, 0), cnt)


def _finalize_matched_files(
    file_regions: dict[str, dict[tuple[int, int, int, int], int]],
    file_lines: dict[str, dict[int, int]],
    excluded_cache: dict[str, list[tuple[int, int]]],
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    for rel in sorted(file_regions):
        rmap = file_regions[rel]
        lmap = file_lines.get(rel, {})
        rt = len(rmap)
        rc = sum(1 for v in rmap.values() if v > 0)
        lt = len(lmap)
        lc = sum(1 for v in lmap.values() if v > 0)
        if rt == 0 and lt == 0:
            continue
        matched.append(
            {
                "file": f"src/{rel}",
                "regions_covered": rc,
                "regions_total": rt,
                "region_pct": round(100.0 * rc / rt, 2) if rt > 0 else 100.0,
                "lines_covered": lc,
                "lines_total": lt,
                "line_pct": round(100.0 * lc / lt, 2) if lt > 0 else 100.0,
                "cfg_test_ranges_excluded": len(excluded_cache.get(rel, [])),
            }
        )
    return matched


def _evaluate_from_functions_export(
    data_list: list[dict[str, Any]],
    *,
    repo_root: Path | None,
    scope: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Compute prod-only deduplicated CodeRegions (kind==0) & lines from full `llvm-cov export`."""
    file_regions: dict[str, dict[tuple[int, int, int, int], int]] = {}
    file_lines: dict[str, dict[int, int]] = {}
    excluded_cache: dict[str, list[tuple[int, int]]] = {}
    _accumulate_functions_export(
        data_list,
        repo_root=repo_root,
        scope=scope,
        file_regions=file_regions,
        file_lines=file_lines,
        excluded_cache=excluded_cache,
    )
    return _finalize_matched_files(file_regions, file_lines, excluded_cache)


def _evaluate_from_summary_files(
    data_list: list[dict[str, Any]],
    *,
    scope: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Fallback evaluator for `llvm-cov export --summary-only` payloads."""
    files_entries = data_list[0].get("files")
    if not isinstance(files_entries, list):
        raise ValueError("Invalid llvm-cov export JSON: missing 'data[0].files' or 'data[0].functions'")

    matched: list[dict[str, Any]] = []
    for entry in files_entries:
        if not isinstance(entry, dict):
            continue
        fname = entry.get("filename")
        summary = entry.get("summary")
        if not isinstance(fname, str) or not isinstance(summary, dict):
            continue
        rel = normalize_src_relpath(fname)
        if rel is None or not matches_scope(rel, scope):
            continue
        r = summary.get("regions") or {}
        l = summary.get("lines") or {}
        rc, rt = int(r.get("covered", 0)), int(r.get("count", 0))
        lc, lt = int(l.get("covered", 0)), int(l.get("count", 0))
        matched.append(
            {
                "file": f"src/{rel}",
                "regions_covered": rc,
                "regions_total": rt,
                "region_pct": round(100.0 * rc / rt, 2) if rt > 0 else 100.0,
                "lines_covered": lc,
                "lines_total": lt,
                "line_pct": round(100.0 * lc / lt, 2) if lt > 0 else 100.0,
                "cfg_test_ranges_excluded": 0,
            }
        )
    matched.sort(key=lambda item: item["file"])
    return matched


def _score_matched_files(
    matched: list[dict[str, Any]],
    *,
    mode: str,
    min_branches_pct: float,
    min_lines_pct: float,
    min_matched_files: int,
) -> dict[str, Any]:
    reg_cov = sum(m["regions_covered"] for m in matched)
    reg_tot = sum(m["regions_total"] for m in matched)
    ln_cov = sum(m["lines_covered"] for m in matched)
    ln_tot = sum(m["lines_total"] for m in matched)

    errors: list[str] = []
    if len(matched) < min_matched_files:
        errors.append(
            f"Only {len(matched)} scoped production files found in llvm-cov export (expected >= {min_matched_files})"
        )
    if reg_tot == 0:
        errors.append(
            "regions_total == 0: LLVM coverage instrumentation missing (compile with RUSTFLAGS='-C instrument-coverage')"
        )
    if ln_tot == 0:
        errors.append("lines_total == 0: no instrumented lines found in scoped Rust files")

    region_pct = round(100.0 * reg_cov / reg_tot, 2) if reg_tot > 0 else 0.0
    line_pct = round(100.0 * ln_cov / ln_tot, 2) if ln_tot > 0 else 0.0

    if reg_tot > 0 and region_pct + 1e-9 < min_branches_pct:
        errors.append(
            f"Rust CVE-Shield prod region (branch) coverage {region_pct:.2f}% ({reg_cov}/{reg_tot}) < ratchet {min_branches_pct:.2f}%"
        )
    if ln_tot > 0 and line_pct + 1e-9 < min_lines_pct:
        errors.append(
            f"Rust CVE-Shield prod line coverage {line_pct:.2f}% ({ln_cov}/{ln_tot}) < ratchet {min_lines_pct:.2f}%"
        )

    return {
        "ok": len(errors) == 0,
        "mode": mode,
        "measured_files": len(matched),
        "regions_covered": reg_cov,
        "regions_total": reg_tot,
        "branch_coverage_pct": region_pct,
        "region_coverage_pct": region_pct,
        "lines_covered": ln_cov,
        "lines_total": ln_tot,
        "line_coverage_pct": line_pct,
        "ratchet_min_branches_pct": min_branches_pct,
        "ratchet_min_lines_pct": min_lines_pct,
        "errors": errors,
        "files": matched,
    }


def evaluate_llvm_cov_export(
    payload: dict[str, Any],
    *,
    repo_root: Path | None = None,
    min_branches_pct: float = 82.0,
    min_lines_pct: float = 85.0,
    scope: tuple[str, ...] = CORE_CVE_SCOPE,
    min_matched_files: int = 1,
) -> dict[str, Any]:
    """Evaluate `llvm-cov export` (full functions preferred, summary-only supported) against ratchets."""
    data_list = payload.get("data")
    if not isinstance(data_list, list) or not data_list:
        raise ValueError("Invalid llvm-cov export JSON: missing non-empty 'data' array")

    has_functions = any(
        isinstance(d, dict) and isinstance(d.get("functions"), list) and d["functions"] for d in data_list
    )
    if has_functions:
        matched = _evaluate_from_functions_export(data_list, repo_root=repo_root, scope=scope)
        mode = "prod_only_regions_excl_cfg_test"
    else:
        matched = _evaluate_from_summary_files(data_list, scope=scope)
        mode = "summary_only_regions"

    return _score_matched_files(
        matched,
        mode=mode,
        min_branches_pct=min_branches_pct,
        min_lines_pct=min_lines_pct,
        min_matched_files=min_matched_files,
    )


def locate_llvm_tools(repo_root: Path) -> tuple[Path, Path]:
    sysroot = Path(
        subprocess.check_output(["rustc", "--print", "sysroot"], cwd=repo_root, text=True).strip()
    )
    host_triple = None
    for line in subprocess.check_output(["rustc", "-vV"], cwd=repo_root, text=True).splitlines():
        if line.startswith("host:"):
            host_triple = line.split(":", 1)[1].strip()
            break
    if not host_triple:
        raise RuntimeError("Could not determine rustc host triple from `rustc -vV`")
    bin_dir = sysroot / "lib" / "rustlib" / host_triple / "bin"
    llvm_profdata = bin_dir / "llvm-profdata"
    llvm_cov = bin_dir / "llvm-cov"
    for tool in (llvm_profdata, llvm_cov):
        if not tool.is_file():
            raise RuntimeError(
                f"Missing {tool.name} at {tool}. Install via `rustup component add llvm-tools`."
            )
    return llvm_profdata, llvm_cov


def run_hermetic_coverage(
    repo_root: Path,
    *,
    target_dir: Path,
    cargo_wrapper: str | None = None,
    offline: bool = True,
) -> list[dict[str, Any]]:
    """Compile and execute the hermetic Rust CVE-Shield suite and return per-file prod coverage."""
    llvm_profdata, llvm_cov = locate_llvm_tools(repo_root)

    base_tmp = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
    work_tmp = Path(tempfile.mkdtemp(prefix="a.", dir=base_tmp)).resolve()
    prof_dir = Path(tempfile.mkdtemp(prefix="p.", dir=base_tmp)).resolve()
    os.chmod(work_tmp, 0o700)
    os.chmod(prof_dir, 0o700)

    try:
        env = os.environ.copy()
        env["TMPDIR"] = str(work_tmp)
        env["RUSTFLAGS"] = "-C instrument-coverage -C debuginfo=0"
        env["LLVM_PROFILE_FILE"] = str(prof_dir / "aig-%p-%m.profraw")
        env["CARGO_INCREMENTAL"] = "0"
        env["CARGO_PROFILE_TEST_DEBUG"] = "0"
        env["RUST_MIN_STACK"] = "8388608"

        cargo_prefix = [cargo_wrapper, "cargo"] if cargo_wrapper else ["cargo"]
        build_cmd = [
            *cargo_prefix,
            "test",
            "--locked",
            *(["--offline"] if offline else []),
            "--target-dir",
            str(target_dir),
            "--lib",
            *[arg for target in HERMETIC_INTEGRATION_TARGETS for arg in ("--test", target)],
            "--no-run",
            "--message-format=json",
        ]
        proc = subprocess.run(
            build_cmd, cwd=repo_root, env=env, stdout=subprocess.PIPE, stderr=sys.stderr, text=True, check=False
        )
        if proc.returncode != 0:
            for line in proc.stdout.splitlines():
                if not line.startswith("{"):
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if msg.get("reason") == "compiler-message":
                    rendered = msg.get("message", {}).get("rendered")
                    if isinstance(rendered, str):
                        sys.stderr.write(rendered)
            raise RuntimeError(f"Instrumented cargo build failed with rc={proc.returncode}")

        executables: list[Path] = []
        seen: set[Path] = set()
        for line in proc.stdout.splitlines():
            if not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("reason") != "compiler-artifact":
                continue
            if not msg.get("profile", {}).get("test"):
                continue
            exe = msg.get("executable")
            if isinstance(exe, str) and exe:
                p = Path(exe)
                if p.is_file() and p not in seen:
                    seen.add(p)
                    executables.append(p)
        if not executables:
            raise RuntimeError("No instrumented Rust test executables found")

        print(f"=== Running {len(executables)} instrumented hermetic Rust test binaries ===", flush=True)
        for exe in sorted(executables, key=lambda p: p.name):
            if exe.name.startswith("agentsandbox-"):
                cmd = [
                    str(exe),
                    "--quiet",
                    *[arg for skip in LIB_SKIP_FILTERS for arg in ("--skip", skip)],
                    *LIB_SCOPE_FILTERS,
                ]
            else:
                cmd = [str(exe), "--quiet"]
            print(f"--- {exe.name} ---", flush=True)
            run_proc = subprocess.run(cmd, cwd=repo_root, env=env, check=False)
            # Collect any fallback `default_*.profraw` emitted by child processes that cleared env.
            for stray in repo_root.glob("default_*.profraw"):
                try:
                    shutil.move(str(stray), str(prof_dir / stray.name))
                except OSError:
                    pass
            if run_proc.returncode != 0:
                raise RuntimeError(f"Hermetic test binary {exe.name} failed with rc={run_proc.returncode}")

        profraws = sorted(prof_dir.glob("*.profraw"))
        if not profraws:
            raise RuntimeError(f"No .profraw profile files emitted in {prof_dir}")

        merged = prof_dir / "merged.profdata"
        subprocess.run(
            [str(llvm_profdata), "merge", "-sparse", *(str(p) for p in profraws), "-o", str(merged)],
            check=True,
        )

        # Export per binary to keep peak RSS low on 16 GiB GitHub-hosted runners.
        file_regions: dict[str, dict[tuple[int, int, int, int], int]] = {}
        file_lines: dict[str, dict[int, int]] = {}
        excluded_cache: dict[str, list[tuple[int, int]]] = {}
        for exe in sorted(executables, key=lambda p: p.name):
            export_cmd = [
                str(llvm_cov),
                "export",
                f"--instr-profile={merged}",
                "--ignore-filename-regex=(/\\.cargo/|/rustc/|/target/)",
                str(exe),
            ]
            raw_export = subprocess.check_output(export_cmd, cwd=repo_root, text=True)
            part = json.loads(raw_export)
            del raw_export
            data_list = part.get("data")
            if isinstance(data_list, list):
                _accumulate_functions_export(
                    data_list,
                    repo_root=repo_root,
                    scope=CORE_CVE_SCOPE,
                    file_regions=file_regions,
                    file_lines=file_lines,
                    excluded_cache=excluded_cache,
                )
            del part
        return _finalize_matched_files(file_regions, file_lines, excluded_cache)
    finally:
        shutil.rmtree(work_tmp, ignore_errors=True)
        shutil.rmtree(prof_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Rust LLVM prod-only region (branch) & line coverage ratchet on CVE-sensitive ai-guard surfaces."
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--export-json",
        "--summary-json",
        dest="export_json",
        type=Path,
        help="Path to an existing `llvm-cov export` JSON.",
    )
    mode_group.add_argument(
        "--run",
        action="store_true",
        help="Compile and execute the hermetic Rust CVE-Shield suite and evaluate coverage directly.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root for #[cfg(test)] source range exclusion.",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("target/cve-shield-cov"),
        help="Cargo target directory for `--run` mode.",
    )
    parser.add_argument("--cargo-wrapper", default=None, help="Optional cargo wrapper script (e.g. with-cargo-slot.sh).")
    parser.add_argument("--online", action="store_true", help="Allow Cargo network access in `--run` mode (default: --offline).")
    parser.add_argument("--min-branches", type=float, default=82.0, help="Minimum required prod region (branch) coverage percent.")
    parser.add_argument("--min-lines", type=float, default=85.0, help="Minimum required prod line coverage percent.")
    parser.add_argument("--min-files", type=int, default=50, help="Minimum matched production source files.")
    parser.add_argument("--json-out", type=Path, help="Optional path to write structured summary JSON.")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    if args.run:
        target_dir = args.target_dir if args.target_dir.is_absolute() else (repo_root / args.target_dir)
        matched = run_hermetic_coverage(
            repo_root,
            target_dir=target_dir,
            cargo_wrapper=args.cargo_wrapper,
            offline=not args.online,
        )
        result = _score_matched_files(
            matched,
            mode="prod_only_regions_excl_cfg_test",
            min_branches_pct=args.min_branches,
            min_lines_pct=args.min_lines,
            min_matched_files=args.min_files,
        )
    else:
        payload = json.loads(args.export_json.read_text(encoding="utf-8"))
        result = evaluate_llvm_cov_export(
            payload,
            repo_root=repo_root,
            min_branches_pct=args.min_branches,
            min_lines_pct=args.min_lines,
            min_matched_files=args.min_files,
        )

    print(f"=== AI-Guard Rust CVE-Shield LLVM Coverage ({result['mode']}) ===")
    print(f"Files measured     : {result['measured_files']}")
    print(
        f"Regions (branches) : {result['regions_covered']}/{result['regions_total']} = "
        f"{result['branch_coverage_pct']:.2f}% (ratchet >= {args.min_branches:.2f}%)"
    )
    print(
        f"Lines (prod-only)  : {result['lines_covered']}/{result['lines_total']} = "
        f"{result['line_coverage_pct']:.2f}% (ratchet >= {args.min_lines:.2f}%)"
    )
    print("\nLowest 15 scoped files by prod region (branch) coverage:")
    ranked = sorted(
        [f for f in result["files"] if f["regions_total"] > 0],
        key=lambda x: (x["region_pct"], -x["regions_total"], x["file"]),
    )
    for row in ranked[:15]:
        print(
            f"  {row['region_pct']:6.2f}% reg ({row['regions_covered']:4d}/{row['regions_total']:<4d}) | "
            f"{row['line_pct']:6.2f}% ln | {row['file']}"
        )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    if not result["ok"]:
        for err in result["errors"]:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print("\n[PASS] Rust CVE-Shield LLVM coverage ratchet satisfied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
