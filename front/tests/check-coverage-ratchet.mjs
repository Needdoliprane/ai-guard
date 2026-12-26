#!/usr/bin/env node
// M296 CVE-Shield Web Coverage Ratchet (zero external npm dependencies).
// Runs `node --test --experimental-test-coverage --test-reporter=lcov` over `tests/*.test.mjs`,
// filters STRICTLY to `SF:src/` production files (zero test-file inflation), and enforces
// branch + line minimum ratchet thresholds in CI.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const FRONT_ROOT = fileURLToPath(new URL("../", import.meta.url));

function parseArgs(argv) {
  let minBranches = 91.0;
  let minLines = 94.0;
  let jsonOut = null;
  for (const arg of argv) {
    if (arg.startsWith("--min-branches=")) minBranches = Number(arg.slice("--min-branches=".length));
    else if (arg.startsWith("--min-lines=")) minLines = Number(arg.slice("--min-lines=".length));
    else if (arg.startsWith("--json-out=")) jsonOut = arg.slice("--json-out=".length);
    else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node tests/check-coverage-ratchet.mjs [--min-branches=91.0] [--min-lines=94.0] [--json-out=path]");
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(2);
    }
  }
  if (!Number.isFinite(minBranches) || !Number.isFinite(minLines)) {
    console.error("Invalid numeric threshold");
    process.exit(2);
  }
  return { minBranches, minLines, jsonOut };
}

function parseLcovSrcOnly(lcovText) {
  const files = new Map();
  let cur = null;
  for (const rawLine of lcovText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith("SF:")) {
      const normalized = line.slice(3).replaceAll("\\", "/");
      const idx = normalized.indexOf("src/");
      const rel = idx >= 0 ? normalized.slice(idx) : normalized;
      if (rel.startsWith("src/")) {
        cur = rel;
        if (!files.has(cur)) files.set(cur, { lf: 0, lh: 0, brf: 0, brh: 0, fnf: 0, fnh: 0 });
      } else {
        cur = null;
      }
      continue;
    }
    if (!cur) continue;
    const rec = files.get(cur);
    if (line.startsWith("LF:")) rec.lf += Number(line.slice(3));
    else if (line.startsWith("LH:")) rec.lh += Number(line.slice(3));
    else if (line.startsWith("BRF:")) rec.brf += Number(line.slice(4));
    else if (line.startsWith("BRH:")) rec.brh += Number(line.slice(4));
    else if (line.startsWith("FNF:")) rec.fnf += Number(line.slice(4));
    else if (line.startsWith("FNH:")) rec.fnh += Number(line.slice(4));
  }
  return files;
}

const { minBranches, minLines, jsonOut } = parseArgs(process.argv.slice(2));
const testsDir = join(FRONT_ROOT, "tests");
const testFiles = readdirSync(testsDir)
  .filter((name) => name.endsWith(".test.mjs"))
  .sort()
  .map((name) => `tests/${name}`);

if (testFiles.length === 0) {
  console.error("No tests/*.test.mjs discovered");
  process.exit(1);
}

const scratch = mkdtempSync(join(tmpdir(), "aig-web-cov-"));
const lcovPath = join(scratch, "front.lcov");
let rc = 0;

try {
  const run = spawnSync(
    process.execPath,
    [
      "--test",
      "--experimental-test-coverage",
      "--test-reporter=lcov",
      `--test-reporter-destination=${lcovPath}`,
      "--test-reporter=dot",
      "--test-reporter-destination=stdout",
      ...testFiles,
    ],
    { cwd: FRONT_ROOT, stdio: "inherit" },
  );
  if (run.error) throw run.error;
  if (run.status !== 0) {
    console.error(`\n[FAIL] Frontend unit test suite exited with status ${run.status}`);
    process.exit(run.status ?? 1);
  }

  const files = parseLcovSrcOnly(readFileSync(lcovPath, "utf8"));
  if (files.size === 0) {
    console.error("\n[FAIL] No src/ coverage entries recorded in LCOV");
    process.exit(1);
  }

  let lf = 0, lh = 0, brf = 0, brh = 0, fnf = 0, fnh = 0;
  const rows = [];
  for (const [file, rec] of [...files.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    lf += rec.lf; lh += rec.lh;
    brf += rec.brf; brh += rec.brh;
    fnf += rec.fnf; fnh += rec.fnh;
    const brPct = rec.brf > 0 ? (100 * rec.brh) / rec.brf : 100.0;
    const lnPct = rec.lf > 0 ? (100 * rec.lh) / rec.lf : 100.0;
    rows.push({ file, ...rec, branch_pct: Number(brPct.toFixed(2)), line_pct: Number(lnPct.toFixed(2)) });
  }

  const branchPct = brf > 0 ? (100 * brh) / brf : 0.0;
  const linePct = lf > 0 ? (100 * lh) / lf : 0.0;
  const fnPct = fnf > 0 ? (100 * fnh) / fnf : 0.0;

  console.log("\n=== AI-Guard Frontend CVE-Shield Coverage (src/ production TS only) ===");
  console.log(`Files measured : ${rows.length}`);
  console.log(`Branches       : ${brh}/${brf} = ${branchPct.toFixed(2)}% (ratchet >= ${minBranches.toFixed(2)}%)`);
  console.log(`Lines          : ${lh}/${lf} = ${linePct.toFixed(2)}% (ratchet >= ${minLines.toFixed(2)}%)`);
  console.log(`Functions      : ${fnh}/${fnf} = ${fnPct.toFixed(2)}%`);
  console.log("\nLowest 10 files by branch coverage:");
  for (const r of [...rows].sort((a, b) => a.branch_pct - b.branch_pct || a.file.localeCompare(b.file)).slice(0, 10)) {
    console.log(`  ${r.branch_pct.toFixed(2).padStart(6)}% br (${String(r.brh).padStart(4)}/${String(r.brf).padEnd(4)}) | ${r.line_pct.toFixed(2).padStart(6)}% ln | ${r.file}`);
  }

  const summary = {
    measured_files: rows.length,
    branches_covered: brh,
    branches_total: brf,
    branch_coverage_pct: Number(branchPct.toFixed(2)),
    lines_covered: lh,
    lines_total: lf,
    line_coverage_pct: Number(linePct.toFixed(2)),
    functions_covered: fnh,
    functions_total: fnf,
    function_coverage_pct: Number(fnPct.toFixed(2)),
    ratchet_min_branches_pct: minBranches,
    ratchet_min_lines_pct: minLines,
    files: rows,
  };
  if (jsonOut) {
    writeFileSync(jsonOut, JSON.stringify(summary, null, 2) + "\n", "utf8");
  }

  if (branchPct + 1e-9 < minBranches) {
    console.error(`\n[FAIL] Web branch coverage ${branchPct.toFixed(2)}% < ratchet ${minBranches.toFixed(2)}%`);
    rc = 1;
  }
  if (linePct + 1e-9 < minLines) {
    console.error(`\n[FAIL] Web line coverage ${linePct.toFixed(2)}% < ratchet ${minLines.toFixed(2)}%`);
    rc = 1;
  }
  if (rc === 0) {
    console.log("\n[PASS] Web CVE-Shield coverage ratchet satisfied.");
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

process.exit(rc);
