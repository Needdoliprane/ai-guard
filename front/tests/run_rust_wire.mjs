// Reproduce the frontend checks against HTTP responses captured by the Rust integration tests.
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const suites = [
  {
    target: "supervision_stack_api",
    oracle: "supervision-wire",
    selectors: [
      "admin_reads_one_hundred_workers_and_all_brokers_in_one_composition",
      "session_events_follow_resource_grants_for_admin_owner_and_stranger",
      "tenants_are_isolated_and_an_empty_registry_is_a_successful_read",
    ],
  },
  {
    target: "human_recent_events",
    oracle: "human-recent",
    selectors: [
      "recent_returns_newest_authorized_events_first",
      "recent_refuses_foreign_resource_other_tenant_and_reused_cursors",
    ],
  },
];
const modeTargets = new Map([
  ["supervision", "supervision_stack_api"],
  ["recent", "human_recent_events"],
]);
const testPattern = "^(the real newest-first|the real federation pages|a real empty registry|real resources and session events)";
const usage = `Usage: node front/tests/run_rust_wire.mjs [all|supervision|recent]

  all          Run all Rust wire suites and Node checks (default).
  supervision  Run supervision_stack_api wire tests and supervision-wire.test.mjs.
  recent       Run human_recent_events wire tests and the real-response check in human-recent.test.mjs.

Requires Node 24, the repository Rust toolchain and an offline Cargo cache.
The Rust test servers listen on loopback and use synthetic SQLite data.
Private response files are retained under the system temporary directory.`;

function privateDirectory(prefix) {
  const directory = mkdtempSync(prefix);
  chmodSync(directory, 0o700);
  return directory;
}

function run(command, args, env) {
  const { status, signal, error } = spawnSync(command, args, { cwd: root, env, stdio: "inherit" });
  if (error) throw error;
  if (signal) console.error(`${command} terminated by ${signal}`);
  return status ?? 1;
}

function runTapChecked(command, args, env) {
  const { status, signal, error, stdout, stderr } = spawnSync(command, args, {
    cwd: root,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (stdout) process.stdout.write(stdout);
  if (stderr) process.stderr.write(stderr);
  if (error) throw error;
  if (signal) {
    console.error(`${command} terminated by ${signal}`);
    return 1;
  }
  const tap = stdout ?? "";
  const parseCount = (label) => {
    const match = tap.match(new RegExp(`^# ${label} (\\d+)$`, "m"));
    return match ? Number.parseInt(match[1], 10) : null;
  };
  const tests = parseCount("tests");
  const pass = parseCount("pass");
  const fail = parseCount("fail");
  const skipped = parseCount("skipped");
  if (tests === null || pass === null || fail === null || skipped === null) {
    console.error("CDX-GUARD-025: TAP summary counters missing from wire test output");
    return 1;
  }
  if (tests === 0 || pass === 0 || fail > 0 || skipped > 0) {
    console.error(
      `CDX-GUARD-025: wire test counters refused (tests=${tests}, pass=${pass}, fail=${fail}, skipped=${skipped})`,
    );
    return 1;
  }
  return status ?? 1;
}

function runWire(mode) {
  const selected = mode === "all" ? suites : suites.filter(({ target }) => target === modeTargets.get(mode));
  // Resolve the macOS /var alias before passing paths to the Rust filesystem checks.
  const captures = privateDirectory(join(realpathSync(tmpdir()), "aig-rust-wire-"));
  console.error(`Private wire captures: ${captures}`);
  const env = {
    ...process.env,
    AIGUARD_SUPERVISION_WIRE_DIR: privateDirectory(join(captures, "supervision-")),
  };

  for (const { target, selectors } of selected) {
    const status = run("cargo", ["test", "--locked", "--offline", "-j1", "--test", target,
      "--", "--exact", "--test-threads=1", ...selectors], env);
    if (status !== 0) return status;
  }
  const major = Number(process.versions.node.split(".")[0]);
  const isolationFlags = major >= 24 ? ["--test-isolation=none"] : [];
  return runTapChecked(process.execPath, ["--test", ...isolationFlags, "--test-reporter=tap",
    `--test-name-pattern=${testPattern}`, ...selected.map(({ oracle }) => `front/tests/${oracle}.test.mjs`)], env);
}

const [mode = "all", ...extraArgs] = process.argv.slice(2);
if (mode === "--help" && extraArgs.length === 0) {
  console.log(usage);
} else if (extraArgs.length || (mode !== "all" && !modeTargets.has(mode))) {
  console.error(usage);
  process.exitCode = 2;
} else {
  try {
    process.exitCode = runWire(mode);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
