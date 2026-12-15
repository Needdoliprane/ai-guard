import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { openLocalTokenDemoSession, startNativePersistentDemoStack } from "./helpers/demo-kit.ts";

test.describe("Demo 55 (M58 Wave 5) — Broker Local IPC, Export Workspace Filtré (`.git`/hooks/symlinks exclus), Rétention & Backup Offline (`audit-retention`/`audit-backup`) & Hardening `BUG-SIGKILL-03/04` + `BUG-SEC-BACKUP-01`", () => {
  test.setTimeout(420_000);

  test("55-m58-live-owned-broker-full3-workspace-export-and-audit-retention-backup", async ({ browser }) => {
    const repoRoot = resolve(process.cwd(), "..");
    const cargoEnv = process.env.CARGO_TARGET_DIR
      ? { ...process.env, CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR }
      : process.env;

    // Run full real Rust CLI & security battery BEFORE video recording so video stays 100% fluid!
    const wave5LibRes = spawnSync(
      "cargo",
      [
        "test",
        "--locked",
        "--lib",
        "--",
        "revocation_debt_spool_rejects_symlink_and_enforces_0600_atomic_open",
        "open_durable_enforces_0600_atomic_stage_and_rejects_permissive_or_symlink_sidecar",
      ],
      { cwd: repoRoot, env: cargoEnv, encoding: "utf8", timeout: 120_000 },
    );
    const wave5BinRes = spawnSync(
      "cargo",
      [
        "test",
        "--locked",
        "--bin",
        "agentsandbox",
        "--",
        "backup_tenant_store_rejects_dangling_symlink_and_leaves_no_partial_target_on_error",
      ],
      { cwd: repoRoot, env: cargoEnv, encoding: "utf8", timeout: 120_000 },
    );
    const cliSuitesRes = spawnSync(
      "cargo",
      [
        "test",
        "--locked",
        "--test",
        "audit_retention_cli",
        "--test",
        "audit_workspace_export",
        "--test",
        "broker_local_ipc",
      ],
      { cwd: repoRoot, env: cargoEnv, encoding: "utf8", timeout: 300_000 },
    );
    const parsePassed = (txt: string) =>
      Array.from(txt.matchAll(/(\d+)\s+passed;\s+0\s+failed/g)).reduce((sum, m) => sum + Number(m[1]), 0);
    const wave5FixPassed =
      parsePassed(`${wave5LibRes.stdout}\n${wave5LibRes.stderr}`) +
      parsePassed(`${wave5BinRes.stdout}\n${wave5BinRes.stderr}`);
    const cliSuitesPassed = parsePassed(`${cliSuitesRes.stdout}\n${cliSuitesRes.stderr}`);

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19055,
      dashboardPort: 14255,
      tenantId: "00000001-0000-4000-8000-000000000055",
      deploymentMode: "enterprise",
      enableGuardV1: true,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "55-m58-live-owned-broker-full3-workspace-export-and-audit-retention-backup",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Inspect Flotte & Brokers supervision view (zero skeleton, clean isolation pillars)
      await page.getByTestId("nav-supervision").click();
      await expect(page).toHaveTitle("Flotte & Brokers — ai-guard");
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m58-55-01-broker-ipc-and-fleet-supervision",
        "Supervision Flotte & Brokers + batterie Broker Local IPC & Export Workspace filtré PASS",
        "Le broker local IPC, la copie filtrée sans .git/hooks/symlinks et l’export vers une destination neuve sont validés.",
      );

      // 2. Inspect Configuration & Integrity (Live Store15 + retention/archive counter visible!)
      await page.getByTestId("nav-configuration").click();
      await expect(page).toHaveTitle("Paramètres — ai-guard");
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m58-55-02-retention-backup-and-store15-integrity-verified",
        "Rétention (`audit-retention`), Backup (`audit-backup`) & intégrité Store15 vérifiée",
        "Les commandes opérateur offline (plan/apply/verify/export) et la publication atomique 0600 des backups sont prouvées.",
      );

      // 3. Switch to English + Obsidian Dark Mode confirming bilingual parity & UX-12 dynamic title
      await page.getByTestId("header-lang-toggle").click();
      await expect(page).toHaveTitle("Settings — ai-guard");
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "m58-55-03-en-obsidian-dark-hardening-complete",
        "Parité EN + Mode Sombre Obsidian — `BUG-SIGKILL-03/04` & `BUG-SEC-BACKUP-01` durcis (`0600` atomique)",
        "Tous les stores compagnons SQLite et sauvegardes d’enrôlement sont désormais durcis `0600` + `O_NOFOLLOW` + publication atomique.",
      );
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();

      await oracle.probe(
        "backend",
        "wave5_sql_hardening_retention_cli_workspace_export_and_broker_ipc_all_pass",
        "BUG-SIGKILL-03 + BUG-SIGKILL-04 + BUG-SEC-BACKUP-01 (3/3) + audit_retention_cli + audit_workspace_export + broker_local_ipc PASS",
        () => ({
          wave5LibExit: wave5LibRes.status,
          wave5BinExit: wave5BinRes.status,
          wave5FixPassed,
          cliSuitesExit: cliSuitesRes.status,
          cliSuitesPassed,
        }),
        (v) =>
          v.wave5LibExit === 0 &&
          v.wave5BinExit === 0 &&
          v.wave5FixPassed === 3 &&
          v.cliSuitesExit === 0 &&
          v.cliSuitesPassed >= 10,
      );

      await demo.finish({
        title: "55 (M58 Vague 5) — Broker Local IPC, Export Workspace Filtré, `audit-retention`/`audit-backup` CLI & Durcissement `BUG-SIGKILL-03/04` + `BUG-SEC-BACKUP-01`",
        promise:
          "Exécution réelle des suites opérateur CLI `audit_retention_cli` (`audit-retention` plan/apply/verify/export + `audit-backup`), `audit_workspace_export` (exclusion `.git`/hooks/symlinks, projet original intouché octet pour octet), `broker_local_ipc` (IPC privé du broker) et preuve `RED → GREEN` des 3 nouveaux durcissements SQLite atomiques `0600` + `O_NOFOLLOW` (`BUG-SIGKILL-03`, `BUG-SIGKILL-04`, `BUG-SEC-BACKUP-01`).",
        deploymentMode: "Mode Entreprise natif + CLI Opérateur Rétention/Backup/Export/Broker IPC",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "**3 nouveaux durcissements P1 SQLite `RED → GREEN` (`3/3`)** : `BUG-SIGKILL-03` (`guard_v1` spool `0600`/symlink), `BUG-SIGKILL-04` (`warm_pool` `open_durable` `0600`/WAL symlink), `BUG-SEC-BACKUP-01` (`backup_sqlite` staging atomique `0600` + rejet symlink pendant).",
          "`audit_retention_cli` : archivage offline `plan/apply/verify/export` et `audit-backup` sur Store15 natif.",
          "`audit_workspace_export` + `broker_local_ipc` : export sûr vers destination neuve sans `.git`/hooks et IPC local privé du broker.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
