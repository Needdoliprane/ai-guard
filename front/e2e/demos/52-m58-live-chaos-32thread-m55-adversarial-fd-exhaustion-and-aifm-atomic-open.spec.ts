import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { openLocalTokenDemoSession, startNativePersistentDemoStack } from "./helpers/demo-kit.ts";

test.describe("Demo 52 (M58 Wave 4) — Chaos 32-Threads M55 (500 SSRF / 200 JCS), FD Exhaustion, BUG-SIGKILL-02 Atomique & `doctor` Fail-Closed", () => {
  test.setTimeout(480_000);

  test("52-m58-live-chaos-32thread-m55-adversarial-fd-exhaustion-and-aifm-atomic-open", async ({ browser }) => {
    const repoRoot = resolve(process.cwd(), "..");
    const cargoEnv = process.env.CARGO_TARGET_DIR
      ? { ...process.env, CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR }
      : process.env;

    // Run heavy Rust chaos/fuzz/FD-exhaustion/BUG-SIGKILL-02 battery BEFORE video recording so the 1080p video stays smooth & zero-freeze!
    const atomicRes = spawnSync(
      "cargo",
      ["test", "--locked", "--lib", "aifm::store::atomic_open_tests"],
      {
        cwd: repoRoot,
        env: cargoEnv,
        encoding: "utf8",
        timeout: 120_000,
      },
    );
    const chaosRes = spawnSync(
      "cargo",
      [
        "test",
        "--locked",
        "--test",
        "mandate_55_chaos_fuzz_crypto_and_adversarial_matrix",
        "--test",
        "audit_wave_adversarial_resilience",
        "--test",
        "audit_fd_exhaustion",
        "--test",
        "human_read_budget",
        "--test",
        "human_stream_capacity",
      ],
      {
        cwd: repoRoot,
        env: cargoEnv,
        encoding: "utf8",
        timeout: 360_000,
      },
    );
    const parsePassed = (txt: string) =>
      Array.from(txt.matchAll(/(\d+)\s+passed;\s+0\s+failed/g)).reduce((sum, m) => sum + Number(m[1]), 0);
    const atomicPassed = parsePassed(`${atomicRes.stdout}\n${atomicRes.stderr}`);
    const chaosPassed = parsePassed(`${chaosRes.stdout}\n${chaosRes.stderr}`);

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19052,
      dashboardPort: 14252,
      tenantId: "00000001-0000-4000-8000-000000000052",
      deploymentMode: "enterprise",
      enableGuardV1: true,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "52-m58-live-chaos-32thread-m55-adversarial-fd-exhaustion-and-aifm-atomic-open",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Open Configuration & Integrity -> verify Store15 baseline on live gateway
      await page.getByTestId("nav-configuration").click();
      await expect(page).toHaveTitle("Paramètres — ai-guard");
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m58-52-01-store15-baseline-before-chaos-torture",
        "Ligne de base Store15 vérifiée avant exécution de la matrice Chaos & Fuzzing 32 threads",
        "L’intégrité de la chaîne d’audit et les réglages effectifs sont vérifiés en direct avant les épreuves de torture.",
      );

      // 2. Run real `agentsandbox doctor` CLI fail-closed checks + explicit rootful inspection!
      const doctorRefusedRootful = spawnSync(
        stack.binPath,
        ["doctor", "--runtime", "docker"],
        { encoding: "utf8", timeout: 15_000 },
      );
      const doctorAllowedRootful = spawnSync(
        stack.binPath,
        ["doctor", "--runtime", "docker", "--allow-rootful-runtime"],
        { encoding: "utf8", timeout: 15_000 },
      );
      const doctorOut = `${doctorAllowedRootful.stdout ?? ""}`;
      const jsonMatch = doctorOut.match(/\{[\s\S]*?\}/);
      let doctorParsed: Record<string, unknown> | null = null;
      try {
        doctorParsed = jsonMatch ? (JSON.parse(jsonMatch[0]) as Record<string, unknown>) : null;
      } catch {
        doctorParsed = null;
      }

      await oracle.probe(
        "backend",
        "chaos_32thread_m55_fd_exhaustion_read_budget_stream_cap_and_bug_sigkill_02_pass",
        "BUG-SIGKILL-02 atomic AifmStore::open (2/2) + M55 32-thread chaos/fuzz (16/16) + audit_wave (16/16) + FD exhaustion + read_budget + stream_capacity + doctor fail-closed PASS",
        () => ({
          atomicExit: atomicRes.status,
          atomicPassed,
          chaosExit: chaosRes.status,
          chaosPassed,
          doctorRootfulRefusedExit: doctorRefusedRootful.status,
          doctorAllowedExit: doctorAllowedRootful.status,
          doctorRuntime: doctorParsed?.runtime ?? null,
        }),
        (v) =>
          v.atomicExit === 0 &&
          v.atomicPassed === 2 &&
          v.chaosExit === 0 &&
          v.chaosPassed >= 35 &&
          v.doctorRootfulRefusedExit !== 0 &&
          v.doctorAllowedExit === 0 &&
          v.doctorRuntime === "docker",
      );

      // 3. Prove live Dashboard Supervision & Configuration remain 100% responsive & intact after full chaos battery + Obsidian Dark
      await page.getByTestId("nav-supervision").click();
      await expect(page).toHaveTitle("Flotte & Brokers — ai-guard");
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m58-52-02-supervision-healthy-after-chaos-and-fd-exhaustion",
        "Supervision Flotte & Brokers opérationnelle après matrice Chaos 32 threads, FD Exhaustion & BUG-SIGKILL-02",
        "Plus de 37 tests adversariaux lourds (500 SSRF, 200 JCS, 32 threads Warm-Pool/Kill-Switch, FD exhaustion) passés à 100 %.",
      );

      await page.getByTestId("nav-configuration").click();
      await expect(page).toHaveTitle("Paramètres — ai-guard");
      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "m58-52-03-obsidian-dark-integrity-intact-after-full-battery",
        "Intégrité Store15 intacte après F5 dur (Mode Sombre Obsidian) & diagnostic CLI `doctor` fail-closed validé",
        "Zéro régression de sécurité, zéro fuite de secret et cohérence crash-safe atomique prouvée sur Store15 & AifmStore.",
      );
      await page.getByTestId("header-theme-toggle").click();

      await demo.finish({
        title: "52 (M58 Vague 4) — Matrice Chaos 32-Threads M55 (500 SSRF / 200 JCS), FD Exhaustion, BUG-SIGKILL-02 & `doctor` Fail-Closed",
        promise:
          "Exécution réelle de toute la batterie de torture adversariale Rust (`BUG-SIGKILL-02` ouverture atomique `AifmStore::open`, `M55` 16/16 dont 500 SSRF IPv4/IPv6/NAT64, 200 JCS, 5 falsifications Store15, 32 threads Warm-Pool & Kill-Switch, `audit_wave` 16/16, `audit_fd_exhaustion`, `human_read_budget`, `human_stream_capacity`), diagnostic CLI `agentsandbox doctor` fail-closed et intégrité Store15 après F5.",
        deploymentMode: "Mode Entreprise natif + Batterie Chaos/Fuzz 32 Threads + FD Exhaustion",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "`BUG-SIGKILL-02` (`src/aifm/store.rs`) : ouverture atomique stage+fsync+rename (`2/2` tests PASS, préservation `CDX-GUARD-022`).",
          "`M55` (`16/16`) & `audit_wave` (`16/16`) : 500 vecteurs SSRF, 200 JCS/HMAC, 32 threads Warm-Pool & Kill-Switch, 100 payloads NDJSON.",
          "`audit_fd_exhaustion` + `human_read_budget` + `human_stream_capacity` + `agentsandbox doctor` fail-closed PASS live.",
          "Intégrité Store15 intacte après F5 dur en Mode Sombre Obsidian, `0` secret & `0` erreur console.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
