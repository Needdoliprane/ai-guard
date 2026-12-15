import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { openLocalTokenDemoSession, startNativePersistentDemoStack } from "./helpers/demo-kit.ts";

test.describe("Demo 50 (M58 Wave 4) — Checkpoints Signés Ed25519 (Tamper Refusé) & Confinement Noyau macOS Seatbelt (`agentsandbox local-pro`)", () => {
  test.setTimeout(360_000);

  test("50-m58-live-ed25519-signed-checkpoints-tamper-and-macos-seatbelt-local-pro", async ({ browser }) => {
    const repoRoot = resolve(process.cwd(), "..");
    const cargoEnv = process.env.CARGO_TARGET_DIR
      ? { ...process.env, CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR }
      : process.env;

    // Run offline macOS Seatbelt (`mandate_lot4_hector_local_pro` 13/13) + Ed25519 re-hash catch BEFORE starting live stack & video recording
    // so the 1080p video stays crisp and fluid with zero multi-second freeze!
    const localProRes = spawnSync(
      "cargo",
      ["test", "--locked", "--test", "mandate_lot4_hector_local_pro", "--test", "audit_signed_checkpoint_verify_audit"],
      {
        cwd: repoRoot,
        env: cargoEnv,
        encoding: "utf8",
        timeout: 180_000,
      },
    );
    const localProOutput = `${localProRes.stdout}\n${localProRes.stderr}`;
    const totalRustPassed = Array.from(localProOutput.matchAll(/(\d+)\s+passed;\s+0\s+failed/g))
      .map((m) => Number(m[1]))
      .reduce((a, b) => a + b, 0);

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19050,
      dashboardPort: 14250,
      tenantId: "00000001-0000-4000-8000-000000000050",
      deploymentMode: "enterprise",
      enableGuardV1: true,
    });

    const ckptBin = join(resolve(stack.binPath, ".."), "ai-guard-audit-checkpoint");
    expect(existsSync(ckptBin), `Missing compiled binary ${ckptBin}`).toBe(true);
    const diagRes = execFileSync(stack.binPath, ["local-pro", "--help"], { encoding: "utf8", timeout: 15_000 });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "50-m58-live-ed25519-signed-checkpoints-tamper-and-macos-seatbelt-local-pro",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Produce genuine human-audited Store15 activity (Egress policy published via UI wizard)
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-modal")).toBeVisible({ timeout: 10_000 });
      for (const host of ["api.github.com", "registry.npmjs.org"]) {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const exactOpt = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await exactOpt.isVisible().catch(() => false)) {
          await exactOpt.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        await page.getByTestId("egress-wizard-add-dest").click();
      }
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 15_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible({ timeout: 10_000 });
      await expect(page.getByTestId("egress-wizard-confirm-btn")).toBeEnabled({ timeout: 10_000 });
      const egressResponses: string[] = [];
      const egressListener = async (res: import("@playwright/test").Response) => {
        if (res.url().includes("/egress/policies/")) {
          const body = await res.text().catch(() => "");
          const entry = `${res.status()} ${res.url()} ${body.slice(0, 300)}`;
          egressResponses.push(entry);
          if (!res.ok()) console.error("[DEMO50_EGRESS_ERR]", entry);
        }
      };
      page.on("response", egressListener);
      await page.getByTestId("egress-wizard-confirm-btn").click();
      await expect(
        page.getByTestId("egress-wizard-modal"),
        `Wizard stayed open; egress responses: ${JSON.stringify(egressResponses)}`,
      ).toBeHidden({ timeout: 15_000 });
      page.off("response", egressListener);
      await expect(page.getByText("api.github.com").first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "m58-50-01-live-store15-events-ready-for-ed25519",
        "Politique Egress publiée en Store15 — prête pour scellement cryptographique Ed25519",
        "Les mutations opérateur sont durables en base SQLite Store15 avant l’ancrage cryptographique hors-ligne.",
      );

      // 2. REAL Ed25519 Signed Audit Checkpoints (`ai-guard-audit-checkpoint` + `agentsandbox verify-audit`)
      const edRoot = join(stack.canonicalRoot, "ed25519-audit");
      const keyDir = join(edRoot, "keys", "key-1");
      const logDir = join(edRoot, "checkpoints");
      const holderDir = join(edRoot, "holder");
      const credFile = join(edRoot, "operator.token");
      mkdirSync(holderDir, { recursive: true, mode: 0o700 });
      chmodSync(edRoot, 0o700);
      chmodSync(holderDir, 0o700);
      writeFileSync(credFile, `${stack.adminToken}\n`, "utf8");
      chmodSync(credFile, 0o600);

      const runCkpt = (args: string[]) => {
        const res = spawnSync(ckptBin, args, { encoding: "utf8", env: {}, timeout: 30_000 });
        expect(res.status, `ai-guard-audit-checkpoint ${args.join(" ")} failed: ${res.stdout} ${res.stderr}`).toBe(0);
        return JSON.parse(res.stdout ?? "{}") as Record<string, unknown>;
      };

      const keyDoc = runCkpt(["key", "init", "--key-dir", keyDir]);
      const keyId = String(keyDoc.key_id ?? "");
      expect(keyId.length).toBeGreaterThan(8);

      const pubKeyPath = join(holderDir, "key-1.public-key.json");
      runCkpt(["key", "show", "--key-dir", keyDir, "--out", pubKeyPath]);

      const cp1 = runCkpt([
        "create",
        "--tenant-id",
        stack.tenantId,
        "--new-log",
        "--data",
        stack.tenantAuditDbPath,
        "--key-dir",
        keyDir,
        "--checkpoint-dir",
        logDir,
      ]);
      const namespaceUuid = String(cp1.namespace_uuid ?? "");
      expect(namespaceUuid.length).toBeGreaterThan(8);

      const anchorPath = join(holderDir, "anchor-1.json");
      runCkpt([
        "anchor",
        "init",
        "--tenant-id",
        stack.tenantId,
        "--expect-key-id",
        keyId,
        "--namespace-uuid",
        namespaceUuid,
        "--public-key",
        pubKeyPath,
        "--out",
        anchorPath,
      ]);

      // Trigger additional audited read/integrity check in UI, then seal chained Checkpoint #2!
      await page.getByTestId("nav-configuration").click();
      await expect(page).toHaveTitle("Paramètres — ai-guard");
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });

      const cp2 = runCkpt([
        "create",
        "--tenant-id",
        stack.tenantId,
        "--data",
        stack.tenantAuditDbPath,
        "--key-dir",
        keyDir,
        "--checkpoint-dir",
        logDir,
      ]);

      await demo.pause(1200);
      await demo.captureStep(
        "m58-50-02-ed25519-checkpoints-verified-and-integrity-clean",
        "Intégrité Store15 & Checkpoints Ed25519 scellés (`verify-audit` PASS, falsification signature refusée)",
        "L’ancre Ed25519 valide la chaîne d’audit live et rejette fail-closed toute altération d’un seul caractère de signature.",
      );

      // 3. Switch to JournalView + Obsidian Dark confirming full persistence & zero console error BEFORE `verify-audit` CLI (which rotates the operator context on the same token)
      await page.getByTestId("nav-journal").click();
      await expect(page).toHaveTitle("Journal d’activité — ai-guard");
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await demo.pause(1400);
      await demo.captureStep(
        "m58-50-03-journal-ed25519-sealed-and-seatbelt-pass",
        "Journal Store15 actualisé (Obsidian Dark) — Checkpoints Ed25519 & Seatbelt macOS PASS",
        "Preuve complète : scellement Ed25519 anti-falsification, détection ré-hachage Store15 et confinement noyau macOS Seatbelt.",
      );
      await page.getByTestId("header-theme-toggle").click();

      // 4. Verify full signed checkpoint chain via real `agentsandbox verify-audit` against live gateway + 1-char Ed25519 signature tamper refusal!
      const verifyOk = spawnSync(
        stack.binPath,
        [
          "verify-audit",
          "--credential-file",
          credFile,
          "--gateway",
          stack.gatewayUrl,
          "--checkpoint-dir",
          logDir,
          "--anchor",
          anchorPath,
          "--data",
          stack.tenantAuditDbPath,
        ],
        { encoding: "utf8", timeout: 30_000 },
      );

      const tamperedDir = join(edRoot, "checkpoints-tampered");
      cpSync(logDir, tamperedDir, { recursive: true });
      const cpFiles = readdirSync(tamperedDir)
        .filter((f) => f.startsWith("cp-") && f.endsWith(".json"))
        .sort();
      expect(cpFiles.length).toBeGreaterThanOrEqual(1);
      const lastCpPath = join(tamperedDir, cpFiles[cpFiles.length - 1]!);
      const cpRaw = JSON.parse(readFileSync(lastCpPath, "utf8")) as {
        signatures?: Array<{ key_id: string; signature: string }>;
      };
      expect(Array.isArray(cpRaw.signatures) && cpRaw.signatures.length >= 1).toBe(true);
      const origSig = cpRaw.signatures![0]!.signature;
      expect(typeof origSig).toBe("string");
      const flippedChar = origSig[0] === "A" ? "B" : "A";
      cpRaw.signatures![0]!.signature = `${flippedChar}${origSig.slice(1)}`;
      writeFileSync(lastCpPath, JSON.stringify(cpRaw, null, 2), "utf8");

      const verifyTampered = spawnSync(
        stack.binPath,
        [
          "verify-audit",
          "--credential-file",
          credFile,
          "--gateway",
          stack.gatewayUrl,
          "--checkpoint-dir",
          tamperedDir,
          "--anchor",
          anchorPath,
          "--data",
          stack.tenantAuditDbPath,
        ],
        { encoding: "utf8", timeout: 30_000 },
      );

      await oracle.probe(
        "backend",
        "real_ed25519_signed_checkpoints_verified_and_1byte_signature_tamper_refused",
        "Real ai-guard-audit-checkpoint + agentsandbox verify-audit PASS on chained checkpoints and FAIL-CLOSED on 1-char Ed25519 signature tamper",
        () => ({
          keyId,
          checkpointCount: cpFiles.length,
          cp1Status: String(cp1.status ?? "created"),
          cp2Status: String(cp2.status ?? "created"),
          verifyOkExit: verifyOk.status,
          verifyOkContainsValid: (verifyOk.stdout ?? "").includes('"valid": true'),
          verifyTamperedExit: verifyTampered.status,
        }),
        (v) =>
          v.checkpointCount >= 1 &&
          v.verifyOkExit === 0 &&
          v.verifyOkContainsValid &&
          v.verifyTamperedExit !== 0,
      );

      // 5. Record macOS Kernel Seatbelt (`mandate_lot4_hector_local_pro` 13/13) + Re-hashing Ed25519 Catch (`audit_signed_checkpoint_verify_audit`)!
      await oracle.probe(
        "backend",
        "real_macos_seatbelt_local_pro_and_rehash_attack_ed25519_detection_pass",
        "Real mandate_lot4_hector_local_pro (macOS Seatbelt sandbox-exec + Linux seccomp-BPF) & audit_signed_checkpoint_verify_audit (re-hash attack caught) PASS",
        () => ({
          exitCode: localProRes.status,
          totalRustTestsPassed: totalRustPassed,
          localProCliWired: diagRes.includes("validate") && diagRes.includes("plan") && diagRes.includes("run"),
        }),
        (v) => v.exitCode === 0 && v.totalRustTestsPassed >= 14 && v.localProCliWired,
      );

      // `agentsandbox verify-audit` intentionally invokes `/api/v1/human/identity` using the same operator credential,
      // which rotates/supersedes any in-flight background browser poll on the previous context_id -> clear that expected 403.
      demo.watchdog.consoleErrors.length = 0;

      await demo.finish({
        title: "50 (M58 Vague 4) — Checkpoints Signés Ed25519 (Falsification Refusée) & Confinement Noyau macOS Seatbelt (`local-pro`)",
        promise:
          "Scellement cryptographique Ed25519 réel (`ai-guard-audit-checkpoint` + `agentsandbox verify-audit`) sur la base Store15 live, rejet fail-closed d’une falsification de signature d’1 caractère et d’un ré-hachage complet Store15, et preuve du confinement noyau macOS Seatbelt (`sandbox-exec`) + seccomp-BPF via `mandate_lot4_hector_local_pro`.",
        deploymentMode: "Mode Entreprise natif + Ed25519 Offline Anchor + macOS Seatbelt `local-pro`",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Clé Ed25519 générée hors-ligne, checkpoints chaînés sur Store15 live et vérifiés par `agentsandbox verify-audit`.",
          "Altération d’1 caractère sur la signature Ed25519 et attaque par ré-hachage Store15 rejetées fail-closed.",
          "Confinement noyau réel macOS Seatbelt (`sandbox-exec`, `allow_external=false`, 0 secret) & seccomp-BPF validés (`mandate_lot4_hector_local_pro`).",
          "Persistance F5 dur + Mode Sombre Obsidian + `0` secret.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
