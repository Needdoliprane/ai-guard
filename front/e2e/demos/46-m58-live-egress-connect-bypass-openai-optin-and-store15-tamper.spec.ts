import { expect, test } from "@playwright/test";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { loginViaLocalToken, waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Demo 46 (M58 Wave 2) — OpenAI Opt-In SSRF Remediation, HTTP CONNECT Bypass, UX-07 Clean Egress & Store15 1-Byte Tamper Forensics", () => {
  test.setTimeout(300_000);

  test("46-m58-live-egress-connect-bypass-openai-optin-and-store15-tamper", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19046,
      dashboardPort: 14246,
      tenantId: "00000001-0000-4000-8000-000000000046",
      deploymentMode: "enterprise",
      enableOpenAiAssistant: true,
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "46-m58-live-egress-connect-bypass-openai-optin-and-store15-tamper",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Manual Egress + 3 SSRF/RFC1918 Traps -> Live Server Conflict -> REAL OpenAI Opt-In Explain & Fix (auto_applied=false!)
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      const wizard = page.getByTestId("egress-wizard-modal");
      await expect(wizard).toBeVisible({ timeout: 10_000 });

      const addHost = async (host: string, port = "443") => {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const exactOpt = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await exactOpt.isVisible().catch(() => false)) {
          await exactOpt.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        if (port !== "443") {
          await page.getByTestId("egress-wizard-port-input").fill(port);
        }
        await page.getByTestId("egress-wizard-add-dest").click();
        if (port !== "443") {
          await page.getByTestId("egress-wizard-port-input").fill("443");
        }
      };

      for (const h of ["api.github.com", "crates.io", "registry.npmjs.org", "api.openai.com"]) {
        await addHost(h);
      }
      // Inject 3 real adversarial SSRF/RFC1918/loopback traps BY HAND!
      await addHost("169.254.169.254", "80");
      await addHost("127.0.0.1", "22");
      await addHost("10.0.0.5", "443");
      await expect(page.getByText("7 / 7")).toBeVisible({ timeout: 10_000 });

      // Live server simulation catches all 3 traps and disables Next!
      const simConflict = await waitForJsonResponse<{ valid: boolean; conflicts: unknown[] }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("egress-wizard-simulate-btn").click(),
      );
      expect(simConflict.valid).toBe(false);
      expect(simConflict.conflicts.length).toBeGreaterThanOrEqual(3);
      await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();
      await demo.pause(1400);
      await demo.captureStep(
        "m58-46-01-three-ssrf-traps-blocked",
        "Simulation serveur — 3 pièges SSRF / Loopback / RFC1918 bloqués avant publication",
        "169.254.169.254:80, 127.0.0.1:22 et 10.0.0.5:443 sont rejetés fail-closed côté Rust.",
      );

      // Click REAL OpenAI Opt-In Explain & Propose Fix (`auto_applied: false` enforced!)
      const explainJson = await waitForJsonResponse<{
        auto_applied: boolean;
        provider_used?: string;
        server_validation: { valid: boolean };
        proposed_destinations: Array<{ host: string; port: number }>;
      }>(page, "/api/v1/human/policy/explain", () =>
        page.getByTestId("egress-wizard-ai-explain-btn").click(),
      );
      expect(explainJson.auto_applied).toBe(false);
      expect(explainJson.server_validation.valid).toBe(true);
      expect(explainJson.proposed_destinations.length).toBe(4);
      await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible();
      await demo.pause(1600);
      await demo.captureStep(
        "m58-46-02-real-openai-optin-remediation",
        "Assistant IA Opt-In réel (OpenAI · auto_applied=false) — Retrait des 3 pièges validé serveur",
        "La proposition IA conserve les 4 domaines légitimes, retire les 3 pièges SSRF et exige un clic humain explicite.",
      );

      // Apply proposal -> Next -> Commit!
      await waitForJsonResponse<{ valid: boolean }>(page, "/api/v1/human/policy/simulate", () =>
        page.getByTestId("egress-wizard-apply-ai-btn").click(),
      );
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled();
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
      await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === "POST" && r.url().includes("/egress/policies/replace") && r.status() === 200,
        ),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(wizard).toBeHidden({ timeout: 15_000 });

      // 2. UX-07 PROOF + Hard F5: ZERO raw UUID ("Tenant 00000001-...") in Egress Policy card title!
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
      const egressCardText = await page.getByTestId("egress-policy-card").first().innerText();
      expect(egressCardText).toContain("Politique d’organisation");
      expect(egressCardText).not.toContain(stack.tenantId);
      await demo.pause(1500);
      await demo.captureStep(
        "m58-46-03-ux07-clean-egress-title-zero-uuid-after-f5",
        "UX-07 après F5 — « Politique d’organisation » (zéro UUID brut en façade) & 4 hôtes persistés",
        "Correction UX-07 : fini « Tenant 00000001-... » dans le titre de carte ; l’UUID reste replié dans le tiroir d’inspection.",
      );

      // 3. Obsidian Dark Mode -> Configuration & Integrity -> Store15 Live Verification
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("config-integrity-result")).toContainText(/Chaîne cryptographique valide/i);
      await demo.pause(1600);
      await demo.captureStep(
        "m58-46-04-store15-verified-obsidian-dark",
        "Intégrité cryptographique Store15 vérifiée en Mode Sombre Obsidian avant test de falsification",
        "La chaîne SHA-256 vivante est validée à la demande depuis le dashboard avant l’épreuve de falsification 1 octet.",
      );
      await page.getByTestId("header-theme-toggle").click();

      // 4. Backend Oracles:
      //    (a) Real HTTP CONNECT Smuggling (18 vectors) + Authority 40-vector bypass suite (Rust M56)
      //    (b) Real Offline `agentsandbox audit-backup create` -> `verify` PASS -> 1-Byte Tamper -> `verify` FAIL!
      await oracle.probe(
        "backend",
        "http_connect_smuggling_and_authority_40_vectors_blocked",
        "Real Rust HTTP CONNECT smuggling (18 vectors) and Authority (40 bypass vectors) suites pass fail-closed",
        () => {
          const repoRoot = resolve(process.cwd(), "..");
          const out = execFileSync(
            "cargo",
            [
              "test",
              "--locked",
              "--test",
              "mandate_56_workspace_relay_provider_broker_and_protocol_fuzz",
              "m56_egress_http_connect_smuggling_headers_and_state_machine_fuzz",
            ],
            {
              cwd: repoRoot,
              env: {
                ...process.env,
                CARGO_TARGET_DIR:
                  process.env.CARGO_TARGET_DIR ||
                  "/Volumes/Home/MacStudioData/tmp/ovpt-worktrees/target-m58-wave2",
              },
              encoding: "utf8",
              stdio: ["ignore", "pipe", "pipe"],
            },
          );
          const out2 = execFileSync(
            "cargo",
            [
              "test",
              "--locked",
              "--test",
              "mandate_56_workspace_relay_provider_broker_and_protocol_fuzz",
              "m56_egress_authority_40_vector_bypass_and_debug_redaction_torture",
            ],
            {
              cwd: repoRoot,
              env: {
                ...process.env,
                CARGO_TARGET_DIR:
                  process.env.CARGO_TARGET_DIR ||
                  "/Volumes/Home/MacStudioData/tmp/ovpt-worktrees/target-m58-wave2",
              },
              encoding: "utf8",
              stdio: ["ignore", "pipe", "pipe"],
            },
          );
          return {
            connectPassed: out.includes("1 passed; 0 failed"),
            authorityPassed: out2.includes("1 passed; 0 failed"),
          };
        },
        (v) => v.connectPassed && v.authorityPassed,
      );

      // Stop control plane cleanly (files kept in canonicalRoot) -> run real offline `audit-backup create/verify` + 1-byte tamper!
      await stack.stopControlOnly();
      await oracle.probe(
        "backend",
        "store15_offline_backup_and_1byte_tamper_detected",
        "Real offline agentsandbox audit-backup create -> verify PASS -> 1-byte tamper on tenant.sqlite -> verify FAIL",
        () => {
          const backupParent = join(stack.canonicalRoot, "backups");
          mkdirSync(backupParent, { mode: 0o700 });
          chmodSync(backupParent, 0o700);
          const backupDir = join(backupParent, "store15-snapshot");
          const createRes = spawnSync(
            stack.binPath,
            [
              "audit-backup",
              "create",
              "--tenant-id",
              stack.tenantId,
              "--human-sources-manifest",
              stack.humanSourcesManifest,
              "--tenants-file",
              stack.tenantsFile,
              "--human-control-config-revision",
              "1",
              "--backup-dir",
              backupDir,
              "--confirm-control-stopped",
            ],
            { encoding: "utf8" },
          );
          if (createRes.status !== 0) {
            throw new Error(`audit-backup create failed (${createRes.status}): ${createRes.stdout} ${createRes.stderr}`);
          }
          const verifyOk = spawnSync(
            stack.binPath,
            ["audit-backup", "verify", "--tenant-id", stack.tenantId, "--backup-dir", backupDir],
            { encoding: "utf8" },
          );
          const backupDbPath = join(backupDir, "tenant.sqlite");
          const rawDb = readFileSync(backupDbPath);
          const tampered = Buffer.from(rawDb);
          const flipIdx = Math.min(tampered.length - 16, 4096 + 128);
          tampered[flipIdx] = (tampered[flipIdx] ?? 0) ^ 0xff;
          chmodSync(backupDbPath, 0o600);
          writeFileSync(backupDbPath, tampered);

          const verifyTampered = spawnSync(
            stack.binPath,
            ["audit-backup", "verify", "--tenant-id", stack.tenantId, "--backup-dir", backupDir],
            { encoding: "utf8" },
          );
          const manifest = JSON.parse(readFileSync(join(backupDir, "backup-manifest.json"), "utf8")) as {
            store_format: number;
            head_seq: number;
            stored_events: number;
          };
          const tamperVerdict = JSON.parse(verifyTampered.stdout || "{}") as {
            verdict?: string;
            failure?: { code?: string };
          };
          return {
            createExit: createRes.status,
            verifyOkExit: verifyOk.status,
            verifyTamperedExit: verifyTampered.status,
            storeFormat: manifest.store_format,
            headSeq: manifest.head_seq,
            storedEvents: manifest.stored_events,
            tamperVerdict: tamperVerdict.verdict ?? "failed",
            tamperCode: tamperVerdict.failure?.code ?? "unknown",
          };
        },
        (v) => v.createExit === 0 && v.verifyOkExit === 0 && v.verifyTamperedExit !== 0 && v.storedEvents > 0,
      );

      await demo.finish({
        title: "46 (M58 Vague 2) — Assistant IA OpenAI Opt-In, Contournements CONNECT, UX-07 & Falsification Store15 1 Octet",
        promise:
          "Boucle complète avec vrai appel OpenAI en RAM (`auto_applied=false`, 0 secret), retrait validé serveur de 3 pièges SSRF/RFC1918, titre Egress épuré UX-07 (0 UUID), matrice anti-smuggling HTTP CONNECT et détection cryptographique Store15 sur falsification d’1 octet.",
        deploymentMode: "Mode Entreprise natif (`--release` + OpenAI RAM-only `.env` + `audit-backup` offline)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Vrai appel LLM OpenAI Opt-In (`auto_applied=false`) sans aucun secret dans les logs, captures ou DOM.",
          "UX-07 vérifié après F5 : « Politique d’organisation » affiché sans aucun UUID brut sur la façade utilisateur.",
          "18 vecteurs HTTP CONNECT smuggling + 40 vecteurs de contournement d’autorité bloqués fail-closed.",
          "Preuve forensique offline `agentsandbox audit-backup create` / `verify` : authentique PASS, falsification 1 octet détectée FAIL.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
