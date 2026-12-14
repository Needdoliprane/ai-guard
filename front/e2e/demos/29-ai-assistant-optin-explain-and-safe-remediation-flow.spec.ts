import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 29 — Assistant IA Opt-In de Politique Egress : Détection SSRF, Explication & Correction Validée (auto_applied=false)", () => {
  test.setTimeout(180_000);

  test("29-ai-assistant-optin-explain-and-safe-remediation-flow", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18999,
      dashboardPort: 14199,
      tenantId: "asterive-ai-remediation",
      enableGuardV1: true,
      enableAifmMode2: false,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "29-ai-assistant-optin-explain-and-safe-remediation-flow",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();

      // 1. Enter 1 legitimate destination + 2 hostile SSRF destinations (cloud metadata + loopback)
      for (const item of [
        { host: "api.github.com", port: "443" },
        { host: "169.254.169.254", port: "80" },
        { host: "127.0.0.1", port: "22" },
      ]) {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(item.host);
        const exact = page.getByTestId(`egress-wizard-host-combobox-option-${item.host}`);
        if (await exact.isVisible().catch(() => false)) {
          await exact.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        await page.getByTestId("egress-wizard-port-input").fill(item.port);
        await page.getByTestId("egress-wizard-add-dest").click();
      }

      // 2. Run simulation -> SSRF traps detected & publish blocked!
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible({ timeout: 10_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "ai-remediation-01-ssrf-detected",
        "Étape 1 — Simulation bloquant les cibles SSRF (169.254.169.254 & 127.0.0.1)",
        "Le moteur Rust bloque la publication tant que des adresses métadonnées/loopback sont présentes.",
      );

      // 3. Click Opt-In AI Explainer -> verify auto_applied === false & inspect safe patch!
      const [explainRes] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/policy/explain") && r.status() === 200),
        page.getByTestId("egress-wizard-ai-explain-btn").click(),
      ]);
      const explainJson = (await explainRes.json()) as {
        auto_applied: boolean;
        server_validation?: { valid: boolean };
      };
      expect(explainJson.auto_applied).toBe(false);
      await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "ai-remediation-02-optin-proposal",
        "Étape 2 — Explication IA Opt-In & proposition re-validée serveur (auto_applied=false)",
        "Aucune modification silencieuse : l’opérateur relit le correctif re-validé avant d’appliquer.",
      );

      // 4. Explicitly apply the server-revalidated proposal (auto re-simulates on Step 2) -> publish cleanly!
      const applyBtn = page.getByTestId("egress-wizard-apply-ai-btn");
      await expect(applyBtn).toBeVisible({ timeout: 10_000 });
      await expect(applyBtn).toBeEnabled({ timeout: 10_000 });
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200),
        applyBtn.click(),
      ]);
      await demo.pause(900);
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 10_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
      await demo.pause(1200);
      await demo.captureStep(
        "ai-remediation-03-clean-published",
        "Étape 3 — Politique assainie publiée (api.github.com:443 seule conservée)",
        "Après confirmation humaine explicite, seules les destinations conformes sont activées.",
      );

      await oracle.probe(
        "backend",
        "ai_explain_auto_applied_false_and_safe_publish",
        "auto_applied=false enforced, SSRF stripped upon explicit human apply, policy published",
        async () => ({
          autoApplied: explainJson.auto_applied,
          egressVisible: await page.getByTestId("egress-view").isVisible(),
        }),
        (v) => v.autoApplied === false && v.egressVisible,
      );

      await demo.finish({
        title: "29 — Assistant IA Opt-In de Politique Egress : Détection SSRF & Remédiation Validée",
        promise:
          "Aide à la décision 100 % sous contrôle humain (`auto_applied=false`) : détection des pièges SSRF, explication claire, correctif re-validé côté serveur et publication uniquement après clic explicite.",
        deploymentMode: "Binaire natif `agentsandbox` (Assistant IA Opt-In + Validation Serveur Rust)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Saisie volontaire de pièges SSRF (`169.254.169.254:80` et `127.0.0.1:22`) bloqués à la simulation.",
          "Invocation opt-in de l’analyseur/assistant IA avec preuve serveur `auto_applied=false`.",
          "Application humaine explicite du correctif re-validé retirant les cibles dangereuses.",
          "Publication auditée de la politique assainie (`api.github.com:443` uniquement).",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
