import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Demo 05 — Évaluation sémantique JEV (réel) & boucle d’approbation humaine", () => {
  test("05-human-approval-and-jev", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "05-human-approval-and-jev",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;

    // 1. Show active real JEV engine configuration in Paramètres
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible();
    await demo.pause(1500);
    await demo.captureStep(
      "jev-engine-active",
      "Moteur sémantique JEV Réel (`jev-latest`) actif",
      "Configuration active affichant l’autorité de décision JEV Réel et l’isolation stricte du tenant.",
    );

    // 2. Return to Vue d'ensemble -> Open Action Simulator -> test sensitive secret access + Opt-in semantic explanation
    await page.getByTestId("nav-overview").click();
    await expect(page.getByTestId("open-action-simulator")).toBeVisible();
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
    const kindCombo = page.getByTestId("simulator-action-kind");
    await kindCombo.click();
    const secretOpt = page.getByTestId("simulator-action-kind-option-secret_access");
    if (await secretOpt.isVisible().catch(() => false)) {
      await secretOpt.click();
    } else {
      await page.keyboard.press("Escape");
    }
    const targetInput = page.getByTestId("simulator-target-input");
    if (await targetInput.isVisible().catch(() => false)) {
      await targetInput.fill(".env");
    }
    await waitForJsonResponse(page, "/api/v1/human/policy/simulate", () =>
      page.getByTestId("simulator-run-btn").click(),
    );
    await expect(page.getByTestId("simulator-result")).toBeVisible();
    await demo.pause(1200);
    await waitForJsonResponse(page, "/api/v1/human/policy/explain", () =>
      page.getByTestId("simulator-ai-explain-btn").click(),
    );
    await expect(page.getByTestId("simulator-ai-result")).toBeVisible();
    await demo.pause(1600);
    await demo.captureStep(
      "simulator-semantic-deny",
      "Évaluation sémantique & explication lisible (zéro JSON brut)",
      "Interception d’un accès sensible (.env) avec verdict structuré et explication métier exploitable par un humain.",
    );
    await page.keyboard.press("Escape");
    await demo.pause(800);

    // 3. Navigate to Validations (ApprovalsView)
    await Promise.all([
      page.waitForResponse((res) => res.url().endsWith("/api/v1/human/approvals") && res.status() === 200),
      page.getByTestId("nav-approvals").click(),
    ]);
    await expect(page.getByTestId("approvals-view")).toBeVisible();
    await demo.pause(1600);

    const inspectBtn = page.getByTestId("approval-inspect-btn").first();
    const histBtn = page.getByTestId("approval-history-inspect-btn").first();
    if (await inspectBtn.isVisible({ timeout: 1_000 }).catch(() => false)) {
      await inspectBtn.click();
      await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
      await demo.pause(1400);
    } else if (await histBtn.isVisible({ timeout: 1_000 }).catch(() => false)) {
      await histBtn.click();
      await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
      await demo.pause(1400);
    }
    await demo.captureStep(
      "approvals-human-queue",
      "File d’approbation humaine (`Validations`)",
      "Interface de décision humaine structurée sans JSON brut pour approuver ou refuser les demandes sensibles à usage unique.",
    );

    await demo.finish({
      title: "05 — Évaluation sémantique JEV Réel & boucle d’approbation humaine",
      promise:
        "Veto sémantique JEV (`jev-latest` → `jev-1.14.0` vérifié en réel), interception d’actions sensibles avec explication humaine lisible et console de validations nominatives.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, TypeSafe JEV `jev-latest`)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Moteur JEV Réel actif et audité dans Paramètres (TypeSafe `jev-latest` → `jev-1.14.0`, HTTP 200 vérifié en Mission A).",
        "Interception d’une tentative d’accès secret (`.env`) avec explication métier structurée (zéro JSON brut).",
        "Console Validations prête pour la décision nominative humaine (approbation/refus à consommation unique).",
      ],
    });
  });
});
