import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Palier 1 — Simple : Prise en main 1–2 min (Profil réseau Équilibré & Simulateur 1 clic)", () => {
  test("level-1-simple-egress-and-simulator", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "level-1-simple-egress-and-simulator",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1200);
    await demo.captureStep(
      "overview-ready",
      "Vue d’ensemble opérationnelle (Entreprise A)",
      "Dès la connexion, les indicateurs d’activité, le statut du contrôle et les actions rapides sont lisibles en moins de 3 secondes.",
    );

    // Navigate to Accès réseau & open Wizard
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible();
    await demo.pause(900);

    await page.getByTestId("egress-open-wizard").click();
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
    await demo.pause(800);

    // Pick 1-click "Équilibré" preset (3 standard HTTPS hosts)
    await page.getByTestId("egress-preset-balanced").click();
    await demo.pause(900);
    await demo.captureStep(
      "preset-balanced",
      "Profil Équilibré en 1 clic (3 destinations HTTPS)",
      "Sélection immédiate de api.github.com, crates.io et registry.npmjs.org sans saisie manuelle fastidieuse.",
    );

    // Step 2: Live dry-run simulation (valid)
    const simOk = await waitForJsonResponse<{ valid: boolean }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("egress-wizard-simulate-btn").click(),
    );
    expect(simOk.valid).toBe(true);
    await expect(page.getByTestId("egress-wizard-sim-summary")).toBeVisible();
    await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled();
    await demo.pause(1100);
    await demo.captureStep(
      "simulation-green",
      "Simulation serveur verte avant publication",
      "Le moteur Rust valide la règle à blanc avant toute modification durable.",
    );

    // Step 3: Confirm & Save
    await page.getByTestId("egress-wizard-next-btn").click();
    await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
    await demo.pause(900);
    await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
      page.getByTestId("egress-wizard-confirm-btn").click(),
    ]);
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible();
    await demo.pause(800);
    await demo.captureStep(
      "policy-published",
      "Politique Équilibrée active et auditée",
      "Les 3 destinations autorisées apparaissent immédiatement avec recherche, filtre protocole et export JSON.",
    );

    // Return to Overview & verify 1-click Action Simulator (allow api.github.com:443)
    const navOverview = page.getByTestId("nav-overview");
    if (await navOverview.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await navOverview.click();
    }
    await page.waitForSelector(
      '[data-testid="open-action-simulator"], [data-testid="context-enter-administration"]',
      { timeout: 15_000 },
    );
    const reEnterAfterNav = page.getByTestId("context-enter-administration").first();
    if (await reEnterAfterNav.isVisible({ timeout: 1_000 }).catch(() => false)) {
      await reEnterAfterNav.click();
    }
    await expect(page.getByTestId("open-action-simulator")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
    const targetCombo = page.getByTestId("simulator-target-combobox");
    if (await targetCombo.isVisible().catch(() => false)) {
      await targetCombo.click();
      await page.getByTestId("simulator-target-combobox-search").fill("api.github.com:443");
      const exactOpt = page.getByTestId("simulator-target-combobox-option-api.github.com:443");
      if (await exactOpt.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await exactOpt.click();
      } else {
        await page.getByTestId("simulator-target-combobox-custom").click();
      }
    } else {
      await page.getByTestId("simulator-target-input").fill("api.github.com:443");
    }
    const simAllow = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    expect(simAllow.verdict).toBe("allow");
    await expect(page.getByTestId("simulator-result")).toBeVisible();
    await demo.pause(1300);
    await demo.captureStep(
      "simulator-allow-github",
      "Simulateur d’action 1 clic — Autorisation vérifiée",
      "La connexion sortante vers api.github.com:443 est confirmée autorisée sans aucun effet de bord.",
    );
    await page.keyboard.press("Escape");

    await demo.oracle.probe(
      "backend",
      "level1_balanced_policy_and_simulator_allow",
      "simulation valid=true, balanced policy persisted, and simulator allows api.github.com:443",
      () => ({ simOk: simOk.valid, simAllow: simAllow.verdict }),
      (v) => v.simOk === true && v.simAllow === "allow",
    );

    await demo.finish({
      title: "Palier 1 (Simple) — Prise en main rapide : profil réseau Équilibré & simulateur 1 clic",
      promise:
        "Sécuriser un espace organisationnel en moins de 2 minutes avec un profil prêt à l’emploi, une simulation serveur à blanc et une vérification en 1 clic.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO Keycloak + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Prise en main immédiate sur un espace pré-alimenté réaliste (Entreprise A).",
        "Application en 1 clic du profil Équilibré (GitHub, crates.io, npm) avec simulation serveur verte.",
        "Publication auditée et vérification immédiate par le simulateur d’action (api.github.com:443 autorisé).",
      ],
    });
  });
});
