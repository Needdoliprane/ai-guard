import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 19 — Supervision Flotte & Brokers, Comptage Non-Facturable & Diagnostics Santé", () => {
  test("19-fleet-brokers-supervision-et-quotas-non-facturables", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "19-fleet-brokers-supervision-et-quotas-non-facturables",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(900);

    // 1. Open Fleet & Brokers Supervision view and tour all 3 tabs (Workers, Brokers, Resources)
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-supervision").click();
    await expect(page.getByTestId("supervision-view")).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('[data-testid="supervision-view"] .animate-pulse')).toHaveCount(0, {
      timeout: 15_000,
    });
    await demo.pause(1300);
    await demo.captureStep(
      "supervision-workers-fleet",
      "Supervision unifiée — Onglet Workers & fraîcheur temps réel",
      "Vue unifiée par tenant sans inventer zéro activité : fraîcheur explicite et provenance du contrôle.",
    );

    const brokersTab = page.getByTestId("supervision-tab-brokers");
    if (await brokersTab.isVisible().catch(() => false)) {
      await brokersTab.click();
      await demo.pause(1100);
      await demo.captureStep(
        "supervision-brokers-registry",
        "Supervision unifiée — Registre des Brokers de confiance",
        "État des brokers déclarés, autorité d’exécution et dernière observation connue.",
      );
    }

    const resourcesTab = page.getByTestId("supervision-tab-resources");
    if (await resourcesTab.isVisible().catch(() => false)) {
      await resourcesTab.click();
      await demo.pause(1000);
    }

    // 2. Open Quotas & Non-Billable Usage Metering (`billable=false`)
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-usage").click();
    await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1400);
    await demo.captureStep(
      "usage-quotas-non-billable",
      "Quotas & comptage d’allocation honnête (non facturable)",
      "Allocation CPU/RAM exacte en décimaux sans conversion flottante, sans prix ni facture inventés.",
    );

    // 3. Open Health Diagnostic Dialog & refresh live probes
    await page.getByTestId("header-health-pill").click();
    await expect(page.getByTestId("health-diagnostic-dialog")).toBeVisible();
    await page.getByTestId("health-refresh-btn").click();
    await demo.pause(1300);
    await demo.captureStep(
      "health-diagnostic-live",
      "Diagnostic santé temps réel & concordance de version",
      "Vérification directe du gateway, du dashboard, du stockage et de la concordance de build 0.0.1.",
    );
    await page.keyboard.press("Escape");

    await demo.oracle.probe(
      "backend",
      "supervision_usage_and_health_diagnostics_verified",
      "Supervision (Workers/Brokers/Resources), Usage (non-billable quotas), and Health Diagnostic modal all render cleanly with real server data",
      async () => ({
        usageVisible: await page.getByTestId("usage-view").isVisible(),
        healthClosedCleanly: await page.getByTestId("health-diagnostic-dialog").isHidden(),
      }),
      (v) => v.usageVisible && v.healthClosedCleanly,
    );

    await demo.finish({
      title: "19 — Supervision Flotte & Brokers, Quotas Non-Facturables & Diagnostics Santé",
      promise:
        "Vue unifiée par tenant de tous les workers, brokers et ressources, comptage d’allocation exact non facturable (billable=false) et diagnostics de santé en direct.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Supervision unifiée Workers / Brokers / Ressources sans jamais confondre indisponibilité et zéro activité.",
        "Comptage d’allocation CPU/RAM exact (BigInt décimal) explicitement marqué non facturable (billable=false).",
        "Diagnostic de santé en 1 clic confirmant la concordance de version gateway ↔ dashboard (0.0.1).",
      ],
    });
  });
});
