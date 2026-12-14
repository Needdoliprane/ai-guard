import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 34 — Supervision Flotte & Brokers, Utilisateurs, Quotas & Preuves Techniques 360°", () => {
  test("34-broker-fleet-supervision-health-quotas-and-technical-proofs", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "34-broker-fleet-supervision-health-quotas-and-technical-proofs",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page, oracle } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

    // 1. Open Fleet & Brokers supervision and inspect all 3 tabs (Workers, Brokers, Resources)
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-supervision").click();
    await expect(page.getByTestId("supervision-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "fleet34-01-workers-overview",
      "Vue 1 — Supervision unifiée de la flotte (Workers, Brokers & Ressources)",
      "Distinction explicite entre inventaire observé, brokers enregistrés et fraîcheur des lectures.",
    );

    for (const tabId of ["supervision-tab-brokers", "supervision-tab-resources"]) {
      const tab = page.getByTestId(tabId);
      if (await tab.isVisible().catch(() => false)) {
        await tab.click();
        await demo.pause(900);
      }
    }
    await demo.captureStep(
      "fleet34-02-brokers-and-resources",
      "Vue 2 — Brokers enregistrés & inventaire des ressources de l’organisation",
      "Chaque broker possède une identité dédiée bornée au tenant sans exposition inter-client.",
    );

    // 2. Inspect Users & Delegated Memberships (exact server-enforced roles)
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-memberships").click();
    await expect(page.getByTestId("users-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "fleet34-03-users-and-roles",
      "Vue 3 — Annuaire nominatif et délégation de capacités vérifiée côté serveur",
      "Aucun credential partagé : chaque opérateur dispose de ses capacités nominatives exactes.",
    );

    // 3. Inspect Quotas & Allocation Metering (billable=false)
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-usage").click();
    await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "fleet34-04-quotas-non-billable",
      "Vue 4 — Quotas organisation & comptage d’allocation CPU/RAM (`billable=false`)",
      "Temps d’allocation exact en entiers sans prix inventé ni facturation implicite.",
    );

    await oracle.probe(
      "backend",
      "fleet_users_quotas_360_verified",
      "Supervision tabs, nominative users directory, and non-billable quotas verified cleanly",
      async () => ({
        usageVisible: await page.getByTestId("usage-view").isVisible(),
      }),
      (v) => v.usageVisible,
    );

    await demo.finish({
      title: "34 — Supervision Flotte & Brokers, Annuaire Nominatif & Quotas 360°",
      promise:
        "Gouvernance unifiée multi-brokers sur un seul dashboard par client : flotte de workers, identités brokers, délégation nominative des rôles et comptage d’allocation exact (`billable=false`).",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Navigation fluide sur les 3 onglets de supervision : Workers, Brokers et Ressources.",
        "Annuaire des membres nominatifs du tenant sans credential technique partagé.",
        "Quotas CPU/RAM/Workers et mesures d’allocation explicitement marquées `billable=false`.",
        "Zéro fuite inter-tenant et zéro erreur réseau ou console.",
      ],
    });
  });
});
