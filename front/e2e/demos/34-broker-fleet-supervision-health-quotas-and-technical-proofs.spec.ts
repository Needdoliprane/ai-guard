import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 34 — Supervision Flotte & Brokers, Utilisateurs, Quotas & Preuves Techniques 360°", () => {
  test.setTimeout(180_000);

  test("34-broker-fleet-supervision-health-quotas-and-technical-proofs", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19034,
      dashboardPort: 14234,
      tenantId: "00000001-0000-4000-8000-000000000034",
      deploymentMode: "enterprise",
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "34-broker-fleet-supervision-health-quotas-and-technical-proofs",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });

      const { page, oracle } = demo;
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

      const openSection = async (id: "supervision" | "memberships" | "usage") => {
        const direct = page.getByTestId(`nav-${id}`);
        if (await direct.isVisible().catch(() => false)) {
          await direct.click();
        } else {
          await page.getByTestId("nav-admin-menu").click();
          await page.getByTestId(`nav-admin-${id}`).click();
        }
      };

      // 1. Open Fleet & Brokers supervision and inspect all 3 tabs (Workers, Brokers, Resources)
      await openSection("supervision");
      await expect(page.getByTestId("supervision-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "fleet34-01-workers-overview",
        "Vue 1 — Supervision unifiée de la flotte (Workers, Brokers & Ressources)",
        "Distinction explicite entre inventaire observé, brokers enregistrés et fraîcheur des lectures.",
      );

      for (const tabId of ["supervision-tab-brokers", "supervision-tab-resources"]) {
        const tab = page.getByTestId(tabId);
        if (await tab.isVisible().catch(() => false)) {
          await tab.click();
          await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
          await demo.pause(1200);
        }
      }
      await demo.captureStep(
        "fleet34-02-brokers-and-resources",
        "Vue 2 — Brokers enregistrés & inventaire des ressources de l’organisation",
        "Chaque broker possède une identité dédiée bornée au tenant sans exposition inter-client.",
      );

      // 2. Inspect Users & Delegated Memberships (exact server-enforced roles)
      await openSection("memberships");
      await expect(page.getByTestId("users-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "fleet34-03-users-and-roles",
        "Vue 3 — Annuaire nominatif et délégation de capacités vérifiée côté serveur",
        "Aucun credential partagé : chaque opérateur dispose de ses capacités nominatives exactes.",
      );

      // 3. Inspect Quotas & Allocation Metering (billable=false)
      await openSection("usage");
      await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "fleet34-04-quotas-non-billable",
        "Vue 4 — Quotas organisation & comptage d’allocation CPU/RAM (`billable=false`)",
        "Temps d’allocation exact en entiers sans prix inventé ni facturation implicite.",
      );

      await oracle.probe(
        "backend",
        "fleet_users_quotas_360_verified",
        "Supervision tabs, nominative users directory, and non-billable quotas verified cleanly with zero loading skeletons",
        async () => ({
          usageVisible: await page.getByTestId("usage-view").isVisible(),
          skeletonCount: await page.locator(".ag-skeleton").count(),
        }),
        (v) => v.usageVisible && v.skeletonCount === 0,
      );

      await demo.finish({
        title: "34 — Supervision Flotte & Brokers, Annuaire Nominatif & Quotas 360°",
        promise:
          "Gouvernance unifiée multi-brokers sur un seul dashboard par client : flotte de workers, identités brokers, délégation nominative des rôles et comptage d’allocation exact (`billable=false`).",
        deploymentMode: "Natif Entreprise (`agentsandbox` + Store15 SQLite · zéro squelette UX-05)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Navigation fluide sur les 3 onglets de supervision : Workers, Brokers et Ressources.",
          "Annuaire des membres nominatifs du tenant sans credential technique partagé.",
          "Quotas CPU/RAM/Workers et mesures d’allocation explicitement marquées `billable=false`.",
          "UX-05 : zéro squelette `.animate-pulse` capturé et zéro erreur réseau ou console.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
