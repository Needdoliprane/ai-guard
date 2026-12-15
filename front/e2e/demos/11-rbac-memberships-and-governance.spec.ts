import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 11 — Gouvernance RBAC 360°, Gestion des membres, Quotas & Palette Cmd+K", () => {
  test("11-rbac-memberships-and-governance", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "11-rbac-memberships-and-governance",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();
    await demo.pause(1000);

    // 1. Open Utilisateurs (UsersView) & filter members
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-memberships").click();
    await expect(page.getByTestId("users-view")).toBeVisible();
    await demo.pause(1300);
    await page.getByTestId("users-search-input").fill("user1");
    await demo.pause(1100);
    await page.getByTestId("users-search-input").fill("");
    await demo.pause(900);
    await demo.captureStep(
      "users-rbac-table",
      "Annuaire des membres & rôles effectifs (RBAC serveur Rust)",
      "Liste filtrable des membres d’Entreprise A (Astérive) avec leurs capacités granulaires.",
    );

    // 2. Open membership edit/inspect modal for a member
    const editBtn = page.getByTestId("users-edit-btn").first();
    if (await editBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await editBtn.click();
      await demo.pause(1500);
      await demo.captureStep(
        "users-membership-editor",
        "Édition granulaire des capacités par membre",
        "Contrôle fin des droits (lecture, lancement de session, approbation, export) appliqué strictement côté serveur Rust.",
      );
      await page.keyboard.press("Escape");
      await demo.pause(900);
    }

    // 3. Open Quotas (UsageView)
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-usage").click();
    await expect(page.getByTestId("usage-view")).toBeVisible();
    await demo.pause(1400);
    await demo.captureStep(
      "usage-quotas",
      "Suivi des quotas & allocation CPU/RAM par tenant",
      "Visualisation claire de la consommation d’allocation du tenant (`billable=false` en V1).",
    );

    // 4. Open Cmd+K Command Palette & jump directly to Accès réseau
    await page.getByTestId("header-palette-btn").click();
    await expect(page.getByTestId("palette-search-input")).toBeVisible();
    await page.getByTestId("palette-search-input").fill("réseau");
    await demo.pause(1400);
    await demo.captureStep(
      "command-palette",
      "Palette de commandes rapide (`Cmd+K`)",
      "Navigation clavier instantanée vers n’importe quelle vue ou outil du périmètre autorisé.",
    );
    await page.keyboard.press("Escape");
    await demo.pause(800);

    await demo.oracle.probe(
      "backend",
      "rbac_usage_view_and_unauthenticated_memberships_refused",
      "usage-view rendered for authorized admin and unauthenticated membership read fails closed (401)",
      async () => {
        const unauth = await page.request.get(`${DEMO_LIVE_URL}/api/v1/human/admin/memberships`);
        return {
          usageVisible: await page.getByTestId("usage-view").isVisible(),
          unauthStatus: unauth.status(),
        };
      },
      (v) => v.usageVisible && v.unauthStatus === 401,
    );

    await demo.finish({
      title: "11 — Gouvernance RBAC 360°, Gestion des membres, Quotas & Palette `Cmd+K`",
      promise:
        "Administration unifiée du périmètre autorisé : annuaire des membres, droits effectifs calculés par Rust, quotas d’allocation et navigation clavier rapide `Cmd+K`.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Annuaire des membres avec recherche instantanée et édition granulaire des capacités.",
        "Suivi des quotas d’allocation CPU/RAM strictement bornés au tenant.",
        "Palette de commandes `Cmd+K` filtrée selon les droits effectifs de l’opérateur.",
      ],
    });
  });
});
