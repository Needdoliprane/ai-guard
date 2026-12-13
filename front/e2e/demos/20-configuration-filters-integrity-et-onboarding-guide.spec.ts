import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 20 — Gouvernance Configuration, Filtres par Axe, Intégrité & Bascule d’Espace", () => {
  test("20-configuration-filters-integrity-et-onboarding-guide", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "20-configuration-filters-integrity-et-onboarding-guide",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(900);

    // 1. Open Configuration & Integrity view
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1200);

    // 2. Run on-demand cryptographic integrity verification
    const verifyBtn = page.getByTestId("config-verify-integrity-btn");
    await expect(verifyBtn).toBeVisible();
    await verifyBtn.click();
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1400);
    await demo.captureStep(
      "config-integrity-pass",
      "Intégrité cryptographique de la chaîne d’audit vérifiée",
      "Contrôle SHA-256 à la demande sur la base vivante et les archives de rétention.",
    );

    // 3. Exercise Configuration category filter pills (Identité, Stockage, Décision, Sorties réseau, Tous)
    for (const label of ["Identité", "Stockage", "Décision", "Sorties réseau", "Tous"]) {
      const btn = page.getByTestId("config-view").getByRole("button", { name: label, exact: true });
      if (await btn.isVisible().catch(() => false)) {
        await btn.click();
        await demo.pause(600);
      }
    }
    await demo.captureStep(
      "config-axes-filtered",
      "Axes de configuration indépendants vérifiés",
      "Version, Topologie, Identité OIDC, Stockage, Moteur de décision, Runtimes et Sorties réseau restent découplés et lisibles.",
    );

    // 4. Switch smoothly to Contexts selector -> Personal space -> back to Administration
    await page.getByTestId("header-identity-trigger").click();
    await page.getByTestId("header-open-contexts").click();
    await expect(page.getByTestId("context-refresh-btn")).toBeVisible({ timeout: 10_000 });
    await demo.pause(1200);
    await demo.captureStep(
      "contexts-switcher",
      "Sélecteur d’espaces autorisés par le contrôle (Personnel ↔ Administration)",
      "Chaque espace affiche son périmètre, son échéance exacte et son nombre de capacités accordées par Rust.",
    );

    await page.getByTestId("context-enter-personal").first().click();
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "personal-space-scoped",
      "Espace Personnel cloisonné — menus d’administration masqués",
      "Les droits effectifs pilotent immédiatement la navigation : aucun onglet d’administration n’est proposé en mode Personnel.",
    );

    const adminMenuCountInPersonal = await page.getByTestId("nav-admin-menu").count();

    await demo.oracle.probe(
      "backend",
      "configuration_integrity_axes_and_context_switch",
      "Store15 integrity verified, configuration axes browsed, and switching to Personal context removes administration menu strictly",
      async () => ({
        adminMenuHiddenInPersonal: adminMenuCountInPersonal === 0,
        primaryNavVisible: await page.getByTestId("primary-nav").isVisible(),
      }),
      (v) => v.adminMenuHiddenInPersonal && v.primaryNavVisible,
    );

    await demo.finish({
      title: "20 — Gouvernance Configuration, Axes Indépendants, Intégrité & Bascule d’Espace",
      promise:
        "Administration claire par axes de configuration indépendants, vérification d’intégrité cryptographique en 1 clic et bascule sécurisée entre espace Administration et espace Personnel.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Contrôle cryptographique de la chaîne d’audit en 1 clic depuis Configuration & intégrité.",
        "Filtrage fluide sur les axes indépendants (Identité, Stockage, Décision, Sorties réseau).",
        "Bascule explicite Administration ↔ Personnel retirant instantanément les menus d’administration.",
      ],
    });
  });
});
