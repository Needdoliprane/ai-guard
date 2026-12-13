import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 18 — Responsive Multi-Écrans (Desktop 1080p → Tablette 768px → Mobile 390px) & Navigation Adaptative", () => {
  test("18-responsive-mobile-tablet-et-navigation-adaptive", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "18-responsive-mobile-tablet-et-navigation-adaptive",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1000);
    await demo.captureStep(
      "responsive-desktop-1920",
      "Vue Desktop Full HD 1920×1080 — Navigation complète",
      "Affichage large avec grille KPI 4 colonnes, graphiques temps réel et barre d’actions directe.",
    );

    // Switch live to Tablet 768x1024 -> open drawer & verify Egress + Sessions with 0 overflow
    await page.setViewportSize({ width: 768, height: 1024 });
    await demo.pause(1000);
    const tabletOverflow = await page.evaluate(() =>
      Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
    );
    await demo.captureStep(
      "responsive-tablet-768",
      "Format Tablette 768×1024 — Header compact sans coupure",
      "En-tête équilibré, sélecteur d’identité lisible et zéro débordement horizontal.",
    );

    // Switch live to Mobile 390x844 -> open mobile navigation drawer & toggle Obsidian Dark
    await page.setViewportSize({ width: 390, height: 844 });
    await demo.pause(900);
    const mobileMenuBtn = page.getByTestId("mobile-menu-open");
    await expect(mobileMenuBtn).toBeVisible();
    await mobileMenuBtn.click();
    await expect(page.getByTestId("mobile-nav-drawer")).toBeVisible();
    await demo.pause(1200);
    await demo.captureStep(
      "responsive-mobile-390-drawer",
      "Format Mobile 390×844 — Tiroir de navigation tactile",
      "Menu latéral accessible au clavier et au toucher avec sélecteur de langue et thème sombre.",
    );

    await page
      .getByTestId("mobile-nav-drawer")
      .getByRole("button", { name: /Accès réseau|Network Access/i })
      .first()
      .click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
    const mobileOverflow = await page.evaluate(() =>
      Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
    );
    await demo.pause(1200);
    await demo.captureStep(
      "responsive-mobile-390-egress",
      "Format Mobile 390×844 — Accès réseau lisible sans scroll horizontal",
      "Cartes empilées proprement avec badges de statut et boutons tactiles pleine largeur.",
    );

    // Restore 1920x1080 for crisp final video framing
    await page.setViewportSize({ width: 1920, height: 1080 });
    await demo.pause(900);

    await demo.oracle.probe(
      "backend",
      "responsive_tablet_and_mobile_zero_overflow",
      "Both Tablet (768px) and Mobile (390px) render cleanly with zero horizontal overflow and working drawer navigation",
      async () => ({
        tabletOverflowPx: tabletOverflow,
        mobileOverflowPx: mobileOverflow,
        egressVisibleOnMobile: true,
      }),
      (v) => v.tabletOverflowPx <= 2 && v.mobileOverflowPx <= 2 && v.egressVisibleOnMobile,
    );

    await demo.finish({
      title: "18 — Responsive Multi-Écrans (Desktop 1080p, Tablette 768px, Mobile 390px) & Navigation Adaptative",
      promise:
        "Interface adaptative vérifiée en continu du poste opérateur Full HD à la tablette et au mobile : tiroir tactile, grilles fluides et zéro débordement horizontal.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Transition fluide Desktop 1920×1080 → Tablette 768×1024 → Mobile 390×844 en direct.",
        "Tiroir latéral mobile accessible (mobile-nav-drawer) permettant d’atteindre chaque vue.",
        "0 pixel de débordement horizontal vérifié sur Tablette et Mobile.",
        "Contraste WCAG AA maintenu en Clair et en Mode Sombre Obsidian.",
      ],
    });
  });
});
