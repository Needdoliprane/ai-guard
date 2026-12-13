import { expect, test } from "@playwright/test";
import {
  DEMO_OSS_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 01 — Expérience locale open-source autonome", () => {
  test("01-local-opensource-overview", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "01-local-opensource-overview",
      baseUrl: DEMO_OSS_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();
    await demo.pause(1600);
    await demo.captureStep(
      "overview-oss",
      "Vue d’ensemble locale open-source",
      "Interface épurée adaptative (mode local autonome rust-rules, zéro clé cloud obligatoire) avec indicateurs KPI et graphiques temps réel.",
    );

    // Inspect Health Status diagnostic pill
    await page.getByTestId("header-health-pill").click();
    await expect(page.getByTestId("health-diagnostic-dialog")).toBeVisible();
    await demo.pause(1500);
    await page.getByTestId("health-refresh-btn").click();
    await demo.pause(1200);
    await demo.captureStep(
      "health-diagnostic",
      "Diagnostic de santé temps réel",
      "Vérification en direct de la passerelle, du tableau de bord et du moteur de décision local déterministe.",
    );
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("health-diagnostic-dialog")).toBeHidden();
    await demo.pause(900);

    // Switch Overview time windows (7d -> 24h)
    await page.getByTestId("overview-period-7d").click();
    await expect(page.getByTestId("overview-period-7d")).toHaveAttribute("aria-pressed", "true");
    await demo.pause(1400);
    await demo.captureStep(
      "period-7d-charts",
      "Courbes d’activité sur 7 jours",
      "Changement de fenêtre temporelle sur les graphiques d’autorisations et de refus.",
    );
    await page.getByTestId("overview-period-24h").click();
    await demo.pause(900);

    // Toggle Dark mode briefly to showcase accessible theme polish, then return to Light
    await page.getByTestId("header-theme-toggle").click();
    await demo.pause(1500);
    await demo.captureStep(
      "dark-theme",
      "Mode sombre accessible",
      "Basculement instantané du thème clair/sombre sans rechargement et avec 0 violation CSP.",
    );
    await page.getByTestId("header-theme-toggle").click();
    await demo.pause(900);

    // Oracle 2 — verify local OSS deployment posture, zero browser storage & live refresh parity
    await demo.oracle.probe(
      "backend",
      "oss_health_adaptive_mode_and_zero_storage",
      "local OSS stack responds 200 on /healthz, keeps enterprise tabs collapsed, and stores 0 bytes in localStorage/sessionStorage",
      async () => {
        const res = await page.request.get(`${DEMO_OSS_URL}/healthz`);
        const supervTopLevel = await page.getByTestId("nav-supervision").isVisible().catch(() => false);
        const storage = await page.evaluate(() => ({
          local: window.localStorage.length,
          session: window.sessionStorage.length,
        }));
        return { healthzStatus: res.status(), supervTopLevel, storage };
      },
      (v) => v.healthzStatus === 200 && v.supervTopLevel === false && v.storage.local === 0 && v.storage.session === 0,
    );

    await page.getByTestId("nav-refresh-btn").click();
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.oracle.probe(
      "ui",
      "oss_live_refresh_parity",
      "explicit refresh preserves authenticated OSS overview KPI grid",
      async () => await page.getByTestId("overview-kpi-grid").isVisible(),
      (v) => v === true,
    );

    await demo.finish({
      title: "01 — Expérience locale open-source autonome (`ai-guard-oss`)",
      promise:
        "Déploiement local-first Apache-2.0 sans compte cloud ni clé API obligatoire, interface adaptative épurée, santé en direct et graphiques d’activité.",
      deploymentMode: "Docker Compose local open-source (`rust-rules`, `:18446`)",
      targetUrl: DEMO_OSS_URL,
      highlights: [
        "Déjà connecté à l’image 1 (pré-authentification PKCE S256 hors-champ, zéro écran de login).",
        "Navigation adaptative locale : onglets quotidiens + menu compact Administration.",
        "Diagnostic de santé en temps réel (`header-health-pill`) et rafraîchissement explicite.",
        "Fenêtres analytiques 24 h / 7 j et mode sombre accessible sans style inline.",
      ],
    });
  });
});
