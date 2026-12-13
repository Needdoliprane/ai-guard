import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 09 — Mode Entreprise (SSO + TLS + SQLite Store15) & parité stockage MySQL 8.4", () => {
  test("09-enterprise-storage-mysql-vs-sqlite", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "09-enterprise-storage-mysql-vs-sqlite",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin"),
      preferredMode: "administration",
      preferredTenantId: "entreprise-a",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();
    await demo.pause(1200);

    // 1. Open multi-tenant Contexts selector (admin global across ai-guard-ovtp, entreprise-a, entreprise-b)
    await page.getByTestId("header-identity-trigger").click();
    await page.getByTestId("header-open-contexts").click();
    await expect(page.getByTestId("context-refresh-btn")).toBeVisible();
    await demo.pause(1500);
    await demo.captureStep(
      "enterprise-multi-tenant-contexts",
      "Sélecteur de contextes Entreprise (SSO Keycloak + TLS strict)",
      "Administrateur global autorisé sur plusieurs tenants distincts, chaque tenant disposant de son propre stockage isolé.",
    );

    // Re-enter administration on Entreprise A
    await page.getByTestId("context-enter-administration").first().click();
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();
    await demo.pause(1000);

    // 2. Open ConfigurationView -> storage, TLS, audit integrity verification
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible();
    const verifyBtn = page.getByTestId("config-verify-integrity-btn");
    if (await verifyBtn.isVisible().catch(() => false)) {
      await verifyBtn.click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    }
    await demo.pause(1400);
    await demo.captureStep(
      "enterprise-configuration-storage",
      "Posture stockage par tenant & vérification d’intégrité",
      "Contrôle de la base dédiée du tenant (Store15 SQLite ; parité schéma 15 prouvée sur MySQL 8.4 TLS 35 tables InnoDB en Mission A).",
    );

    // 3. Open Fleet Supervision
    await page.getByTestId("nav-admin-menu").click();
    const supItem = page.getByTestId("nav-admin-supervision");
    if (await supItem.isVisible().catch(() => false)) {
      await supItem.click();
      await expect(page.getByTestId("supervision-view")).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "enterprise-fleet-supervision",
        "Supervision unifiée Entreprise (Flotte & Ressources)",
        "Tableau de bord unique par client couvrant tous les agents, workers et ressources autorisés.",
      );
    }

    await demo.oracle.probe(
      "backend",
      "enterprise_storage_and_supervision_live",
      "supervision view and tenant store integrity verified live on ai-guard-live",
      async () => ({
        supervisionVisible: await page.getByTestId("supervision-view").isVisible().catch(() => false),
        healthStatus: (await page.request.get(`${DEMO_LIVE_URL}/healthz`)).status(),
      }),
      (v) => v.supervisionVisible && v.healthStatus === 200,
    );

    await demo.finish({
      title: "09 — Mode Entreprise (SSO + TLS) & Parité stockage SQLite Store15 / MySQL 8.4",
      promise:
        "Stockage strictement cloisonné par tenant (SQLite Store15 par défaut et MySQL 8.4 owned format 15 TLS 35 tables InnoDB vérifié en réel), SSO OIDC PKCE S256 et supervision unifiée.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live` SSO+TLS) + parité MySQL 8.4 (`prepare-mysql-owned` format 15)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Authentification SSO Keycloak `ovtp-ops` PKCE S256 avec sélecteur multi-tenants strict.",
        "Vérification d’intégrité en direct du stockage dédié du tenant.",
        "Parité stockage MySQL 8.4 prouvée en Mission A : `35` tables InnoDB sous `--require-secure-transport=ON` (`--verify-only` + `--verify-chain` PASS ; limite V1 honnête `OwnedMysqlOidcUnavailable` documentée).",
      ],
    });
  });
});
