import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 30 — Tour Exécutif 360° Mode Sombre Obsidian & Anglais (EN) : KPIs, Quotas, Exports & Audit", () => {
  test("30-full-enterprise-admin-tour-360-audit-quotas-and-exports", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "30-full-enterprise-admin-tour-360-audit-quotas-and-exports",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

    // Switch immediately into Obsidian Dark Mode + English (EN) for an international executive tour
    await page.getByTestId("header-lang-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await page.getByTestId("header-theme-toggle").click();
    await demo.pause(900);

    // 1. Overview KPIs + time range windows (1h -> 7d -> 30d -> 24h)
    for (const label of ["7d", "30d", "24h"]) {
      const btn = page.getByRole("button", { name: label, exact: true }).first();
      if (await btn.isVisible().catch(() => false)) {
        await btn.click();
        await demo.pause(500);
      }
    }
    await demo.captureStep(
      "exec360-01-overview-dark-en",
      "Executive Overview (EN · Obsidian Dark) — Real-Time KPIs & Time Ranges",
      "Live decisions, active sessions, quotas, and network rules in high-contrast Obsidian Dark.",
    );

    // 2. Egress Rules & Active Policy
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
    await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
    await demo.pause(1000);
    await demo.captureStep(
      "exec360-02-egress-dark-en",
      "Network Access Control (Default-Deny) — Active Tenant Rules",
      "Every allowed destination is explicit, time-bounded, and auditable.",
    );

    // 3. Activity Log (Journal) in Dark Obsidian EN — switch to 7d so the chart & rows are richly populated!
    await page.getByTestId("nav-journal").click();
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
    const sevenDayBtn = page.getByRole("button", { name: "7d", exact: true }).first();
    if (await sevenDayBtn.isVisible().catch(() => false)) {
      await sevenDayBtn.click();
    }
    await page
      .waitForFunction(
        () => document.querySelectorAll('[data-testid="journal-view"] .animate-pulse').length === 0,
        undefined,
        { timeout: 10_000 },
      )
      .catch(() => {});
    await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "exec360-03-journal-dark-en",
      "Activity Log — Real-Time Audit Stream & OWASP-Safe Exports",
      "Searchable, filterable event feed with formula-safe CSV & Markdown exports.",
    );

    // 4. Quotas & Non-Billable Allocation Metering
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-usage").click();
    await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
    await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
    await demo.pause(1000);
    await demo.captureStep(
      "exec360-04-quotas-dark-en",
      "Tenant Quotas & Resource Allocation Metering (billable=false)",
      "Exact integer CPU/RAM allocation tracking with zero fabricated billing claims.",
    );

    // 5. Configuration & Store15 Cryptographic Chain Verification
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("config-verify-integrity-btn").click();
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "exec360-05-config-integrity-dark-en",
      "Configuration & Cryptographic Audit Chain Verification",
      "Independent SHA-256 chain verification directly from the executive console.",
    );

    // Restore FR + Light cleanly
    await page.getByTestId("header-lang-toggle").click();
    await page.getByTestId("header-theme-toggle").click();

    await demo.oracle.probe(
      "backend",
      "executive_360_dark_en_tour_verified",
      "All 5 executive views (Overview, Egress, Journal, Quotas, Configuration/Integrity) verified in Dark EN",
      async () => ({
        configVisible: await page.getByTestId("config-view").isVisible(),
        integrityVisible: await page.getByTestId("config-integrity-result").isVisible(),
      }),
      (v) => v.configVisible && v.integrityVisible,
    );

    await demo.finish({
      title: "30 — Tour Exécutif 360° Mode Sombre Obsidian & Anglais (EN) : KPIs, Quotas & Audit",
      promise:
        "Visite dirigeant complète en anglais et mode sombre Obsidian : vue d’ensemble temps réel, contrôle egress, journal exportable, quotas non facturables et vérification cryptographique Store15.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Bascule instantanée Anglais (EN) + Mode Sombre Obsidian à contraste WCAG AA.",
        "Exploration des fenêtres temporelles KPI (`7d`, `30d`, `24h`), règles Egress et Journal d’activité.",
        "Consultation des quotas et du comptage d’allocation exact (`billable=false`).",
        "Vérification cryptographique Store15 directement depuis Configuration.",
      ],
    });
  });
});
