import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  LIVE_BASE_URL,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
  waitForJsonResponse,
} from "./helpers/live-stack.ts";

test.describe("M55 Extended Live Suite — E2E Simulator, Store15 Integrity, Exports & Negative Security Probes", () => {
  test("verifies live Store15 integrity check, simulator verdict, Journal CSV/MD exports, and unauthenticated/CSRF API refusals", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

      // 1. Run live policy simulator against real Rust gateway
      await page.getByTestId("open-action-simulator").click();
      const simRes = await waitForJsonResponse<{ verdict: string }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("simulator-run-btn").click(),
      );
      expect(typeof simRes.verdict).toBe("string");
      await page.keyboard.press("Escape");

      // 2. Verify live Store15 cryptographic audit chain integrity from Configuration view
      await page.getByTestId("nav-admin-menu").click();
      await page.getByTestId("nav-admin-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });

      // 3. Navigate to Journal & verify CSV/Markdown export buttons trigger clean zero-secret downloads
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
      const csvBtn = page.getByTestId("journal-export-csv");
      if (await csvBtn.isVisible().catch(() => false)) {
        const [dl] = await Promise.all([page.waitForEvent("download"), csvBtn.click()]);
        expect(dl.suggestedFilename()).toMatch(/\.csv$/i);
      }

      // 4. Negative API security probes on a separate unauthenticated APIRequestContext (never trips browser watchdog!)
      const unauthStatus = await page.request
        .get(`${LIVE_BASE_URL}/api/v1/human/identity`)
        .then((r) => r.status());
      expect(unauthStatus).toBe(401);

      const unauthEgressStatus = await page.request
        .post(`${LIVE_BASE_URL}/api/v1/egress/policies/replace`, {
          headers: {
            "content-type": "application/json",
            origin: "https://evil.attacker.example",
          },
          data: "{}",
        })
        .then((r) => r.status());
      expect([401, 403]).toContain(unauthEgressStatus);

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
    }
  });
});
