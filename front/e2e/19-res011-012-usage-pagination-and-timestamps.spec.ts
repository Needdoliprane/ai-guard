import { expect, test } from "@playwright/test";
import { spawnSync } from "node:child_process";
import {
  ADMIN_PASS,
  ADMIN_USER,
  LIVE_BASE_URL,
  STANDARD_PASS,
  STANDARD_USER,
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("M86 Live E2E — RES-011/012 Usage Pagination, Distinct Read Timestamps, Focus & RBAC", () => {
  test("verifies RES-011/012 live pagination controls, distinct quota/allocation timestamps, leave/return persistence, responsive geometry & 2nd-session RBAC", async ({
    browser,
  }, testInfo) => {
    const adminCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    const page = await adminCtx.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      // 1. Run deterministic 103-row + RES-011/012 fail-closed unit suite (zero skip, zero mock of live backend)
      const usageUnit = spawnSync(
        "node",
        [
          "--test",
          "tests/usage-navigation.test.mjs",
          "tests/usage-pagination.test.mjs",
          "tests/usage-refresh.test.mjs",
          "tests/usage-refresh-resilience.test.mjs",
        ],
        { cwd: process.cwd(), encoding: "utf8", timeout: 60_000 },
      );
      expect(
        usageUnit.status,
        `RES-011/012 usage unit tests failed:\n${usageUnit.stdout}\n${usageUnit.stderr}`,
      ).toBe(0);

      // 2. Live Administration session against real gateway + dashboard
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");

      const openUsage = async () => {
        const direct = page.getByTestId("nav-usage");
        if (await direct.isVisible().catch(() => false)) {
          await direct.click();
        } else {
          await page.getByTestId("nav-admin-menu").click();
          await page.getByTestId("nav-admin-usage").click();
        }
        await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
        await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      };

      await openUsage();

      // 3. Verify RES-012 distinct <time data-testid="quota-read-at"> & <time data-testid="allocation-read-at">
      const quotaReadAt = page.getByTestId("quota-read-at");
      const allocReadAt = page.getByTestId("allocation-read-at");
      await expect(quotaReadAt).toBeVisible({ timeout: 15_000 });
      await expect(allocReadAt).toBeVisible({ timeout: 15_000 });
      const quotaDt = await quotaReadAt.getAttribute("datetime");
      const allocDt = await allocReadAt.getAttribute("datetime");
      expect(quotaDt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(allocDt).toMatch(/^\d{4}-\d{2}-\d{2}T/);

      // 4. Verify RES-011 pagination nav uses aria-disabled (never HTML disabled) & supports 1/10/25/50
      const nav = page.getByTestId("usage-pagination-nav");
      await expect(nav).toBeVisible();
      await expect(nav).toHaveAttribute("tabindex", "-1");
      for (const btnId of ["usage-page-first", "usage-page-prev", "usage-page-next"]) {
        const btn = page.getByTestId(btnId);
        await expect(btn).toBeVisible();
        expect(await btn.getAttribute("disabled")).toBeNull();
      }

      const pageSizeSelect = page.getByTestId("usage-page-size");
      const options = await pageSizeSelect.locator("option").allTextContents();
      expect(options.map((s) => s.trim())).toEqual(["1", "10", "25", "50"]);

      // Select limit=10 -> verify server query ?limit=10 (passive response listener, zero page.route)
      await Promise.all([
        page.waitForResponse(
          (r) =>
            r.url().includes("/api/v1/human/admin/usage") &&
            r.url().includes("limit=10") &&
            r.status() === 200,
          { timeout: 20_000 },
        ),
        pageSizeSelect.selectOption("10"),
      ]);
      await expect(pageSizeSelect).toHaveValue("10");

      // Leave UsageView to EgressView and return -> navigation state (limit=10) MUST be preserved!
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });

      const returnRespPromise = page.waitForResponse(
        (r) =>
          r.url().includes("/api/v1/human/admin/usage") &&
          r.url().includes("limit=10") &&
          r.status() === 200,
      );
      await openUsage();
      await returnRespPromise;
      await expect(pageSizeSelect).toHaveValue("10");
      await expect(page.getByTestId("quota-read-at")).toBeVisible();
      await expect(page.getByTestId("allocation-read-at")).toBeVisible();

      // 5. Hard F5 reload -> re-authenticate -> UsageView loads cleanly with default limit=50 & zero error
      await page.reload({ waitUntil: "domcontentloaded" });
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await openUsage();
      await expect(page.getByTestId("usage-page-size")).toHaveValue("50");
      await expect(page.getByTestId("quota-read-at")).toBeVisible();
      await expect(page.getByTestId("allocation-read-at")).toBeVisible();

      // 6. EN locale + Dark theme + 1920/768/390px zero horizontal overflow
      await page.getByTestId("header-lang-toggle").click();
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await expect(page.getByTestId("usage-view")).toContainText(/Quota read on/i);
      await expect(page.getByTestId("usage-view")).toContainText(/Allocations read on/i);

      for (const vp of [
        { width: 1920, height: 1080 },
        { width: 768, height: 1024 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(vp);
        await page.waitForTimeout(150);
        await assertNoHorizontalOverflow(page);
      }

      // 7. Second independent browser session (Personal standard user): usage admin hidden + direct API 401/403
      const userCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const userPage = await userCtx.newPage();
      const userWatchdog = await attachPageWatchdog(userPage);
      try {
        await loginViaOidc(userPage, { username: STANDARD_USER, password: STANDARD_PASS }, "personal");
        expect(await userPage.getByTestId("nav-usage").count()).toBe(0);
        expect(await userPage.getByTestId("nav-admin-menu").count()).toBe(0);

        const directUsage = await userPage.request.get(`${LIVE_BASE_URL}/api/v1/human/admin/usage?limit=10`);
        expect([401, 403]).toContain(directUsage.status());
        await userWatchdog.assertClean();
      } finally {
        await userCtx.close();
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await adminCtx.close();
    }
  });
});
