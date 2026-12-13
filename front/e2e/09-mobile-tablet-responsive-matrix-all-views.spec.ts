import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("M53 Extended Live Suite — Full Mobile (390px) & Tablet (768px) Responsive Matrix (Light & Dark)", () => {
  test("verifies zero horizontal overflow, clean drawer navigation, and readable controls across all views on 390px & 768px in Light and Dark", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");

      const viewports = [
        { name: "tablet-768", width: 768, height: 1024 },
        { name: "mobile-390", width: 390, height: 844 },
      ] as const;

      const targets = [
        { id: "overview", label: /Vue d[’']ensemble|Overview/i, ready: "overview-kpi-grid" },
        { id: "sessions", label: /Sessions & Workers/i, ready: "sessions-view" },
        { id: "approvals", label: /Validations|Approvals/i, ready: "approvals-view" },
        { id: "egress", label: /Accès réseau|Network Access/i, ready: "egress-view" },
        { id: "journal", label: /Journal d[’']activité|Activity Log/i, ready: "journal-view" },
      ] as const;

      for (const vp of viewports) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.waitForTimeout(250);

        for (const theme of ["light", "dark"] as const) {
          const currentTheme = await page.locator("html").getAttribute("data-theme");
          if (currentTheme !== theme) {
            const headerToggle = page.getByTestId("header-theme-toggle");
            if (await headerToggle.isVisible().catch(() => false)) {
              await headerToggle.click();
            } else {
              await page.getByTestId("mobile-menu-open").click();
              await expect(page.getByTestId("mobile-nav-drawer")).toBeVisible();
              await page
                .getByTestId("mobile-nav-drawer")
                .getByRole("button", { name: /Mode sombre|Mode clair|Dark|Light|Thème|Theme/i })
                .click();
            }
            await page.waitForTimeout(200);
          }

          for (const t of targets) {
            const directNav = page.getByTestId(`nav-${t.id}`);
            if (await directNav.isVisible().catch(() => false)) {
              await directNav.click();
            } else {
              await page.getByTestId("mobile-menu-open").click();
              await expect(page.getByTestId("mobile-nav-drawer")).toBeVisible();
              await page
                .getByTestId("mobile-nav-drawer")
                .getByRole("button", { name: t.label })
                .first()
                .click();
            }
            await expect(page.getByTestId(t.ready)).toBeVisible({ timeout: 15_000 });
            await assertNoHorizontalOverflow(page);
          }
        }
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
    }
  });
});
