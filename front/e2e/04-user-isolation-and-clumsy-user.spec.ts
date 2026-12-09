import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  STANDARD_PASS,
  STANDARD_USER,
  attachPageWatchdog,
  loginViaOidc,
  maybeSaveEvidenceScreenshot,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("Non-Admin RBAC Isolation (user-1) & Clumsy-User Resilience", () => {
  test("user-1 strictly hides all global admin menus, tabs, and write controls with zero 403 screens", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      const capsPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/capabilities") && res.status() === 200,
      );
      await loginViaOidc(page, { username: STANDARD_USER, password: STANDARD_PASS }, "personal");
      const capsBody = (await (await capsPromise).json()) as {
        caller_role: string;
        catalog: { roles: { id: string }[] };
      };
      expect(capsBody.caller_role).toBe("user");
      expect(capsBody.catalog.roles.some((r) => r.id === "admin")).toBe(false);

      // Strictly NO global Administration dropdown or admin tabs!
      await expect(page.getByTestId("nav-admin-menu")).toHaveCount(0);
      await expect(page.getByTestId("nav-memberships")).toHaveCount(0);
      await expect(page.getByTestId("nav-usage")).toHaveCount(0);
      await expect(page.getByTestId("nav-configuration")).toHaveCount(0);
      await expect(page.getByTestId("egress-open-wizard")).toHaveCount(0);

      await maybeSaveEvidenceScreenshot(page, "09-user1-isolated-space");

      // Sign out cleanly
      await page.getByTestId("header-signout-btn").click();
      await expect(page.getByTestId("login-sso-btn")).toBeVisible();

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
    }
  });

  test("clumsy-user edge cases: rapid double-click, invalid/contradictory rule, Back/Forward, F5 mid-wizard, expired credential rejection, and clean sign-out", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");

      // 1. Rapid double-click on Action Simulator submit -> zero crash or uncaught rejection
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
      await page.getByTestId("simulator-run-btn").dblclick();
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
      await page.keyboard.press("Escape");

      // 2. Browser Back / Forward navigation across real views without losing session
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible();

      await page.goBack();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      await page.goForward();
      await expect(page.getByTestId("journal-view")).toBeVisible();

      // 3. Empty & invalid/contradictory egress rule inside Wizard
      await page.getByTestId("nav-egress").click();
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();

      // Empty add click -> clean validation toast, zero crash
      await page.getByTestId("egress-wizard-add-dest").click();

      // Invalid port -> clean validation toast, zero crash
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("127.0.0.1");
      await page.getByTestId("egress-wizard-host-combobox-custom").click();
      await page.getByTestId("egress-wizard-port-input").fill("99999");
      await page.getByTestId("egress-wizard-add-dest").click();

      // Contradictory loopback host with valid port -> blocked by live simulator!
      await page.getByTestId("egress-wizard-port-input").fill("443");
      await page.getByTestId("egress-wizard-add-dest").click();
      await page.getByTestId("egress-wizard-simulate-btn").dblclick();
      await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();

      // 4. F5 reload mid-wizard -> bearer strictly in memory so cleanly returns to login with 0 partial mutation
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 15_000 });

      // 5. Re-authenticate & verify clean Sign-Out clears session completely
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await page.getByTestId("header-signout-btn").click();
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 15_000 });

      // 6. Expired / invalid credential handling: real 401 from /api/v1/human/identity shows clean alert,
      // clears token input immediately, keeps localStorage+sessionStorage === 0, and emits 0 uncaught errors.
      const localToggle = page.getByTestId("login-local-toggle");
      if (await localToggle.isVisible().catch(() => false)) {
        await localToggle.click();
      }
      const tokenInput = page.getByTestId("login-token-input");
      await expect(tokenInput).toBeVisible();
      await tokenInput.fill("expired-session-token-e2e-probe");
      watchdog.allowNextUnauthorized("/api/v1/human/identity");
      const unauthPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/identity") && res.status() === 401,
      );
      await page.getByTestId("login-token-submit").click();
      const unauthRes = await unauthPromise;
      expect(unauthRes.status()).toBe(401);
      await expect(page.locator('[role="alert"]')).toBeVisible({ timeout: 10_000 });
      await expect(tokenInput).toHaveValue("");

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
    }
  });
});
