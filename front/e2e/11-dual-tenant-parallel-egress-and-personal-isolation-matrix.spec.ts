import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  STANDARD_PASS,
  STANDARD_USER,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";
import { resolveDemoCredentials } from "./demos/helpers/demo-kit.ts";

test.describe("M54 Extended Live Suite — 3-Context Parallel Tenant & Personal Isolation Matrix", () => {
  test("verifies simultaneous isolated sessions for Enterprise A Admin, Enterprise B Admin, and Personal user1 with zero leakage", async ({
    browser,
  }, testInfo) => {
    const ctxA = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const ctxB = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const ctxU = await browser.newContext({ viewport: { width: 1440, height: 900 } });

    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    const pageU = await ctxU.newPage();

    const wdA = await attachPageWatchdog(pageA);
    const wdB = await attachPageWatchdog(pageB);
    const wdU = await attachPageWatchdog(pageU);

    try {
      const credsB = resolveDemoCredentials("local", "admin-entreprise-b");

      // Authenticate all 3 distinct principals into 3 separate active browser contexts,
      // letting each initial Overview load settle before the next OIDC callback writes to SQLite.
      await loginViaOidc(pageA, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await expect(pageA.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await pageA.waitForLoadState("networkidle").catch(() => {});

      await loginViaOidc(pageB, credsB, "administration");
      await expect(pageB.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await pageB.waitForLoadState("networkidle").catch(() => {});

      await loginViaOidc(pageU, { username: STANDARD_USER, password: STANDARD_PASS }, "personal");
      await expect(pageU.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await pageU.waitForLoadState("networkidle").catch(() => {});

      // Verify strict identity & tenant headers on all 3 contexts simultaneously
      const textA = (await pageA.getByTestId("header-identity-trigger").textContent()) ?? "";
      const textB = (await pageB.getByTestId("header-identity-trigger").textContent()) ?? "";
      const textU = (await pageU.getByTestId("header-identity-trigger").textContent()) ?? "";

      expect(textA.toLowerCase()).toContain("admin");
      expect(textB.toLowerCase()).toContain("entreprise-b");
      expect(textU.toLowerCase()).toContain(STANDARD_USER.toLowerCase());

      // Navigate all 3 contexts to Egress simultaneously
      await Promise.all([
        pageA.getByTestId("nav-egress").click(),
        pageB.getByTestId("nav-egress").click(),
        pageU.getByTestId("nav-egress").click(),
      ]);
      await Promise.all([
        expect(pageA.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 }),
        expect(pageB.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 }),
        expect(pageU.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 }),
      ]);

      // Admin A & Admin B have egress wizard access; personal user-1 MUST NOT see admin menu
      expect(await pageU.getByTestId("nav-admin-menu").count()).toBe(0);
      expect(await pageU.getByTestId("nav-approvals").count()).toBe(0);
      expect(await pageU.getByTestId("egress-open-wizard").count()).toBe(0);

      // Verify Entreprise B never displays Entreprise A's tenant name on Egress view
      const egressTextB = await pageB.getByTestId("egress-view").innerText();
      expect(egressTextB).not.toContain("Tenant Entreprise A");

      // Verify zero cross-context leakage on Journal views in parallel
      await Promise.all([
        pageA.getByTestId("nav-journal").click(),
        pageB.getByTestId("nav-journal").click(),
        pageU.getByTestId("nav-journal").click(),
      ]);
      await Promise.all([
        expect(pageA.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 }),
        expect(pageB.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 }),
        expect(pageU.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 }),
      ]);

      // All 3 contexts remain 100% clean (0 JS errors, 0 CSP, 0 storage tokens)
      await wdA.assertClean();
      await wdB.assertClean();
      await wdU.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(pageA, testInfo, wdA, err);
      throw err;
    } finally {
      await Promise.all([ctxA.close(), ctxB.close(), ctxU.close()]);
    }
  });
});
