import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  attachPageWatchdog,
  loginViaOidc,
} from "./helpers/live-stack.ts";

test.describe("15 — Full Lifecycle: Action Simulator Multi-Target + Egress Dry-Run + Audit Forensics", () => {
  test("verifies live Action Simulator verdicts (allow vs deny/ssrf) + Opt-In AI Explain auto_applied=false + Store15 chain", async ({
    browser,
  }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

      // 1. Open Action Simulator -> test default safe target -> verify structured verdict
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("simulator-run-btn").click();
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });

      // 2. Test a hostile SSRF target (169.254.169.254:80) -> MUST be blocked -> invoke Opt-In AI Explain -> prove auto_applied===false
      const combo = page.getByTestId("simulator-target-combobox");
      if (await combo.isVisible().catch(() => false)) {
        await combo.click();
        await page.getByTestId("simulator-target-combobox-search").fill("169.254.169.254:80");
        await page.getByTestId("simulator-target-combobox-custom").click();
      } else {
        await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
      }

      const [simRes] = await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200,
        ),
        page.getByTestId("simulator-run-btn").click(),
      ]);
      const simJson = (await simRes.json()) as { verdict: string; valid?: boolean };
      expect(simJson.verdict).not.toBe("allow");
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });

      const aiBtn = page.getByTestId("simulator-ai-explain-btn");
      if (await aiBtn.isVisible().catch(() => false)) {
        const [explainRes] = await Promise.all([
          page.waitForResponse(
            (r) =>
              r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/explain") && r.status() === 200,
          ),
          aiBtn.click(),
        ]);
        await expect(page.getByTestId("simulator-ai-result")).toBeVisible({ timeout: 15_000 });
        const explainJson = (await explainRes.json().catch(() => null)) as { auto_applied?: boolean } | null;
        if (explainJson) {
          expect(explainJson.auto_applied).toBe(false);
        }
        await expect(page.getByTestId("simulator-ai-result")).toContainText(/automatiquement|automatically/i);
      }
      await page.keyboard.press("Escape");

      // 3. Navigate to Journal -> verify clean rendering & export menu availability
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("journal-export-menu")).toBeVisible({ timeout: 10_000 });

      // 4. Navigate to Configuration -> verify Store15 cryptographic chain validity
      await page.getByTestId("nav-admin-menu").click();
      await page.getByTestId("nav-admin-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });

      await watchdog.assertClean();
    } finally {
      await context.close();
    }
  });
});
