import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  ADMIN_PASS,
  ADMIN_USER,
  attachPageWatchdog,
  loginViaOidc,
  maybeSaveEvidenceScreenshot,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("Approvals, Sessions & Workers, Journal Inspection & Clean CSV/Markdown Export", () => {
  test("verifies Validations confirm modal, Sessions & Workers wizard/controls, and Journal structured drawer + CSV/MD export", async ({
    page,
  }, testInfo) => {
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");

      // 1. Validations view
      const approvalsPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/approvals") && res.status() === 200,
      );
      await page.getByTestId("nav-approvals").click();
      await approvalsPromise;
      await expect(page.getByTestId("approvals-view")).toBeVisible();

      const firstApproveBtn = page.getByTestId("approval-approve-btn").first();
      if (await firstApproveBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
        // Open confirmation dialog and cancel cleanly (idempotent)
        await firstApproveBtn.click();
        await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
        await page.getByTestId("approval-confirm-dialog-cancel").click();
        await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();

        // Open structured inspection drawer
        await page.getByTestId("approval-inspect-btn").first().click();
        await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
        await page.keyboard.press("Escape");
      } else {
        const historyInspect = page.getByTestId("approval-history-inspect-btn").first();
        if (await historyInspect.isVisible({ timeout: 1_000 }).catch(() => false)) {
          await historyInspect.click();
          await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
          await page.keyboard.press("Escape");
        }
      }

      // 2. Sessions & Workers view (unified persistent sessions + nominative sessions + workers)
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible();
      await expect(page.getByTestId("session-target-combobox")).toBeVisible();

      // If an active nominative session is present, verify Emergency Stop confirm dialog opens and cancels cleanly
      const emergencyStopBtn = page.getByTestId("session-emergency-stop-btn");
      if (await emergencyStopBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await emergencyStopBtn.click();
        await expect(page.getByTestId("session-stop-dialog")).toBeVisible();
        await page.getByTestId("session-stop-dialog-cancel").click();
        await expect(page.getByTestId("session-stop-dialog")).toBeHidden();
      }

      // If persistent sessions wizard is enabled on this gateway, verify Step 1 -> Step 2 confinement preview
      const psWizardBtn = page.getByTestId("ps-open-wizard-btn");
      if (await psWizardBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await psWizardBtn.click();
        await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible();
        await page.getByTestId("ps-wizard-next-btn").click();
        await expect(page.getByTestId("ps-wizard-step-2")).toBeVisible();
        await maybeSaveEvidenceScreenshot(page, "07-persistent-session-wizard");
        await page.keyboard.press("Escape");
      }

      // 3. Journal d'activité: filters + structured Inspection Drawer + clean CSV & Markdown export
      const recentPromise = page.waitForResponse(
        (res) => res.url().includes("/api/v1/human/events/recent") && res.status() === 200,
      );
      await page.getByTestId("nav-journal").click();
      await recentPromise;
      await expect(page.getByTestId("journal-view")).toBeVisible();

      // Filter controls
      await page.getByTestId("journal-filter-allow").click();
      await expect(page.getByTestId("journal-filter-allow")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("journal-filter-all").click();

      await page.getByTestId("journal-search-input").fill("réseau");
      await page.getByTestId("journal-search-input").fill("");

      // Inspect first event in structured drawer (zero raw JSON on facade; collapsed cryptographic proof)
      const inspectBtn = page.getByTestId("journal-inspect-btn").first();
      if (await inspectBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
        await inspectBtn.click();
        await expect(page.getByTestId("journal-inspection-drawer")).toBeVisible();
        const proofToggle = page.getByTestId("journal-inspection-drawer-crypto-proof").locator("button").first();
        await expect(proofToggle).toHaveAttribute("aria-expanded", "false");
        await maybeSaveEvidenceScreenshot(page, "08-journal-inspection-drawer");
        await page.keyboard.press("Escape");
        await expect(page.getByTestId("journal-inspection-drawer")).toBeHidden();
      }

      // Export CSV & Markdown (verify real file download, non-empty, zero secrets!)
      const exportMenu = page.getByTestId("journal-export-menu");
      if (await exportMenu.isEnabled().catch(() => false)) {
        await exportMenu.click();
        const csvDownloadPromise = page.waitForEvent("download");
        await page.getByTestId("journal-export-csv").click();
        const csvDownload = await csvDownloadPromise;
        expect(csvDownload.suggestedFilename()).toMatch(/^ai-guard-journal-\d{4}-\d{2}-\d{2}\.csv$/);
        const csvPath = await csvDownload.path();
        expect(csvPath).toBeTruthy();
        const csvContent = readFileSync(csvPath!, "utf8");
        expect(csvContent).toContain('"Date (UTC)"');
        expect(csvContent).not.toMatch(/GuardPort|Bearer\s+[A-Za-z0-9._-]{20,}/i);

        await exportMenu.click();
        const mdDownloadPromise = page.waitForEvent("download");
        await page.getByTestId("journal-export-md").click();
        const mdDownload = await mdDownloadPromise;
        expect(mdDownload.suggestedFilename()).toMatch(/^ai-guard-journal-\d{4}-\d{2}-\d{2}\.md$/);
        const mdPath = await mdDownload.path();
        expect(mdPath).toBeTruthy();
        const mdContent = readFileSync(mdPath!, "utf8");
        expect(mdContent).toContain("# Journal d’activité — ai-guard");
        expect(mdContent).not.toMatch(/GuardPort|Bearer\s+[A-Za-z0-9._-]{20,}/i);
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    }
  });
});
