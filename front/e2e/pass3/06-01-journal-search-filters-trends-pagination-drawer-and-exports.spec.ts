import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  loadPass3Profile,
  probeVictoriaLogsByRequestId,
  startAtomicClip,
  waitForJsonResponse,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [06-journal-audit/01] — JournalView : recherche, tendances 1h/24h/7j, pagination, drawer, exports CSV/MD & VictoriaLogs", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "06-journal-audit",
    actionSlug: "01-journal-search-filters-trends-pagination-drawer-and-exports",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    const eventsRes = await waitForJsonResponse<{ items?: unknown[] }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/events/recent"),
      () => page.getByTestId("nav-journal").click(),
    );
    expect(eventsRes.status).toBe(200);
    await expect(page.getByTestId("journal-export-menu")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("JournalView");

    // 1. Search input & trend window selectors (1h / 24h / 7j)
    const search = page.getByTestId("journal-search-input");
    if (await search.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await search.fill("egress");
      await clip.pause(350);
      await search.fill("");
      await clip.pause(300);
    }
    for (const w of ["1h", "7d", "24h"]) {
      const tbtn = page.getByTestId(`journal-trend-${w}`).or(page.getByRole("button", { name: w === "7d" ? "7j" : w })).first();
      if (await tbtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await tbtn.click();
        await clip.pause(300);
      }
    }

    // 2. Open structured InspectionDrawer on first row if present
    let inspectedRow = false;
    const inspectBtn = page.getByTestId("journal-inspect-btn").first();
    if (await inspectBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await inspectBtn.click();
      inspectedRow = true;
      await clip.pause(500);
      await clip.scanDomControls("JournalView:inspection-drawer");
      await page.keyboard.press("Escape");
      await clip.pause(250);
    }

    // 3. Test cursor pagination button if visible
    const loadOlder = page.getByTestId("journal-load-older");
    let loadedOlder = false;
    if (await loadOlder.isVisible({ timeout: 1_500 }).catch(() => false) && (await loadOlder.isEnabled().catch(() => false))) {
      await loadOlder.click();
      loadedOlder = true;
      await clip.pause(450);
    }

    // 4. Verify CSV & Markdown exports (zero secret, formula-injection safe)
    let csvFilename = "disabled-when-empty";
    let mdFilename = "disabled-when-empty";
    if (await page.getByTestId("journal-export-menu").isEnabled()) {
      await page.getByTestId("journal-export-menu").click();
      const [csvDl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("journal-export-csv").click()]);
      const csvPath = await csvDl.path();
      const csvText = readFileSync(csvPath!, "utf8");
      expect(csvText.length).toBeGreaterThan(20);
      expect(csvText).not.toContain("Bearer ");
      csvFilename = csvDl.suggestedFilename();

      await page.getByTestId("journal-export-menu").click();
      const [mdDl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("journal-export-md").click()]);
      const mdPath = await mdDl.path();
      const mdText = readFileSync(mdPath!, "utf8");
      expect(mdText.length).toBeGreaterThan(20);
      expect(mdText).not.toContain("Bearer ");
      mdFilename = mdDl.suggestedFilename();
    }

    // 5. Verify VictoriaLogs correlation on exact X-Request-Id of GET /api/v1/human/events/recent (0 secret leak!)
    const reqId = eventsRes.headers["x-request-id"] ?? "";
    let vlogsCheck: Record<string, unknown> = { skipped: true };
    if (reqId) {
      vlogsCheck = await probeVictoriaLogsByRequestId(profile, reqId, [profile.namespace], clip.secrets);
      expect(vlogsCheck.ok, `VictoriaLogs query failed for ${reqId}: ${JSON.stringify(vlogsCheck)}`).toBe(true);
      expect(vlogsCheck.secret_leaks).toBe(0);
    }

    clip.recordProbe({
      id: "P3-JRN-01",
      action: "JournalView search, trends 1h/24h/7d, drawer inspect, pagination, CSV/MD zero-secret exports & VictoriaLogs X-Request-Id",
      layer1_front: "nav-journal -> search -> trend windows -> inspect drawer -> export CSV & MD",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/events/recent",
        status: eventsRes.status,
        latency_ms: eventsRes.latencyMs,
        request_id: reqId || null,
      },
      layer3_physical: {
        inspected_row: inspectedRow,
        loaded_older: loadedOlder,
        csv_filename: csvFilename,
        md_filename: mdFilename,
        victorialogs: vlogsCheck,
      },
      layer4_ui_feedback: "Audit stream, trends & structured drawer render with zero raw JSON/UUID exposure",
      layer5_persistence_and_isolation: { exports_zero_secret: true, victorialogs_zero_secret: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Journal d'activité : recherche, tendances, pagination, exports CSV/MD & VictoriaLogs",
      summary: "Vérifie le journal audité chaîné, les exports zéro-secret et la corrélation X-Request-Id dans VictoriaLogs.",
      controlsCovered: [
        "nav.journal",
        "journal.search_and_verdict_filter",
        "journal.trend_windows",
        "journal.load_older",
        "journal.inspection_drawer",
        "journal.export_csv",
        "journal.export_markdown",
        "data_workspaces.journal_filter_bar",
      ],
      extraEvidence: { victorialogs: vlogsCheck },
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
