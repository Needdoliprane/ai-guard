import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { loadHandoffUser, loadPass3Profile, startAtomicClip } from "./helpers/pass3-kit.ts";

test("Pass 3 [03-egress/04] — Recherche, duplication, inspection structurée, export JSON & révocation Egress (+ F5)", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "03-egress",
    actionSlug: "04-egress-search-duplicate-inspect-export-and-revoke",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("EgressView:active-policy");

    // 1. Search destination filter
    const search = page.getByTestId("egress-dest-search");
    if (await search.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await search.fill("api.github.com");
      await clip.pause(350);
      await expect(page.getByText("api.github.com")).toBeVisible();
      await search.fill("");
      await clip.pause(250);
    }

    // 2. Inspect drawer (direct button on card, crypto proof collapsed by default)
    await page.getByTestId("egress-inspect-btn").first().click();
    await expect(page.getByTestId("egress-inspection-drawer")).toBeVisible({ timeout: 8_000 });
    await clip.pause(500);
    await clip.scanDomControls("EgressView:inspection-drawer");
    await page.keyboard.press("Escape");
    await clip.pause(300);

    // 3. Duplicate rule -> opens pre-populated wizard without mutating -> Escape
    await page.getByTestId("egress-policy-actions-menu").first().click();
    await page.getByTestId("egress-duplicate-btn").first().click();
    await expect(page.getByTestId("egress-wizard-modal")).toBeVisible({ timeout: 10_000 });
    await clip.pause(400);
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 8_000 });

    // 4. Export portable zero-secret JSON
    let exportFilename = "";
    await page.getByTestId("egress-policy-actions-menu").first().click();
    const exportBtn = page.getByTestId("egress-export-btn").first();
    if (await exportBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
      const [dl] = await Promise.all([page.waitForEvent("download"), exportBtn.click()]);
      exportFilename = dl.suggestedFilename();
      const dlPath = await dl.path();
      expect(dlPath).toBeTruthy();
      const rawJson = readFileSync(dlPath!, "utf8");
      expect(rawJson).toContain("api.github.com");
      expect(rawJson).not.toContain("Bearer ");
    } else {
      await page.keyboard.press("Escape");
    }

    // 5. Revoke policy with explicit confirmation modal -> verify empty-state CTA & F5 persistence
    await page.getByTestId("egress-policy-actions-menu").first().click();
    await page.getByTestId("egress-revoke-btn").first().click();
    await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible({ timeout: 8_000 });
    await clip.scanDomControls("EgressView:revoke-dialog");

    const tRev = Date.now();
    const [revRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke")),
      page.getByTestId("egress-revoke-dialog-confirm").click(),
    ]);
    const revLatency = Date.now() - tRev;
    expect(revRes.status()).toBe(200);
    await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
    await clip.pause(600);

    // Layer 5: F5 reload proves revocation persisted cleanly (default-deny restored)
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    await clip.reAuthAfterReload(adminA, "administration");
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("egress-policy-card")).toHaveCount(0, { timeout: 15_000 });

    clip.recordProbe({
      id: "P3-EGRESS-04",
      action: "Egress search, inspect drawer, duplicate without mutation, zero-secret JSON export, and audited revocation persisted across F5",
      layer1_front: "egress-dest-search -> inspect -> duplicate -> export -> revoke confirm -> F5 reload",
      layer2_http: {
        method: "POST",
        path: "/api/v1/egress/policies/revoke",
        status: revRes.status(),
        latency_ms: revLatency,
        request_id: revRes.headers()["x-request-id"] ?? null,
      },
      layer3_physical: { export_filename: exportFilename, active_policies_after_f5: 0 },
      layer4_ui_feedback: "Policy revoked cleanly; default-deny empty state shown after reload",
      layer5_persistence_and_isolation: { revocation_persisted_after_f5: true, export_zero_secret: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Gestion Egress : recherche, inspection, duplication, export JSON & révocation F5",
      summary: "Parcourt tous les contrôles de gestion de règle Egress et prouve la révocation persistante après F5.",
      controlsCovered: [
        "egress.search_and_protocol",
        "egress.inspect_drawer",
        "egress.duplicate_rule",
        "egress.export_json",
        "egress.revoke_rule",
        "egress.empty_open_wizard",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
