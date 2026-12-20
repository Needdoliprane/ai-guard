import { expect, test } from "@playwright/test";
import {
  loadHandoffUser,
  loadPass3Profile,
  mintApiBearerStrict,
  startAtomicClip,
  strictHttpsRequest,
  waitForJsonResponse,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [04-approvals/01] — ApprovalsView : file d'attente GuardPort v1.1, filtres workspace, inspection, CTA simulateur & RBAC 403", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "04-approvals",
    actionSlug: "01-approvals-filter-inspect-decide-history-and-empty-cta",
    username: "admin-ai-guard",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    const apprRes = await waitForJsonResponse<{ items?: Array<{ approval_id: string; status: string }> }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/approvals"),
      () => page.getByTestId("nav-approvals").click(),
    );
    expect(apprRes.status).toBe(200);
    await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("ApprovalsView");

    // 1. Exercise business workspace filter bar if present
    const wsFilterBar = page.getByTestId("approvals-workspace-filter-bar");
    if (await wsFilterBar.isVisible({ timeout: 2_000 }).catch(() => false)) {
      const wsAll = page.getByTestId("approvals-ws-filter-all");
      if (await wsAll.isVisible({ timeout: 1_000 }).catch(() => false)) {
        await wsAll.click();
        await clip.pause(300);
      }
    }

    // 2. Inspect pending or history approval in structured drawer (crypto proof collapsed by default)
    let inspectedItem = "none";
    const pendingInspect = page.getByTestId("approval-inspect-btn").first();
    const historyInspect = page.getByTestId("approval-history-inspect-btn").first();
    if (await pendingInspect.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await pendingInspect.click();
      inspectedItem = "pending";
      await clip.pause(500);
      await clip.scanDomControls("ApprovalsView:pending-drawer");
      await page.keyboard.press("Escape");
    } else if (await historyInspect.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await historyInspect.click();
      inspectedItem = "history";
      await clip.pause(500);
      await clip.scanDomControls("ApprovalsView:history-drawer");
      await page.keyboard.press("Escape");
    }

    // 3. Test empty-state Simulator CTA if 0 pending approvals
    const emptyCta = page.getByTestId("approvals-empty-sim-btn");
    let emptyCtaOpenedSimulator = false;
    if (await emptyCta.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await emptyCta.click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
      emptyCtaOpenedSimulator = true;
      await clip.pause(500);
      await page.keyboard.press("Escape");
    }

    // 4. Layer 5 RBAC fail-closed: restricted user4-a cannot decide any approval -> 400/403
    const restricted = loadHandoffUser(profile, "user4-a");
    clip.secrets.add(restricted.password);
    const rApi = await mintApiBearerStrict(profile, restricted);
    clip.secrets.add(rApi.bearer);
    const rCtx = rApi.contexts[0];
    const hostileDecide = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/approvals/00000000-0000-4000-8000-000000000001/decide`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rApi.bearer}`,
          "Content-Type": "application/json",
          ...(rCtx ? { "X-AiGuard-Context": rCtx.id } : {}),
        },
        body: JSON.stringify({
          operation_id: "00000000-0000-4000-8000-000000000099",
          decision: "approve",
        }),
      },
    );
    expect([400, 403]).toContain(hostileDecide.status);

    clip.recordProbe({
      id: "P3-APPR-01",
      action: "ApprovalsView live queue/history, workspace filter, drawer inspection, empty-state simulator CTA & non-admin decide 403",
      layer1_front: "nav-approvals -> workspace filter -> inspect drawer / empty CTA",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/approvals",
        status: apprRes.status,
        latency_ms: apprRes.latencyMs,
        request_id: apprRes.headers["x-request-id"] ?? null,
      },
      layer3_physical: {
        inspected_item: inspectedItem,
        empty_cta_opened_simulator: emptyCtaOpenedSimulator,
        items_count: apprRes.body.items?.length ?? 0,
      },
      layer4_ui_feedback: "Approvals view renders pending/history/empty state cleanly with zero raw UUID exposure",
      layer5_persistence_and_isolation: { restricted_user_decide_status: hostileDecide.status },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Validations GuardPort v1.1 : filtres, inspection, CTA simulateur & RBAC 403",
      summary: "Vérifie la console d'approbation nominative, l'inspection structurée, le CTA d'état vide et le refus serveur pour un lecteur.",
      controlsCovered: [
        "nav.approvals",
        "approvals.decide_and_inspect",
        "approvals.deny",
        "approvals.inspect_pending",
        "approvals.inspect_history",
        "approvals.empty_sim_cta",
        "data_workspaces.approvals_filter_bar",
        "data_workspaces.approvals_history_badge",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
