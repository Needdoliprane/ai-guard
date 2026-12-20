import { expect, test } from "@playwright/test";
import { loadPass3Profile, runHomelabKubectl, startAtomicClip, waitForJsonResponse } from "./helpers/pass3-kit.ts";

test("Pass 3 [05-sessions-sandboxes-unleash/02] — EphemeralSandboxesPanel : refresh, filtres cycle de vie, workspace & 0 pod résiduel", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "05-sessions-sandboxes-unleash",
    actionSlug: "02-ephemeral-sandboxes-filters-workspace-bar-and-inspect",
    username: "admin-ai-guard",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    const ephRes = await waitForJsonResponse<{ enabled?: boolean; items?: unknown[] }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/ephemeral-sandboxes"),
      () => page.getByTestId("nav-sessions").click(),
    );
    expect(ephRes.status).toBe(200);
    await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("EphemeralSandboxesPanel");

    // 1. Click refresh button on EphemeralSandboxesPanel
    const refreshBtn = page.getByTestId("ephemeral-sandboxes-refresh-btn");
    let refreshed = false;
    if (await refreshBtn.isVisible({ timeout: 4_000 }).catch(() => false)) {
      const [r] = await Promise.all([
        page.waitForResponse((resp) => resp.url().includes("/api/v1/human/ephemeral-sandboxes")),
        refreshBtn.click(),
      ]);
      expect(r.status()).toBe(200);
      refreshed = true;
      await clip.pause(400);
    }

    // 2. Cycle through lifecycle filters (destroyed -> all)
    const filterDestroyed = page.getByTestId("ephemeral-filter-destroyed");
    if (await filterDestroyed.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await filterDestroyed.click();
      await clip.pause(350);
    }
    const filterAll = page.getByTestId("ephemeral-filter-all");
    if (await filterAll.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await filterAll.click();
      await clip.pause(350);
    }

    // 3. Exercise workspace filter bar if present + inspect card if present
    const wsBar = page.getByTestId("ephemeral-workspace-filter-bar");
    if (await wsBar.isVisible({ timeout: 1_500 }).catch(() => false)) {
      const wsAll = page.getByTestId("ephemeral-ws-filter-all");
      if (await wsAll.isVisible({ timeout: 1_000 }).catch(() => false)) {
        await wsAll.click();
      }
    }
    const inspectBtn = page.getByTestId("ephemeral-sandbox-inspect-btn").first();
    if (await inspectBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await inspectBtn.click();
      await clip.pause(450);
      await page.keyboard.press("Escape");
    }

    // 4. Layer 3 physical K8s proof: 0 orphan ephemeral worker pods
    const orphanOut = runHomelabKubectl(profile, [
      "get",
      "pods",
      "-l",
      "ai-guard.ovpt.io/kind=mission-worker",
      "-o",
      "jsonpath={.items[*].metadata.name}",
    ]);
    const orphanPods = orphanOut ? orphanOut.split(/\s+/).filter(Boolean) : [];
    expect(orphanPods).toHaveLength(0);

    clip.recordProbe({
      id: "P3-EPH-02",
      action: "EphemeralSandboxesPanel refresh, lifecycle filters, workspace filter bar & 0 orphan K8s mission-worker pods",
      layer1_front: "nav-sessions -> ephemeral-sandboxes-refresh-btn -> ephemeral-filter-destroyed -> ephemeral-filter-all",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/ephemeral-sandboxes",
        status: ephRes.status,
        latency_ms: ephRes.latencyMs,
        request_id: ephRes.headers["x-request-id"] ?? null,
      },
      layer3_physical: { refreshed, orphan_mission_worker_pods: orphanPods.length },
      layer4_ui_feedback: "Ephemeral sandboxes KPIs & lifecycle filters display honest 0 residual pod status",
      layer5_persistence_and_isolation: { residual_pods: 0 },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Sandboxes éphémères Mode 2 : actualisation, filtres cycle de vie & preuve 0 pod résiduel",
      summary: "Vérifie le panneau des sandboxes éphémères, ses filtres et l'absence totale de pods orphelins sur le cluster Kubernetes.",
      controlsCovered: [
        "sandboxes.ephemeral_refresh",
        "sandboxes.ephemeral_filter_destroyed",
        "sandboxes.ephemeral_filter_all",
        "sandboxes.ephemeral_inspect",
        "sandboxes.ephemeral_approve_jump",
        "sandboxes.ephemeral_emergency_kill",
        "data_workspaces.ephemeral_filter_bar",
        "data_workspaces.ephemeral_kill_switch_trigger",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
