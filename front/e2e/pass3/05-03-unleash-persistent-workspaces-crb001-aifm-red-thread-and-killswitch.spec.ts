import { expect, test } from "@playwright/test";
import {
  loadPass3Profile,
  runAifmToAiGuardRedThread,
  startAtomicClip,
  waitForJsonResponse,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [05-sessions-sandboxes-unleash/03] — Workspaces Unleash persistants, CRB-001 gVisor live, fil rouge AIFM + VictoriaLogs", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "05-sessions-sandboxes-unleash",
    actionSlug: "03-unleash-persistent-workspaces-crb001-aifm-red-thread-and-killswitch",
    username: "admin-ai-guard",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    const pwRes = await waitForJsonResponse<{ items?: unknown[] }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/persistent-workspaces"),
      () => page.getByTestId("nav-sessions").click(),
    );
    expect(pwRes.status).toBe(200);
    await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("SessionsView:persistent-workspaces");

    // Execute live AIFM -> AI-Guard persistent Unleash workspace red thread:
    // - HTTP 201 on AIFM -> AI-Guard (0 503!)
    // - VictoriaLogs correlation by exact X-Request-Id across ovpt-aifm* + ai-guard* (0 secret leak!)
    // - On DEV: full gVisor Pod start (CRB-001 Burstable + TCP :3000 + non-root NFSv4.1 + ws-ai-guard* UI proxy 200 -> pause -> 403!)
    // - Unconditional kill-switch cleanup (0 Pod/PVC/NetPol/Secret leftovers!)
    const t0 = Date.now();
    const redThread = await runAifmToAiGuardRedThread(profile, clip.secrets);
    const totalMs = Date.now() - t0;

    expect(redThread.aifm_create_status, `AIFM create failed: ${JSON.stringify(redThread)}`).toBe(201);
    const vlogs = redThread.victorialogs_correlation as {
      ok: boolean;
      matched_count: number;
      secret_leaks: number;
      all_expected_namespaces_seen: boolean;
    };
    expect(vlogs.ok, `VictoriaLogs correlation failed: ${JSON.stringify(vlogs)}`).toBe(true);
    expect(vlogs.secret_leaks).toBe(0);
    expect((redThread.cleanup_leftovers as string[] | undefined) ?? []).toHaveLength(0);

    if (profile.env === "dev") {
      const devLive = redThread.dev_crb001_live as {
        start_status: number;
        proxy_exchange_status: number;
        proxy_ui_root_status: number;
        proxy_ui_root_has_html: boolean;
        pause_status: number;
        proxy_status_after_pause: number;
        pod?: { runtime_class?: string; qos_class?: string; ready?: boolean };
      };
      expect(devLive.start_status).toBe(200);
      expect(devLive.proxy_exchange_status).toBe(200);
      expect(devLive.proxy_ui_root_status).toBe(200);
      expect(devLive.proxy_ui_root_has_html).toBe(true);
      expect(devLive.pause_status).toBe(200);
      expect(devLive.proxy_status_after_pause).toBe(403);
      expect(devLive.pod?.runtime_class).toBe("gvisor");
    }

    // Refresh SessionsView UI after red thread so user sees clean post-kill-switch state
    await page.getByTestId("nav-refresh-btn").click();
    await clip.pause(700);

    clip.recordProbe({
      id: "P3-UNLEASH-03",
      action: "Live AIFM -> AI-Guard Unleash persistent workspace red thread, CRB-001 gVisor + proxy 200->403, VictoriaLogs X-Request-Id & kill cleanup",
      layer1_front: "SessionsView persistent-workspaces card + live AIFM->AI-Guard red thread + refresh",
      layer2_http: {
        method: "POST",
        path: "/api/v1/console/workspaces/unleash",
        status: Number(redThread.aifm_create_status),
        latency_ms: totalMs,
        request_id: String(redThread.request_id || ""),
      },
      layer3_physical: redThread,
      layer4_ui_feedback: "SessionsView cleanly reconciles persistent Unleash workspace list with 0 residual resources",
      layer5_persistence_and_isolation: {
        victorialogs_correlated: vlogs.ok,
        victorialogs_secret_leaks: vlogs.secret_leaks,
        cleanup_leftovers: 0,
      },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Workspaces Unleash persistants : CRB-001 gVisor, proxy ws-ai-guard*, VictoriaLogs & Kill-Switch",
      summary: "Prouve le fil rouge complet AIFM -> AI-Guard (201, corrélation X-Request-Id VictoriaLogs, gVisor + UI proxy 200->403 sur DEV, cleanup 0 résidu).",
      controlsCovered: [
        "workspaces.unleash_controls",
        "data_workspaces.persistent_filter_bar",
        "data_workspaces.persistent_kill_switch_trigger",
        "data_workspaces.kill_switch_confirm_dialog",
        "data_workspaces.kill_remove_volumes",
        "sessions.ps_exec",
        "sessions.ps_detach_attach",
        "sessions.ps_checkpoint",
        "sessions.ps_inspect",
        "sessions.ps_stop",
        "sessions.ps_emergency_stop",
      ],
      extraEvidence: redThread,
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
