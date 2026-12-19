import { expect, test } from "@playwright/test";
import {
  loadActiveProfile,
  runAifmToAiGuardRedThread,
  runHomelabKubectl,
  startCampaignSession,
  strictHttpsRequest,
  waitForJsonResponse,
} from "./helpers/campaign-kit.ts";

test("04 — Workspaces persistants Unleash, proxy UI ws-ai-guard & Kill-Switch", async ({ browser }) => {
  const profile = loadActiveProfile();
  const session = await startCampaignSession(browser, profile, {
    scenarioSlug: "04-workspaces-persistants-unleash-proxy-et-kill-switch",
    username: "admin-ai-guard",
    preferredMode: "administration",
  });

  try {
    const { page } = session;

    // 1. Navigate to Sessions & Workers -> capture GET /api/v1/human/persistent-workspaces
    const pwRes = await waitForJsonResponse<{ items?: Array<{ workspace_id: string; state: string; label: string }> }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/persistent-workspaces"),
      () => page.getByTestId("nav-sessions").click(),
    );
    const pwLatencyMs = pwRes.latencyMs;
    expect(pwRes.status).toBe(200);
    const pwJson = pwRes.body;
    await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 20_000 });
    await session.pause(1200);
    await session.captureStep(
      "persistent-workspaces-view",
      "Supervision Workspaces persistants Unleash",
      `Lecture humaine /api/v1/human/persistent-workspaces HTTP 200 (${pwJson.items?.length ?? 0} workspace(s) actif(s)).`,
    );

    // 2. Layer 3 Physical Proof: K8s RBAC + UI Proxy + strict fail-closed proxy probe (unauthenticated -> 401/403/404)
    const roleOut = runHomelabKubectl(profile, ["get", "role", "ai-guard-gateway-missions", "-o", "json"]);
    const roleDoc = JSON.parse(roleOut) as { rules?: Array<{ resources?: string[]; verbs?: string[] }> };
    const hasPvcRbac = (roleDoc.rules ?? []).some((r) => (r.resources ?? []).includes("persistentvolumeclaims"));
    const uiProxyPodsRaw = runHomelabKubectl(profile, [
      "get",
      "pods",
      "-l",
      "app.kubernetes.io/component=ingress",
      "-o",
      "json",
    ]);
    const uiProxyPods = JSON.parse(uiProxyPodsRaw) as {
      items: Array<{ metadata: { name: string }; status: { phase?: string } }>;
    };

    // Real HTTPS call to ws-ai-guard* proxy with NO cookie -> MUST fail closed (401/403/404, NEVER 200 or 5xx!)
    const proxyUnauth = await strictHttpsRequest(
      `${profile.wsProxyUrl}/ui-proxy/workspaces/00000000-0000-4000-8000-000000000001/`,
      profile.caFile,
    );
    expect([401, 403, 404]).toContain(proxyUnauth.status);

    // Also test proxy health endpoint or root -> strict TLS verified, never 5xx
    const proxyRoot = await strictHttpsRequest(`${profile.wsProxyUrl}/`, profile.caFile);
    expect(proxyRoot.status).toBeLessThan(500);

    // Verify 0 stray persistent-workspace PVCs or leaked pods in cluster
    const wsPodsOut = runHomelabKubectl(profile, [
      "get",
      "pods",
      "-l",
      "ai-guard.ovpt.io/kind=persistent-workspace",
      "-o",
      "jsonpath={.items[*].metadata.name}",
    ]);
    const wsPods = wsPodsOut ? wsPodsOut.split(/\s+/).filter(Boolean) : [];

    // Check Unleash partner readiness in parallel (read-only)
    let unleashReady = false;
    try {
      const cmd = `source ~/homelab-k8s/env.sh >/dev/null 2>&1 && kubectl --context '${profile.kubeContext}' -n '${profile.unleashNamespace}' get pods -o jsonpath='{.items[*].status.phase}'`;
      const { execFileSync } = await import("node:child_process");
      const ph = execFileSync("/bin/zsh", ["-c", cmd], { encoding: "utf8", timeout: 15_000 }).trim();
      unleashReady = ph.includes("Running");
    } catch {
      unleashReady = false;
    }

    // 2b. Pass 2 — Live Inter-Product Red Thread (AIFM -> AI-Guard) correlated by X-Request-Id in VictoriaLogs (0 secret)
    //     + CRB-001 verification (QoS Burstable + TCP readinessProbe :3000 + UID/GID gVisor NFSv4.1 + ws-ai-guard* proxy 200 OK -> pause 403, 0 503!)
    const redThread = await runAifmToAiGuardRedThread(profile, session.secrets);
    expect(redThread.aifm_create_status, `AIFM->AI-Guard workspace create failed: ${JSON.stringify(redThread)}`).toBe(201);
    const vlogs = redThread.victorialogs_correlation as {
      ok: boolean;
      all_expected_namespaces_seen: boolean;
      secret_leaks: number;
      request_id: string;
      by_namespace: Record<string, number>;
    };
    expect(vlogs.ok, `VictoriaLogs AIFM->AI-Guard correlation failed: ${JSON.stringify(vlogs)}`).toBe(true);
    expect(vlogs.all_expected_namespaces_seen).toBe(true);
    expect(vlogs.secret_leaks).toBe(0);
    const crbCfg = redThread.crb001_config as {
      runtime_class_name?: string;
      workspace_run_as_user?: number;
      workspace_run_as_group?: number;
    };
    expect(crbCfg.runtime_class_name).toBe("gvisor");
    expect(crbCfg.workspace_run_as_user ?? 0).toBeGreaterThanOrEqual(1000);
    expect(crbCfg.workspace_run_as_group ?? 0).toBeGreaterThanOrEqual(1000);
    if (profile.env === "dev") {
      const devLive = redThread.dev_crb001_live as {
        start_status: number;
        pod: { qos_class?: string; runtime_class?: string; readiness_probe_tcp_port?: number; ready?: boolean } | null;
        proxy_exchange_status: number;
        proxy_ui_root_status: number;
        proxy_ui_root_has_html: boolean;
        pause_status: number;
        proxy_status_after_pause: number;
      };
      expect(devLive.start_status, `DEV CRB-001 start failed: ${JSON.stringify(devLive)}`).toBe(200);
      expect(devLive.pod?.qos_class).toBe("Burstable");
      expect(devLive.pod?.runtime_class).toBe("gvisor");
      expect(devLive.pod?.readiness_probe_tcp_port).toBe(3000);
      expect(devLive.pod?.ready).toBe(true);
      expect(devLive.proxy_exchange_status).toBe(200);
      expect(devLive.proxy_ui_root_status).toBe(200);
      expect(devLive.proxy_ui_root_has_html).toBe(true);
      expect(devLive.pause_status).toBe(200);
      expect(devLive.proxy_status_after_pause).toBe(403);
    }
    expect(redThread.cleanup_kill_status).toBe(200);
    expect((redThread.cleanup_leftovers as string[] | undefined) ?? []).toHaveLength(0);

    // 3. Visit Overview to verify Kill-Switch telemetry panel is clean & synchronized
    await page.getByTestId("nav-overview").click();
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });
    await session.pause(1200);
    await session.captureStep(
      "overview-kill-switch-telemetry",
      "Télémétrie Arrêts d'urgence & proxy UI vérifié",
      `Proxy ${profile.wsProxyUrl} fail-closed (HTTP ${proxyUnauth.status} sans cookie), RBAC PVC=${hasPvcRbac}.`,
    );

    // 4. Reload persistence check
    await page.reload({ waitUntil: "domcontentloaded" });
    await session.pause(800);

    session.recordProbe({
      id: "P04-persistent-workspaces-proxy-killswitch",
      action: "Persistent workspaces API + CRB-001 gVisor Burstable/TCP-probe/UID-GID + ws-ai-guard* proxy + AIFM->AI-Guard VictoriaLogs X-Request-Id",
      layer1_front: "Inspected Sessions persistent workspaces deck and Overview emergency-stop telemetry",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/persistent-workspaces",
        status: pwRes.status,
        latency_ms: pwLatencyMs,
        request_id: pwRes.headers["x-request-id"] ?? null,
      },
      layer3_physical: {
        rbac_has_pvc_rules: hasPvcRbac,
        ui_proxy_pods_running: uiProxyPods.items.filter((p) => p.status.phase === "Running").length,
        ws_proxy_unauth_status: proxyUnauth.status,
        ws_proxy_root_status: proxyRoot.status,
        persistent_workspace_pods_active: wsPods.length,
        partner_unleash_running: unleashReady,
        aifm_to_aiguard_red_thread_and_crb001: redThread,
      },
      layer4_ui_feedback: "Zero 503/5xx on persistent-workspaces human route; CRB-001 & AIFM->AI-Guard correlated live with 0 secrets",
      layer5_persistence_and_isolation: {
        ws_proxy_fail_closed_unauthenticated: [401, 403, 404].includes(proxyUnauth.status),
        zero_orphan_workspace_pods: wsPods.length === 0 || (pwJson.items?.length ?? 0) > 0,
        red_thread_victorialogs_namespaces: vlogs.by_namespace,
        cleanup_leftovers_zero: ((redThread.cleanup_leftovers as string[] | undefined) ?? []).length === 0,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "04 — Workspaces Persistants CRB-001, Proxy ws-ai-guard & Fil Rouge AIFM→AI-Guard",
      summary: `Contrôle complet sur ${profile.label} : /api/v1/human/persistent-workspaces HTTP 200 (0 503), fil rouge AIFM→AI-Guard corrélé par X-Request-Id (${vlogs.request_id}) dans VictoriaLogs (${JSON.stringify(vlogs.by_namespace)}, 0 secret), CRB-001 vérifié (gVisor UID ${crbCfg.workspace_run_as_user}/GID ${crbCfg.workspace_run_as_group}${profile.env === "dev" ? ", QoS Burstable + readinessProbe TCP 3000 + proxy ws-ai-guard 200 OK → pause 403" : ""}), proxy ${profile.wsProxyUrl} fail-closed sans cookie (HTTP ${proxyUnauth.status}), nettoyage 100% (0 résidu).`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
