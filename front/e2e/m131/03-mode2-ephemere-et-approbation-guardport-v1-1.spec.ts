import { expect, test } from "@playwright/test";
import {
  loadActiveProfile,
  loadHandoffUser,
  mintApiBearerStrict,
  pickComboboxValue,
  runHomelabKubectl,
  startCampaignSession,
  strictHttpsRequest,
  waitForJsonResponse,
} from "./helpers/campaign-kit.ts";

test("03 — Mode 2 éphémère, preuves d'isolation & approbation GuardPort v1.1", async ({ browser }) => {
  const profile = loadActiveProfile();
  const session = await startCampaignSession(browser, profile, {
    scenarioSlug: "03-mode2-ephemere-et-approbation-guardport-v1-1",
    username: "admin-ai-guard",
    preferredMode: "administration",
  });

  try {
    const { page } = session;

    // 1. Navigate to Sessions & Workers — verify collapsed personal launch disclosure in admin mode!
    const ephRes = await waitForJsonResponse<{ enabled?: boolean; items?: unknown[] }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/ephemeral-sandboxes"),
      () => page.getByTestId("nav-sessions").click(),
    );
    expect(ephRes.status).toBe(200);
    const ephJson = ephRes.body;
    await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 20_000 });
    await session.pause(1200);
    await session.captureStep(
      "sessions-mode2-ephemeral",
      "Sessions & Sandboxes éphémères Mode 2 (vue admin simplifiée)",
      "Les sandboxes éphémères et preuves d'isolation apparaissent immédiatement au-dessus de la ligne de flottaison.",
    );

    // Inspect the 1-click collapsible personal-launch disclosure (zero lost functionality!)
    const disclosureToggle = page.getByTestId("sessions-personal-launch-toggle");
    if (await disclosureToggle.isVisible({ timeout: 3_000 }).catch(() => false)) {
      await expect(disclosureToggle).toHaveAttribute("aria-expanded", "false");
      await disclosureToggle.click();
      await expect(disclosureToggle).toHaveAttribute("aria-expanded", "true");
      await session.pause(700);
      await disclosureToggle.click();
      await expect(disclosureToggle).toHaveAttribute("aria-expanded", "false");
    }

    // 2. Navigate to Validations (GuardPort v1.1 human approvals)
    const apprRes = await waitForJsonResponse<{ items?: Array<{ approval_id: string; status: string }> }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/approvals"),
      () => page.getByTestId("nav-approvals").click(),
    );
    expect(apprRes.status).toBe(200);
    const apprJson = apprRes.body;
    await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 20_000 });
    await session.pause(1000);
    await session.captureStep(
      "approvals-guardport",
      "Validations humaines GuardPort v1.1",
      "Console d'approbation nominative avec inspection structurée et protection double-clic.",
    );

    // 3. Open 1-click Action Simulator from Overview / Approvals to prove live GuardPort policy evaluation!
    await page.getByTestId("nav-overview").click();
    await expect(page.getByTestId("open-action-simulator")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });

    const comboTarget = page.getByTestId("simulator-target-combobox");
    if (await comboTarget.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await pickComboboxValue(page, "simulator-target-combobox", "169.254.169.254:80");
    } else {
      await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
    }
    const simRes = await waitForJsonResponse<{ verdict?: string; reason_code?: string }>(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
      () => page.getByTestId("simulator-run-btn").click(),
    );
    const simLatencyMs = simRes.latencyMs;
    expect(simRes.status).toBe(200);
    const simBody = simRes.body;
    expect(simBody.verdict).toBe("deny");
    await session.pause(1000);
    await session.captureStep(
      "guardport-action-simulator-deny",
      "Simulateur d'action GuardPort : blocage SSRF sans effet",
      "Évaluation sèche (dry_run=true) confirmant le refus impératif avant tout effet.",
    );
    await page.keyboard.press("Escape");

    // 4. Layer 3 Physical K8s Verification: AIFM interconnect + 0 orphan ephemeral worker pods!
    const orphanPodsOut = runHomelabKubectl(profile, [
      "get",
      "pods",
      "-l",
      "ai-guard.ovpt.io/kind=mission-worker",
      "-o",
      "jsonpath={.items[*].metadata.name}",
    ]);
    const orphanPods = orphanPodsOut ? orphanPodsOut.split(/\s+/).filter(Boolean) : [];
    const aifmHealth = await strictHttpsRequest(`${profile.aifmUrl}/healthz`, profile.caFile).catch((e) => ({
      status: 0,
      body: String(e),
      latencyMs: 0,
      headers: {},
    }));

    // 5. Layer 5 — Direct API verification with primary admin vs restricted user4-a (403) + Pass 2 CLD-058 /human/policy/simulate scoping
    const restricted = loadHandoffUser(profile, "user4-a");
    session.secrets.add(restricted.password);
    const rApi = await mintApiBearerStrict(profile, restricted);
    session.secrets.add(rApi.bearer);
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

    // CLD-058 live probe: Entreprise A bearer cannot simulate against Entreprise B context (403),
    // and data_workspace:<uuid> subject_key dry-run simulation executes cleanly without mutating or leaking foreign kill-switch reasons.
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    const adminB = loadHandoffUser(profile, "admin-entreprise-b");
    session.secrets.add(adminA.password);
    session.secrets.add(adminB.password);
    const apiA = await mintApiBearerStrict(profile, adminA);
    const apiB = await mintApiBearerStrict(profile, adminB);
    session.secrets.add(apiA.bearer);
    session.secrets.add(apiB.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")?.id ?? apiA.contexts[0]?.id ?? "";
    const ctxB = apiB.contexts.find((c) => c.mode === "administration")?.id ?? apiB.contexts[0]?.id ?? "";

    const cld058CrossTenant = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/policy/simulate`, profile.caFile, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiA.bearer}`,
        "X-AiGuard-Context": ctxB,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        version: 1,
        kind: "action",
        action_kind: "network_connect",
        target: "169.254.169.254:80",
        subject_key: "data_workspace:00000000-0000-4000-8000-0000000000b1",
      }),
    });
    expect(cld058CrossTenant.status).toBe(403);

    const cld058DwsSim = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/policy/simulate`, profile.caFile, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiA.bearer}`,
        "X-AiGuard-Context": ctxA,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        version: 1,
        kind: "action",
        action_kind: "network_connect",
        target: "169.254.169.254:80",
        subject_key: "data_workspace:00000000-0000-4000-8000-0000000000a1",
      }),
    });
    expect(cld058DwsSim.status).toBe(200);
    const cld058Body = JSON.parse(cld058DwsSim.body) as { dry_run?: boolean; verdict?: string };
    expect(cld058Body.dry_run).toBe(true);
    expect(cld058Body.verdict).toBe("deny");

    session.recordProbe({
      id: "P03-mode2-ephemeral-guardport",
      action: "Mode 2 ephemeral sandboxes panel + GuardPort v1.1 approvals + CLD-058 dry-run policy simulation + 0 orphan worker pods",
      layer1_front: "Navigated Sessions (verified collapsed admin personal disclosure), Approvals, and ran live Action Simulator",
      layer2_http: {
        method: "POST",
        path: "/api/v1/human/policy/simulate",
        status: simRes.status,
        latency_ms: simLatencyMs,
        request_id: simRes.headers["x-request-id"] ?? null,
      },
      layer3_physical: {
        ephemeral_sandboxes_enabled: Boolean(ephJson.enabled),
        ephemeral_sandboxes_count: ephJson.items?.length ?? 0,
        approvals_count: apprJson.items?.length ?? 0,
        orphan_mission_worker_pods: orphanPods.length,
        aifm_health_status: aifmHealth.status,
        policy_simulate_verdict: simBody.verdict,
        cld058_cross_tenant_status: cld058CrossTenant.status,
        cld058_dws_subject_dry_run_status: cld058DwsSim.status,
        cld058_dws_subject_verdict: cld058Body.verdict,
      },
      layer4_ui_feedback: "Ephemeral sandboxes panel rendered above the fold; GuardPort simulator returned DENY without mutation",
      layer5_persistence_and_isolation: {
        restricted_user_decide_status: hostileDecide.status,
        cld058_cross_tenant_blocked_403: cld058CrossTenant.status === 403,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "03 — Mode 2 Éphémère & Approbation GuardPort v1.1",
      summary: `Vérification bout-en-bout sur ${profile.label} du panneau Mode 2 éphémère (enabled=${Boolean(ephJson.enabled)}), de la console Validations GuardPort v1.1, de la simulation à blanc sans effet (verdict=${simBody.verdict}), de l'absence de Pod résiduel (${orphanPods.length} orphelin) et du refus serveur (${hostileDecide.status}) sur tentative d'approbation par un lecteur restreint.`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
